# Посібник розробника Rust SDK

Sokoly Connect постачається як чистий ациклічний мульти-крейтовий воркспейс Rust, де в усіх крейтах увімкнено `#![forbid(unsafe_code)]`.

## 1. Архітектура крейтів і напрямок залежностей

```text
connect-domain  (#![no_std], нуль залежностей, сумісний із wasm32)
   ▲
connect-protocol  (версіоновані DTO, прив’язка до каналу, кодеки Passkey і Fed 1.1, wasm32)
   ▲
connect-sdk  (публічний API трейт v0.1.0, абстракції годинника/хуків, вектори, wasm32)
   ▲
connect-runtime  (довговічне транзакційне сховище, адаптер Iroh, демо-сервіси з лічильниками)
   ▲
connect-cli  (бінарник sokoly-connect та loopback HTTP-інтерфейс керування)
```

Крейт `connect-domain` залишається суворо `#![no_std]` без жодних зовнішніх залежностей. Портативні застосунки та WASM-збірки залежать лише від `connect-domain`, `connect-protocol` і `connect-sdk`.

## 2. Основний трейт `connect-sdk` v0.1.0

Головна точка інтеграції — трейт `ConnectSdk`:

```rust
pub trait ConnectSdk {
    fn register_service(
        &mut self,
        service: ServiceRegistration,
    ) -> Result<ServiceRegistration, SdkError>;

    fn issue_grant(
        &mut self,
        request: GrantRequest,
    ) -> Result<GrantRecord, SdkError>;

    fn open(&mut self, request: OpenRequest) -> Result<OpenHandle, SdkError>;

    fn renew(&mut self, request: RenewRequest) -> Result<OpenHandle, SdkError>;

    fn revoke(&mut self, request: RevokeRequest) -> Result<RevokeOutcome, SdkError>;

    fn watch_enforcement(
        &self,
        grant_id: GrantId,
    ) -> Result<Vec<EnforcementReceipt>, SdkError>;
}
```

### Семантика методів

- **`register_service`:** реєструє явно дозволену локальну ціль. Відхиляє довільні хости/порти, перенаправлення та HTTP `CONNECT` із кодом `CONNECT_INVALID_SERVICE_TARGET`.
- **`issue_grant`:** запускає обов’язкові хуки обмежень (fail-closed) і фіксує обмежений у часі й області дії `GrantRecord`.
- **`open`:** перевіряє прив’язаний до каналу доказ, огородження за ревізією, напіввідкриті UTC-межі, монотонний дедлайн, статус відкликання та область дії перед поверненням `OpenHandle`.
- **`renew`:** продовжує сесію/ліз у межах незмінного зовнішнього терміну батьківського гранту без обходу відкликання або видалення пристрою.
- **`revoke`:** записує **довговічну локальну відмову** до повернення `RevokeOutcome`. Віддалене закриття відстежується окремо через `watch_enforcement`.
- **`watch_enforcement`:** повертає `Vec<EnforcementReceipt>` із явним станом `EnforcementState`:
  - `EnforcementState::Pending`
  - `EnforcementState::Enforced`
  - `EnforcementState::Failed`

## 3. Власні годинники та fail-closed хуки

Для детермінованих тестів, симуляцій та офлайн-перевірки відповідності ін’єктуйте власний годинник і хук обмежень:

- **Трейт `Clock` і `ManualClock`:** керуйте секундами UTC детерміновано без `sleep()`. Перевіряйте точні напіввідкриті межі (`starts_at_s - 1`, `starts_at_s`, `deadline_s - 1`, `deadline_s`).
- **`MandatoryRestrictionHook`:** дозволяє хост-застосункам (наприклад, сценаріям подвійного погодження чи профільним політикам) додавати обов’язкові обмеження. **Fail-closed:** якщо обов’язковий хук відсутній або повертає відмову, `issue_grant` / `open` завершується з `CONNECT_MANDATORY_RESTRICTION_REJECTED`.

## 4. Пряме вбудовування `connect-domain`

Коли потрібен лише чистий префільтр предметної області (`#![no_std]`, нуль залежностей):

```rust
use connect_domain::{
    ids::*,
    scope::{Bounds, Context, Operation, Scope},
};
use core::num::NonZeroU128;

let id = NonZeroU128::MIN;
let scope = Scope {
    context: Context::Personal(PrincipalId(id)),
    subject: PrincipalId(id),
    device: DeviceId(id),
    operation: Operation::OpenService(ServiceId(id)),
};
let bounds = Bounds {
    scope,
    revision: 1,
    starts_at_s: 100,
    grant_until_s: 200,
    credential_until_s: 180,
    session_until_s: 160,
    lease_until_s: 150,
};

assert!(bounds.fits(scope, 1, 100));   // точний початок: префільтр пропускає
assert!(bounds.fits(scope, 1, 149));   // 1 с до найранішого дедлайну
assert!(!bounds.fits(scope, 1, 150));  // точна межа (lease_until_s): відмова
assert!(!bounds.fits(scope, 2, 120));  // застаріла ревізія: відмова
```

Пам’ятайте: `true` від `Bounds::fits` — це *лише необхідний префільтр*, а не достатня авторизація.

## 5. API перевірки Passkey (WebAuthn)

`connect-protocol` і `connect-sdk` надають вбудовану pure-Rust перевірку тверджень WebAuthn для локального розблокування сховища та step-up дій оператора:

- **Алгоритми:** `PasskeyAlgorithm::{Es256, Ed25519}`
- **Призначення:** `PasskeyPurpose::{VaultUnlock, OperatorStepUp}`
- **Типи:** `PasskeyPublicKey`, `RegisteredPasskey`, `PasskeyChallenge`, `WebAuthnAssertion`, `PasskeyVerificationResult`
- **Функція:** `verify_passkey_assertion(...)`

Ключові інваріанти, закріплені самим контрактом типів:
- `PasskeyVerificationResult.grants_resource_access` **завжди `false`**.
- `PasskeyVerificationResult.confers_root_ownership` **завжди `false`**.
- Перевіряє `clientDataJSON` (type, challenge, origin), SHA-256 `rpIdHash`, прапорці `UP`/`UV`, підпис і монотонне зростання `signCount` (відхиляє повтор/відкіт із `CONNECT_PASSKEY_SIGN_COUNT_REPLAY`).
- Нуль обов’язкових хмарних RP постачальника.

## 6. Межа верифікатора OpenID Federation 1.1

Для майбутньої перевірки організаційних ланцюгів довіри без прив’язки особистого режиму Share до федеративних IdP:

- **Типи:** `EntityId`, `AuthorityHint`, `TrustAnchor`, `TrustMark`, `MetadataPolicy`, `EntityStatement`, `TrustChain`, `FederationPolicy`, `VerifiedFederationContext`
- **Розділення шарів довіри:** `TrustLayer::{OidcLogin, OpenIdFederationMetadata, ProtocolFederation}`
- **Функції:**
  - `verify_trust_chain(...)` — перевіряє обмежену глибину ланцюга, термін дії/свіжість, розходження годинника, закріплений `TrustAnchor`, критичні розширення, довірчі мітки та політики метаданих, відмовляючись змішувати суперечливі шляхи (`CONNECT_FED_CONFLICTING_PATHS`).
  - `evaluate_federation_resource_access(fed, has_valid_business_grant)` — явно гарантує, що дійсний ланцюг федерації **без** бізнес-гранту (`has_valid_business_grant == false`) **відхиляє** доступ із `CONNECT_FED_NO_BUSINESS_GRANT`.

## 7. Сховища та еталонні вектори

- **Сховище `connect-runtime`:** надає як стійке до збоїв довговічне транзакційне сховище (зберігає відкликання, видалені пристрої та погашені запрошення між перезапусками), так і детермінований in-memory бекенд для швидких юніт-тестів.
- **Канонічні еталонні вектори:** `connect-protocol` і `connect-sdk` постачають позитивні й негативні вектори відповідності:
  - Відхилення невідомого критичного поля (`CONNECT_UNKNOWN_CRITICAL_FIELD`)
  - Відхилення непідтримуваної версії дроту (`CONNECT_UNSUPPORTED_VERSION`)
  - Невідповідність прив’язаного до каналу рукостискання (`CONNECT_HANDSHAKE_MISMATCH`)
  - Атомарне одноразове погашення та конфлікти ідемпотентності (`CONNECT_IDEMPOTENCY_CONFLICT`)
  - Напіввідкриті межі UTC і монотонні дедлайни (`CONNECT_GRANT_EXPIRED`, `CONNECT_MONOTONIC_DEADLINE_EXCEEDED`)
  - Passkey step-up (`UP`/`UV`, RP/origin, анти-повтор `signCount`)
  - Ланцюги довіри OpenID Federation 1.1 (включно з відмовою для дійсного ланцюга без гранту)
- **Паритет Native ↔ WASM:** оскільки `connect-domain`, `connect-protocol` і `connect-sdk` компілюються для `wasm32-unknown-unknown`, запускайте `python3 scripts/check.py`, щоб підтримувати перевірку обох цілей разом.

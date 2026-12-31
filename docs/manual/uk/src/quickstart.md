# Швидкий старт: спільний доступ до першого локального сервісу

Ця покрокова інструкція запускає **локальний loopback-сценарій без облікового запису** між двома незалежними нативними процесами (`provider` і `client`) за допомогою CLI `sokoly-connect` і вбудованого локального вебінтерфейсу керування.

<div class="status-banner">
<strong>Нагадування про допродуктовий етап:</strong> Використовуйте лише синтетичні локальні демо-сервіси та тестові каталоги стану. Не відкривайте робочі сервіси на допродуктових збірках.
</div>

## Передумови

- **Інструментарій Rust:** `1.96.0` (закріплено у `rust-toolchain.toml`, включає `rustfmt`, `clippy` і `wasm32-unknown-unknown`).
- **Python 3.11+:** для запуску `scripts/check.py`.
- Зберіть бінарник CLI із кореня репозиторію:

```sh
cargo build --locked -p connect-cli
```

Бінарник створюється за шляхом `target/debug/sokoly-connect` (або запускайте через `cargo run --locked -p connect-cli -- ...`). Усі команди підтримують глобальний прапорець `--json` для машиночитаного виводу.

## Крок 1: Ініціалізуйте два окремих локальних вузли

Створіть ізольовані каталоги стану для **провайдера** (хоста) та **гостя** (клієнта). Обліковий запис, електронна пошта чи хмарний вхід не потрібні.

```sh
sokoly-connect init --state-dir ./tmp-provider --name home-provider
sokoly-connect init --state-dir ./tmp-guest --name guest-laptop
```

Кожен каталог зберігає власні логічні `PrincipalId` / `DeviceId`, ротований прикладний ключ Ed25519 і транспортний ключ кінцевої точки.

## Крок 2: Запустіть провайдер із демо-сервісами та локальним GUI

Запустіть провайдер, прив’язаний виключно до loopback (`127.0.0.1:0`), із двома незалежно вимірюваними демо-сервісами та увімкненою панеллю керування:

```sh
sokoly-connect provider \
  --state-dir ./tmp-provider \
  --bind 127.0.0.1:0 \
  --gui-bind 127.0.0.1:8088 \
  --with-demo-services \
  --ready-file ./tmp-provider/ready.json
```

Що запускається:
- Кінцева точка Iroh QUIC із **вимкненим пошуком адрес** (`.clear_address_lookup()`) і **нульовим зверненням до стандартних релеїв постачальника**.
- Два ізольовані локальні демо-сервіси з незалежним підрахунком запитів (Сервіс 1 і Сервіс 2).
- Локальний loopback HTTP-інтерфейс керування на `http://127.0.0.1:8088/` (перенаправляє `302` на `/devices`).
- Файл готовності `./tmp-provider/ready.json` із ID кінцевої точки, loopback-адресою та зареєстрованими `service_id`.

> Порада: ви також можете зареєструвати будь-який дозволений локальний HTTP-сервіс командою:
> ```sh
> sokoly-connect service register \
>   --state-dir ./tmp-provider \
>   --name notes-demo \
>   --target http://127.0.0.1:9001 \
>   --description "Локальний демо-сервіс"
> ```

## Крок 3: Відкрийте локальний вебінтерфейс керування

Відкрийте `http://127.0.0.1:8088/` у браузері. Інтерфейс містить чотири відокремлені вкладки:

- **`My Devices`** (`/devices`) — спаровані пристрої, назви та керування видаленням
- **`Shared With Me`** (`/shared-with-me`) — гранти, отримані від інших провайдерів
- **`Shared By Me`** (`/shared-by-me`) — активні видані гранти та миттєве відкликання
- **`Settings`** (`/settings`) — режим транспорту, стан власного релею та індикатор IP-площини `OFF`

Вебінтерфейс повністю ізольований від гостьових потоків даних і перевіряє loopback `Host`/`Origin`, заголовок `X-Sokoly-Csrf`, `Content-Security-Policy: default-src 'self'` і `X-Frame-Options: DENY`.

## Крок 4: Перегляньте сервіси та створіть одноразовий гостьовий пропуск

У другому терміналі отримайте список сервісів і створіть короткоживучий одноразовий гостьовий пропуск **лише** для Сервісу 1:

```sh
sokoly-connect service list --state-dir ./tmp-provider --json

sokoly-connect pass invite \
  --state-dir ./tmp-provider \
  --service-id <SERVICE_1_ID> \
  --invite-ttl-s 300 \
  --max-grant-ttl-s 60 \
  --json
```

Збережіть повернутий `invitation_id`. Цей пропуск дає доступ **виключно** до `<SERVICE_1_ID>` — Сервіс 2 лишається недоступним і отримує `0` звернень.

## Крок 5: Перевірте рукостискання, погасіть пропуск і відкрийте сервіс

Із гостьового процесу виконайте прив’язане до каналу рукостискання з ID кінцевої точки й адресою провайдера з `ready.json`:

```sh
sokoly-connect client handshake \
  --state-dir ./tmp-guest \
  --peer <PROVIDER_ENDPOINT_ID> \
  --addr <PROVIDER_IP:PORT>
```

Атомарно погасіть одноразовий гостьовий пропуск (передайте `--idempotency-key`, щоб повтор після втрати відповіді від того самого отримувача повернув початковий `GrantId` і незмінний термін):

```sh
sokoly-connect client redeem \
  --state-dir ./tmp-guest \
  --peer <PROVIDER_ENDPOINT_ID> \
  --addr <PROVIDER_IP:PORT> \
  --invitation-id <INVITATION_ID> \
  --service-id <SERVICE_1_ID> \
  --idempotency-key demo-retry-1 \
  --json
```

Відкрийте Сервіс 1 через живе з’єднання Iroh QUIC:

```sh
sokoly-connect client open \
  --state-dir ./tmp-guest \
  --peer <PROVIDER_ENDPOINT_ID> \
  --addr <PROVIDER_IP:PORT> \
  --grant-id <GRANT_ID> \
  --service-id <SERVICE_1_ID> \
  --method GET \
  --path /
```

Спроба викликати `client open` із `--service-id <SERVICE_2_ID>` для того самого `<GRANT_ID>` завершиться відмовою `CONNECT_SCOPE_MISMATCH`, а Сервіс 2 зафіксує `0` звернень.

## Крок 6: Відкличте грант і перевірте квитанції виконання

Відкличте грант із провайдера (або на вкладці **Shared By Me** у вебінтерфейсі):

```sh
sokoly-connect pass revoke \
  --state-dir ./tmp-provider \
  --grant-id <GRANT_ID> \
  --reason manual_revoke \
  --json

sokoly-connect pass receipts \
  --state-dir ./tmp-provider \
  --grant-id <GRANT_ID> \
  --json
```

Провайдер фіксує довговічну локальну відмову **до** повернення успішної відповіді, а потім окремо відстежує квитанції виконавців (`pending`, `enforced` або `failed`). Подальші виклики `client open` відхиляються з кодом `CONNECT_GRANT_REVOKED`, включно з викликами після перезапуску процесу провайдера.

## Наступні кроки

- Ознайомтеся з повною архітектурою довіри у розділі [Ключові концепції та модель довіри](concepts.md).
- Перегляньте всі підкоманди CLI, маршрути GUI, налаштування власного релею та реєстрацію Passkey у [Посібнику із Connect Share](share-guide.md).
- Вбудуйте Sokoly Connect у власний Rust-застосунок за допомогою [Посібника розробника Rust SDK](sdk-guide.md).

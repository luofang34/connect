# Rust SDK Developer Guide

Sokoly Connect ships as a clean, acyclic multi-crate Rust workspace enforcing `#![forbid(unsafe_code)]` across every crate.

## 1. Crate Architecture & Dependency Direction

```text
connect-domain  (#![no_std], zero dependencies, wasm32-compatible)
   ▲
connect-protocol  (versioned DTOs, channel binding, Passkey & Fed 1.1 codecs, wasm32-compatible)
   ▲
connect-sdk  (v0.1.0 public API trait, clock/hook abstractions, vectors, wasm32-compatible)
   ▲
connect-runtime  (durable transactional store, Iroh adapter, metered demo services)
   ▲
connect-cli  (sokoly-connect binary & loopback management HTTP GUI)
```

Keep `connect-domain` strictly `#![no_std]` with zero external dependencies. Portable applications and WASM builds depend only on `connect-domain`, `connect-protocol`, and `connect-sdk`.

## 2. Core `connect-sdk` v0.1.0 Trait

The primary integration surface is the `ConnectSdk` trait:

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

### Method Semantics

- **`register_service`:** Registers an explicit allowlisted local target. Rejects arbitrary hosts/ports, redirects, and HTTP `CONNECT` targets with `CONNECT_INVALID_SERVICE_TARGET`.
- **`issue_grant`:** Runs mandatory restriction hooks (fail-closed) and commits a scoped, time-bounded `GrantRecord`.
- **`open`:** Checks channel-bound proof, revision fence, half-open UTC bounds, monotonic deadline, revocation state, and target scope before returning an `OpenHandle`.
- **`renew`:** Extends session/lease within the parent grant's immutable outer boundary without bypassing revocation or device removal.
- **`revoke`:** Writes a **durable local denial** before returning `RevokeOutcome`. Remote/downstream closure is observed separately via `watch_enforcement`.
- **`watch_enforcement`:** Returns `Vec<EnforcementReceipt>` with explicit `EnforcementState`:
  - `EnforcementState::Pending`
  - `EnforcementState::Enforced`
  - `EnforcementState::Failed`

## 3. Custom Clocks & Fail-Closed Hooks

For deterministic unit testing, simulation, and offline conformance verification, inject a custom clock and restriction hook:

- **`Clock` trait & `ManualClock`:** Control UTC seconds deterministically without `sleep()` calls. Exercise exact half-open boundaries (`starts_at_s - 1`, `starts_at_s`, `deadline_s - 1`, `deadline_s`).
- **`MandatoryRestrictionHook`:** Allows downstream host applications (for example, multi-approval or profile-specific policy gates) to enforce additional mandatory restrictions. **Fail-closed:** if a required restriction is missing or returns rejection, `issue_grant` / `open` fails with `CONNECT_MANDATORY_RESTRICTION_REJECTED`.

## 4. Embedding `connect-domain` Directly

When you need only pure domain prefiltering (`#![no_std]`, zero dependencies):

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

assert!(bounds.fits(scope, 1, 100));   // exact start: allowed by prefilter
assert!(bounds.fits(scope, 1, 149));   // 1s before earliest deadline
assert!(!bounds.fits(scope, 1, 150));  // exact cutoff (lease_until_s): denied
assert!(!bounds.fits(scope, 2, 120));  // stale revision: denied
```

Remember: `Bounds::fits` returning `true` is a **necessary prefilter only**, never sufficient authorization on its own.

## 5. Passkey (WebAuthn) Verification API

`connect-protocol` and `connect-sdk` expose first-class pure-Rust WebAuthn assertion verification for local vault unlock and operator step-up:

- **Algorithms:** `PasskeyAlgorithm::{Es256, Ed25519}`
- **Purposes:** `PasskeyPurpose::{VaultUnlock, OperatorStepUp}`
- **Types:** `PasskeyPublicKey`, `RegisteredPasskey`, `PasskeyChallenge`, `WebAuthnAssertion`, `PasskeyVerificationResult`
- **Function:** `verify_passkey_assertion(...)`

Crucial invariants enforced by the type contract itself:
- `PasskeyVerificationResult.grants_resource_access` is **always `false`**.
- `PasskeyVerificationResult.confers_root_ownership` is **always `false`**.
- Validates `clientDataJSON` (type, challenge, origin), SHA-256 `rpIdHash`, `UP`/`UV` flags, signature validity, and monotonically increasing `signCount` (rejecting replay/rollback with `CONNECT_PASSKEY_SIGN_COUNT_REPLAY`).
- Zero mandatory cloud/vendor RP.

## 6. OpenID Federation 1.1 Verifier Boundary

For future enterprise/organizational trust-chain verification without coupling personal Share mode to federated IdPs:

- **Types:** `EntityId`, `AuthorityHint`, `TrustAnchor`, `TrustMark`, `MetadataPolicy`, `EntityStatement`, `TrustChain`, `FederationPolicy`, `VerifiedFederationContext`
- **Trust layer separation enum:** `TrustLayer::{OidcLogin, OpenIdFederationMetadata, ProtocolFederation}`
- **Functions:**
  - `verify_trust_chain(...)` — validates bounded chain depth, expiration/freshness, clock skew, pinned `TrustAnchor`, critical extensions, trust marks, and metadata policies while refusing to mix conflicting trust paths (`CONNECT_FED_CONFLICTING_PATHS`).
  - `evaluate_federation_resource_access(fed, has_valid_business_grant)` — enforces explicitly that a valid organizational federation chain **without** a business grant (`has_valid_business_grant == false`) **denies** access with `CONNECT_FED_NO_BUSINESS_GRANT`.

## 7. Storage Backends & Golden Vectors

- **`connect-runtime` storage:** Provides both a crash-safe durable transactional store (preserving revocations, removed devices, and redeemed invitations across restarts) and a deterministic in-memory backend for fast unit tests.
- **Canonical golden vectors:** `connect-protocol` and `connect-sdk` ship positive and negative conformance vectors covering:
  - Unknown critical field rejection (`CONNECT_UNKNOWN_CRITICAL_FIELD`)
  - Unsupported wire version rejection (`CONNECT_UNSUPPORTED_VERSION`)
  - Channel-bound handshake mismatch (`CONNECT_HANDSHAKE_MISMATCH`)
  - Atomic single-use redemption & idempotency conflicts (`CONNECT_IDEMPOTENCY_CONFLICT`)
  - Half-open UTC & monotonic deadline cutoffs (`CONNECT_GRANT_EXPIRED`, `CONNECT_MONOTONIC_DEADLINE_EXCEEDED`)
  - Passkey step-up (`UP`/`UV`, RP/origin, `signCount` anti-replay)
  - OpenID Federation 1.1 trust chains (including valid-chain-without-grant denial)
- **Native ↔ WASM parity:** Because `connect-domain`, `connect-protocol`, and `connect-sdk` compile cleanly for `wasm32-unknown-unknown`, run `python3 scripts/check.py` to keep native and WASM builds verified together.

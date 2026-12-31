# Troubleshooting, Error Codes & Bilingual Glossary

This chapter covers practical diagnostics for local-first operation, common failure categories, and the canonical English ↔ Ukrainian terminology table used throughout this manual.

## 1. Quick Diagnostics Checklist

When a connection, redemption, or verification check fails, isolate the layer in order instead of guessing:

1. **Toolchain & workspace health:**
   ```sh
   rustc --version
   python3 scripts/check.py
   ```
   Confirm the pinned toolchain (`1.96.0` with `wasm32-unknown-unknown`, `rustfmt`, `clippy`) is active.
2. **Transport baseline (loopback, zero discovery):**
   ```sh
   cargo run --locked --manifest-path spikes/loopback/Cargo.toml
   ```
   Verifies two endpoints can exchange a QUIC stream and datagram over `127.0.0.1` with address lookup and relays disabled.
3. **Process & listener isolation:** Confirm the provider, registered local demo services, and management GUI are bound strictly to loopback (`127.0.0.1`) on distinct ports, and that no stale process is holding a previous state directory or port.
4. **Clock & bounds check:** Compare UTC seconds against `[starts_at_s, min(grant_until_s, credential_until_s, session_until_s, lease_until_s))`. Remember that the boundary is **half-open**: at `now_s == deadline_s`, access is denied.
5. **Revision & revocation state:** Check whether the grant revision changed, the grant was revoked, or the guest device was removed. Persisted denials survive provider restart.
6. **Receipt state:** If revocation returned success locally, inspect per-enforcer receipts separately (`pending`, `enforced`, or `failed`).

## 2. Stable Error Codes (`SdkError::code()` / `ProtocolError::code()`)

All protocol and SDK errors expose stable string codes suitable for logs, automation, and audit trails without leaking secret values:

### Wire, Handshake & Identity

| Error Code | Meaning & Remediation |
| :--- | :--- |
| `CONNECT_UNSUPPORTED_VERSION` | Unsupported wire DTO version. Align producer and consumer protocol versions. |
| `CONNECT_UNKNOWN_CRITICAL_FIELD` | Message carried an unknown critical field; rejected fail-closed. |
| `CONNECT_UNKNOWN_ENVELOPE_FIELD` | Unexpected envelope field encountered during strict decoding. |
| `CONNECT_INVALID_ENCODING` | Wire payload encoding is malformed or non-canonical. Verify sender serializer compatibility. |
| `CONNECT_SERIALIZATION_ERROR` | Failed to serialize or deserialize a protocol/SDK payload. Inspect schema and field bounds. |
| `CONNECT_INVALID_REQUEST` | Request failed basic validation (missing or malformed required field). Correct request inputs and retry. |
| `CONNECT_INVALID_PUBLIC_KEY` | Supplied public key bytes or encoding are invalid. Re-export the key in the expected format. |
| `CONNECT_INVALID_SIGNATURE` | Cryptographic signature verification failed. Confirm signing key, message transcript, and algorithm. |
| `CONNECT_TRANSPORT_KEY_MISMATCH` | Active transport endpoint key does not match expected peer binding. |
| `CONNECT_HANDSHAKE_MISMATCH` | Channel-bound transcript/nonce/peer-ID mismatch or stale replay. Re-run handshake on the current connection. |
| `CONNECT_CREDENTIAL_INVALID` | Application credential signature invalid or expired. Rotate or re-issue credential. |
| `CONNECT_DEVICE_REMOVED` | Logical device was durably removed. Remains denied across restarts until explicitly re-paired. |
| `CONNECT_DEVICE_UNAVAILABLE` | Target device is offline or unreachable on the configured transport/relay. |
| `CONNECT_SESSION_UNAVAILABLE` | Active session is missing, closed, or unreachable. Re-establish the channel-bound session before retrying. |
| `CONNECT_STORAGE_ERROR` | Durable state store read/write/lock failed. Verify `--state-dir` permissions, lock state, and free disk space. |

### Services, Guest Passes, Grants & Enforcement

| Error Code | Meaning & Remediation |
| :--- | :--- |
| `CONNECT_INVALID_SERVICE_TARGET` | Registration target rejected (non-allowlisted host/port, redirect, or HTTP `CONNECT`). |
| `CONNECT_SERVICE_NOT_FOUND` | Requested `ServiceId` is not registered on the provider. |
| `CONNECT_INVITATION_INVALID` | Guest Pass unknown, expired, or malformed. Issue a fresh pass with `pass invite`. |
| `CONNECT_INVITATION_ALREADY_REDEEMED` | Single-use pass was already redeemed by another attempt or recipient. |
| `CONNECT_IDEMPOTENCY_CONFLICT` | Lost-response retry arrived with altered scope or different recipient identity; fails closed. |
| `CONNECT_GRANT_NOT_FOUND` | Referenced `GrantId` does not exist. |
| `CONNECT_GRANT_REVOKED` | Grant was durably revoked (survives restart). Inspect `pass receipts` for enforcer status. |
| `CONNECT_GRANT_EXPIRED` | Half-open UTC second boundary reached (`now_s >= min(...)`). Renew or issue a new grant. |
| `CONNECT_MONOTONIC_DEADLINE_EXCEEDED` | Session exceeded monotonic elapsed-time cap (protects against wall-clock rollback). |
| `CONNECT_SCOPE_MISMATCH` | Grant does not match requested subject, device, operation, or `ServiceId` (e.g., Service 2 with Service 1 grant). |
| `CONNECT_MANDATORY_RESTRICTION_REJECTED` | Fail-closed `MandatoryRestrictionHook` rejected the request or lacked required approval. |
| `CONNECT_STEP_UP_REQUIRED` | Action requires fresh Passkey/WebAuthn step-up verification before proceeding. |

### Passkey (WebAuthn) Verification

| Error Code | Meaning & Remediation |
| :--- | :--- |
| `CONNECT_PASSKEY_MISMATCH` | Assertion credential ID does not match the registered Passkey record. |
| `CONNECT_PASSKEY_CHALLENGE_EXPIRED` | Challenge window elapsed before assertion verification completed. |
| `CONNECT_PASSKEY_CLIENT_DATA_INVALID` | Malformed `clientDataJSON`, wrong type, or mismatched challenge. |
| `CONNECT_PASSKEY_RP_MISMATCH` | `rpIdHash` does not match the expected Relying Party ID. |
| `CONNECT_PASSKEY_ORIGIN_MISMATCH` | `clientDataJSON.origin` does not match the expected origin. |
| `CONNECT_PASSKEY_UP_REQUIRED` | Missing User Presence (`UP`) flag. |
| `CONNECT_PASSKEY_UV_REQUIRED` | Missing User Verification (`UV`) flag. |
| `CONNECT_PASSKEY_SIGN_COUNT_REPLAY` | Non-monotonic or rolled-back `signCount` detected (possible replay/clone). |
| `CONNECT_PASSKEY_AUTH_DATA_INVALID` | Malformed authenticator data structure or signature bytes. |

### OpenID Federation 1.1 Verification

| Error Code | Meaning & Remediation |
| :--- | :--- |
| `CONNECT_FED_INVALID_ENTITY_ID` | Malformed or disallowed entity identifier URI. |
| `CONNECT_FED_DEPTH_EXCEEDED` | Trust chain exceeded maximum configured depth bound. |
| `CONNECT_FED_UNTRUSTED_ANCHOR` | Chain does not terminate at a pinned `TrustAnchor`. |
| `CONNECT_FED_STATEMENT_EXPIRED` | One or more `EntityStatement` records are expired or outside allowed clock skew. |
| `CONNECT_FED_CONFLICTING_PATHS` | Multiple authority paths produced conflicting metadata/policy; never mixed. |
| `CONNECT_FED_UNKNOWN_CRITICAL_EXT` | Statement contains an unsupported critical extension. |
| `CONNECT_FED_PROFILE_MISMATCH` | Metadata profile revision does not match required policy. |
| `CONNECT_FED_TRUST_MARK_INVALID` | Required `TrustMark` missing, expired, or invalid. |
| `CONNECT_FED_POLICY_VIOLATION` | Resolved metadata violates `MetadataPolicy` constraints. |
| `CONNECT_FED_NO_BUSINESS_GRANT` | **Expected fail-closed behavior:** valid federation chain **without** an explicit business grant denies access. |

## 3. Common Failure Categories & Remediation

| Failure Category | Likely Cause | What to Check / How to Recover |
| :--- | :--- | :--- |
| **Handshakes rejected on fresh connection** | Missing, stale, or replayed channel-bound Ed25519 proof; peer ID or nonce mismatch. | Ensure the client generates a fresh signature over the current session transcript after reconnecting or rotating transport keys. |
| **Guest Pass already redeemed / conflict** | Concurrent duplicate redemption or retry with a different recipient or altered scope. | Only the original proven recipient retrying with the *exact same scope* receives the original `GrantId` and unchanged deadline. Otherwise issue a fresh Guest Pass. |
| **Access denied right at deadline** | Half-open UTC second boundary (`now_s == deadline_s`) or earliest bound hit (`lease_until_s` < `grant_until_s`). | Verify all four deadlines (`grant`, `credential`, `session`, `lease`). Renew or issue a new grant if authorized. |
| **Stale revision / fencing rejection** | Request carries `revision == 0` or a revision not equal to `current_revision`. | Refresh policy/state from the provider and retry with the current revision. |
| **Target rejected during service registration** | Attempted to register a non-allowlisted host/port, redirect target, or HTTP `CONNECT` proxy. | Register only explicit local loopback targets approved by provider policy. |
| **Service 2 inaccessible with Service 1 grant** | **Expected behavior (working as designed).** Grants are scoped to a single `ServiceId`. | Issue a separate grant explicitly targeting Service 2 if access is intended. |
| **Revocation shows `pending` or `failed`** | Durable local denial is committed, but a remote/downstream enforcer has not acknowledged closure yet. | Do not assume remote closure until status reaches `enforced`. Inspect enforcer reachability and offline lease cutoff (`lease_until_s`). |
| **Access still denied after provider restart** | **Expected behavior.** Revocations and removed devices are persisted durably. | Issue a new grant or re-pair the device explicitly if access should be restored. |
| **Passkey (WebAuthn) assertion rejected** | Missing `UP` or `UV` flag, wrong `origin` or `rpIdHash`, invalid P-256/Ed25519 signature, or `signCount` rollback/replay. | Align the verifier's expected `origin`/`rpId` with the exact browser/local origin and ensure a fresh user-verified assertion from a non-cloned authenticator. |
| **OpenID Federation 1.1 chain valid, access still denied** | **Expected behavior.** Metadata trust alone never authorizes service access. | Confirm an explicit, active business grant exists for the subject, device, and service. |
| **OpenID Federation 1.1 chain rejected** | Expired `EntityStatement`, exceeded chain depth, clock skew outside bounds, untrusted/unpinned `TrustAnchor`, or conflicting authority paths. | Verify the pinned `TrustAnchor` keys, system UTC time, and chain statements. Never mix conflicting trust paths. |
| **Management GUI request rejected (403/400)** | Missing or invalid CSRF token, unexpected `Origin` header, or request attempted from a guest service origin. | Open the management GUI directly on its own loopback URL and submit actions from that page. |
| **Browser spike fails to build/run** | Host `wasm-bindgen-cli` version does not match `=0.2.130`, or Playwright `1.62.0` browser engines are not installed. | Verify `cargo build --locked --workspace --target wasm32-unknown-unknown` separately and install exact pinned browser tooling before claiming browser pass. |

## 4. Canonical Bilingual Glossary (EN ↔ UKR)

| English Term | Ukrainian Term (УКР) | Meaning in Sokoly Connect |
| :--- | :--- | :--- |
| **Local-first** | Локально-першочерговий | Works locally without requiring a cloud account or central vendor server. |
| **Accountless** | Без облікового запису | Normal Share workflow requires no login or vendor registration. |
| **Principal** (`PrincipalId`) | Принципал / логічний власник | Stable logical identity of a person or workload owner. |
| **Device** (`DeviceId`) | Пристрій | Stable logical identity of a device, separate from its transport key. |
| **Transport endpoint key** | Транспортний ключ кінцевої точки | Rotatable cryptographic key used by Iroh QUIC transport. |
| **Channel binding** | Прив’язка до каналу | Signing the active transport session's peer IDs and mutual nonces with an app credential. |
| **Pair device** | Парування пристрою | Linking your own device to your `PrincipalId` (`Personal` context). |
| **Share service** | Спільний доступ до сервісу | Granting scoped, temporary access to one `ServiceId` (`OpenService`). |
| **Join network** | Приєднання до мережі | Future IP-plane membership operation (`Join(NetworkId)`), disabled in Share. |
| **Guest Pass** | Гостьовий пропуск | Short-lived, single-use invitation redeemable for one scoped service grant. |
| **Atomic redemption** | Атомарне погашення | Transactional redemption guaranteeing at most one durable grant under race conditions. |
| **Idempotent retry** | Ідемпотентний повтор | Same proven recipient + identical scope after lost response returns original `GrantId` and deadline. |
| **Grant** (`GrantId`) | Грант (дозвіл) | Explicit, scoped, time-bounded authorization record. |
| **Half-open interval** | Напіввідкритий інтервал | `[starts_at_s, deadline_s)` — exact cutoff at `deadline_s` is denied. |
| **Lease** (`lease_until_s`) | Ліз (тимчасова оренда) | Maximum offline operating window without fresh authority confirmation. |
| **Revision fence** | Огородження за ревізією | Rejecting any request whose `revision` does not match `current_revision`. |
| **Revocation** | Відкликання | Durable cancellation of a grant or pass, blocking active and idle streams. |
| **Durable local commit** | Довговічна локальна фіксація | Persisted denial written before returning success to the operator. |
| **Enforcement receipt** | Квитанція виконання | Per-enforcer status: `pending` (очікує), `enforced` (виконано), `failed` (помилка). |
| **Zero vendor lookup** | Нульовий зовнішній пошук | Running with `.clear_address_lookup()` and no default vendor discovery/relay egress. |
| **Self-hosted relay** | Власний (self-hosted) релей | Operator-chosen relay URL used when direct connectivity is unavailable. |
| **Passkey (WebAuthn) step-up** | Підтвердження Passkey (WebAuthn) | Local-first UP/UV assertion for vault unlock or sensitive operator actions; never root ownership. |
| **Trust anchor** | Якір довіри | Explicitly pinned root key terminating an OpenID Federation 1.1 trust chain. |
| **Entity statement** | Заява сутності (`EntityStatement`) | Signed metadata statement in an OpenID Federation 1.1 trust chain. |
| **Origin isolation** | Ізоляція джерел (Origin) | Keeping guest service origins separate from operator management origins. |
| **Fail-closed** | Заборона за замовчуванням | Rejecting requests on missing proof, conflict, error, or unknown critical field. |
| **Prefilter** | Префільтр | Necessary check (`Bounds::fits`) that can reject early but never authorizes alone. |

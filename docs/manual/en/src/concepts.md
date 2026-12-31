# Core Concepts & Trust Model

Sokoly Connect enforces least privilege by breaking trust into small, independently verifiable pieces. No single object — not a connected socket, not a UI screen, not a Passkey, and not an organizational trust chain — grants broad access.

## 1. Identifier Separation

A frequent security mistake in peer-to-peer tools is using a transport public key or an email address as a permanent user identity. When a key rotates or a device is replaced, ownership breaks or permissions leak.

Sokoly Connect separates identifiers inside `crates/connect-domain` (a `#![no_std]`, zero-dependency crate):

| Identifier | Meaning | Rotatable? | Grants Access by Itself? |
| :--- | :--- | :--- | :--- |
| `PrincipalId` | Stable logical identity of a person or workload owner (`NonZeroU128`). | No | No |
| `DeviceId` | Stable logical identity of a registered device (`NonZeroU128`). | No | No |
| `OrganizationId` | Logical boundary for an organization in multi-org or federated contexts. | No | No |
| `ServiceId` | Identifier of a specific locally registered service (e.g., Service 1 vs Service 2). | No | No |
| `CredentialId` | Identifier of a rotatable application authentication credential (such as an Ed25519 key or optional Passkey factor). | **Yes** | No |
| `GrantId` | Identifier of a scoped, time-bounded authorization grant. | Issued per grant | Only with valid proof, revision, bounds & revocation state |
| `SessionId` | Identifier of an active session established over a secure channel. | Per session | Bounded by its parent grant and lease |
| `NetworkId` / `NetworkMembershipId` / `NetworkPolicyId` / `RouteId` / `GatewayId` | Reserved domain identifiers for the future IP **Network** plane. | Separate lifecycle | Never activated by a Share grant |

**Transport endpoint keys** (used by Iroh QUIC) are deliberately **excluded** from `PrincipalId` and `DeviceId`. If a device rotates its transport key, its logical `DeviceId` and ownership under `PrincipalId` remain intact, while any fresh connection without a current channel-bound application credential proof is rejected.

## 2. Three Distinct Workflows: Pair vs Share vs Join Network

Operators and users must never confuse these three operations:

### Pair Device (`Personal` Context)
Links a device you own (`DeviceId`) to your own `PrincipalId`. Pairing establishes device ownership metadata and allows device management (`ManageDevice(DeviceId)`), renaming, transport key rotation, or removal. Pairing another person's device is **not** how you share a service.

### Share Service (`OpenService` Operation)
Grants a guest (either an already paired peer or a one-time Guest Pass recipient) temporary access to **one specific `ServiceId`**.
- Scoped strictly to that service: granting Service 1 never reveals, routes to, or meters hits on Service 2.
- Does not create network membership, OS routes, or access to other local ports.
- Requires both a valid current grant and live channel-bound credential proof.

### Join Network (`Network` Context — Future / Deferred)
Requests membership in an IP networking plane (`Join(NetworkId)`).
- Domain rules in `connect-domain` enforce that `Join(NetworkId)` is valid only in a `Context::Personal(owner)` where `owner == subject`.
- Conversely, `ManageNetwork`, `Advertise`, `UseSubnet`, and `UseExit` are valid only inside `Context::Network(id, membership, policy)` where `id` matches the target network.
- A `Share` service grant **cannot** match `Join`, `UseSubnet`, or `UseExit`.

## 3. Single-Use Guest Passes

A **Guest Pass** is a short-lived, single-use invitation allowing one guest device to redeem a predefined service grant without creating an account.

Key security invariants for redemption:

1. **Atomic serialization.** Redemption is serialized against concurrent redemption attempts, manual revocation, and device removal inside the provider's transactional store.
2. **At-most-one durable grant.** If two guests race to redeem the same Guest Pass simultaneously, at most **one** succeeds and commits a durable grant. The loser fails closed.
3. **Idempotent lost-response retry.** If the legitimate recipient redeems a pass and loses the network response before receiving confirmation, retrying with the **same proven recipient identity and identical scope** returns the **original `GrantId` and unchanged expiry deadline** — it never extends the deadline or mints a second grant.
4. **Conflict fails closed.** Any retry with a different recipient, altered scope, or modified parameters fails closed.
5. **Revocation beats redemption.** Once a pass or grant is revoked, subsequent retries or provider restarts keep access denied.

## 4. Half-Open UTC Expiry, Revisions, and Offline Caps

Sokoly Connect evaluates time bounds using **strict half-open UTC seconds**: `[starts_at_s, deadline_s)`.

A request is eligible only when:

```text
starts_at_s <= now_s < min(grant_until_s, credential_until_s, session_until_s, lease_until_s)
```

Every bound is independent — the **earliest** deadline wins:

| Bound | What It Caps |
| :--- | :--- |
| `grant_until_s` | Overall lifetime of the authorization grant issued by the owner. |
| `credential_until_s` | Expiry of the guest's rotatable application credential. |
| `session_until_s` | Maximum duration of one active channel session. |
| `lease_until_s` | Maximum offline operating window without fresh confirmation from the authority. |

**Important properties:**
- **Exact boundary cutoff.** At `now_s == deadline_s`, access is already **denied** (half-open interval).
- **Revision fencing.** Every request checks `self.revision != 0 && self.revision == current_revision`. Stale revisions (older or mismatched) are rejected even if the clock is still inside the window.
- **Monotonic enforcement.** Runtime sessions pair UTC wall-clock checks with monotonic elapsed-time timers across **both active and idle streams**, protecting against accidental wall-clock rollback during an open session.
- **Prefilter caveat.** `Bounds::fits(...)` in `connect-domain` is a *necessary prefilter only*. A `true` return value never authorizes a request by itself without authentication, channel binding, revocation status, and downstream enforcement.

## 5. Passkey (WebAuthn) Step-Up vs Root Ownership

Sokoly Connect supports **Passkeys (WebAuthn)** as an optional, local-first authentication and operator step-up factor:

- **Vault unlock & step-up:** Require fresh user presence (`UP`) and user verification (`UV`) assertions before unlocking local secret storage or confirming sensitive operations (such as issuing high-privilege grants or rotating root configuration).
- **Strict verification checks:** Verifiers validate `clientDataJSON` type, challenge, and origin, the SHA-256 `rpIdHash`, P-256 or Ed25519 signature validity, and monotonically increasing `signCount` to resist authenticator cloning and replay.
- **Passkey ≠ root ownership:** Losing or replacing a Passkey does not rewrite `PrincipalId` or `DeviceId` ownership. Passkey credentials are registered as replaceable authentication factors beneath a logical owner.
- **Zero mandatory vendor RP:** No cloud identity provider or vendor-operated Relying Party is required for local-first operation.

## 6. OIDC Login, OpenID Federation 1.1 & Service Grants Are Separate Layers

When organizations eventually connect Sokoly Connect to federated infrastructure, three layers remain strictly isolated:

1. **Personal Share Mode (no IdP):** Accountless pairing and Guest Passes using local Ed25519 credentials and optional local Passkeys.
2. **OIDC Login (authentication):** Establishes *who* signed in to an issuer (`(iss, sub)` pair). OIDC login never grants service access or administrative privileges on its own.
3. **OpenID Federation 1.1 (metadata trust):** Verifies signed `EntityStatement` trust chains anchored to pinned `TrustAnchor` keys, respecting bounded chain depth, expiration, clock skew, `AuthorityHint` links, `TrustMark` claims, and `MetadataPolicy` merging — without mixing conflicting trust paths.
4. **Explicit Business Grant (authorization):** Even with a **100% valid OpenID Federation 1.1 trust chain**, attempting to open a service **without an explicit, active grant** is **denied**.

```text
Transport Connection (Iroh QUIC)
   └─ Channel-Bound App Proof (Ed25519 + mutual nonces/transcript)
         └─ Optional Step-Up (Passkey UP/UV + monotonic signCount)
               └─ Optional Metadata Trust (OpenID Federation 1.1 chain)
                     └─ Explicit Service Grant + Revision + Half-Open Bounds
                           └─ Revocation Ledger + Local Allowlisted Target
```

Only when **every** layer passes does a request reach the registered local service.

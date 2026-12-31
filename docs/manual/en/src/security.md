# Security, Privacy & Threat Model

Sokoly Connect is built around explicit trust boundaries, fail-closed defaults, and verifiable local enforcement. This chapter explains the core security mechanisms, privacy guarantees, and known limits.

## 1. Channel-Bound Application Authentication

Establishing an encrypted QUIC transport connection between two Iroh endpoints proves only that each peer controls a **transport key**. It does **not** prove application ownership, authorization, or current grant validity.

Sokoly Connect enforces a channel-bound application handshake inside the encrypted session:

1. **Mutually exchanged nonces and session transcript.** Both sides contribute fresh cryptographic nonces and bind them to the active transport session peer IDs.
2. **Ed25519 application credential signature.** The client signs the session-bound transcript with its rotatable Ed25519 application credential key.
3. **Freshness enforcement.** Replayed handshake messages from a previous connection fail verification because the peer IDs and mutual nonces do not match the current transport session.
4. **Transport key rotation without ownership drift.** Rotating a device's Iroh transport endpoint key leaves its logical `PrincipalId` and `DeviceId` intact, while requiring a new channel-bound proof on the new connection before any service stream is accepted.

**Invariant:** A fresh connection without a valid, current channel-bound proof is always rejected, even if it arrives from a previously seen transport key.

## 2. Zero Vendor Lookup & Network Privacy

By default, many peer-to-peer libraries silently contact public DNS servers, vendor relay clusters, or DHT bootstrap nodes at startup. Sokoly Connect prevents unintended metadata leakage:

- **Address lookup disabled by default.** Iroh endpoints call `.clear_address_lookup()` so local device IDs and IP addresses are never broadcast to external discovery services.
- **Explicit transport configuration.** Endpoints run in either strict **loopback/offline LAN mode** (with `.clear_relay_transports()` and explicit bound sockets) or with an **explicit self-hosted relay URL** chosen by the operator.
- **No default vendor telemetry or cloud account.** Sharing a local service sends zero packets to vendor servers.
- **Strict local service allowlisting.** Providers forward only to explicitly registered local targets. Arbitrary target host/port requests, HTTP `CONNECT`, and unapproved redirects are rejected so a guest cannot pivot into the host's LAN or loopback admin ports (including the management GUI).

## 3. Durable Local Denial vs Pending Remote Receipts

When an owner revokes a grant or removes a device, the system faces a fundamental distributed-systems reality: the remote peer or downstream enforcer might be temporarily unreachable or slow to acknowledge closure.

Sokoly Connect never conflates **local commit** with **remote acknowledgement**:

1. **Local commit happens first.** Manual revocation writes a durable denial record to the provider's transactional store **before** returning success to the operator.
2. **Per-enforcer receipt states are explicit.** Enforcement watchers track each target separately with explicit states:
   - `pending` — durable denial is committed locally, but closure acknowledgement has not yet arrived from the enforcer.
   - `enforced` — the enforcer confirmed closure of the grant/session.
   - `failed` — the enforcer reported an error or missed its acknowledgement deadline; operators must investigate.
3. **Active and idle streams are both cut off.** Revocation terminates active traffic *and* prevents idle streams from resuming later.
4. **Restart preserves denial.** If the provider process restarts immediately after revocation or device removal, persisted state ensures revoked grants and removed devices remain denied — there is no "resurrection on restart."
5. **Offline lease caps limit worst-case lag.** When a remote side loses connectivity, `lease_until_s` bounds how long it can continue operating without fresh confirmation.

## 4. Passkey (WebAuthn) Security Properties

When Passkey step-up is enabled for local vault unlock or sensitive operator actions:

- **Phishing resistance:** Verifiers bind assertions strictly to the expected `origin` and SHA-256 `rpIdHash`.
- **Presence & verification flags:** Assertions must satisfy both `UP` (User Presence) and `UV` (User Verification) when step-up is required.
- **Anti-replay & clone detection:** Strictly monotonic `signCount` checks reject replayed or rolled-back authenticator counters (for authenticators reporting non-zero counters).
- **Signature algorithms:** Supports reviewed P-256 (ES256) and Ed25519 (EdDSA) verification without custom cryptography.
- **Failure containment:** A compromised or lost Passkey does not grant permanent root ownership and can be replaced independently of `PrincipalId` / `DeviceId`.

## 5. OpenID Federation 1.1 & Multi-Layer Isolation

When evaluating organizational trust chains in future federated deployments:

- **Pinned trust anchors only.** Chains must terminate at an explicitly configured `TrustAnchor` — never an arbitrary self-signed URL fetched from the network.
- **Bounded depth and freshness.** Evaluators enforce maximum chain depth, signature validity windows, expiration cutoffs, and bounded clock skew.
- **No mixing of conflicting paths.** If two authority paths yield conflicting metadata or policies, verification fails closed rather than silently merging fields from incompatible chains.
- **Authorization stays separate.** A valid OpenID Federation 1.1 chain proves metadata authority only; it **never** authorizes opening a service without an explicit active grant matching the subject, device, service, revision, and time bounds.

## 6. Local Management GUI Hygiene

Because the management GUI runs on loopback HTTP, Sokoly Connect isolates it from guest traffic and browser-based cross-site attacks:

- Bound strictly to loopback (`127.0.0.1`), never exposed through guest service sharing.
- Separate from guest data streams; a guest holding a service grant cannot reach management routes.
- Protects state-changing actions with CSRF and origin hygiene checks.
- Fails closed on unexpected origins or malformed requests.

## 7. Audit Logging & Redaction Rules

Diagnostic logs and evidence reports should help operators verify security properties **without leaking secrets or private infrastructure**:

**Never log or publish:**
- Private signing keys, Ed25519 seeds, or Passkey attestation secrets
- Raw single-use Guest Pass bearer secrets / redemption tokens
- Session nonces, bearer cookies, or CSRF tokens
- Passwords, vault passphrases, or environment secrets
- Unredacted private hostnames or internal network topologies in public bug reports

**Safe to log (structured metadata):**
- Operation type (`pair_device`, `redeem_invitation`, `revoke`, `rotate_transport_key`, etc.)
- Opaque identifiers or truncated correlation fingerprints where permitted by local policy
- Outcome code, revision number, and receipt state (`pending` / `enforced` / `failed`)
- Monotonic timings and per-service hit counts (e.g., proving Service 2 received `0` hits)

## 8. Threats Explicitly *Out of Scope*

Users and integrators must understand what Sokoly Connect cannot defend against alone:

- **Compromised host OS or root malware** on either the provider or guest device (can read memory, intercept local loopback targets, or hijack the keyboard/display).
- **Malicious local service** intentionally leaking data outside the provider boundary.
- **Hostile browser extensions** executing with permissions on a browser guest origin.
- **Physical side-channel attacks** or compromised hardware authenticators.
- **Denial-of-service against an operator's chosen relay** (though offline LAN/loopback mode continues functioning without a relay).

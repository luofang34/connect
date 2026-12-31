# Introduction & Product Overview

<div class="status-banner">
<strong>Pre-product status:</strong> Sokoly Connect is an active engineering workspace focused on portable domain models, protocol contracts, isolated loopback transport, and local-first sharing workflows. <strong>It is not production-ready.</strong> Do not expose real production services, sensitive credentials, or regulated data using pre-product builds.
</div>

Sokoly Connect provides **local-first device pairing, scoped service sharing, and an embeddable Rust SDK** without requiring a vendor account, administrator privileges, or a system-wide VPN tunnel for normal service sharing.

This manual documents both the conceptual architecture and the practical CLI, local management GUI, browser guest, and Rust SDK interfaces in full English and Ukrainian parity.

## Three Product Planes

Sokoly Connect deliberately separates three product capabilities so that simple service sharing never drags in unnecessary network privileges or third-party dependencies:

| Plane | Purpose | Requires Account? | Requires System TUN / Admin Rights? | Current Status |
| :--- | :--- | :--- | :--- | :--- |
| **Share** | Pair devices and grant a guest temporary, scoped access to one chosen local service via a single-use Guest Pass. | No | No | Core local-first slice & loopback transport |
| **SDK** | Embed the same identity separation, grants, revocation receipts, Passkey step-up verification, and federation trust-chain checks inside independent Rust applications. | No | No | Portable Rust crates (`connect-domain`, `connect-protocol`, `connect-runtime`, `connect-sdk`) |
| **Network** *(future)* | Dedicated IP networking plane with its own membership, prefix filters, route approvals, DNS policy, and optional exit grants. | Separate policy | Yes (deferred) | **Deferred — disabled by design.** No service grant can activate it. |

## Design Principles

1. **Accountless normal path.** Sharing a local service between two devices does not require registering with a cloud vendor, running central directory discovery, or sending lookup metadata to default external infrastructure.
2. **Separation of concerns.** Logical ownership (`PrincipalId`, `DeviceId`), authentication credentials (Ed25519 application credentials and optional Passkey/WebAuthn step-up assertions), transport endpoint keys (Iroh QUIC keys), authorization grants, and downstream enforcement are kept strictly distinct.
3. **Fail-closed authorization.** A scope prefilter match, an established QUIC connection, or a valid organizational federation chain is **never** sufficient to grant access on its own. Every request must pass explicit policy, expiry, revocation, and channel-binding checks.
4. **Zero vendor lock-in for relays and discovery.** Address lookup and default relay services can be disabled entirely. Teams can operate purely on loopback/LAN or point endpoints to an explicit self-hosted relay URL.
5. **Local-first Passkey step-up.** Optional WebAuthn/Passkey assertions protect local vault unlock and sensitive operator actions (such as issuing or revoking elevated grants) without making any cloud RP mandatory and without turning a Passkey into root ownership.
6. **Future organizational readiness.** Pure Rust types for **OpenID Federation 1.1** (`EntityStatement`, `TrustAnchor`, `TrustChain`, `AuthorityHint`, `TrustMark`, `MetadataPolicy`) allow future enterprise/federated metadata verification without coupling personal Share mode to organizational identity providers.

## Explicit Non-Goals (Current Release Boundary)

To keep the security boundary small and auditable, Sokoly Connect currently excludes:

- **No OS-level VPN, TUN interface, or system route installation.** Traffic flows strictly through scoped application streams and explicitly registered local loopback targets.
- **No silent LAN broadcast or vendor directory lookup.** Peers do not publish themselves to public discovery networks unless explicitly configured by the operator.
- **No arbitrary TCP/HTTP open proxy.** Registered targets are constrained to explicit allowlisted local targets; `CONNECT` tunneling, arbitrary host redirection, and unapproved ports are rejected.
- **No automatic authority from organizational login or federation metadata.** Neither an OIDC login session nor a valid OpenID Federation 1.1 trust chain grants access to a service without a matching business grant.
- **No production SLA or audit certification.** Treat all current builds as evaluation and integration prototypes only.

## How This Manual Is Organized

- **[Quick Start](quickstart.md):** Run a complete local accountless share between a provider process and a guest client process.
- **[Core Concepts & Trust Model](concepts.md):** Understand identifiers, Pair vs Share vs Join Network, single-use Guest Passes, half-open UTC expiry, Passkeys, and future OpenID Federation 1.1 separation.
- **[Connect Share Guide](share-guide.md):** Operate the local management GUI (`My Devices`, `Shared With Me`, `Shared By Me`, `Settings`), CLI reference, self-hosted relays, offline LAN mode, backup/restore, and recovery.
- **[Browser Guest Guide](browser-guest.md):** Use the install-free WASM browser guest model, understand origin isolation and security limits, and review current browser toolchain constraints.
- **[Rust SDK Developer Guide](sdk-guide.md):** Embed `connect-domain`, `connect-protocol`, `connect-runtime`, and `connect-sdk` with custom clocks, storage, golden vectors, Passkey verification, and OpenID Federation 1.1 boundaries.
- **[Security, Privacy & Threat Model](security.md):** Deep dive into channel binding, zero vendor lookup, pending remote receipts vs durable local commits, and audit redaction.
- **[Troubleshooting, Error Codes & Bilingual Glossary](troubleshooting.md):** Diagnose common issues, interpret error codes, and align terminology between English and Ukrainian.

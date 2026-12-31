# Contributor entry point

Read README.md, inspect the assigned base and preserve existing edits. The repository must build from a public checkout with no private dependencies, including optional or dev-dependencies. Never publish private integration details. Follow the scope of the assigned task and return evidence rather than making cross-repository changes.

## Workspace dependency direction

```
connect-domain    (#![no_std], zero external dependencies, wasm32-unknown-unknown)
      ^
connect-protocol  (portable wire DTOs, identities, channel-bound handshake,
      |            Passkey/WebAuthn verifier, OpenID Federation 1.1 verifier,
      |            golden vectors; wasm32-unknown-unknown)
      ^
connect-sdk       (versioned public Rust SDK trait, types, error codes,
      |            conformance vectors; wasm32-unknown-unknown)
      ^
connect-runtime   (crash-safe atomic durable store + SHA-256 audit WAL,
      |            single-use redemption, revocation receipts, strict loopback
      |            service allowlist, metered demo services, Iroh QUIC adapter)
      ^
connect-cli       (`sokoly-connect` binary + loopback-only management HTTP GUI)
```

Keep identity, authentication, authorization, ownership, membership, discovery, transport, sessions, services, IP networking, storage, platform and presentation independently testable. Do not infer rights from a connected peer or UI state. Use established security protocols and reviewed libraries. A scope match is only a necessary condition. Keep changing credentials out of permanent identifiers.

Passkey (WebAuthn) credentials are optional local vault unlock and operator step-up factors with zero mandatory vendor RP; they never confer root `PrincipalId`/`DeviceId` ownership or bypass service grants. OpenID Federation 1.1 metadata trust is distinct from OIDC login and downstream protocol federation; a valid federation chain without a business grant always denies resource access.

Before changing the allowlist in `scripts/check.py` explain the dependency direction and test native and `wasm32-unknown-unknown`. Run `python3 scripts/check.py` and relevant isolated experiments. Keep spike lockfiles separate. Do not mark a browser compilation, loopback echo or synthetic policy input as end-to-end proof. No real credentials or production data. Record tests, unsupported environments and remaining work.

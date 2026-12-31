# Contributor entry point

Read README.md, inspect the assigned base and preserve existing edits. The repository must build from a public checkout with no private dependencies, including optional or dev-dependencies. Never publish private integration details. Follow the scope of the assigned task and return evidence rather than making cross-repository changes.

Keep identity, authentication, authorization, ownership, membership, discovery, transport, sessions, services, IP networking, storage, platform and presentation independently testable. Do not infer rights from a connected peer or UI state. Use established security protocols and reviewed libraries. A scope match is only a necessary condition. Keep changing credentials out of permanent identifiers.

Before changing the seed allowlist in scripts/check.py explain the dependency direction and test native and wasm32-unknown-unknown. Run python3 scripts/check.py and relevant isolated experiments. Keep spike lockfiles separate. Do not mark a browser compilation, loopback echo or synthetic policy input as end-to-end proof. No real credentials or production data. Record tests, unsupported environments and remaining work.

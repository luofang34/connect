# Quick Start: Share Your First Local Service

This walkthrough runs an **accountless, loopback-only** share between two independent native processes (`provider` and `client`) using the `sokoly-connect` CLI and its built-in local management GUI.

<div class="status-banner">
<strong>Pre-product reminder:</strong> Use synthetic local demo services and test state directories only. Do not expose production services with pre-product builds.
</div>

## Prerequisites

- **Rust toolchain:** `1.96.0` (pinned in `rust-toolchain.toml`, includes `rustfmt`, `clippy`, and `wasm32-unknown-unknown`).
- **Python 3.11+:** for running `scripts/check.py`.
- Build the CLI binary from the repository root:

```sh
cargo build --locked -p connect-cli
```

The binary is `target/debug/sokoly-connect` (or run via `cargo run --locked -p connect-cli -- ...`). All commands accept the global `--json` flag for machine-readable output.

## Step 1: Initialize Two Separate Local Nodes

Create isolated state directories for the **provider** (host) and the **guest** (client). No account, email address, or cloud login is needed.

```sh
sokoly-connect init --state-dir ./tmp-provider --name home-provider
sokoly-connect init --state-dir ./tmp-guest --name guest-laptop
```

Each directory holds its own logical `PrincipalId` / `DeviceId`, rotatable Ed25519 application credential, and transport endpoint key.

## Step 2: Start the Provider With Demo Services & Local GUI

Launch the provider bound strictly to loopback (`127.0.0.1:0`), with two independently metered demo services and the local loopback management GUI enabled:

```sh
sokoly-connect provider \
  --state-dir ./tmp-provider \
  --bind 127.0.0.1:0 \
  --gui-bind 127.0.0.1:8088 \
  --with-demo-services \
  --ready-file ./tmp-provider/ready.json
```

What this starts:
- An Iroh QUIC endpoint with **address lookup disabled** (`.clear_address_lookup()`) and **no default vendor relay egress**.
- Two isolated, independently metered local demo services (Service 1 and Service 2).
- The local loopback HTTP management GUI at `http://127.0.0.1:8088/` (redirects `302` to `/devices`).
- A machine-readable readiness file `./tmp-provider/ready.json` reporting the bound endpoint ID, loopback socket address, and registered demo `service_id` values.

> Tip: Alternatively, register any allowlisted local HTTP service directly with:
> ```sh
> sokoly-connect service register \
>   --state-dir ./tmp-provider \
>   --name notes-demo \
>   --target http://127.0.0.1:9001 \
>   --description "Local demo service"
> ```

## Step 3: Open the Local Management GUI

Open `http://127.0.0.1:8088/` in your browser. It exposes four separated tabs:

- **`My Devices`** (`/devices`) — paired devices, names, and removal controls
- **`Shared With Me`** (`/shared-with-me`) — grants received from other providers
- **`Shared By Me`** (`/shared-by-me`) — active grants issued and one-click revocation
- **`Settings`** (`/settings`) — transport mode, self-hosted relay status, and IP-plane `OFF` indicator

The GUI is completely separate from guest data streams and enforces loopback `Host`/`Origin`, `X-Sokoly-Csrf`, `Content-Security-Policy: default-src 'self'`, and `X-Frame-Options: DENY`.

## Step 4: Inspect Registered Services & Create a Single-Use Guest Pass

In a second terminal, list services on the provider and issue a short-lived single-use Guest Pass scoped **only** to Service 1:

```sh
sokoly-connect service list --state-dir ./tmp-provider --json

sokoly-connect pass invite \
  --state-dir ./tmp-provider \
  --service-id <SERVICE_1_ID> \
  --invite-ttl-s 300 \
  --max-grant-ttl-s 60 \
  --json
```

Save the returned `invitation_id`. This pass grants access **only** to `<SERVICE_1_ID>` — Service 2 remains completely unreachable and records `0` hits.

## Step 5: Verify Channel-Bound Handshake, Redeem & Open

From the guest process, verify the channel-bound application handshake against the provider's endpoint ID and loopback address from `ready.json`:

```sh
sokoly-connect client handshake \
  --state-dir ./tmp-guest \
  --peer <PROVIDER_ENDPOINT_ID> \
  --addr <PROVIDER_IP:PORT>
```

Redeem the single-use Guest Pass atomically (pass `--idempotency-key` so a lost-response retry by the same proven recipient returns the original `GrantId` and unchanged deadline):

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

Open Service 1 through the live Iroh QUIC channel:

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

Trying `client open` with `--service-id <SERVICE_2_ID>` using the same `<GRANT_ID>` fails closed with `CONNECT_SCOPE_MISMATCH`, and Service 2 records `0` hits.

## Step 6: Revoke and Inspect Enforcement Receipts

Revoke the grant from the provider (or from the **Shared By Me** tab in the GUI):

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

The provider commits durable local denial **before** returning success, then tracks per-enforcer receipts separately (`pending`, `enforced`, or `failed`). Subsequent `client open` calls fail closed with `CONNECT_GRANT_REVOKED`, including after restarting the provider process.

## Next Steps

- Learn the full trust architecture in [Core Concepts & Trust Model](concepts.md).
- Explore every CLI subcommand, GUI route, self-hosted relay setup, and Passkey registration in the [Connect Share Guide](share-guide.md).
- Embed Sokoly Connect in your own Rust application via the [Rust SDK Developer Guide](sdk-guide.md).

# Connect Share Guide

This chapter is the complete operational reference for **Connect Share**: the local management GUI, the `sokoly-connect` CLI, self-hosted relay and offline LAN modes, Passkey (WebAuthn) local step-up, backup/restore, and lost-device recovery.

## 1. Local Management GUI

Start the standalone management GUI (or embed it inside `provider` via `--gui-bind`):

```sh
sokoly-connect gui --state-dir ./tmp-provider --bind 127.0.0.1:8088
```

Optional flag: `--relay-url <URL>` to reflect an explicit operator-chosen relay URL in **Settings**.

### GUI Routes & Tabs

| Route | Tab / Role | Description |
| :--- | :--- | :--- |
| `GET /` | Redirect | Returns `302` redirect to `/devices`. |
| `GET /devices` | **My Devices** | Lists paired devices, logical `DeviceId`, name, transport key status, rename/removal actions. |
| `GET /shared-with-me` | **Shared With Me** | Displays active and expired grants redeemed from external providers. |
| `GET /shared-by-me` | **Shared By Me** | Lists issued service grants, deadlines, enforcement receipt status, and revoke controls. |
| `GET /settings` | **Settings** | Shows loopback/relay transport configuration, zero-vendor-lookup posture, and IP plane status (`OFF`). |
| `GET /api/state` | Redacted JSON API | Returns redacted state snapshot for the management UI (no raw secrets or signing seeds). |
| `POST /api/devices/rename` | Mutate | Renames a paired device (requires `X-Sokoly-Csrf`). |
| `POST /api/devices/remove` | Mutate | Durably removes a paired device and cuts off its access (requires `X-Sokoly-Csrf`). |
| `POST /api/services/register` | Mutate | Registers an allowlisted local HTTP target (requires `X-Sokoly-Csrf`). |
| `POST /api/grants/revoke` | Mutate | Commits durable revocation for a grant (requires `X-Sokoly-Csrf`). |

### Built-In GUI Security Hygiene

- Bound strictly to loopback (`127.0.0.1`) — never reachable from guest data streams.
- Strict loopback `Host` and `Origin` validation on incoming requests.
- CSRF protection via required `X-Sokoly-Csrf` header on all `POST` mutations.
- Response hardening headers: `Content-Security-Policy: default-src 'self'` and `X-Frame-Options: DENY`.
- Default vendor discovery disabled; IP networking plane stays **OFF**.

## 2. Full `sokoly-connect` CLI Reference

Global flag accepted by all subcommands:
- `--json` — emit structured JSON output suitable for automation and inspection.

### Node Initialization & Live Processes

| Command | Flags | Purpose |
| :--- | :--- | :--- |
| `init` | `--state-dir <DIR> [--name local-node]` | Initialize a new accountless local node state directory. |
| `provider` | `--state-dir <DIR> [--bind 127.0.0.1:0] [--relay-url <URL>] [--gui-bind <ADDR>] [--with-demo-services] [--ready-file <PATH>]` | Run the live Iroh QUIC provider accepting channel-bound client sessions. |
| `gui` | `--state-dir <DIR> [--bind 127.0.0.1:0] [--relay-url <URL>]` | Serve the loopback HTTP management GUI. |
| `client handshake` | `--state-dir <DIR> --peer <ENDPOINT_ID> [--addr <IP:PORT>] [--relay-url <URL>]` | Verify live channel-bound Ed25519 application handshake. |
| `client redeem` | `--state-dir <DIR> --peer <ENDPOINT_ID> [--addr <IP:PORT>] [--relay-url <URL>] --invitation-id <ID> --service-id <ID> [--idempotency-key <KEY>]` | Redeem a single-use Guest Pass over a live channel-bound session. |
| `client open` | `--state-dir <DIR> --peer <ENDPOINT_ID> [--addr <IP:PORT>] [--relay-url <URL>] --grant-id <ID> --service-id <ID> [--method GET] [--path /]` | Open a scoped request to a granted local service. |

### Services

| Command | Flags | Purpose |
| :--- | :--- | :--- |
| `service register` | `--state-dir <DIR> --name <NAME> --target <http://127.0.0.1:PORT> [--profile <URI>] [--description <TEXT>]` | Register an explicitly allowlisted local HTTP target (rejects arbitrary host/port, redirects, `CONNECT`). |
| `service list` | `--state-dir <DIR>` | List registered local services. |

### Devices (Personal Context)

| Command | Flags | Purpose |
| :--- | :--- | :--- |
| `device pair` | `--state-dir <DIR> --principal-id <ID> --name <NAME> [--device-id <ID>] [--credential-id <ID>] --app-pubkey-hex <HEX> --transport-key-hex <HEX> [--ttl-s 86400]` | Pair a device under a `PrincipalId`, storing app and transport keys separately. |
| `device list` | `--state-dir <DIR>` | List paired devices and their current status. |
| `device rename` | `--state-dir <DIR> --device-id <ID> --name <NAME>` | Update human-friendly display name without changing `DeviceId`. |
| `device rotate-key` | `--state-dir <DIR> --device-id <ID> [--new-transport-key-hex <HEX>]` | Rotate the device's transport endpoint key while keeping logical `PrincipalId`/`DeviceId` ownership intact. |
| `device remove` | `--state-dir <DIR> --device-id <ID>` | Durably remove a device; access remains denied across restarts. |

### Guest Passes & Grants

| Command | Flags | Purpose |
| :--- | :--- | :--- |
| `pass invite` | `--state-dir <DIR> --service-id <ID> [--invite-ttl-s 300] [--max-grant-ttl-s 60] [--recipient-principal <ID>] [--recipient-device <ID>]` | Create a short-lived, single-use Guest Pass scoped to one `ServiceId`. |
| `pass redeem` | `--state-dir <DIR> --invitation-id <ID> --service-id <ID> --principal-id <ID> --device-id <ID> [--idempotency-key <KEY>]` | Redeem a Guest Pass directly against the local store (useful for offline/local tests). |
| `pass revoke` | `--state-dir <DIR> --grant-id <ID> [--reason manual_revoke]` | Commit durable local denial for a grant before returning acknowledgement. |
| `pass receipts` | `--state-dir <DIR> --grant-id <ID>` | Inspect per-enforcer revocation receipts (`pending`, `enforced`, `failed`). |

### Passkey (WebAuthn) Local Step-Up

| Command | Flags | Purpose |
| :--- | :--- | :--- |
| `passkey register` | `--state-dir <DIR> --rp-id <RP> --origin <ORIGIN> --credential-id-b64url <ID> --alg <es256\|ed25519> --pubkey-hex <HEX> [--require-uv]` | Register a local Passkey public key for vault unlock or operator step-up (zero vendor RP required). |
| `passkey list` | `--state-dir <DIR>` | List registered Passkey factors and stored `signCount` values. |
| `passkey verify` | `--state-dir <DIR> --passkey-id <ID> --challenge-json <PATH> --assertion-json <PATH>` | Verify a WebAuthn assertion (`UP`/`UV`, `origin`, `rpIdHash`, P-256/Ed25519 signature, monotonic `signCount`). |

### OpenID Federation 1.1 Verification (Offline / Future Org Readiness)

| Command | Flags | Purpose |
| :--- | :--- | :--- |
| `federation verify` | `--chain-json <PATH> --policy-json <PATH> [--has-business-grant]` | Verify a trust chain against pinned `TrustAnchor` policy. Without `--has-business-grant`, resource access is explicitly **denied** (`CONNECT_FED_NO_BUSINESS_GRANT`). |

## 3. Self-Hosted Relay & Offline LAN Mode

Sokoly Connect never sends discovery or relay traffic to vendor infrastructure by default:

- **Offline loopback / direct LAN mode (default):** Omit `--relay-url`. Endpoints clear address lookup and relay transports, accepting connections strictly on explicitly bound sockets (`--bind 127.0.0.1:0` or an explicit LAN interface address).
- **Explicit self-hosted relay mode:** Pass `--relay-url https://relay.example.test` to `provider`, `client`, or `gui` commands when peers sit behind restrictive NATs. Only that explicitly configured relay URL is used — vendor defaults remain disabled.

## 4. Backup, Restore & Lost-Device Recovery

### Backing Up State Directories

Each node stores its durable ledger, device registry, services, revocations, and keys inside `--state-dir`.

1. Stop the running `provider` or `gui` process cleanly so the atomic persisted store is quiescent.
2. Copy the state directory to encrypted offline backup storage with restrictive filesystem permissions (`0700` on directories, `0600` on key/state files).
3. Never commit `--state-dir` contents, Ed25519 private keys, or backup archives into source control.

### Restoring From Backup (Important Revocation Warning)

- **Always restore the latest revocation ledger** when recovering a provider. Restoring an outdated snapshot risks rolling back revocations or device removals made after the snapshot timestamp.
- After restoring, confirm `device list` and `pass receipts` reflect expected removed devices and revoked grants before reopening external access.

### Lost or Compromised Device Recovery

If a paired or guest device is lost or stolen:

1. **Remove the device immediately:**
   ```sh
   sokoly-connect device remove --state-dir ./tmp-provider --device-id <LOST_DEVICE_ID>
   ```
2. **Revoke any outstanding grants** issued to that device via `pass revoke` (or the **Shared By Me** tab in the GUI).
3. **Check enforcement receipts** via `pass receipts --grant-id <GRANT_ID>` until every reachable enforcer reports `enforced` (and note any `pending`/`failed` targets bounded by `lease_until_s`).
4. **If the device is recovered later:** treat it as untrusted until you explicitly rotate keys (`device rotate-key`) or re-pair it with fresh application credentials.
5. **If a Passkey authenticator is lost:** because Passkey credentials never confer root ownership (`confers_root_ownership: false`), register a replacement Passkey under the same logical node without rewriting `PrincipalId` or `DeviceId`.

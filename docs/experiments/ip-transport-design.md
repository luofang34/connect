# Future Network IP Plane Experiment Design (N0)

> **Status:** DESIGN ONLY — **NO IP ROUTING, TUN, DNS, OR EXIT ENABLED.**
> All disposable-lab measurements (`N01`–`N10`) are **`PENDING_DISPOSABLE_LAB`**.
> This document authorizes no host route changes, no system DNS edits, no privileged interface creation, and no changes to Share P1 runtime behavior.

## 1. Scope and Non-Goals

This experiment design specifies how to rigorously evaluate candidate data planes for Sokoly Connect's **future Network (IP) plane** before committing to any TUN/OS routing implementation (deferred to P3 or later).

### In scope
- Architectural comparison of **Candidate A: Authenticated QUIC Datagrams** (e.g., Iroh 1.7.0 / `noq-proto` 1.7.0 RFC 9221 datagrams) vs **Candidate B: Operating-System WireGuard** on an authorized disposable lab network.
- Security and authority model ensuring strict separation from Share mode, SDK service grants, Passkey assertions, and OpenID Federation 1.1 trust chains.
- Measurement protocol, edge-case coverage, rollback invariants, and machine-readable test matrix ([`ip-matrix.json`](ip-matrix.json), IDs `N01`–`N10`).
- Decision record documenting why the IP plane remains OFF during Share P1, what criteria unlock P3, and the exact raw measurement schema.

### Out of scope (explicitly forbidden in N0)
- Enabling `ip_plane_enabled` or modifying `crates/` or `docs/manual/`.
- Modifying host routing tables, system DNS, firewall rules, live networks, or exits.
- Using default vendor discovery services or default public relays.
- Recording synthetic, simulated, or estimated throughput, latency, loss, NAT, or battery numbers as experimental evidence.

---

## 2. Current Public Repository Boundaries (Read-Only Reference)

This design aligns with the existing public crate boundaries observed on base `2ababf6249cc276b40a89aedfe37c38370a14fa1` and the read-only P1 branch `c0/p1-provider-share` (`0ff9dbe4de8ed85890aaa8386e8a58124f5ab8f6`):

| Layer | Public Artifact / Symbol | Current Share P1 Behavior |
|---|---|---|
| Portable Domain (`connect-domain`, `#![no_std]`) | `NetworkId`, `NetworkMembershipId`, `NetworkPolicyId`, `RouteId`, `GatewayId`, `Context::Network`, `Operation::{Join, ManageNetwork, Advertise, UseSubnet, UseExit}`, `Bounds::fits` | Types and pure restrictive prefilter exist. `Join(n)` requires `Context::Personal(owner)` with `owner == subject`; `ManageNetwork`, `Advertise`, `UseSubnet`, and `UseExit` require matching `Context::Network(n, ..)`. Positive match is never sufficient authorization. |
| Protocol (`connect-protocol`) | `DeviceIdentityRecord`, `AppCredentialKey`, `TransportEndpointKey`, `SessionBinding`, `WireEnvelope`, `PROTOCOL_VERSION = 1`, `ALPN = b"sokoly/connect/1"` | Separates stable `PrincipalId`/`DeviceId` from rotatable Ed25519 application credentials and transport keys. Unknown critical wire fields fail closed. |
| Public SDK (`connect-sdk` `0.1.0`) | `ConnectSdk` (`register_service`, `issue_grant`, `open`, `renew`, `revoke`, `watch_enforcement`) | Service-sharing only. Exposes domain ID re-exports for forward typing, but defines no IP/TUN/route/DNS activation methods. |
| Runtime (`connect-runtime`) | `RuntimeState.ip_plane_enabled: bool`, `FileDurableStore::load`, `TransportConfig` | Defaults to `ip_plane_enabled: false`. Loading persisted state with `ip_plane_enabled: true` fails closed with `SdkError::Storage("IP plane cannot be enabled in P1")`. `TransportConfig` clears address lookup and default relay transports (`clear_address_lookup()`, `clear_relay_transports()`). |
| Loopback Baseline (`spikes/loopback`) | `iroh = "=1.7.0"`, `noq = "=1.7.0"`, `noq-proto = "=1.7.0"`, `tokio = "=1.55.1"` | Offline, single-process loopback echo only (`127.0.0.1:0`, discovery and relays disabled). Exercises stream + datagram echo and transport key change. |

### Reference Offline Loopback Baseline (NOT a Disposable-Lab Result)

Executed offline on `Darwin arm64` with `rustc 1.96.0 (ac68faa20 2026-05-25)` via `cargo run --locked --manifest-path spikes/loopback/Cargo.toml` (all discovery and relays disabled, `127.0.0.1:0`):

```text
round=1 connect_us=8616 stream_us=1471 datagram_us=743 max_datagram=1351
round=2 connect_us=5563 stream_us=951 datagram_us=482 max_datagram=1351
round=3 connect_us=6293 stream_us=1280 datagram_us=494 max_datagram=1351
```

Verified constants inspected directly in pinned `noq-proto 1.7.0`:
- `INITIAL_MTU: u16 = 1200` (bytes of UDP payload before path MTU discovery increases it).
- Default `max_udp_payload_size`: `1500 - 28 = 1472` bytes (standard Ethernet MTU minus IPv4 + UDP headers).
- `Datagrams::max_size()` computes:
  ```text
  min(
      peer_params.max_datagram_frame_size - Datagram::SIZE_BOUND,
      current_mtu - predict_1rtt_overhead_no_pn() - Datagram::SIZE_BOUND,
  )
  ```
  using the conservative worst-case packet-number length bound so PN size fluctuations do not silently drop max-size datagrams. With multipath enabled, it takes the **smallest MTU across all available paths**.
- Oversized datagrams are rejected immediately with `SendDatagramError::TooLarge` (never silently fragmented).

**Key implication from the loopback baseline alone:** On loopback with `iroh =1.7.0`, `max_datagram = 1351` bytes. That accommodates a `1280` B IPv6 minimum-MTU inner packet (71 B headroom), but is **below both `1420` B and `1500` B**. Before PLPMTUD raises a path above `INITIAL_MTU = 1200` B, even a `1280` B inner IP packet cannot fit in a single unfragmented QUIC datagram. Any IP-over-QUIC-datagram design must explicitly handle dynamic MTU changes, inner-packet fragmentation or MSS clamping, and relay encapsulation overhead.

---

## 3. Candidate Transport Comparison

| Dimension | Candidate A: Authenticated QUIC Datagrams (e.g., Iroh 1.7.0 / `noq-proto` 1.7.0) | Candidate B: Operating-System WireGuard (Authorized Disposable Lab) |
|---|---|---|
| **Cryptographic transport** | TLS 1.3 over QUIC (`tls-ring`), mutual Ed25519 peer endpoint keys, RFC 9221 unreliable/unordered `DATAGRAM` frames; channel-bound app handshake (`SessionBinding`) binds `PrincipalId`/`DeviceId`/credential to live connection. | Noise_IKpsk2 over UDP with Curve25519 static/ephemeral keys and ChaCha20-Poly1305 AEAD; optional PSK for post-quantum defense-in-depth. |
| **Userspace / kernel boundary** | Entirely userspace transport (already in `connect-runtime` / `spikes/loopback`). IP packet injection still requires OS TUN/utun/Wintun device (privileged). | Native kernel module (Linux) or OS-provided WireGuard driver/userspace backend (`wireguard-go` / NetworkExtension). Still requires OS privileged interface and route configuration. |
| **Packet framing & MTU** | QUIC 1-RTT packet header + AEAD tag + `DATAGRAM` frame overhead on top of UDP payload. Observed loopback `max_datagram = 1351` B (`INITIAL_MTU = 1200` B; default `max_udp_payload_size = 1472` B). Rejects oversized payloads with `SendDatagramError::TooLarge`. | Fixed WireGuard overhead: 20 B (IPv4) or 40 B (IPv6) outer IP + 8 B UDP + 32 B WG header/tag (16 B header + 16 B Poly1305 tag) = 60 B IPv4 / 80 B IPv6. Standard WireGuard MTU on 1500 B Ethernet is **1420 B** (or **1280 B** conservative floor). |
| **Inner packet fragmentation** | No automatic inner-IP fragmentation inside `DATAGRAM` frame. Must rely on PMTUD/ICMP Packet Too Big, TCP MSS clamping, or an explicit Connect fragmentation shim (complexity + reassembly DoS risk). | OS tunnel interface enforces MTU at L3: TCP MSS clamping / ICMP PTB / IPv4 DF-bit handling or fragmentation handled by the kernel network stack. |
| **Head-of-line & congestion control** | Unreliable `DATAGRAM` avoids stream HoL blocking, *but* shares QUIC connection congestion control/pacing with control streams unless placed on a dedicated connection/session (nested TCP-in-UDP-over-CC risk requires lab measurement in `N02`). | Pure L3 packet encapsulation with **no outer congestion controller** — inner TCP/QUIC retains native end-to-end congestion control without double-CC interaction. |
| **NAT traversal & relay** | Built-in hole punching and explicit self-hosted relay fallback (`RelayMode::Custom(...)` with default relays cleared). Relay encapsulation may add overhead and alter effective MTU (measured in `N03`). | Direct UDP only by default (persistent keepalive helps NAT pinholes). Requires external coordination/relay (e.g., ICE/TURN/DERP-like self-hosted UDP relay) for symmetric-NAT pairs; must prove zero vendor relay egress. |
| **Multipath & roaming** | QUIC connection migration / multipath supported at transport layer; `Datagrams::max_size()` drops to minimum MTU across active paths. | Stateless endpoint roaming on authenticated packet arrival (`Endpoint` updates per peer). Handles IP change without re-handshake within session key lifetime. |
| **Source filtering / cryptokey routing** | Must be implemented explicitly in Connect's userspace data plane: map authenticated `SessionBinding` + `NetworkMembershipId` + approved assigned IP/prefix to every ingress/egress packet and drop mismatches fail-closed. | Native `AllowedIPs` cryptokey routing binds each peer public key to permitted source/destination prefixes inside the WireGuard interface itself (still requires Connect policy engine to compile and atomically reconcile `AllowedIPs`). |
| **Key rotation & logical ID binding** | Uses `DeviceIdentityRecord::rotate_transport_key`: rotates `TransportEndpointKey` while preserving `PrincipalId`, `DeviceId`, and assigned overlay IP lease. Requires re-establishing/rebinding active QUIC session. | Peer static Curve25519 key acts as WireGuard peer identity. Rotating transport key requires atomic peer replacement (`remove old`, `add new` with identical `AllowedIPs`) preserving logical `PrincipalId`/`DeviceId`/address. |
| **Control/data isolation** | Risk of contention if IP datagrams share the same process/event loop or QUIC connection as Share control/service streams. Must evaluate dedicated ALPN / connection isolation. | Kernel fast-path isolates L3 packet forwarding from userspace Share service proxy event loop; reduces userspace copy overhead (measured in `N04`). |
| **Platform & packaging burden** | Single Rust dependency stack (`iroh`/`noq`), identical on native targets; still needs OS TUN adapter per platform. No separate WireGuard kernel/driver dependency. | Leverages mature, audited OS WireGuard implementations where available; introduces per-OS backend variance (Linux kernel netlink vs macOS NetworkExtension/utun vs Windows NT driver). |
| **Operational safety / rollback** | Process exit closes socket; OS TUN/routes/DNS still require explicit snapshot & crash-safe rollback (`N06`). | Kernel interface can persist after userspace crash unless explicitly torn down by supervisor/watchdog; rollback test (`N06`) is mandatory. |

**Hypothesis to test (not a conclusion):** Candidate B (OS WireGuard) is expected to avoid double congestion control and offer larger unfragmented MTU (`1420` B on 1500 B Ethernet) and lower CPU/power overhead for bulk L3 traffic, while Candidate A (QUIC datagrams) unifies transport, explicit self-hosted relay fallback, and userspace packaging. **Neither candidate is selected until `N01`–`N10` run on an authorized disposable lab.**

---

## 4. Independent Authority, Policy, Route, Acceptance & Filtering Model

The IP plane **MUST** remain strictly decoupled from personal Share mode, SDK service grants, Passkey unlock/step-up, and OpenID Federation 1.1 metadata trust.

1. **Independent Network Authority**
   - Every network is anchored by a distinct `NetworkId` and authoritative network controller/policy signer — never inferred from a `Personal(PrincipalId)` Share owner or a peer's transport key.
   - A valid `OpenService(ServiceId)` grant, `Passkey` assertion, or OpenID Federation 1.1 trust chain without an explicit network membership and policy grant **MUST** be rejected fail-closed (`N07`).

2. **Policy Version Fencing**
   - Every membership and route decision carries an explicit `NetworkPolicyId` and strictly monotonic `revision: u64`.
   - Devices reject stale policy revisions (`policy.revision < last_committed_revision`) and fail closed on unknown critical policy fields (mirroring `WireEnvelope::validate` semantics).
   - `Bounds::fits` remains a **necessary prefilter only** — never sufficient authorization.

3. **Scoped Membership**
   - Each device's enrollment binds `(NetworkId, NetworkMembershipId, NetworkPolicyId, PrincipalId, DeviceId)` to its active `AppCredentialKey` and `TransportEndpointKey`.
   - `Operation::Join(NetworkId)` is valid only in `Context::Personal(owner)` where `owner == subject` during enrollment initiation; post-join operations (`ManageNetwork`, `Advertise`, `UseSubnet`, `UseExit`) require matching `Context::Network(n, ..)`.

4. **Explicit Route Approval**
   - Advertising a route (`Operation::Advertise(n, route, gw)`), consuming a subnet route (`Operation::UseSubnet(n, route, gw)`), and routing default/exit traffic (`Operation::UseExit(n, gw)`) are **three distinct, independently grantable and revocable permissions**.
   - Approving `Advertise` never grants `UseSubnet` or `UseExit`; approving `UseSubnet` for prefix `P` never grants exit (`0.0.0.0/0` or `::/0`).

5. **Explicit Local Acceptance**
   - Even when the network authority approves a route, **no receiving device installs an OS route, DNS rule, or exit automatically**.
   - Each device applies its own local acceptance filter (allowlist of accepted `NetworkId`, prefix bounds, conflict check against host LAN and other simultaneous networks, explicit opt-in for exit/DNS).
   - Rejected or unaccepted routes remain inactive with zero OS routing table mutation (`N06`, `N08`).

6. **Strict Source Filtering (Anti-Spoofing)**
   - Both candidates MUST drop packets whose inner source IP does not match the authenticated peer's assigned overlay IP(s) or explicitly approved advertised subnet(s) for that exact `NetworkId` and `NetworkMembershipId`.
   - Candidate A: userspace ingress/egress filter keyed on verified `SessionBinding` + active membership + policy revision.
   - Candidate B: WireGuard `AllowedIPs` cryptokey routing reconciled atomically against Connect's policy engine (never accepting unvalidated route updates from a peer).
   - Dropped packets increment a redacted security counter without logging packet payloads or secrets.

7. **Isolation from Personal Share Mode**
   - Revoking `NetworkMembershipId` or disabling a network profile tears down only that network's tunnel, routes, DNS rules, and filters. Personal Share grants (`Context::Personal`, `OpenService`) continue uninterrupted unless the `DeviceId` itself is globally removed (`N10`).

---

## 5. Disposable-Lab Measurement Protocol

All experiments (`N01`–`N10`) **MUST** execute inside an **authorized, isolated disposable lab** (e.g., dedicated Linux network namespaces / ephemeral VMs / isolated physical testbed VLAN with zero route to production or public internet unless explicitly testing DNS-leak capture against a sinkhole).

### 5.1 Test Environment Controls
- **No default vendor egress:** Clear address lookup and disable default vendor relays in Candidate A; configure Candidate B with static lab peer endpoints or an explicit self-hosted lab UDP relay only.
- **No real user credentials or traffic:** Generate ephemeral lab keys and synthetic packet streams only.
- **Pinned versions:** Record exact OS kernel, Rust toolchain, `Cargo.lock` SHA-256, `iroh`/`noq-proto` version, and WireGuard implementation version in every raw result record.
- **Impairment injection:** Apply symmetric RTT (`20 ms`, `100 ms`) and uniform packet loss (`0%`, `1%`) solely on the disposable lab transit interface (e.g., `tc netem` / `dummynet`) and verify via probe before and after each run.

### 5.2 Required Measurement Axes

| Axis | Exact Parameters | Metrics Collected |
|---|---|---|
| **Payload / MTU limits (`N01`)** | Inner payload sizes: `256`, `1200`, `1280`, `1420`, `1500` B **plus dynamically queried exact `max` and `max + 1`** (on loopback baseline, `max=1351`, `max+1=1352`). Test both DF=1 (no fragmentation) and allowed fragmentation / MSS clamping. | Pass/fail delivery, exact error code (e.g., `SendDatagramError::TooLarge` vs ICMP PTB / `EMSGSIZE`), observed wire frame bytes, fragmentation count, black-hole detection. |
| **Loss & RTT matrix (`N02`)** | `{RTT: 20 ms, 100 ms} × {loss: 0%, 1%}` = 4 cells per candidate, both UDP-in-tunnel and TCP-in-tunnel, repeated `N >= 5` trials per cell. | Goodput (Mbps), p50/p95/p99 latency (ms), jitter (ms), retransmit/drop ratio, header overhead ratio (wire bytes / payload bytes). |
| **NAT & relay behavior (`N03`)** | Direct LAN, cone-to-cone NAT, symmetric-to-cone / symmetric-to-symmetric NAT, explicit self-hosted relay (zero vendor defaults). | Handshake/setup time (ms), direct vs relayed path classification, effective `max_datagram` / tunnel MTU under relay, goodput/RTT delta, failover time on path change, captured non-lab egress packets (MUST be `0`). |
| **CPU & power (`N04`)** | Idle (keepalive only, 10 min), interactive (64 kbps bursty), sustained bulk (max sustainable for 5 min). Subtract measured lab baseline idle. | User/sys CPU %, context switches/s, timer wakeups/s, RSS memory (MiB), mean power (mW), energy per GiB (mWh/GiB) on instrumented hardware (`null` with reason if power meter unavailable). |
| **DNS isolation (`N05`)** | (a) Network DNS disabled, (b) split-DNS for lab-only `.lab.invalid` zone, (c) forced public query probe (`example.invalid` / lab sinkhole). | Packet capture count of public DNS queries (UDP/TCP 53, DoT 853, DoH 443) escaping the test namespace (MUST be `0`), resolver config SHA-256 pre/run/post. |
| **Route & OS rollback (`N06`)** | Snapshot OS routes, interfaces, addresses, DNS, and firewall rules pre-test. Run: unaccepted advertised route, accepted route, clean stop, forced `SIGKILL` crash + supervisor recovery. | Normalized diff lines between pre-snapshot and post-rollback snapshot (MUST be `0` for both clean stop and crash recovery); time-to-rollback (ms). |

### 5.3 Mandatory Edge Cases (`N07`–`N10`)

| ID | Edge Case | Required Behavior (Fail-Closed) |
|---|---|---|
| `N07` | Authority isolation, stale policy version, spoofed source IP, non-network grants (`OpenService`, Passkey, OpenID Fed 1.1) | Drop spoofed source packets (`0` forwarded); reject stale `revision`; reject `OpenService` / Passkey / Fed 1.1 chain from activating IP plane, joining network, advertising route, or using exit (`UseExit`). |
| `N08` | IPv4/IPv6 address collisions & overlapping prefixes across two simultaneous networks (and overlapping host LAN prefix) | Reject duplicate overlay address allocation; detect overlapping prefixes between Network A, Network B, and host LAN — fail closed or strictly isolate per-network routing domain with `0` cross-network hijack or silent longest-prefix leak. |
| `N09` | Interface teardown (clean down + abrupt link/TUN removal under active load) & failed address assignment (collision / permission denied) | Halt forwarding immediately (no silent fallback to host public interface); leave `0` partial routes/DNS/firewall rules; transition state cleanly so retry succeeds once fault clears. |
| `N10` | Transport key rotation preserving logical ID/address; disabled device / membership removal vs personal Share mode | Key rotation (`rotate_transport_key`) keeps `PrincipalId`, `DeviceId`, and assigned overlay IP unchanged while immediately rejecting the old `TransportEndpointKey`. Removing `NetworkMembershipId` terminates IP plane with `0` orphan routes while personal Share (`Context::Personal` + `OpenService`) stays healthy. Full device removal revokes both planes. |

---

## 6. Decision Record (ADR-N0-001)

- **Decision:** Keep the Network IP plane **OFF** throughout Share P1 (`RuntimeState.ip_plane_enabled = false`, enforced fail-closed by `FileDurableStore::load`). Defer selection between Authenticated QUIC Datagrams and OS WireGuard (`DEFERRED_PENDING_DISPOSABLE_LAB`).
- **Context:**
  - Share P1 delivers accountless, non-admin, scoped local service sharing over direct/self-hosted-relay Iroh QUIC streams with zero TUN/OS routing or system DNS changes.
  - The offline loopback baseline (`spikes/loopback`) confirms `iroh =1.7.0` reports `max_datagram = 1351` B on `Darwin arm64` loopback, and `noq-proto 1.7.0` starts at `INITIAL_MTU = 1200` B — exposing concrete MTU/fragmentation, nested congestion control, and relay-encapsulation questions that cannot be answered without a real disposable lab.
  - Neither throughput, NAT/relay performance, CPU/power cost, nor OS crash-rollback behavior has been measured on an isolated L3 lab yet.
- **Consequences:**
  - Share P1 ships with a smaller attack surface, zero elevated OS privileges, zero route/DNS corruption risk, and portable WASM compatibility for `connect-domain`, `connect-protocol`, and `connect-sdk`.
  - No premature WireGuard driver, TUN abstraction, or IP-fragmentation shim enters the root workspace or `Cargo.lock`.
- **P3 Unlock Criteria (ALL required before enabling an experimental IP plane in P3):**
  1. **Complete disposable-lab dataset:** `N01`–`N10` executed on an authorized disposable lab with raw provenance records matching the schema in Section 7 and `status = "MEASURED"` (zero fabricated, synthetic, or loopback-substituted values).
  2. **Zero security / isolation regressions:** `N05` records `0` leaked public DNS queries; `N06` records `0` post-rollback diff lines for both clean shutdown and `SIGKILL` recovery; `N07` records `0` spoofed packets forwarded and `0` unauthorized IP-plane activations from Share/Passkey/Fed 1.1 credentials.
  3. **Explicit MTU & fragmentation policy:** Chosen candidate demonstrates deterministic handling of `1280` B IPv6 minimum MTU and explicit, non-black-holing behavior at `1420`, `1500`, `max`, and `max + 1` bytes across both direct and self-hosted relay paths (`N01`, `N03`).
  4. **Acceptable performance & power envelope:** `N02` and `N04` results reviewed against explicit product targets (goodput, p95 latency under `1%` loss / `100 ms` RTT, CPU/GiB, and idle/active battery delta on target platforms) with candidate trade-offs signed off.
  5. **Edge-case parity:** `N08` (collisions/overlaps), `N09` (teardown/assignment failure), and `N10` (key rotation + membership removal preserving Share mode) all PASS with independent verification.
  6. **Separate versioned contract & opt-in flag:** IP plane introduced behind an explicit, default-OFF feature/runtime gate with separate network policy DTOs, explicit user consent/local acceptance UI, and version bump on `connect-protocol` / `connect-sdk`.
  7. **Independent audit:** Security review of the chosen data plane, privilege boundary, and rollback supervisor prior to any non-lab use.

---

## 7. Raw Measurement Record Schema

Every executed disposable-lab run MUST emit one newline-delimited or array JSON record conforming to this schema (also embedded in [`ip-matrix.json`](ip-matrix.json)). Values that have not yet been measured MUST remain `null` with `status: "PENDING_DISPOSABLE_LAB"`.

```json
{
  "schema_version": "1.0.0",
  "experiment_id": "N01",
  "run_id": "<uuid-or-monotonic-run-id>",
  "status": "PENDING_DISPOSABLE_LAB | MEASURED | FAILED | BLOCKED_NO_LAB",
  "candidate": "quic_datagrams | os_wireguard",
  "environment": {
    "kind": "disposable_lab",
    "os": "<e.g. Linux 6.x x86_64>",
    "topology": "<e.g. 2-netns-veth-netem | 3-vm-nat-relay>",
    "isolation_verified": true,
    "default_vendor_discovery_disabled": true,
    "default_vendor_relay_disabled": true,
    "git_commit_40": "<40-char public commit SHA>",
    "cargo_lock_sha256": "<64-char lowercase hex>",
    "rustc_version": "<exact rustc --version output>",
    "transport_stack_version": "<e.g. iroh=1.7.0,noq-proto=1.7.0 | wireguard-tools=x.y>"
  },
  "parameters": {
    "payload_bytes": 1280,
    "df_bit": true,
    "queried_max_payload_bytes": null,
    "rtt_ms": 20,
    "loss_pct": 0.0,
    "nat_profile": "direct | cone | symmetric | relay_only",
    "relay_mode": "disabled | self_hosted_lab",
    "dns_mode": "disabled | split_lab_zone | negative_public_probe",
    "trial_index": 1,
    "duration_s": 60
  },
  "measurements": {
    "delivered": null,
    "error_code": null,
    "goodput_mbps": null,
    "rtt_p50_ms": null,
    "rtt_p95_ms": null,
    "rtt_p99_ms": null,
    "jitter_ms": null,
    "loss_observed_pct": null,
    "wire_overhead_bytes_per_pkt": null,
    "fragment_count": null,
    "handshake_ms": null,
    "failover_ms": null,
    "cpu_user_pct": null,
    "cpu_sys_pct": null,
    "context_switches_per_s": null,
    "wakeups_per_s": null,
    "rss_mib": null,
    "power_delta_mw": null,
    "energy_mwh_per_gib": null,
    "power_meter_unavailable_reason": null,
    "public_dns_queries_escaped": null,
    "non_lab_egress_packets": null,
    "spoofed_packets_forwarded": null,
    "post_rollback_diff_lines": null,
    "rollback_ms": null
  },
  "artifacts": {
    "redacted_pcap_sha256": null,
    "pre_snapshot_sha256": null,
    "post_snapshot_sha256": null,
    "log_sha256": null
  },
  "recorded_at_utc": null,
  "operator_note": ""
}
```

### Integrity Rules for Raw Evidence
- **No fabrication:** Never populate `measurements.*` from estimates, docs, unit tests, or loopback echoes. If a metric cannot be captured (e.g., power meter absent in a VM), store `null` and populate `power_meter_unavailable_reason`.
- **No secrets or real data:** Store only redacted hashes and lab-only synthetic identifiers; never commit private IP plans, credentials, keys, or raw packet captures containing non-lab data.
- **Provenance separation:** Loopback spike outputs (`spikes/loopback`) MUST be stored separately under `offline_loopback_reference`, never merged into `disposable_lab` records.

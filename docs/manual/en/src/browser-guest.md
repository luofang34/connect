# Browser Guest Guide

<div class="status-banner">
<strong>Current scope note:</strong> The workspace verifies that `connect-domain`, `connect-protocol`, and `connect-sdk` all compile cleanly for `wasm32-unknown-unknown`, and `spikes/browser/` runs the domain prefilter inside a browser WASM harness. A full browser-to-native transport tunnel and live credential verification UI in browsers are <strong>not yet implemented</strong> in this pre-product slice.
</div>

A core goal of Sokoly Connect is allowing a guest to redeem a scoped Guest Pass in a standard web browser with **no OS installer, no kernel extension, and no admin rights**.

## How the Browser Guest Model Works

In the target architecture, the browser guest loads a small WebAssembly (WASM) client bundle compiled from the same portable Rust crates used by native clients:

1. **Zero native install.** The guest opens an origin-isolated browser page and loads the WASM module implementing domain bounds checks (`connect-domain`) and versioned wire codecs (`connect-protocol`).
2. **Scoped capability only.** The browser never receives general network routing access, arbitrary socket primitives, or broad device-management authority. It interacts solely with the service bound to the redeemed Guest Pass.
3. **Ephemeral session keys.** Browser sessions generate short-lived cryptographic credentials bound to the current session rather than holding long-term root ownership keys.
4. **Explicit preflight checks.** The WASM module can locally evaluate `Bounds::fits(...)`, parse strict versioned DTOs (rejecting unknown critical fields), and verify canonical golden vectors identically to native Rust binaries.

## Origin Isolation & Security Limits

Running inside a browser sandbox provides strong process isolation **but introduces distinct security boundaries** that operators must account for:

| Boundary | Behavior / Limit | Why It Matters |
| :--- | :--- | :--- |
| **Same-origin policy** | Service UIs and the management interface must be served on distinct origins (or strict loopback ports with CSRF defenses). | Prevents a malicious guest-facing web page from calling operator management APIs. |
| **No raw TCP/UDP sockets** | Browsers cannot dial arbitrary raw UDP/QUIC sockets directly like native processes. | Browser transport requires either WebTransport/WebRTC/WebSocket bridging through a strictly scoped endpoint or a local companion listener. |
| **Untrusted browser clock** | `Date.now()` in a browser can be skewed or tampered with by the user. | Local WASM `Bounds::fits` checks are UX prefilters only; authoritative enforcement always happens on the provider using trusted time and monotonic timers. |
| **Storage persistence** | `localStorage` / `IndexedDB` can be cleared or inspected by extensions sharing the origin. | Never store long-term root keys or vendor account tokens in browser storage. |
| **Passkey (WebAuthn) RP binding** | WebAuthn assertions are cryptographically bound to the page origin and `rpId`. | Protects against phishing, but local loopback testing requires careful `localhost` origin alignment and explicit `origin` + `rpIdHash` verification on the verifier side. |
| **Shared-origin extensions** | Browser extensions with host permissions can read DOM content on the guest origin. | High-sensitivity operator approvals should use native CLI/GUI or dedicated isolated browser profiles. |

## Existing Browser Verification Harness (`spikes/browser/`)

The repository includes an isolated browser spike under `spikes/browser/` that compiles `connect-domain` with `wasm-bindgen` and runs it in a loopback-only HTTP server:

```sh
cd spikes/browser
cargo build --locked --target wasm32-unknown-unknown
wasm-bindgen --target web --out-name check --out-dir target/web \
  target/wasm32-unknown-unknown/debug/connect_browser_check.wasm
python3 check.py
```

Key properties of `spikes/browser/check.py`:
- Serves only generated files from `target/web` on `127.0.0.1` with an ephemeral port (`("127.0.0.1", 0)`).
- Evaluates the compiled WASM prefilter against six boundary cases:
  - `(4, 3, false)` → `false` (before `starts_at_s`)
  - `(5, 3, false)` → `true` (exact start of half-open interval)
  - `(14, 3, false)` → `true` (last second before earliest deadline `lease_until_s = 15`)
  - `(15, 3, false)` → `false` (exact cutoff — denied)
  - `(7, 4, false)` → `false` (revision mismatch)
  - `(7, 3, true)` → `false` (`UseExit` request does not match `OpenService` grant)
- Supports selecting a single browser engine for diagnostics (`chromium`, `firefox`, or `webkit`) or pointing to custom binaries via `CHROMIUM`, `CHROMIUM_EXECUTABLE`, `FIREFOX_EXECUTABLE`, or `WEBKIT_EXECUTABLE`.

## Current Toolchain & Browser Support Notes

When verifying browser WASM builds locally, note the exact version pins in this repository:

- **Rust toolchain:** `1.96.0` with target `wasm32-unknown-unknown` (pinned in `rust-toolchain.toml`).
- **Crate lock in `spikes/browser/Cargo.toml`:** pins `wasm-bindgen = "=0.2.130"`.
- **Automated runner:** `spikes/browser/check.py` requires **Python Playwright `1.62.0`** and its browser engines (`chromium`, `firefox`, `webkit`).
- **Important honest verification note:** If your host has a different `wasm-bindgen-cli` version (for example `0.2.126` instead of `0.2.130`) or does not have Playwright browser engines installed, **do not silently weaken `Cargo.lock` or fake a browser pass**. Instead:
  1. Verify `cargo build --locked --workspace --target wasm32-unknown-unknown` (which confirms the portable crates compile cleanly for WASM).
  2. Run native-vs-WASM golden vector checks where supported.
  3. Record the missing `wasm-bindgen-cli` `0.2.130` or Playwright engine prerequisites explicitly in your verification report.

## What `spikes/browser/` Does *Not* Prove

A green `spikes/browser/` check proves **only** that the compiled portable prefilter executes accurately inside a browser WASM runtime. It does **not** prove:
- Browser-to-native encrypted transport connectivity
- Channel-bound credential verification from a browser
- Protection against hostile browser extensions or network relays
- End-to-end Guest Pass redemption or revocation enforcement in a browser tab

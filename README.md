# Sokoly Connect

Local-first device pairing, scoped service sharing and an embeddable Rust SDK. This repository starts with portable domain experiments and isolated transport probes. **Pre-product. No production authentication, VPN or access control is implemented here.** Do not expose real services using these checks.

## Direction

* **Share** pairs devices and lets a guest use a chosen service for a limited time. No account, admin rights or system tunnel on the normal path.
* **SDK** embeds the same capability in independent applications. Keep stable logical IDs separate from authentication credentials and transport keys.
* **Network** is a future IP plane with its own membership, prefix filters, route approvals, DNS and optional exit grants. No service grant can activate it.

Start with a local app and provider, independent processes and a browser guest. Defer TUN and OS routing. Keep the root workspace free of transport, database, GUI, vendor discovery and application-specific dependencies. The current pure prefilter rejects inconsistent requests and stale revisions. A positive match is never sufficient authorization.

## Run

Install rustup and Python 3.11+. The pinned toolchain includes the WASM target. The root gate reads the dependency graph offline, checks formatting and Clippy, runs native tests and builds the portable core for WASM.

```sh
python3 scripts/check.py
cargo run --locked --manifest-path spikes/loopback/Cargo.toml
```

The loopback spike runs two endpoints in one process with discovery and relays disabled. It exercises a stream and datagram echo, reconnects, then connects a different transport key. Timings are microseconds. This is a connectivity baseline only.

For browser execution, install wasm-bindgen-cli 0.2.130 and Python Playwright 1.62.0 with its three browser engines and system dependencies. From the repository root with the default Cargo target directory run

```sh
cd spikes/browser
cargo build --locked --target wasm32-unknown-unknown
wasm-bindgen --target web --out-name check --out-dir target/web \
  target/wasm32-unknown-unknown/debug/connect_browser_check.wasm
python3 check.py
```

Use `CHROMIUM` to point at a system Chromium executable. Each engine also accepts its uppercase name followed by `_EXECUTABLE` to select a compatible Playwright binary. A single engine name selects a diagnostic run. The runner serves only generated files on loopback. It checks the compiled prefilter, not browser-to-native transport or credential verification.

## Next acceptance boundary

Use two independent native processes, two separately metered local services and one real browser client. Prove application authentication on the current secure channel, atomic one-time redemption, binding to one guest, no unrelated discovery, expiry and manual revocation during active and idle sessions, rejection after restart and key rotation without ownership change. Verify a user-selected relay with default infrastructure disabled. Expose a small management GUI as well as CLI. No vendor account is required.

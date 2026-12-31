//! Real two-independent-OS-process integration test spawning `sokoly-connect` `provider` and `client`.
use serde_json::Value;
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn temp_dir(name: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir =
        std::env::temp_dir().join(format!("sokoly-cli-{name}-{}-{nanos}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn run_json(bin: &str, args: &[&str]) -> Value {
    let out = Command::new(bin)
        .arg("--json")
        .args(args)
        .output()
        .expect("spawn sokoly-connect");
    assert!(
        out.status.success(),
        "command failed ({args:?}):\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("parse json output")
}

#[test]
fn two_independent_os_processes_provider_and_client_over_live_iroh() {
    let bin = env!("CARGO_BIN_EXE_sokoly-connect");
    let prov_dir = temp_dir("provider");
    let cli_dir = temp_dir("client");
    let ready_file = prov_dir.join("ready.json");

    // 1. Initialize two independent accountless node identities.
    let _prov_id = run_json(
        bin,
        &[
            "init",
            "--state-dir",
            prov_dir.to_str().unwrap(),
            "--name",
            "host",
        ],
    );
    let cli_id = run_json(
        bin,
        &[
            "init",
            "--state-dir",
            cli_dir.to_str().unwrap(),
            "--name",
            "guest",
        ],
    );

    let guest_p = cli_id["principal_id"].as_u64().unwrap().to_string();
    let guest_d = cli_id["device_id"].as_u64().unwrap().to_string();
    let guest_c = cli_id["credential_id"].as_u64().unwrap().to_string();
    let guest_app_pk = cli_id["app_public_key_hex"].as_str().unwrap();
    let guest_tk = cli_id["transport_public_key_hex"].as_str().unwrap();

    // 2. Pair guest device on provider.
    run_json(
        bin,
        &[
            "device",
            "pair",
            "--state-dir",
            prov_dir.to_str().unwrap(),
            "--principal-id",
            &guest_p,
            "--device-id",
            &guest_d,
            "--credential-id",
            &guest_c,
            "--name",
            "guest-laptop",
            "--app-pubkey-hex",
            guest_app_pk,
            "--transport-key-hex",
            guest_tk,
        ],
    );

    // 3. Start independent `provider` OS process with demo services + loopback GUI.
    let mut provider_child = Command::new(bin)
        .args([
            "--json",
            "provider",
            "--state-dir",
            prov_dir.to_str().unwrap(),
            "--bind",
            "127.0.0.1:0",
            "--gui-bind",
            "127.0.0.1:0",
            "--with-demo-services",
            "--ready-file",
            ready_file.to_str().unwrap(),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn provider");

    // Wait for readiness file (up to 10s).
    let mut ready_opt = None;
    for _ in 0..100 {
        if let Ok(bytes) = std::fs::read(&ready_file)
            && let Ok(val) = serde_json::from_slice::<Value>(&bytes)
        {
            ready_opt = Some(val);
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let ready = ready_opt.expect("provider ready.json missing");
    assert_eq!(ready["default_vendor_discovery"], false);
    assert_eq!(ready["ip_plane_enabled"], false);

    // 4. Register invitation for Service 1 only (provider process reloads? Stop & restart after creating invite so state is clean!).
    let _ = provider_child.kill();
    let _ = provider_child.wait();

    let inv = run_json(
        bin,
        &[
            "pass",
            "invite",
            "--state-dir",
            prov_dir.to_str().unwrap(),
            "--service-id",
            "1",
            "--invite-ttl-s",
            "120",
            "--max-grant-ttl-s",
            "60",
            "--recipient-principal",
            &guest_p,
            "--recipient-device",
            &guest_d,
        ],
    );
    let inv_id = inv["invitation_id"].as_u64().unwrap().to_string();

    // Restart provider process with updated durable state (proves restart works!).
    let _ = std::fs::remove_file(&ready_file);
    let mut provider_child = Command::new(bin)
        .args([
            "--json",
            "provider",
            "--state-dir",
            prov_dir.to_str().unwrap(),
            "--bind",
            "127.0.0.1:0",
            "--with-demo-services",
            "--ready-file",
            ready_file.to_str().unwrap(),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("respawn provider");

    let mut ready_opt = None;
    for _ in 0..100 {
        if let Ok(bytes) = std::fs::read(&ready_file)
            && let Ok(val) = serde_json::from_slice::<Value>(&bytes)
        {
            ready_opt = Some(val);
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let ready = ready_opt.expect("respawned provider ready.json missing");
    let peer = ready["endpoint_id"].as_str().unwrap().to_owned();
    let addr = ready["listen_addr"].as_str().unwrap().to_owned();
    assert!(!peer.is_empty() && !addr.is_empty());

    // 5. Run independent `client` OS process: handshake -> redeem -> open Service 1!
    let hs = run_json(
        bin,
        &[
            "client",
            "handshake",
            "--state-dir",
            cli_dir.to_str().unwrap(),
            "--peer",
            &peer,
            "--addr",
            &addr,
        ],
    );
    assert_eq!(hs["authenticated"], true);

    let red = run_json(
        bin,
        &[
            "client",
            "redeem",
            "--state-dir",
            cli_dir.to_str().unwrap(),
            "--peer",
            &peer,
            "--addr",
            &addr,
            "--invitation-id",
            &inv_id,
            "--service-id",
            "1",
            "--idempotency-key",
            "cli-e2e-1",
        ],
    );
    assert_eq!(red["accepted"], true);
    let grant_id = red["grant_id"].as_u64().unwrap().to_string();

    let open = run_json(
        bin,
        &[
            "client",
            "open",
            "--state-dir",
            cli_dir.to_str().unwrap(),
            "--peer",
            &peer,
            "--addr",
            &addr,
            "--grant-id",
            &grant_id,
            "--service-id",
            "1",
            "--path",
            "/status",
        ],
    );
    assert_eq!(open["ok"], true);
    assert!(
        open["response"]
            .as_str()
            .unwrap()
            .contains("service-1-status-ok")
    );

    // 6. Attempt Service 2 with Service 1 grant -> MUST fail closed!
    let deny_out = Command::new(bin)
        .args([
            "--json",
            "client",
            "open",
            "--state-dir",
            cli_dir.to_str().unwrap(),
            "--peer",
            &peer,
            "--addr",
            &addr,
            "--grant-id",
            &grant_id,
            "--service-id",
            "2",
            "--path",
            "/private",
        ])
        .output()
        .expect("spawn denied open");
    assert!(!deny_out.status.success());
    assert!(String::from_utf8_lossy(&deny_out.stderr).contains("CONNECT_SCOPE_MISMATCH"));

    let _ = provider_child.kill();
    let _ = provider_child.wait();
    let _ = std::fs::remove_dir_all(&prov_dir);
    let _ = std::fs::remove_dir_all(&cli_dir);
}

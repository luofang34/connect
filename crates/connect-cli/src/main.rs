//! `sokoly-connect` CLI binary supporting accountless setup, independent native OS `provider`
//! and `client` processes over live Iroh QUIC with channel-bound auth, local service registration,
//! Guest Pass creation/redemption/revocation, device lifecycle, Passkey verification,
//! OpenID Federation 1.1 chain verification, and a loopback-only management HTTP GUI.
#![forbid(unsafe_code)]

mod gui;

use clap::{Parser, Subcommand, ValueEnum};
use connect_domain::ids::GrantId;
use connect_protocol::federation::{FederationPolicy, TrustChain};
use connect_protocol::passkey::{PasskeyChallenge, PasskeyPublicKey, WebAuthnAssertion};
use connect_runtime::{
    ConnectRuntime, DemoServicePair, FileDurableStore, LocalNodeIdentity, SystemClock,
    TransportConfig, connect_and_handshake, generate_key_seed, perform_client_redemption,
    perform_client_service_request, start_provider,
};
use connect_sdk::{ConnectSdk, RevokeRequest, SdkError, ServiceRegistration};
use ed25519_dalek::SigningKey;
use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::Mutex;

#[derive(Parser)]
#[command(
    name = "sokoly-connect",
    version,
    about = "Sokoly Connect local-first device pairing and scoped service sharing CLI (pre-product)"
)]
struct Cli {
    /// Emit structured JSON output for automation.
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Initialize accountless local node identity and durable state store (IP plane OFF).
    Init {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long, default_value = "local-node")]
        name: String,
    },
    /// Run live Iroh QUIC provider node with optional loopback GUI and metered demo services.
    Provider {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long, default_value = "127.0.0.1:0")]
        bind: SocketAddr,
        #[arg(long)]
        relay_url: Option<String>,
        #[arg(long)]
        gui_bind: Option<SocketAddr>,
        #[arg(long)]
        with_demo_services: bool,
        /// Write JSON readiness descriptor (`endpoint_id`, `listen_addr`, `gui_addr`, demo service IDs).
        #[arg(long)]
        ready_file: Option<PathBuf>,
    },
    /// Run live Iroh QUIC client connecting to a provider with channel-bound Ed25519 auth.
    Client {
        #[command(subcommand)]
        action: ClientCommands,
    },
    /// Register or list strictly allowlisted local loopback services.
    Service {
        #[command(subcommand)]
        action: ServiceCommands,
    },
    /// Pair, list, rename, rotate transport keys, or remove devices.
    Device {
        #[command(subcommand)]
        action: DeviceCommands,
    },
    /// Create, redeem, revoke, or inspect receipts for single-use Guest Passes.
    Pass {
        #[command(subcommand)]
        action: PassCommands,
    },
    /// Manage optional local Passkey (WebAuthn) credentials for vault unlock and step-up.
    Passkey {
        #[command(subcommand)]
        action: PasskeyCommands,
    },
    /// Verify OpenID Federation 1.1 trust chains (metadata trust only; requires business grant).
    Federation {
        #[command(subcommand)]
        action: FederationCommands,
    },
    /// Run standalone loopback-only management HTTP GUI (`My Devices`, `Shared With Me`, `Shared By Me`, `Settings`).
    Gui {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long, default_value = "127.0.0.1:0")]
        bind: SocketAddr,
        #[arg(long)]
        relay_url: Option<String>,
    },
}

#[derive(Subcommand)]
enum ClientCommands {
    /// Perform channel-bound Ed25519 application handshake over live Iroh QUIC.
    Handshake {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        peer: String,
        #[arg(long)]
        addr: Option<SocketAddr>,
        #[arg(long)]
        relay_url: Option<String>,
    },
    /// Redeem a single-use Guest Pass invitation over live Iroh QUIC.
    Redeem {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        peer: String,
        #[arg(long)]
        addr: Option<SocketAddr>,
        #[arg(long)]
        relay_url: Option<String>,
        #[arg(long)]
        invitation_id: u128,
        #[arg(long)]
        service_id: u128,
        #[arg(long, default_value = "")]
        idempotency_key: String,
    },
    /// Open a granted service stream over live Iroh QUIC and fetch response.
    Open {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        peer: String,
        #[arg(long)]
        addr: Option<SocketAddr>,
        #[arg(long)]
        relay_url: Option<String>,
        #[arg(long)]
        grant_id: u128,
        #[arg(long)]
        service_id: u128,
        #[arg(long, default_value = "GET")]
        method: String,
        #[arg(long, default_value = "/")]
        path: String,
    },
}

#[derive(Subcommand)]
enum ServiceCommands {
    Register {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        name: String,
        #[arg(long)]
        target: String,
        #[arg(long)]
        profile: Option<String>,
        #[arg(long, default_value = "")]
        description: String,
    },
    List {
        #[arg(long)]
        state_dir: PathBuf,
    },
}

#[derive(Subcommand)]
enum DeviceCommands {
    Pair {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        principal_id: u128,
        #[arg(long)]
        name: String,
        #[arg(long)]
        device_id: Option<u128>,
        #[arg(long)]
        credential_id: Option<u128>,
        #[arg(long)]
        app_pubkey_hex: String,
        #[arg(long)]
        transport_key_hex: String,
        #[arg(long, default_value_t = 86400)]
        ttl_s: u64,
    },
    List {
        #[arg(long)]
        state_dir: PathBuf,
    },
    Rename {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        device_id: u128,
        #[arg(long)]
        name: String,
    },
    RotateKey {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        device_id: u128,
        #[arg(long)]
        new_transport_key_hex: Option<String>,
    },
    Remove {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        device_id: u128,
    },
}

#[derive(Subcommand)]
enum PassCommands {
    Invite {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        service_id: u128,
        #[arg(long, default_value_t = 300)]
        invite_ttl_s: u64,
        #[arg(long, default_value_t = 60)]
        max_grant_ttl_s: u64,
        #[arg(long)]
        recipient_principal: Option<u128>,
        #[arg(long)]
        recipient_device: Option<u128>,
    },
    Redeem {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        invitation_id: u128,
        #[arg(long)]
        service_id: u128,
        #[arg(long)]
        principal_id: u128,
        #[arg(long)]
        device_id: u128,
        #[arg(long, default_value = "")]
        idempotency_key: String,
    },
    Revoke {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        grant_id: u128,
        #[arg(long, default_value = "manual_revoke")]
        reason: String,
    },
    Receipts {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        grant_id: u128,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum PasskeyAlgArg {
    Es256,
    Ed25519,
}

#[derive(Subcommand)]
enum PasskeyCommands {
    Register {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        rp_id: String,
        #[arg(long)]
        origin: String,
        #[arg(long)]
        credential_id_b64url: String,
        #[arg(long, value_enum)]
        alg: PasskeyAlgArg,
        #[arg(long)]
        pubkey_hex: String,
        #[arg(long)]
        require_uv: bool,
    },
    List {
        #[arg(long)]
        state_dir: PathBuf,
    },
    Verify {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        passkey_id: u128,
        #[arg(long)]
        challenge_json: PathBuf,
        #[arg(long)]
        assertion_json: PathBuf,
    },
}

#[derive(Subcommand)]
enum FederationCommands {
    Verify {
        #[arg(long)]
        chain_json: PathBuf,
        #[arg(long)]
        policy_json: PathBuf,
        #[arg(long)]
        has_business_grant: bool,
    },
}

fn open_runtime(
    state_dir: &PathBuf,
) -> Result<ConnectRuntime<FileDurableStore, SystemClock>, SdkError> {
    let store = FileDurableStore::open(state_dir)?;
    ConnectRuntime::open(store, SystemClock::new())
}

fn emit(json_mode: bool, value: serde_json::Value) {
    if json_mode {
        println!("{value}");
    } else {
        println!(
            "{}",
            serde_json::to_string_pretty(&value).unwrap_or_default()
        );
    }
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    if let Err(err) = run(cli).await {
        eprintln!("error [{}]: {err}", err.code());
        std::process::exit(1);
    }
}

async fn run(cli: Cli) -> Result<(), SdkError> {
    let j = cli.json;
    match cli.command {
        Commands::Init { state_dir, name } => {
            let mut rt = open_runtime(&state_dir)?;
            let app_seed = generate_key_seed()?;
            let app_sk = SigningKey::from_bytes(&app_seed);
            let app_pk_hex = hex::encode(app_sk.verifying_key().to_bytes());
            let transport_seed = generate_key_seed()?;
            let iroh_sk = iroh::SecretKey::from_bytes(&transport_seed);
            let transport_pk_hex = hex::encode(iroh_sk.public().as_bytes());
            let pid = rt.state().next_id;
            let did = pid + 1;
            let cid = pid + 2;
            let id = LocalNodeIdentity {
                principal_id: pid,
                device_id: did,
                credential_id: cid,
                display_name: name.clone(),
                app_signing_key_hex: hex::encode(app_seed),
                transport_secret_key_hex: hex::encode(transport_seed),
                transport_public_key_hex: transport_pk_hex.clone(),
                created_at_s: rt.now_utc_s(),
            };
            let rec = rt.initialize_local_node(id, app_pk_hex.clone())?;
            emit(
                j,
                serde_json::json!({
                    "principal_id": rec.principal_id,
                    "device_id": rec.device_id,
                    "credential_id": rec.active_credential.credential_id,
                    "display_name": rec.display_name,
                    "app_public_key_hex": app_pk_hex,
                    "transport_public_key_hex": transport_pk_hex,
                    "ip_plane_enabled": false,
                    "default_vendor_discovery": false,
                }),
            );
        }
        Commands::Provider {
            state_dir,
            bind,
            relay_url,
            gui_bind,
            with_demo_services,
            ready_file,
        } => {
            let mut rt = open_runtime(&state_dir)?;
            let mut demo_info = serde_json::Value::Null;
            let _demo_pair = if with_demo_services {
                let pair = DemoServicePair::start()
                    .await
                    .map_err(|e| SdkError::Storage(e.to_string()))?;
                let s1 = rt.register_service(ServiceRegistration {
                    service_id: 1,
                    name: pair.service_one.name.clone(),
                    local_target: pair.service_one.url(),
                    allowed_profile_uri: None,
                    mandatory_restrictions: Vec::new(),
                    description: "Demo Service 1 (status feed)".to_owned(),
                })?;
                let s2 = rt.register_service(ServiceRegistration {
                    service_id: 2,
                    name: pair.service_two.name.clone(),
                    local_target: pair.service_two.url(),
                    allowed_profile_uri: None,
                    mandatory_restrictions: Vec::new(),
                    description: "Demo Service 2 (private diagnostics)".to_owned(),
                })?;
                demo_info = serde_json::json!({
                    "service_1": {"service_id": s1.service_id, "target": s1.local_target},
                    "service_2": {"service_id": s2.service_id, "target": s2.local_target},
                });
                Some(pair)
            } else {
                None
            };
            let shared = Arc::new(Mutex::new(rt));
            let handle = start_provider(
                Arc::clone(&shared),
                TransportConfig {
                    bind_addr: bind,
                    relay_url: relay_url.clone(),
                },
            )
            .await?;
            let gui_handle = if let Some(gb) = gui_bind {
                Some(gui::start_gui(Arc::clone(&shared), gb, relay_url.clone()).await?)
            } else {
                None
            };
            let ready = serde_json::json!({
                "endpoint_id": handle.endpoint_id,
                "listen_addr": handle.listen_addr.to_string(),
                "gui_addr": gui_handle.as_ref().map(|g| g.addr.to_string()),
                "relay_url": relay_url,
                "default_vendor_discovery": false,
                "ip_plane_enabled": false,
                "demo_services": demo_info,
            });
            if let Some(rf) = ready_file {
                fs::write(&rf, serde_json::to_vec_pretty(&ready).unwrap_or_default())
                    .map_err(|e| SdkError::Storage(e.to_string()))?;
            }
            emit(j, ready);
            let _ = tokio::signal::ctrl_c().await;
            if let Some(gh) = gui_handle {
                gh.shutdown().await;
            }
            handle.shutdown().await;
        }
        Commands::Client { action } => match action {
            ClientCommands::Handshake {
                state_dir,
                peer,
                addr,
                relay_url,
            } => {
                let rt = open_runtime(&state_dir)?;
                let node = rt
                    .state()
                    .local_node
                    .clone()
                    .ok_or_else(|| SdkError::InvalidRequest("run init first".to_owned()))?;
                let session = connect_and_handshake(
                    &node,
                    None,
                    &peer,
                    addr,
                    &TransportConfig {
                        bind_addr: "127.0.0.1:0".parse().expect("loopback"),
                        relay_url,
                    },
                    rt.now_utc_s(),
                )
                .await?;
                let out = serde_json::json!({
                    "authenticated": true,
                    "server_principal_id": session.server_principal_id,
                    "server_device_id": session.server_device_id,
                });
                session.close().await;
                emit(j, out);
            }
            ClientCommands::Redeem {
                state_dir,
                peer,
                addr,
                relay_url,
                invitation_id,
                service_id,
                idempotency_key,
            } => {
                let rt = open_runtime(&state_dir)?;
                let node = rt
                    .state()
                    .local_node
                    .clone()
                    .ok_or_else(|| SdkError::InvalidRequest("run init first".to_owned()))?;
                let session = connect_and_handshake(
                    &node,
                    None,
                    &peer,
                    addr,
                    &TransportConfig {
                        bind_addr: "127.0.0.1:0".parse().expect("loopback"),
                        relay_url,
                    },
                    rt.now_utc_s(),
                )
                .await?;
                let (accepted, grant_id, deadline, replay, err_code) =
                    perform_client_redemption(&session, invitation_id, service_id, idempotency_key)
                        .await?;
                session.close().await;
                emit(
                    j,
                    serde_json::json!({
                        "accepted": accepted,
                        "grant_id": grant_id,
                        "effective_deadline_s": deadline,
                        "idempotent_replay": replay,
                        "error_code": err_code,
                    }),
                );
            }
            ClientCommands::Open {
                state_dir,
                peer,
                addr,
                relay_url,
                grant_id,
                service_id,
                method,
                path,
            } => {
                let rt = open_runtime(&state_dir)?;
                let node = rt
                    .state()
                    .local_node
                    .clone()
                    .ok_or_else(|| SdkError::InvalidRequest("run init first".to_owned()))?;
                let session = connect_and_handshake(
                    &node,
                    None,
                    &peer,
                    addr,
                    &TransportConfig {
                        bind_addr: "127.0.0.1:0".parse().expect("loopback"),
                        relay_url,
                    },
                    rt.now_utc_s(),
                )
                .await?;
                let bytes =
                    perform_client_service_request(&session, grant_id, service_id, &method, &path)
                        .await?;
                session.close().await;
                emit(
                    j,
                    serde_json::json!({
                        "ok": true,
                        "response": String::from_utf8_lossy(&bytes),
                    }),
                );
            }
        },
        Commands::Service { action } => match action {
            ServiceCommands::Register {
                state_dir,
                name,
                target,
                profile,
                description,
            } => {
                let mut rt = open_runtime(&state_dir)?;
                let svc = rt.register_service(ServiceRegistration {
                    service_id: 0,
                    name,
                    local_target: target,
                    allowed_profile_uri: profile,
                    mandatory_restrictions: Vec::new(),
                    description,
                })?;
                emit(j, serde_json::to_value(svc).unwrap_or_default());
            }
            ServiceCommands::List { state_dir } => {
                let rt = open_runtime(&state_dir)?;
                let list: Vec<_> = rt.state().services.values().collect();
                emit(j, serde_json::to_value(list).unwrap_or_default());
            }
        },
        Commands::Device { action } => match action {
            DeviceCommands::Pair {
                state_dir,
                principal_id,
                name,
                device_id,
                credential_id,
                app_pubkey_hex,
                transport_key_hex,
                ttl_s,
            } => {
                let mut rt = open_runtime(&state_dir)?;
                let dev = rt.pair_device(
                    principal_id,
                    device_id,
                    credential_id,
                    name,
                    app_pubkey_hex,
                    transport_key_hex,
                    ttl_s,
                )?;
                emit(j, serde_json::to_value(dev).unwrap_or_default());
            }
            DeviceCommands::List { state_dir } => {
                let rt = open_runtime(&state_dir)?;
                let list: Vec<_> = rt.state().devices.values().collect();
                emit(j, serde_json::to_value(list).unwrap_or_default());
            }
            DeviceCommands::Rename {
                state_dir,
                device_id,
                name,
            } => {
                let mut rt = open_runtime(&state_dir)?;
                let dev = rt.rename_device(device_id, name)?;
                emit(j, serde_json::to_value(dev).unwrap_or_default());
            }
            DeviceCommands::RotateKey {
                state_dir,
                device_id,
                new_transport_key_hex,
            } => {
                let mut rt = open_runtime(&state_dir)?;
                let new_key: [u8; 32] = if let Some(h) = new_transport_key_hex {
                    hex::decode(h)
                        .map_err(|e| SdkError::InvalidRequest(e.to_string()))?
                        .try_into()
                        .map_err(|_| {
                            SdkError::InvalidRequest("expected 32-byte hex key".to_owned())
                        })?
                } else {
                    generate_key_seed()?
                };
                let dev = rt.rotate_transport_key(device_id, new_key)?;
                emit(j, serde_json::to_value(dev).unwrap_or_default());
            }
            DeviceCommands::Remove {
                state_dir,
                device_id,
            } => {
                let mut rt = open_runtime(&state_dir)?;
                let dev = rt.remove_device(device_id)?;
                emit(j, serde_json::to_value(dev).unwrap_or_default());
            }
        },
        Commands::Pass { action } => match action {
            PassCommands::Invite {
                state_dir,
                service_id,
                invite_ttl_s,
                max_grant_ttl_s,
                recipient_principal,
                recipient_device,
            } => {
                let mut rt = open_runtime(&state_dir)?;
                let issuer = rt
                    .state()
                    .local_node
                    .as_ref()
                    .map(|n| n.principal_id)
                    .ok_or_else(|| SdkError::InvalidRequest("run init first".to_owned()))?;
                let inv = rt.invite_guest(
                    issuer,
                    service_id,
                    invite_ttl_s,
                    max_grant_ttl_s,
                    recipient_principal,
                    recipient_device,
                    Vec::new(),
                )?;
                emit(j, serde_json::to_value(inv).unwrap_or_default());
            }
            PassCommands::Redeem {
                state_dir,
                invitation_id,
                service_id,
                principal_id,
                device_id,
                idempotency_key,
            } => {
                let mut rt = open_runtime(&state_dir)?;
                let out = rt.redeem_invitation(
                    invitation_id,
                    service_id,
                    principal_id,
                    device_id,
                    &idempotency_key,
                    &BTreeMap::new(),
                )?;
                emit(
                    j,
                    serde_json::json!({
                        "grant": out.grant,
                        "idempotent_replay": out.idempotent_replay,
                    }),
                );
            }
            PassCommands::Revoke {
                state_dir,
                grant_id,
                reason,
            } => {
                let mut rt = open_runtime(&state_dir)?;
                let out = rt.revoke(RevokeRequest {
                    grant_id,
                    reason,
                    step_up_verified: false,
                })?;
                emit(j, serde_json::to_value(out).unwrap_or_default());
            }
            PassCommands::Receipts {
                state_dir,
                grant_id,
            } => {
                let rt = open_runtime(&state_dir)?;
                let gid = core::num::NonZeroU128::new(grant_id)
                    .map(GrantId)
                    .ok_or_else(|| {
                        SdkError::InvalidRequest("grant_id must be non-zero".to_owned())
                    })?;
                let receipts = rt.watch_enforcement(gid)?;
                emit(j, serde_json::to_value(receipts).unwrap_or_default());
            }
        },
        Commands::Passkey { action } => match action {
            PasskeyCommands::Register {
                state_dir,
                rp_id,
                origin,
                credential_id_b64url,
                alg,
                pubkey_hex,
                require_uv,
            } => {
                let mut rt = open_runtime(&state_dir)?;
                let owner = rt
                    .state()
                    .local_node
                    .as_ref()
                    .map(|n| n.principal_id)
                    .ok_or_else(|| SdkError::InvalidRequest("run init first".to_owned()))?;
                let pk = match alg {
                    PasskeyAlgArg::Es256 => PasskeyPublicKey::Es256(pubkey_hex),
                    PasskeyAlgArg::Ed25519 => PasskeyPublicKey::Ed25519(pubkey_hex),
                };
                let reg = rt.register_passkey(
                    owner,
                    rp_id,
                    vec![origin],
                    credential_id_b64url,
                    pk,
                    require_uv,
                )?;
                emit(j, serde_json::to_value(reg).unwrap_or_default());
            }
            PasskeyCommands::List { state_dir } => {
                let rt = open_runtime(&state_dir)?;
                let list: Vec<_> = rt.state().passkeys.values().collect();
                emit(j, serde_json::to_value(list).unwrap_or_default());
            }
            PasskeyCommands::Verify {
                state_dir,
                passkey_id,
                challenge_json,
                assertion_json,
            } => {
                let mut rt = open_runtime(&state_dir)?;
                let challenge: PasskeyChallenge = serde_json::from_slice(
                    &fs::read(challenge_json).map_err(|e| SdkError::Storage(e.to_string()))?,
                )
                .map_err(|e| SdkError::InvalidRequest(e.to_string()))?;
                let assertion: WebAuthnAssertion = serde_json::from_slice(
                    &fs::read(assertion_json).map_err(|e| SdkError::Storage(e.to_string()))?,
                )
                .map_err(|e| SdkError::InvalidRequest(e.to_string()))?;
                let res = rt.verify_passkey_step_up(passkey_id, &challenge, &assertion)?;
                emit(j, serde_json::to_value(res).unwrap_or_default());
            }
        },
        Commands::Federation { action } => match action {
            FederationCommands::Verify {
                chain_json,
                policy_json,
                has_business_grant,
            } => {
                let chain: TrustChain = serde_json::from_slice(
                    &fs::read(chain_json).map_err(|e| SdkError::Storage(e.to_string()))?,
                )
                .map_err(|e| SdkError::InvalidRequest(e.to_string()))?;
                let policy: FederationPolicy = serde_json::from_slice(
                    &fs::read(policy_json).map_err(|e| SdkError::Storage(e.to_string()))?,
                )
                .map_err(|e| SdkError::InvalidRequest(e.to_string()))?;
                let now_s = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let ctx = connect_protocol::verify_trust_chain(&chain, &policy, now_s)?;
                connect_protocol::evaluate_federation_resource_access(&ctx, has_business_grant)?;
                emit(j, serde_json::to_value(ctx).unwrap_or_default());
            }
        },
        Commands::Gui {
            state_dir,
            bind,
            relay_url,
        } => {
            let rt = open_runtime(&state_dir)?;
            let shared = Arc::new(Mutex::new(rt));
            let handle = gui::start_gui(shared, bind, relay_url).await?;
            emit(
                j,
                serde_json::json!({
                    "gui_url": format!("http://{}", handle.addr),
                    "routes": ["/devices", "/shared-with-me", "/shared-by-me", "/settings"],
                    "ip_plane_enabled": false,
                }),
            );
            let _ = tokio::signal::ctrl_c().await;
            handle.shutdown().await;
        }
    }
    Ok(())
}

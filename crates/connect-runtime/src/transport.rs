//! Live Iroh QUIC transport adapter with:
//! - ZERO default vendor discovery (`clear_address_lookup()`)
//! - ZERO default vendor relay egress (`clear_relay_transports()`, only optional explicit self-hosted relay URL)
//! - Channel-bound Ed25519 application handshake bound to active `EndpointId`s and fresh nonces
//! - Multiplexed control & allowlisted local HTTP service streams (no CONNECT, no redirects)
//! - Immediate active and idle stream cancellation on revoke
use crate::engine::{ConnectRuntime, SystemClock};
use crate::service_policy::{validate_http_request, validate_local_target};
use crate::store::{LocalNodeIdentity, RuntimeStore};
use base64::{Engine, engine::general_purpose::STANDARD as B64_STD};
use connect_protocol::handshake::{
    HandshakeConfirm, HandshakeInit, HandshakeResponse, SessionBinding, sign_handshake_confirm,
    sign_handshake_response, verify_handshake_confirm, verify_handshake_response,
};
use connect_protocol::identity::AppCredentialKey;
use connect_protocol::wire::{
    ALPN, PROTOCOL_VERSION, WireEnvelope, WireMessage, canonical_json_bytes, decode_envelope,
};
use connect_sdk::{ConnectSdk, EnforcementState, OpenRequest, SdkError};
use ed25519_dalek::SigningKey;
use iroh::endpoint::{Connection, RecvStream, SendStream, presets};
use iroh::{Endpoint, EndpointAddr, RelayMode, RelayUrl, SecretKey};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::str::FromStr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Mutex, oneshot};
use tokio::task::JoinHandle;

const MAX_FRAME_BYTES: usize = 256 * 1024;

/// Explicit transport configuration. Default discovery and default vendor relays are ALWAYS disabled.
#[derive(Debug, Clone)]
pub struct TransportConfig {
    pub bind_addr: SocketAddr,
    /// Optional explicit user-selected self-hosted relay URL. `None` = direct loopback/LAN only.
    pub relay_url: Option<String>,
}

impl Default for TransportConfig {
    fn default() -> Self {
        Self {
            bind_addr: "127.0.0.1:0".parse().expect("valid loopback"),
            relay_url: None,
        }
    }
}

/// Generates 32 bytes of OS CSPRNG entropy.
pub fn generate_key_seed() -> Result<[u8; 32], SdkError> {
    let mut out = [0u8; 32];
    getrandom::fill(&mut out).map_err(|e| SdkError::Storage(format!("csprng failed: {e}")))?;
    Ok(out)
}

/// Builds an Iroh `Endpoint` with default discovery and default vendor relays strictly disabled.
pub async fn bind_isolated_endpoint(
    secret_key_hex: &str,
    config: &TransportConfig,
    is_server: bool,
) -> Result<Endpoint, SdkError> {
    let key_bytes: [u8; 32] = hex::decode(secret_key_hex)
        .map_err(|e| SdkError::InvalidRequest(e.to_string()))?
        .try_into()
        .map_err(|_| {
            SdkError::InvalidRequest("expected 32-byte transport secret key".to_owned())
        })?;
    let secret_key = SecretKey::from_bytes(&key_bytes);

    let mut builder = Endpoint::builder(presets::Minimal)
        .secret_key(secret_key)
        .clear_address_lookup()
        .clear_relay_transports();

    if let Some(relay) = &config.relay_url {
        let parsed = RelayUrl::from_str(relay)
            .map_err(|e| SdkError::InvalidRequest(format!("invalid relay URL: {e}")))?;
        builder = builder.relay_mode(RelayMode::Custom(parsed.into()));
    } else {
        builder = builder
            .clear_ip_transports()
            .bind_addr(config.bind_addr)
            .map_err(|e| SdkError::Storage(format!("bind addr failed: {e}")))?;
    }

    if is_server {
        builder = builder.alpns(vec![ALPN.to_vec()]);
    }

    let ep = builder
        .bind()
        .await
        .map_err(|e| SdkError::Storage(format!("iroh bind failed: {e}")))?;

    if config.relay_url.is_none()
        && !ep
            .bound_sockets()
            .iter()
            .all(|addr| addr.ip().is_loopback())
    {
        ep.close().await;
        return Err(SdkError::InvalidRequest(
            "loopback mode refused non-loopback bound socket".to_owned(),
        ));
    }

    Ok(ep)
}

/// Handle to a running live Iroh QUIC provider node.
pub struct ProviderHandle {
    pub endpoint_id: String,
    pub listen_addr: SocketAddr,
    endpoint: Endpoint,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: JoinHandle<()>,
}

impl ProviderHandle {
    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        let _ = self.task.await;
        self.endpoint.close().await;
    }
}

/// Starts a live Iroh QUIC provider accepting channel-bound authenticated client sessions.
pub async fn start_provider<S: RuntimeStore + 'static>(
    runtime: Arc<Mutex<ConnectRuntime<S, SystemClock>>>,
    config: TransportConfig,
) -> Result<ProviderHandle, SdkError> {
    let local_node = {
        let rt = runtime.lock().await;
        rt.state()
            .local_node
            .clone()
            .ok_or_else(|| SdkError::InvalidRequest("local node not initialized".to_owned()))?
    };

    let endpoint =
        bind_isolated_endpoint(&local_node.transport_secret_key_hex, &config, true).await?;
    let endpoint_id = endpoint.id().to_string();
    let listen_addr = endpoint
        .bound_sockets()
        .first()
        .copied()
        .unwrap_or(config.bind_addr);

    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
    let ep_clone = endpoint.clone();

    let task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => break,
                incoming = ep_clone.accept() => {
                    let Some(inc) = incoming else { break };
                    let rt_clone = Arc::clone(&runtime);
                    let node_clone = local_node.clone();
                    let local_tk = *ep_clone.id().as_bytes();
                    tokio::spawn(async move {
                        let Ok(conn) = inc.await else { return };
                        let _ = handle_provider_connection(conn, local_tk, node_clone, rt_clone).await;
                    });
                }
            }
        }
    });

    Ok(ProviderHandle {
        endpoint_id,
        listen_addr,
        endpoint,
        shutdown_tx: Some(shutdown_tx),
        task,
    })
}

async fn handle_provider_connection<S: RuntimeStore + 'static>(
    conn: Connection,
    local_tk: [u8; 32],
    local_node: LocalNodeIdentity,
    runtime: Arc<Mutex<ConnectRuntime<S, SystemClock>>>,
) -> Result<(), SdkError> {
    let remote_tk: [u8; 32] = *conn.remote_id().as_bytes();
    let server_sk = load_signing_key(&local_node.app_signing_key_hex)?;

    // 1. Mandatory channel-bound application handshake on first bi-stream.
    let (mut send, mut recv) = conn
        .accept_bi()
        .await
        .map_err(|e| SdkError::Storage(e.to_string()))?;

    let init_env: WireEnvelope<WireMessage> = read_frame(&mut recv).await?;
    let WireMessage::HandshakeInit(init) = init_env.payload else {
        let _ = write_error_frame(
            &mut send,
            "CONNECT_HANDSHAKE_MISMATCH",
            "expected handshake_init",
        )
        .await;
        conn.close(1u32.into(), b"handshake_required");
        return Err(SdkError::InvalidRequest(
            "expected handshake_init".to_owned(),
        ));
    };

    // Look up device record and verify it accepts the LIVE transport key from QUIC.
    let (client_cred, now_s) = {
        let rt = runtime.lock().await;
        let now_s = rt.now_utc_s();
        let dev = rt.state().devices.get(&init.client_device_id).cloned();
        match dev {
            Some(d) if !d.removed && d.principal_id == init.client_principal_id => {
                if !d.accepts_transport_key(&remote_tk) {
                    let _ = write_error_frame(
                        &mut send,
                        "CONNECT_TRANSPORT_KEY_MISMATCH",
                        "transport key not currently bound to device",
                    )
                    .await;
                    conn.close(2u32.into(), b"transport_key_mismatch");
                    return Err(SdkError::Protocol(
                        connect_protocol::ProtocolError::TransportKeyMismatch,
                    ));
                }
                (d.active_credential, now_s)
            }
            _ => {
                let _ = write_error_frame(
                    &mut send,
                    "CONNECT_DEVICE_UNAVAILABLE",
                    "device unknown or removed",
                )
                .await;
                conn.close(2u32.into(), b"device_unavailable");
                return Err(SdkError::DeviceUnavailable(init.client_device_id));
            }
        }
    };

    let server_nonce = generate_key_seed()?;
    let resp = sign_handshake_response(
        &init,
        &remote_tk,
        &local_tk,
        &server_nonce,
        local_node.principal_id,
        local_node.device_id,
        local_node.credential_id,
        &server_sk,
    )?;
    write_frame(
        &mut send,
        &WireEnvelope::new("hs-resp", WireMessage::HandshakeResponse(resp.clone())),
    )
    .await?;

    let confirm_env: WireEnvelope<WireMessage> = read_frame(&mut recv).await?;
    let WireMessage::HandshakeConfirm(confirm) = confirm_env.payload else {
        let _ = write_error_frame(
            &mut send,
            "CONNECT_HANDSHAKE_MISMATCH",
            "expected handshake_confirm",
        )
        .await;
        conn.close(1u32.into(), b"handshake_confirm_required");
        return Err(SdkError::InvalidRequest(
            "expected handshake_confirm".to_owned(),
        ));
    };

    let binding = match verify_handshake_confirm(
        &init,
        &resp,
        &confirm,
        &remote_tk,
        &local_tk,
        &client_cred,
        now_s,
    ) {
        Ok(b) => b,
        Err(e) => {
            let _ = write_error_frame(&mut send, e.code(), &e.to_string()).await;
            conn.close(3u32.into(), b"auth_failed");
            return Err(SdkError::Protocol(e));
        }
    };
    let _ = send.finish();

    // 2. Serve multiplexed authenticated streams bound to `binding`.
    while let Ok((mut s, mut r)) = conn.accept_bi().await {
        let rt_clone = Arc::clone(&runtime);
        let binding_clone = binding.clone();
        let owner_principal = local_node.principal_id;
        tokio::spawn(async move {
            let Ok(env) = read_frame::<WireMessage>(&mut r).await else {
                return;
            };
            match env.payload {
                WireMessage::RedeemInvitationRequest {
                    invitation_id,
                    service_id,
                    idempotency_key,
                } => {
                    let res = {
                        let mut rt = rt_clone.lock().await;
                        rt.redeem_invitation(
                            invitation_id,
                            service_id,
                            binding_clone.client_principal_id,
                            binding_clone.client_device_id,
                            &idempotency_key,
                            &BTreeMap::new(),
                        )
                    };
                    let msg = match res {
                        Ok(out) => WireMessage::RedeemInvitationResponse {
                            accepted: true,
                            grant_id: Some(out.grant.grant_id),
                            effective_deadline_s: Some(out.grant.effective_deadline_s()),
                            revision: Some(out.grant.revision),
                            idempotent_replay: out.idempotent_replay,
                            error_code: None,
                        },
                        Err(e) => WireMessage::RedeemInvitationResponse {
                            accepted: false,
                            grant_id: None,
                            effective_deadline_s: None,
                            revision: None,
                            idempotent_replay: false,
                            error_code: Some(e.code().to_owned()),
                        },
                    };
                    let _ = write_frame(&mut s, &WireEnvelope::new("redeem-resp", msg)).await;
                    let _ = s.finish();
                }
                WireMessage::OpenStreamRequest {
                    grant_id,
                    session_id,
                    service_id,
                    path,
                    method,
                } => {
                    let _ = handle_service_stream(
                        &mut s,
                        rt_clone,
                        &binding_clone,
                        owner_principal,
                        grant_id,
                        session_id,
                        service_id,
                        &method,
                        &path,
                    )
                    .await;
                    let _ = s.finish();
                }
                _ => {
                    let _ =
                        write_error_frame(&mut s, "CONNECT_INVALID_REQUEST", "unexpected message")
                            .await;
                    let _ = s.finish();
                }
            }
        });
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn handle_service_stream<S: RuntimeStore + 'static>(
    send: &mut SendStream,
    runtime: Arc<Mutex<ConnectRuntime<S, SystemClock>>>,
    binding: &SessionBinding,
    owner_principal_id: u128,
    grant_id: u128,
    session_id: u128,
    service_id: u128,
    method: &str,
    path: &str,
) -> Result<(), SdkError> {
    if let Err(e) = validate_http_request(method, path) {
        write_error_frame(send, e.code(), &e.to_string()).await?;
        return Ok(());
    }

    let (handle, target_addr, mut cancel_rx) = {
        let mut rt = runtime.lock().await;
        let open_res = rt.open(OpenRequest {
            grant_id,
            session_id,
            service_id,
            recipient_principal_id: binding.client_principal_id,
            recipient_device_id: binding.client_device_id,
            context_owner_principal_id: owner_principal_id,
            session_binding_id_hex: binding.session_binding_id_hex.clone(),
            is_idle: false,
        });
        let handle = match open_res {
            Ok(h) => h,
            Err(e) => {
                let _ = write_frame(
                    send,
                    &WireEnvelope::new(
                        "open-resp",
                        WireMessage::OpenStreamResponse {
                            accepted: false,
                            session_id,
                            effective_deadline_s: 0,
                            revision: 0,
                            error_code: Some(e.code().to_owned()),
                        },
                    ),
                )
                .await;
                return Ok(());
            }
        };
        let target = rt
            .state()
            .services
            .get(&service_id)
            .ok_or(SdkError::ServiceNotFound(service_id))?
            .local_target
            .clone();
        let validated = validate_local_target(&target)?;
        let rx = rt
            .subscribe_session_cancel(handle.session_id)
            .ok_or(SdkError::SessionUnavailable(handle.session_id))?;
        (handle, validated.socket_addr, rx)
    };

    write_frame(
        send,
        &WireEnvelope::new(
            "open-resp",
            WireMessage::OpenStreamResponse {
                accepted: true,
                session_id: handle.session_id,
                effective_deadline_s: handle.effective_deadline_s,
                revision: handle.revision,
                error_code: None,
            },
        ),
    )
    .await?;

    // Execute strictly local loopback HTTP request raced against live revocation cancellation.
    let fetch_fut = async {
        let mut tcp = TcpStream::connect(target_addr)
            .await
            .map_err(|e| SdkError::Storage(format!("local service connect failed: {e}")))?;
        let req =
            format!("{method} {path} HTTP/1.1\r\nHost: {target_addr}\r\nConnection: close\r\n\r\n");
        tcp.write_all(req.as_bytes())
            .await
            .map_err(|e| SdkError::Storage(e.to_string()))?;
        let mut buf = Vec::new();
        tcp.read_to_end(&mut buf)
            .await
            .map_err(|e| SdkError::Storage(e.to_string()))?;
        Ok::<Vec<u8>, SdkError>(buf)
    };

    tokio::select! {
        _ = cancel_rx.changed() => {
            let _ = write_frame(
                send,
                &WireEnvelope::new(
                    "stream-close",
                    WireMessage::StreamCloseNotice {
                        session_id: handle.session_id,
                        reason: "revoked".to_owned(),
                    },
                ),
            ).await;
            // Mark matching pending receipt enforced.
            let mut rt = runtime.lock().await;
            let receipt_id = rt.state().receipts.values()
                .find(|r| r.session_id == handle.session_id && r.state == EnforcementState::Pending)
                .map(|r| r.receipt_id);
            if let Some(rid) = receipt_id {
                let _ = rt.record_enforcement_receipt(
                    rid,
                    EnforcementState::Enforced,
                    "transport stream closed on revoke".to_owned(),
                );
            }
        }
        res = fetch_fut => {
            match res {
                Ok(bytes) => {
                    let _ = write_frame(
                        send,
                        &WireEnvelope::new(
                            "data",
                            WireMessage::ServiceDataChunk {
                                session_id: handle.session_id,
                                status_code: parse_http_status(&bytes),
                                data_b64: B64_STD.encode(&bytes),
                                eof: true,
                            },
                        ),
                    ).await;
                }
                Err(e) => {
                    let _ = write_error_frame(send, e.code(), &e.to_string()).await;
                }
            }
        }
    }
    Ok(())
}

/// Completed client-side handshake state.
pub struct ClientSession {
    pub endpoint: Endpoint,
    pub connection: Connection,
    pub binding_id_hint: String,
    pub server_principal_id: u128,
    pub server_device_id: u128,
}

impl ClientSession {
    pub async fn close(self) {
        self.connection.close(0u32.into(), b"done");
        self.endpoint.close().await;
    }
}

/// Outcome returned from client-side handshake helper.
#[derive(Debug, Clone)]
pub struct ClientHandshakeOutcome {
    pub peer_endpoint_id: String,
    pub server_principal_id: u128,
    pub server_device_id: u128,
}

/// Connects to a provider over live Iroh QUIC and performs the channel-bound Ed25519 handshake.
pub async fn connect_and_handshake(
    client_identity: &LocalNodeIdentity,
    expected_server_cred: Option<&AppCredentialKey>,
    peer_endpoint_id: &str,
    peer_addr: Option<SocketAddr>,
    config: &TransportConfig,
    now_s: u64,
) -> Result<ClientSession, SdkError> {
    let endpoint =
        bind_isolated_endpoint(&client_identity.transport_secret_key_hex, config, false).await?;
    let peer_id = iroh::EndpointId::from_str(peer_endpoint_id)
        .map_err(|e| SdkError::InvalidRequest(format!("invalid peer endpoint ID: {e}")))?;
    let mut dst = EndpointAddr::new(peer_id);
    if let Some(addr) = peer_addr {
        dst = dst.with_ip_addr(addr);
    }
    if let Some(relay) = &config.relay_url {
        let parsed = RelayUrl::from_str(relay)
            .map_err(|e| SdkError::InvalidRequest(format!("invalid relay URL: {e}")))?;
        dst = dst.with_relay_url(parsed);
    }

    let conn = endpoint
        .connect(dst, ALPN)
        .await
        .map_err(|e| SdkError::Storage(format!("iroh connect failed: {e}")))?;
    let actual_client_tk: [u8; 32] = *endpoint.id().as_bytes();
    let actual_server_tk: [u8; 32] = *conn.remote_id().as_bytes();
    let client_sk = load_signing_key(&client_identity.app_signing_key_hex)?;
    let client_nonce = generate_key_seed()?;

    let init = HandshakeInit {
        protocol_version: PROTOCOL_VERSION,
        client_nonce_hex: hex::encode(client_nonce),
        client_transport_key_hex: hex::encode(actual_client_tk),
        client_principal_id: client_identity.principal_id,
        client_device_id: client_identity.device_id,
        client_credential_id: client_identity.credential_id,
    };

    let (mut send, mut recv) = conn
        .open_bi()
        .await
        .map_err(|e| SdkError::Storage(e.to_string()))?;
    write_frame(
        &mut send,
        &WireEnvelope::new("hs-init", WireMessage::HandshakeInit(init.clone())),
    )
    .await?;

    let resp_env: WireEnvelope<WireMessage> = read_frame(&mut recv).await?;
    let resp: HandshakeResponse = match resp_env.payload {
        WireMessage::HandshakeResponse(r) => r,
        WireMessage::ErrorFrame { code, message } => {
            return Err(SdkError::InvalidRequest(format!("{code}: {message}")));
        }
        _ => {
            return Err(SdkError::InvalidRequest(
                "unexpected handshake response".to_owned(),
            ));
        }
    };

    if let Some(server_cred) = expected_server_cred {
        verify_handshake_response(
            &init,
            &resp,
            &actual_client_tk,
            &actual_server_tk,
            server_cred,
            now_s,
        )?;
    }

    let confirm: HandshakeConfirm = sign_handshake_confirm(
        &init,
        &resp,
        &actual_client_tk,
        &actual_server_tk,
        &client_sk,
    )?;
    write_frame(
        &mut send,
        &WireEnvelope::new("hs-confirm", WireMessage::HandshakeConfirm(confirm)),
    )
    .await?;
    let _ = send.finish();

    Ok(ClientSession {
        endpoint,
        connection: conn,
        binding_id_hint: format!("{}:{}", init.client_nonce_hex, resp.server_nonce_hex),
        server_principal_id: resp.server_principal_id,
        server_device_id: resp.server_device_id,
    })
}

/// Sends a single-use Guest Pass redemption request over an authenticated client session.
pub async fn perform_client_redemption(
    session: &ClientSession,
    invitation_id: u128,
    service_id: u128,
    idempotency_key: String,
) -> Result<(bool, Option<u128>, Option<u64>, bool, Option<String>), SdkError> {
    let (mut send, mut recv) = session
        .connection
        .open_bi()
        .await
        .map_err(|e| SdkError::Storage(e.to_string()))?;
    write_frame(
        &mut send,
        &WireEnvelope::new(
            "redeem-req",
            WireMessage::RedeemInvitationRequest {
                invitation_id,
                service_id,
                idempotency_key,
            },
        ),
    )
    .await?;
    let _ = send.finish();

    let env: WireEnvelope<WireMessage> = read_frame(&mut recv).await?;
    match env.payload {
        WireMessage::RedeemInvitationResponse {
            accepted,
            grant_id,
            effective_deadline_s,
            idempotent_replay,
            error_code,
            ..
        } => Ok((
            accepted,
            grant_id,
            effective_deadline_s,
            idempotent_replay,
            error_code,
        )),
        WireMessage::ErrorFrame { code, message } => {
            Err(SdkError::InvalidRequest(format!("{code}: {message}")))
        }
        _ => Err(SdkError::InvalidRequest(
            "unexpected redeem response".to_owned(),
        )),
    }
}

/// Opens a granted service stream over an authenticated client session and returns decoded response bytes.
pub async fn perform_client_service_request(
    session: &ClientSession,
    grant_id: u128,
    service_id: u128,
    method: &str,
    path: &str,
) -> Result<Vec<u8>, SdkError> {
    let (mut send, mut recv) = session
        .connection
        .open_bi()
        .await
        .map_err(|e| SdkError::Storage(e.to_string()))?;
    write_frame(
        &mut send,
        &WireEnvelope::new(
            "open-req",
            WireMessage::OpenStreamRequest {
                grant_id,
                session_id: 0,
                service_id,
                path: path.to_owned(),
                method: method.to_owned(),
            },
        ),
    )
    .await?;
    let _ = send.finish();

    let open_env: WireEnvelope<WireMessage> = read_frame(&mut recv).await?;
    match open_env.payload {
        WireMessage::OpenStreamResponse { accepted: true, .. } => {}
        WireMessage::OpenStreamResponse {
            accepted: false,
            error_code,
            ..
        } => {
            return Err(SdkError::InvalidRequest(format!(
                "open denied: {}",
                error_code.unwrap_or_else(|| "UNKNOWN".to_owned())
            )));
        }
        WireMessage::ErrorFrame { code, message } => {
            return Err(SdkError::InvalidRequest(format!("{code}: {message}")));
        }
        _ => {
            return Err(SdkError::InvalidRequest(
                "unexpected open response".to_owned(),
            ));
        }
    }

    let data_env: WireEnvelope<WireMessage> = read_frame(&mut recv).await?;
    match data_env.payload {
        WireMessage::ServiceDataChunk { data_b64, .. } => B64_STD
            .decode(data_b64)
            .map_err(|e| SdkError::Storage(e.to_string())),
        WireMessage::StreamCloseNotice { reason, .. } => {
            Err(SdkError::InvalidRequest(format!("stream closed: {reason}")))
        }
        WireMessage::ErrorFrame { code, message } => {
            Err(SdkError::InvalidRequest(format!("{code}: {message}")))
        }
        _ => Err(SdkError::InvalidRequest("unexpected data frame".to_owned())),
    }
}

fn load_signing_key(hex_key: &str) -> Result<SigningKey, SdkError> {
    let raw: [u8; 32] = hex::decode(hex_key)
        .map_err(|e| SdkError::InvalidRequest(e.to_string()))?
        .try_into()
        .map_err(|_| SdkError::InvalidRequest("expected 32-byte signing key".to_owned()))?;
    Ok(SigningKey::from_bytes(&raw))
}

async fn write_frame(
    send: &mut SendStream,
    env: &WireEnvelope<WireMessage>,
) -> Result<(), SdkError> {
    let bytes = canonical_json_bytes(env)?;
    let len = u32::try_from(bytes.len())
        .map_err(|_| SdkError::InvalidRequest("frame too large".to_owned()))?;
    send.write_all(&len.to_be_bytes())
        .await
        .map_err(|e| SdkError::Storage(e.to_string()))?;
    send.write_all(&bytes)
        .await
        .map_err(|e| SdkError::Storage(e.to_string()))?;
    Ok(())
}

async fn write_error_frame(
    send: &mut SendStream,
    code: &str,
    message: &str,
) -> Result<(), SdkError> {
    write_frame(
        send,
        &WireEnvelope::new(
            "err",
            WireMessage::ErrorFrame {
                code: code.to_owned(),
                message: message.to_owned(),
            },
        ),
    )
    .await
}

async fn read_frame<T: for<'de> serde::Deserialize<'de>>(
    recv: &mut RecvStream,
) -> Result<WireEnvelope<T>, SdkError> {
    let mut len_buf = [0u8; 4];
    recv.read_exact(&mut len_buf)
        .await
        .map_err(|e| SdkError::Storage(format!("read frame len failed: {e}")))?;
    let len = usize::try_from(u32::from_be_bytes(len_buf)).unwrap_or(usize::MAX);
    if len == 0 || len > MAX_FRAME_BYTES {
        return Err(SdkError::InvalidRequest(format!(
            "invalid frame length {len}"
        )));
    }
    let mut buf = vec![0u8; len];
    recv.read_exact(&mut buf)
        .await
        .map_err(|e| SdkError::Storage(format!("read frame body failed: {e}")))?;
    Ok(decode_envelope(&buf)?)
}

fn parse_http_status(bytes: &[u8]) -> Option<u16> {
    let first_line = std::str::from_utf8(bytes).ok()?.lines().next()?;
    let code_str = first_line.split_whitespace().nth(1)?;
    code_str.parse::<u16>().ok()
}

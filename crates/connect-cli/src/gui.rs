//! Minimal loopback-only management HTTP GUI served directly by Rust.
//!
//! Tabs:
//! - `/devices` (`My Devices`)
//! - `/shared-with-me` (`Shared With Me`)
//! - `/shared-by-me` (`Shared By Me`)
//! - `/settings` (`Settings`)
//!
//! Security hygiene:
//! - Refuses non-loopback bind addresses
//! - Cleanly separated from guest QUIC data streams
//! - Strict `Host` and `Origin` checks + per-process CSRF token on every `POST`
//! - `Content-Security-Policy: default-src 'self'`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`
//! - IP plane explicitly OFF
use connect_runtime::{ConnectRuntime, FileDurableStore, SystemClock, generate_key_seed};
use connect_sdk::{ConnectSdk, GrantStatus, RevokeRequest, SdkError, ServiceRegistration};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, oneshot};
use tokio::task::JoinHandle;

const MAX_HTTP_REQ_BYTES: usize = 64 * 1024;

pub struct GuiHandle {
    pub addr: SocketAddr,
    #[allow(dead_code)]
    pub csrf_token: String,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: JoinHandle<()>,
}

impl GuiHandle {
    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        let _ = self.task.await;
    }
}

pub async fn start_gui(
    runtime: Arc<Mutex<ConnectRuntime<FileDurableStore, SystemClock>>>,
    bind_addr: SocketAddr,
    relay_url: Option<String>,
) -> Result<GuiHandle, SdkError> {
    if !bind_addr.ip().is_loopback() {
        return Err(SdkError::InvalidRequest(format!(
            "management GUI refuses non-loopback bind address {bind_addr}"
        )));
    }
    let listener = TcpListener::bind(bind_addr)
        .await
        .map_err(|e| SdkError::Storage(format!("GUI bind failed: {e}")))?;
    let addr = listener
        .local_addr()
        .map_err(|e| SdkError::Storage(e.to_string()))?;
    let csrf_token = hex::encode(generate_key_seed()?);
    let csrf_clone = csrf_token.clone();
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

    let task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { break };
                    let rt_clone = Arc::clone(&runtime);
                    let csrf = csrf_clone.clone();
                    let relay = relay_url.clone();
                    tokio::spawn(async move {
                        let _ = handle_http_conn(stream, addr, &csrf, relay.as_deref(), rt_clone).await;
                    });
                }
            }
        }
    });

    Ok(GuiHandle {
        addr,
        csrf_token,
        shutdown_tx: Some(shutdown_tx),
        task,
    })
}

async fn handle_http_conn(
    mut stream: TcpStream,
    bound_addr: SocketAddr,
    csrf_token: &str,
    relay_url: Option<&str>,
    runtime: Arc<Mutex<ConnectRuntime<FileDurableStore, SystemClock>>>,
) -> std::io::Result<()> {
    let mut buf = vec![0u8; MAX_HTTP_REQ_BYTES];
    let n = stream.read(&mut buf).await?;
    if n == 0 {
        return Ok(());
    }
    let raw = &buf[..n];
    let Some(req) = parse_request(raw) else {
        return write_response(
            &mut stream,
            400,
            "text/plain; charset=utf-8",
            b"bad request",
        )
        .await;
    };

    // Strict loopback Host header check (defends against DNS rebinding).
    let expected_host_1 = format!("127.0.0.1:{}", bound_addr.port());
    let expected_host_2 = format!("localhost:{}", bound_addr.port());
    let expected_host_3 = format!("[::1]:{}", bound_addr.port());
    if let Some(host) = req.headers.get("host")
        && host != &expected_host_1
        && host != &expected_host_2
        && host != &expected_host_3
    {
        return write_response(
            &mut stream,
            403,
            "text/plain; charset=utf-8",
            b"forbidden host",
        )
        .await;
    }

    // Refuse HTTP CONNECT / proxy methods immediately.
    if req.method == "CONNECT" {
        return write_response(
            &mut stream,
            405,
            "text/plain; charset=utf-8",
            b"CONNECT forbidden",
        )
        .await;
    }

    // Strict Origin + CSRF token check on EVERY mutating POST.
    if req.method == "POST" {
        let valid_origin = req.headers.get("origin").is_none_or(|orig| {
            orig == &format!("http://{expected_host_1}")
                || orig == &format!("http://{expected_host_2}")
                || orig == &format!("http://{expected_host_3}")
        });
        if !valid_origin {
            return write_response(
                &mut stream,
                403,
                "text/plain; charset=utf-8",
                b"forbidden origin",
            )
            .await;
        }
        let provided = req
            .headers
            .get("x-sokoly-csrf")
            .map(String::as_str)
            .unwrap_or("");
        if provided != csrf_token {
            return write_response(
                &mut stream,
                403,
                "text/plain; charset=utf-8",
                b"missing or invalid CSRF token",
            )
            .await;
        }
    }

    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/") => write_redirect(&mut stream, "/devices").await,
        ("GET", "/devices") => {
            let rt = runtime.lock().await;
            let body = render_devices_page(rt.state(), csrf_token);
            write_response(
                &mut stream,
                200,
                "text/html; charset=utf-8",
                body.as_bytes(),
            )
            .await
        }
        ("GET", "/shared-with-me") => {
            let rt = runtime.lock().await;
            let body = render_shared_with_me_page(rt.state(), csrf_token);
            write_response(
                &mut stream,
                200,
                "text/html; charset=utf-8",
                body.as_bytes(),
            )
            .await
        }
        ("GET", "/shared-by-me") => {
            let rt = runtime.lock().await;
            let body = render_shared_by_me_page(rt.state(), csrf_token);
            write_response(
                &mut stream,
                200,
                "text/html; charset=utf-8",
                body.as_bytes(),
            )
            .await
        }
        ("GET", "/settings") => {
            let rt = runtime.lock().await;
            let body = render_settings_page(rt.state(), relay_url);
            write_response(
                &mut stream,
                200,
                "text/html; charset=utf-8",
                body.as_bytes(),
            )
            .await
        }
        ("GET", "/api/state") => {
            let rt = runtime.lock().await;
            let s = rt.state();
            // Redacted JSON snapshot (never emits private keys!).
            let payload = serde_json::json!({
                "revision": s.revision,
                "ip_plane_enabled": s.ip_plane_enabled,
                "relay_mode": if relay_url.is_some() { "custom_relay" } else { "direct_loopback" },
                "default_vendor_discovery": false,
                "devices": s.devices.values().map(|d| serde_json::json!({
                    "device_id": d.device_id,
                    "principal_id": d.principal_id,
                    "display_name": d.display_name,
                    "removed": d.removed,
                    "transport_key_hex": d.active_transport_key.endpoint_key_hex,
                    "revision": d.revision,
                })).collect::<Vec<_>>(),
                "services": s.services.values().collect::<Vec<_>>(),
                "invitations": s.invitations.values().collect::<Vec<_>>(),
                "grants": s.grants.values().collect::<Vec<_>>(),
                "receipts": s.receipts.values().collect::<Vec<_>>(),
                "passkeys": s.passkeys.values().map(|p| serde_json::json!({
                    "passkey_id": p.passkey_id,
                    "rp_id": p.rp_id,
                    "sign_count": p.sign_count,
                    "require_uv": p.require_uv,
                    "enabled": p.enabled,
                })).collect::<Vec<_>>(),
            });
            write_json(&mut stream, 200, &payload).await
        }
        ("POST", "/api/devices/rename") => {
            #[derive(Deserialize)]
            struct Body {
                device_id: u128,
                name: String,
            }
            let Ok(b) = serde_json::from_slice::<Body>(&req.body) else {
                return write_json(
                    &mut stream,
                    400,
                    &serde_json::json!({"error":"CONNECT_INVALID_REQUEST"}),
                )
                .await;
            };
            let mut rt = runtime.lock().await;
            match rt.rename_device(b.device_id, b.name) {
                Ok(d) => write_json(
                    &mut stream,
                    200,
                    &serde_json::json!({"ok":true,"device_id":d.device_id,"name":d.display_name}),
                )
                .await,
                Err(e) => {
                    write_json(
                        &mut stream,
                        400,
                        &serde_json::json!({"error":e.code(),"message":e.to_string()}),
                    )
                    .await
                }
            }
        }
        ("POST", "/api/devices/remove") => {
            #[derive(Deserialize)]
            struct Body {
                device_id: u128,
            }
            let Ok(b) = serde_json::from_slice::<Body>(&req.body) else {
                return write_json(
                    &mut stream,
                    400,
                    &serde_json::json!({"error":"CONNECT_INVALID_REQUEST"}),
                )
                .await;
            };
            let mut rt = runtime.lock().await;
            match rt.remove_device(b.device_id) {
                Ok(d) => {
                    write_json(
                        &mut stream,
                        200,
                        &serde_json::json!({"ok":true,"device_id":d.device_id,"removed":d.removed}),
                    )
                    .await
                }
                Err(e) => {
                    write_json(
                        &mut stream,
                        400,
                        &serde_json::json!({"error":e.code(),"message":e.to_string()}),
                    )
                    .await
                }
            }
        }
        ("POST", "/api/services/register") => {
            #[derive(Deserialize)]
            struct Body {
                name: String,
                local_target: String,
                #[serde(default)]
                description: String,
            }
            let Ok(b) = serde_json::from_slice::<Body>(&req.body) else {
                return write_json(
                    &mut stream,
                    400,
                    &serde_json::json!({"error":"CONNECT_INVALID_REQUEST"}),
                )
                .await;
            };
            let mut rt = runtime.lock().await;
            match rt.register_service(ServiceRegistration {
                service_id: 0,
                name: b.name,
                local_target: b.local_target,
                allowed_profile_uri: None,
                mandatory_restrictions: Vec::new(),
                description: b.description,
            }) {
                Ok(s) => {
                    write_json(
                        &mut stream,
                        200,
                        &serde_json::json!({"ok":true,"service":s}),
                    )
                    .await
                }
                Err(e) => {
                    write_json(
                        &mut stream,
                        400,
                        &serde_json::json!({"error":e.code(),"message":e.to_string()}),
                    )
                    .await
                }
            }
        }
        ("POST", "/api/grants/revoke") => {
            #[derive(Deserialize)]
            struct Body {
                grant_id: u128,
                #[serde(default)]
                reason: String,
            }
            let Ok(b) = serde_json::from_slice::<Body>(&req.body) else {
                return write_json(
                    &mut stream,
                    400,
                    &serde_json::json!({"error":"CONNECT_INVALID_REQUEST"}),
                )
                .await;
            };
            let mut rt = runtime.lock().await;
            match rt.revoke(RevokeRequest {
                grant_id: b.grant_id,
                reason: if b.reason.is_empty() {
                    "gui_manual_revoke".to_owned()
                } else {
                    b.reason
                },
                step_up_verified: false,
            }) {
                Ok(out) => {
                    write_json(
                        &mut stream,
                        200,
                        &serde_json::json!({"ok":true,"outcome":out}),
                    )
                    .await
                }
                Err(e) => {
                    write_json(
                        &mut stream,
                        400,
                        &serde_json::json!({"error":e.code(),"message":e.to_string()}),
                    )
                    .await
                }
            }
        }
        _ => write_response(&mut stream, 404, "text/plain; charset=utf-8", b"not found").await,
    }
}

struct ParsedHttp {
    method: String,
    path: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

fn parse_request(raw: &[u8]) -> Option<ParsedHttp> {
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = std::str::from_utf8(&raw[..split]).ok()?;
    let body = raw[split + 4..].to_vec();
    let mut lines = head.split("\r\n");
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_owned();
    let target = parts.next()?.to_owned();
    let path = target.split('?').next().unwrap_or(&target).to_owned();
    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    Some(ParsedHttp {
        method,
        path,
        headers,
        body,
    })
}

async fn write_redirect(stream: &mut TcpStream, location: &str) -> std::io::Result<()> {
    let resp = format!(
        "HTTP/1.1 302 Found\r\nLocation: {location}\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.shutdown().await
}

async fn write_json(
    stream: &mut TcpStream,
    status: u16,
    value: &serde_json::Value,
) -> std::io::Result<()> {
    let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
    write_response(stream, status, "application/json; charset=utf-8", &body).await
}

async fn write_response(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    body: &[u8],
) -> std::io::Result<()> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        _ => "Error",
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nContent-Security-Policy: default-src 'self'\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.shutdown().await
}

fn page_shell(title: &str, active: &str, content: &str) -> String {
    let nav = |href: &str, label: &str| {
        let cls = if active == href { "active" } else { "" };
        format!("<a class=\"{cls}\" href=\"{href}\">{label}</a>")
    };
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>{title} - Sokoly Connect</title></head>\
<body><header><h1>Sokoly Connect (Pre-product Local Console)</h1><nav>{} {} {} {}</nav><p>IP plane: <strong>OFF</strong> | Default vendor discovery: <strong>DISABLED</strong></p></header>\
<main>{content}</main></body></html>",
        nav("/devices", "My Devices"),
        nav("/shared-with-me", "Shared With Me"),
        nav("/shared-by-me", "Shared By Me"),
        nav("/settings", "Settings"),
    )
}

fn escape_html(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn render_devices_page(state: &connect_runtime::RuntimeState, csrf: &str) -> String {
    let mut rows = String::new();
    for d in state.devices.values() {
        let status = if d.removed { "removed" } else { "active" };
        rows.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{status}</td><td>{}</td></tr>",
            d.device_id,
            d.principal_id,
            escape_html(&d.display_name),
            d.revision
        ));
    }
    let body = format!(
        "<h2>My Devices</h2><p>CSRF token header required for API mutations (<code>X-Sokoly-Csrf</code>): <code>{}</code></p>\
<table><thead><tr><th>DeviceId</th><th>PrincipalId</th><th>Name</th><th>Status</th><th>Revision</th></tr></thead><tbody>{rows}</tbody></table>",
        &csrf[..8]
    );
    page_shell("My Devices", "/devices", &body)
}

fn render_shared_with_me_page(state: &connect_runtime::RuntimeState, _csrf: &str) -> String {
    let local_p = state.local_node.as_ref().map(|n| n.principal_id);
    let mut rows = String::new();
    for g in state.grants.values() {
        if Some(g.recipient_principal_id) == local_p {
            rows.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td>{:?}</td><td>{}</td></tr>",
                g.grant_id,
                g.service_id,
                g.status,
                g.effective_deadline_s()
            ));
        }
    }
    let body = format!(
        "<h2>Shared With Me</h2><table><thead><tr><th>GrantId</th><th>ServiceId</th><th>Status</th><th>Effective Deadline (UTC s)</th></tr></thead><tbody>{rows}</tbody></table>"
    );
    page_shell("Shared With Me", "/shared-with-me", &body)
}

fn render_shared_by_me_page(state: &connect_runtime::RuntimeState, _csrf: &str) -> String {
    let mut svc_rows = String::new();
    for s in state.services.values() {
        svc_rows.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td></tr>",
            s.service_id,
            escape_html(&s.name),
            escape_html(&s.local_target)
        ));
    }
    let mut grant_rows = String::new();
    for g in state.grants.values() {
        let status = match g.status {
            GrantStatus::Active => "active",
            GrantStatus::Revoked => "revoked",
        };
        grant_rows.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{status}</td><td>{}</td></tr>",
            g.grant_id,
            g.service_id,
            g.recipient_device_id,
            g.effective_deadline_s()
        ));
    }
    let body = format!(
        "<h2>Shared By Me</h2><h3>Registered Services</h3><table><thead><tr><th>ServiceId</th><th>Name</th><th>Loopback Target</th></tr></thead><tbody>{svc_rows}</tbody></table>\
<h3>Issued Grants</h3><table><thead><tr><th>GrantId</th><th>ServiceId</th><th>Recipient DeviceId</th><th>Status</th><th>Deadline</th></tr></thead><tbody>{grant_rows}</tbody></table>"
    );
    page_shell("Shared By Me", "/shared-by-me", &body)
}

fn render_settings_page(state: &connect_runtime::RuntimeState, relay_url: Option<&str>) -> String {
    let relay = relay_url.unwrap_or("none (direct loopback only)");
    let body = format!(
        "<h2>Settings</h2><ul>\
<li>State revision: {}</li>\
<li>Relay mode: {}</li>\
<li>Default vendor discovery: disabled</li>\
<li>IP plane (TUN/routing/DNS/exit): OFF</li>\
<li>Registered Passkeys (optional vault unlock/step-up): {}</li>\
<li>OpenID Federation 1.1 policy pinned: {}</li>\
</ul>",
        state.revision,
        escape_html(relay),
        state.passkeys.len(),
        state.federation_policy.is_some()
    );
    page_shell("Settings", "/settings", &body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    async fn send_raw(addr: SocketAddr, req: &str) -> String {
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(req.as_bytes()).await.unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).await.unwrap();
        out
    }

    #[tokio::test]
    async fn gui_serves_tabs_and_enforces_host_origin_csrf_and_no_connect() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("sokoly-gui-test-{}-{nanos}", std::process::id()));
        let rt = ConnectRuntime::open(FileDurableStore::open(&dir).unwrap(), SystemClock::new())
            .unwrap();
        let shared = Arc::new(Mutex::new(rt));
        let gui = start_gui(shared, "127.0.0.1:0".parse().unwrap(), None)
            .await
            .unwrap();
        let host = format!("127.0.0.1:{}", gui.addr.port());

        for route in ["/devices", "/shared-with-me", "/shared-by-me", "/settings"] {
            let resp = send_raw(
                gui.addr,
                &format!("GET {route} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"),
            )
            .await;
            assert!(resp.starts_with("HTTP/1.1 200 OK"), "route {route}: {resp}");
            assert!(resp.contains("Content-Security-Policy: default-src 'self'"));
            assert!(resp.contains("X-Frame-Options: DENY"));
            assert!(resp.contains("X-Content-Type-Options: nosniff"));
            assert!(resp.contains("IP plane: <strong>OFF</strong>"));
        }

        // Bad Host rejected (DNS rebinding guard).
        let bad_host = send_raw(
            gui.addr,
            "GET /devices HTTP/1.1\r\nHost: evil.example:80\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(bad_host.starts_with("HTTP/1.1 403 Forbidden"));

        // CONNECT rejected.
        let connect_res = send_raw(
            gui.addr,
            &format!("CONNECT example.com:443 HTTP/1.1\r\nHost: {host}\r\n\r\n"),
        )
        .await;
        assert!(connect_res.starts_with("HTTP/1.1 405 Method Not Allowed"));

        // POST without CSRF rejected.
        let body = r#"{"name":"svc","local_target":"http://127.0.0.1:9001"}"#;
        let no_csrf = send_raw(
            gui.addr,
            &format!(
                "POST /api/services/register HTTP/1.1\r\nHost: {host}\r\nOrigin: http://{host}\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            ),
        )
        .await;
        assert!(no_csrf.starts_with("HTTP/1.1 403 Forbidden"));

        // POST with wrong Origin rejected even with valid CSRF.
        let bad_origin = send_raw(
            gui.addr,
            &format!(
                "POST /api/services/register HTTP/1.1\r\nHost: {host}\r\nOrigin: http://evil.example\r\nX-Sokoly-Csrf: {}\r\nContent-Length: {}\r\n\r\n{body}",
                gui.csrf_token,
                body.len()
            ),
        )
        .await;
        assert!(bad_origin.starts_with("HTTP/1.1 403 Forbidden"));

        // POST with valid loopback Host, Origin, and CSRF succeeds.
        let ok = send_raw(
            gui.addr,
            &format!(
                "POST /api/services/register HTTP/1.1\r\nHost: {host}\r\nOrigin: http://{host}\r\nX-Sokoly-Csrf: {}\r\nContent-Length: {}\r\n\r\n{body}",
                gui.csrf_token,
                body.len()
            ),
        )
        .await;
        assert!(ok.starts_with("HTTP/1.1 200 OK"), "got: {ok}");

        gui.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);
    }
}

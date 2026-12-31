//! Strict allowlisted local TCP/HTTP target validator.
//!
//! Rejects arbitrary hosts, wildcards, `0.0.0.0`, non-loopback IPs, userinfo,
//! query/fragment tricks, `CONNECT` method, and HTTP redirects.
use connect_sdk::SdkError;
use std::net::{IpAddr, SocketAddr};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedLocalTarget {
    pub raw: String,
    pub socket_addr: SocketAddr,
    pub is_http: bool,
}

/// Validates that `target` points strictly to an explicit loopback IP and non-zero port.
pub fn validate_local_target(target: &str) -> Result<ValidatedLocalTarget, SdkError> {
    let trimmed = target.trim();
    if trimmed.is_empty()
        || trimmed.contains('*')
        || trimmed.contains('@')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.contains('\\')
    {
        return Err(SdkError::InvalidServiceTarget(trimmed.to_owned()));
    }

    let (is_http, rest) = if let Some(r) = trimmed.strip_prefix("http://") {
        (true, r)
    } else if let Some(r) = trimmed.strip_prefix("tcp://") {
        (false, r)
    } else if trimmed.starts_with("https://") || trimmed.contains("://") {
        return Err(SdkError::InvalidServiceTarget(format!(
            "unsupported scheme in {trimmed}"
        )));
    } else {
        (false, trimmed)
    };

    // Disallow arbitrary sub-paths in registered base target.
    let authority = rest.strip_suffix('/').unwrap_or(rest);
    if authority.contains('/') {
        return Err(SdkError::InvalidServiceTarget(format!(
            "base target must not include path: {trimmed}"
        )));
    }

    let addr: SocketAddr = authority.parse().map_err(|_| {
        SdkError::InvalidServiceTarget(format!(
            "target must be explicit loopback IP:PORT (got {trimmed})"
        ))
    })?;

    if !is_strict_loopback(addr.ip()) || addr.port() == 0 {
        return Err(SdkError::InvalidServiceTarget(format!(
            "only loopback IP with non-zero port allowed: {addr}"
        )));
    }

    Ok(ValidatedLocalTarget {
        raw: if is_http {
            format!("http://{addr}")
        } else {
            addr.to_string()
        },
        socket_addr: addr,
        is_http,
    })
}

/// Validates an incoming forwarded HTTP request method and path.
/// Rejects `CONNECT`, absolute proxy URLs, and path traversal.
pub fn validate_http_request(method: &str, path: &str) -> Result<(), SdkError> {
    let upper = method.to_ascii_uppercase();
    if upper == "CONNECT" || upper == "TRACE" {
        return Err(SdkError::InvalidRequest(format!(
            "method {upper} is forbidden"
        )));
    }
    if !matches!(upper.as_str(), "GET" | "HEAD" | "POST") {
        return Err(SdkError::InvalidRequest(format!(
            "method {upper} not allowlisted"
        )));
    }
    if !path.starts_with('/')
        || path.contains("://")
        || path.contains('\r')
        || path.contains('\n')
        || path.contains("..")
    {
        return Err(SdkError::InvalidRequest(format!(
            "invalid forwarded path: {path}"
        )));
    }
    Ok(())
}

fn is_strict_loopback(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => v6.is_loopback(),
    }
}

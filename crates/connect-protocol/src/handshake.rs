//! Channel-bound application session handshake binding rotatable Ed25519 application
//! credential signatures to the active authenticated transport session keys and fresh nonces.
//!
//! Callers MUST pass `actual_client_transport_key` and `actual_server_transport_key`
//! obtained directly from the live transport session (e.g. `iroh::endpoint::Connection::remote_id()`
//! and `Endpoint::id()`), never from untrusted wire payloads.
use crate::error::ProtocolError;
use crate::identity::{AppCredentialKey, decode_32_hex, decode_64_hex};
use ed25519_dalek::{Signer, SigningKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

pub const HANDSHAKE_DOMAIN_SEPARATOR: &[u8] = b"sokoly-connect-handshake-v1\0";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandshakeRole {
    Server = 1,
    Client = 2,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HandshakeInit {
    pub protocol_version: u32,
    pub client_nonce_hex: String,
    pub client_transport_key_hex: String,
    #[serde(with = "crate::wire::u128_str")]
    pub client_principal_id: u128,
    #[serde(with = "crate::wire::u128_str")]
    pub client_device_id: u128,
    #[serde(with = "crate::wire::u128_str")]
    pub client_credential_id: u128,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HandshakeResponse {
    pub protocol_version: u32,
    pub server_nonce_hex: String,
    pub server_transport_key_hex: String,
    #[serde(with = "crate::wire::u128_str")]
    pub server_principal_id: u128,
    #[serde(with = "crate::wire::u128_str")]
    pub server_device_id: u128,
    #[serde(with = "crate::wire::u128_str")]
    pub server_credential_id: u128,
    pub server_sig_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HandshakeConfirm {
    pub protocol_version: u32,
    pub client_sig_hex: String,
}

/// Verified binding tying both logical device identities and credentials to the live transport session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionBinding {
    pub session_binding_id_hex: String,
    #[serde(with = "crate::wire::u128_str")]
    pub client_principal_id: u128,
    #[serde(with = "crate::wire::u128_str")]
    pub client_device_id: u128,
    #[serde(with = "crate::wire::u128_str")]
    pub client_credential_id: u128,
    pub client_transport_key_hex: String,
    #[serde(with = "crate::wire::u128_str")]
    pub server_principal_id: u128,
    #[serde(with = "crate::wire::u128_str")]
    pub server_device_id: u128,
    #[serde(with = "crate::wire::u128_str")]
    pub server_credential_id: u128,
    pub server_transport_key_hex: String,
}

/// Computes the domain-separated SHA-256 transcript digest bound to both transport keys and nonces.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn compute_handshake_transcript(
    role: HandshakeRole,
    protocol_version: u32,
    client_transport_key: &[u8; 32],
    server_transport_key: &[u8; 32],
    client_nonce: &[u8; 32],
    server_nonce: &[u8; 32],
    client_principal_id: u128,
    client_device_id: u128,
    client_credential_id: u128,
    server_principal_id: u128,
    server_device_id: u128,
    server_credential_id: u128,
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(HANDSHAKE_DOMAIN_SEPARATOR);
    h.update([role as u8]);
    h.update(protocol_version.to_le_bytes());
    h.update(client_transport_key);
    h.update(server_transport_key);
    h.update(client_nonce);
    h.update(server_nonce);
    h.update(client_principal_id.to_le_bytes());
    h.update(client_device_id.to_le_bytes());
    h.update(client_credential_id.to_le_bytes());
    h.update(server_principal_id.to_le_bytes());
    h.update(server_device_id.to_le_bytes());
    h.update(server_credential_id.to_le_bytes());
    h.finalize().into()
}

/// Derives the unique session binding identifier for a completed handshake.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn compute_session_binding_id(
    protocol_version: u32,
    client_transport_key: &[u8; 32],
    server_transport_key: &[u8; 32],
    client_nonce: &[u8; 32],
    server_nonce: &[u8; 32],
    client_principal_id: u128,
    client_device_id: u128,
    client_credential_id: u128,
    server_principal_id: u128,
    server_device_id: u128,
    server_credential_id: u128,
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"sokoly-connect-session-binding-v1\0");
    h.update(protocol_version.to_le_bytes());
    h.update(client_transport_key);
    h.update(server_transport_key);
    h.update(client_nonce);
    h.update(server_nonce);
    h.update(client_principal_id.to_le_bytes());
    h.update(client_device_id.to_le_bytes());
    h.update(client_credential_id.to_le_bytes());
    h.update(server_principal_id.to_le_bytes());
    h.update(server_device_id.to_le_bytes());
    h.update(server_credential_id.to_le_bytes());
    h.finalize().into()
}

/// Server signs its response bound to the live QUIC transport keys and both nonces.
#[allow(clippy::too_many_arguments)]
pub fn sign_handshake_response(
    init: &HandshakeInit,
    actual_client_transport_key: &[u8; 32],
    actual_server_transport_key: &[u8; 32],
    server_nonce: &[u8; 32],
    server_principal_id: u128,
    server_device_id: u128,
    server_credential_id: u128,
    server_signing_key: &SigningKey,
) -> Result<HandshakeResponse, ProtocolError> {
    if init.protocol_version != crate::wire::PROTOCOL_VERSION {
        return Err(ProtocolError::UnsupportedVersion {
            expected: crate::wire::PROTOCOL_VERSION,
            found: init.protocol_version,
        });
    }
    let claimed_client_tk = decode_32_hex(&init.client_transport_key_hex)?;
    if claimed_client_tk
        .ct_eq(actual_client_transport_key)
        .unwrap_u8()
        != 1
    {
        return Err(ProtocolError::TransportKeyMismatch);
    }
    let client_nonce = decode_32_hex(&init.client_nonce_hex)?;
    let digest = compute_handshake_transcript(
        HandshakeRole::Server,
        init.protocol_version,
        actual_client_transport_key,
        actual_server_transport_key,
        &client_nonce,
        server_nonce,
        init.client_principal_id,
        init.client_device_id,
        init.client_credential_id,
        server_principal_id,
        server_device_id,
        server_credential_id,
    );
    let sig = server_signing_key.sign(&digest);
    Ok(HandshakeResponse {
        protocol_version: init.protocol_version,
        server_nonce_hex: hex::encode(server_nonce),
        server_transport_key_hex: hex::encode(actual_server_transport_key),
        server_principal_id,
        server_device_id,
        server_credential_id,
        server_sig_hex: hex::encode(sig.to_bytes()),
    })
}

/// Client verifies the server response against the live transport keys and pinned/known credential.
pub fn verify_handshake_response(
    init: &HandshakeInit,
    resp: &HandshakeResponse,
    actual_client_transport_key: &[u8; 32],
    actual_server_transport_key: &[u8; 32],
    expected_server_credential: &AppCredentialKey,
    now_s: u64,
) -> Result<(), ProtocolError> {
    if resp.protocol_version != crate::wire::PROTOCOL_VERSION {
        return Err(ProtocolError::UnsupportedVersion {
            expected: crate::wire::PROTOCOL_VERSION,
            found: resp.protocol_version,
        });
    }
    if !expected_server_credential.is_valid_at(now_s) {
        return Err(ProtocolError::CredentialInvalid);
    }
    if resp.server_credential_id != expected_server_credential.credential_id {
        return Err(ProtocolError::HandshakeMismatch(
            "server credential_id mismatch".to_owned(),
        ));
    }
    let claimed_server_tk = decode_32_hex(&resp.server_transport_key_hex)?;
    if claimed_server_tk
        .ct_eq(actual_server_transport_key)
        .unwrap_u8()
        != 1
    {
        return Err(ProtocolError::TransportKeyMismatch);
    }
    let client_nonce = decode_32_hex(&init.client_nonce_hex)?;
    let server_nonce = decode_32_hex(&resp.server_nonce_hex)?;
    let sig = decode_64_hex(&resp.server_sig_hex)?;
    let digest = compute_handshake_transcript(
        HandshakeRole::Server,
        resp.protocol_version,
        actual_client_transport_key,
        actual_server_transport_key,
        &client_nonce,
        &server_nonce,
        init.client_principal_id,
        init.client_device_id,
        init.client_credential_id,
        resp.server_principal_id,
        resp.server_device_id,
        resp.server_credential_id,
    );
    expected_server_credential.verify_strict(&digest, &sig)
}

/// Client signs confirmation bound to both transport keys and nonces.
pub fn sign_handshake_confirm(
    init: &HandshakeInit,
    resp: &HandshakeResponse,
    actual_client_transport_key: &[u8; 32],
    actual_server_transport_key: &[u8; 32],
    client_signing_key: &SigningKey,
) -> Result<HandshakeConfirm, ProtocolError> {
    let client_nonce = decode_32_hex(&init.client_nonce_hex)?;
    let server_nonce = decode_32_hex(&resp.server_nonce_hex)?;
    let digest = compute_handshake_transcript(
        HandshakeRole::Client,
        init.protocol_version,
        actual_client_transport_key,
        actual_server_transport_key,
        &client_nonce,
        &server_nonce,
        init.client_principal_id,
        init.client_device_id,
        init.client_credential_id,
        resp.server_principal_id,
        resp.server_device_id,
        resp.server_credential_id,
    );
    let sig = client_signing_key.sign(&digest);
    Ok(HandshakeConfirm {
        protocol_version: init.protocol_version,
        client_sig_hex: hex::encode(sig.to_bytes()),
    })
}

/// Server verifies client confirmation and returns the derived `SessionBinding`.
#[allow(clippy::too_many_arguments)]
pub fn verify_handshake_confirm(
    init: &HandshakeInit,
    resp: &HandshakeResponse,
    confirm: &HandshakeConfirm,
    actual_client_transport_key: &[u8; 32],
    actual_server_transport_key: &[u8; 32],
    expected_client_credential: &AppCredentialKey,
    now_s: u64,
) -> Result<SessionBinding, ProtocolError> {
    if confirm.protocol_version != crate::wire::PROTOCOL_VERSION {
        return Err(ProtocolError::UnsupportedVersion {
            expected: crate::wire::PROTOCOL_VERSION,
            found: confirm.protocol_version,
        });
    }
    if !expected_client_credential.is_valid_at(now_s) {
        return Err(ProtocolError::CredentialInvalid);
    }
    if init.client_credential_id != expected_client_credential.credential_id {
        return Err(ProtocolError::HandshakeMismatch(
            "client credential_id mismatch".to_owned(),
        ));
    }
    let claimed_client_tk = decode_32_hex(&init.client_transport_key_hex)?;
    if claimed_client_tk
        .ct_eq(actual_client_transport_key)
        .unwrap_u8()
        != 1
    {
        return Err(ProtocolError::TransportKeyMismatch);
    }
    let client_nonce = decode_32_hex(&init.client_nonce_hex)?;
    let server_nonce = decode_32_hex(&resp.server_nonce_hex)?;
    let sig = decode_64_hex(&confirm.client_sig_hex)?;
    let digest = compute_handshake_transcript(
        HandshakeRole::Client,
        confirm.protocol_version,
        actual_client_transport_key,
        actual_server_transport_key,
        &client_nonce,
        &server_nonce,
        init.client_principal_id,
        init.client_device_id,
        init.client_credential_id,
        resp.server_principal_id,
        resp.server_device_id,
        resp.server_credential_id,
    );
    expected_client_credential.verify_strict(&digest, &sig)?;
    let binding_id = compute_session_binding_id(
        confirm.protocol_version,
        actual_client_transport_key,
        actual_server_transport_key,
        &client_nonce,
        &server_nonce,
        init.client_principal_id,
        init.client_device_id,
        init.client_credential_id,
        resp.server_principal_id,
        resp.server_device_id,
        resp.server_credential_id,
    );
    Ok(SessionBinding {
        session_binding_id_hex: hex::encode(binding_id),
        client_principal_id: init.client_principal_id,
        client_device_id: init.client_device_id,
        client_credential_id: init.client_credential_id,
        client_transport_key_hex: hex::encode(actual_client_transport_key),
        server_principal_id: resp.server_principal_id,
        server_device_id: resp.server_device_id,
        server_credential_id: resp.server_credential_id,
        server_transport_key_hex: hex::encode(actual_server_transport_key),
    })
}

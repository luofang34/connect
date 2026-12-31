//! Passkey (WebAuthn) assertion verification for optional local vault unlock and operator step-up.
//!
//! Design boundaries:
//! - Strictly local-first: zero mandatory vendor RP or cloud passkey provider.
//! - Passkey credentials are separate from root `PrincipalId`/`DeviceId` ownership.
//! - A verified assertion unlocks a vault or satisfies step-up; it NEVER directly grants service access.
use crate::error::ProtocolError;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{Signature as EdSignature, VerifyingKey as EdVerifyingKey};
use p256::ecdsa::{
    Signature as P256Signature, VerifyingKey as P256VerifyingKey, signature::Verifier,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
const FLAG_BE: u8 = 0x08;
const FLAG_BS: u8 = 0x10;

/// Supported WebAuthn signature algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PasskeyAlgorithm {
    /// ECDSA over P-256 with SHA-256 (COSE alg -7).
    Es256,
    /// EdDSA over Ed25519 (COSE alg -8).
    Ed25519,
}

/// Purpose for which a Passkey assertion is requested.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PasskeyPurpose {
    VaultUnlock,
    OperatorStepUp,
}

/// Encoded public key material for a registered Passkey.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "alg", content = "key_hex", rename_all = "snake_case")]
pub enum PasskeyPublicKey {
    /// SEC1 compressed (33-byte) or uncompressed (65-byte) P-256 public key hex.
    Es256(String),
    /// Raw 32-byte Ed25519 public key hex.
    Ed25519(String),
}

impl PasskeyPublicKey {
    #[must_use]
    pub fn algorithm(&self) -> PasskeyAlgorithm {
        match self {
            Self::Es256(_) => PasskeyAlgorithm::Es256,
            Self::Ed25519(_) => PasskeyAlgorithm::Ed25519,
        }
    }
}

/// Locally registered Passkey credential. Separate from root `PrincipalId`/`DeviceId` keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisteredPasskey {
    pub passkey_id: u128,
    pub owner_principal_id: u128,
    pub rp_id: String,
    pub allowed_origins: Vec<String>,
    pub credential_id_b64url: String,
    pub public_key: PasskeyPublicKey,
    pub sign_count: u32,
    pub require_uv: bool,
    pub enabled: bool,
}

/// Single-use challenge issued for vault unlock or operator step-up.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyChallenge {
    pub challenge_b64url: String,
    pub rp_id: String,
    pub expected_origin: String,
    pub purpose: PasskeyPurpose,
    pub expires_at_s: u64,
}

/// WebAuthn authentication assertion payload supplied by an authenticator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebAuthnAssertion {
    pub credential_id_b64url: String,
    pub client_data_json_b64url: String,
    pub authenticator_data_b64url: String,
    pub signature_b64url: String,
}

/// Outcome of verifying a WebAuthn assertion. Never confers root ownership or resource grants.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyVerificationResult {
    pub passkey_id: u128,
    pub owner_principal_id: u128,
    pub purpose: PasskeyPurpose,
    pub new_sign_count: u32,
    pub user_present: bool,
    pub user_verified: bool,
    pub backup_eligible: bool,
    pub backup_state: bool,
    /// Explicitly false: Passkey verification unlocks a vault or satisfies step-up only.
    pub grants_resource_access: bool,
    /// Explicitly false: Passkey credentials never replace root `PrincipalId`/`DeviceId` ownership.
    pub confers_root_ownership: bool,
}

#[derive(Deserialize)]
struct ClientDataJson {
    #[serde(rename = "type")]
    kind: String,
    challenge: String,
    origin: String,
    #[serde(default, rename = "crossOrigin")]
    cross_origin: Option<bool>,
}

/// Verifies a WebAuthn assertion against a locally registered Passkey and active challenge.
///
/// Enforces:
/// - Enabled passkey & matching credential ID
/// - Challenge freshness (`now_s < expires_at_s`)
/// - `clientDataJSON`: `type == "webauthn.get"`, exact challenge, exact origin (no wildcards), no crossOrigin
/// - `authenticatorData`: `rpIdHash == SHA256(rp_id)`, `UP` flag, `UV` flag (if required or step-up)
/// - Monotonic `signCount` anti-replay whenever either stored or received count is non-zero
/// - P-256 (ES256, DER or raw IEEE P1363) or Ed25519 strict signature verification
pub fn verify_passkey_assertion(
    registered: &RegisteredPasskey,
    challenge: &PasskeyChallenge,
    assertion: &WebAuthnAssertion,
    now_s: u64,
) -> Result<PasskeyVerificationResult, ProtocolError> {
    if !registered.enabled || registered.credential_id_b64url != assertion.credential_id_b64url {
        return Err(ProtocolError::PasskeyMismatch);
    }
    if now_s >= challenge.expires_at_s {
        return Err(ProtocolError::PasskeyChallengeExpired);
    }
    if registered.rp_id.is_empty() || registered.rp_id != challenge.rp_id {
        return Err(ProtocolError::PasskeyRpMismatch);
    }
    if challenge.expected_origin.is_empty()
        || challenge.expected_origin.contains('*')
        || !registered
            .allowed_origins
            .iter()
            .any(|o| !o.contains('*') && o == &challenge.expected_origin)
    {
        return Err(ProtocolError::PasskeyOriginMismatch(
            challenge.expected_origin.clone(),
        ));
    }

    let client_data_bytes = decode_b64url(&assertion.client_data_json_b64url)?;
    let client_data: ClientDataJson = serde_json::from_slice(&client_data_bytes)
        .map_err(|e| ProtocolError::PasskeyClientDataInvalid(e.to_string()))?;
    if client_data.kind != "webauthn.get" {
        return Err(ProtocolError::PasskeyClientDataInvalid(format!(
            "unexpected type: {}",
            client_data.kind
        )));
    }
    if client_data
        .challenge
        .as_bytes()
        .ct_eq(challenge.challenge_b64url.as_bytes())
        .unwrap_u8()
        != 1
    {
        return Err(ProtocolError::PasskeyClientDataInvalid(
            "challenge mismatch".to_owned(),
        ));
    }
    if client_data.origin != challenge.expected_origin {
        return Err(ProtocolError::PasskeyOriginMismatch(client_data.origin));
    }
    if client_data.cross_origin == Some(true) {
        return Err(ProtocolError::PasskeyClientDataInvalid(
            "crossOrigin assertions rejected".to_owned(),
        ));
    }

    let auth_data = decode_b64url(&assertion.authenticator_data_b64url)?;
    if auth_data.len() < 37 {
        return Err(ProtocolError::PasskeyAuthDataInvalid);
    }
    let expected_rp_hash: [u8; 32] = Sha256::digest(challenge.rp_id.as_bytes()).into();
    if auth_data[0..32].ct_eq(&expected_rp_hash).unwrap_u8() != 1 {
        return Err(ProtocolError::PasskeyRpMismatch);
    }
    let flags = auth_data[32];
    let user_present = (flags & FLAG_UP) != 0;
    let user_verified = (flags & FLAG_UV) != 0;
    let backup_eligible = (flags & FLAG_BE) != 0;
    let backup_state = (flags & FLAG_BS) != 0;
    if !user_present {
        return Err(ProtocolError::PasskeyUpRequired);
    }
    if (registered.require_uv || challenge.purpose == PasskeyPurpose::OperatorStepUp)
        && !user_verified
    {
        return Err(ProtocolError::PasskeyUvRequired);
    }

    let sign_count =
        u32::from_be_bytes([auth_data[33], auth_data[34], auth_data[35], auth_data[36]]);
    if (sign_count > 0 || registered.sign_count > 0) && sign_count <= registered.sign_count {
        return Err(ProtocolError::PasskeySignCountReplay {
            received: sign_count,
            stored: registered.sign_count,
        });
    }

    let client_data_hash = Sha256::digest(&client_data_bytes);
    let mut signed_payload = Vec::with_capacity(auth_data.len() + 32);
    signed_payload.extend_from_slice(&auth_data);
    signed_payload.extend_from_slice(&client_data_hash);

    let sig_bytes = decode_b64url(&assertion.signature_b64url)?;
    verify_signature(&registered.public_key, &signed_payload, &sig_bytes)?;

    Ok(PasskeyVerificationResult {
        passkey_id: registered.passkey_id,
        owner_principal_id: registered.owner_principal_id,
        purpose: challenge.purpose,
        new_sign_count: sign_count,
        user_present,
        user_verified,
        backup_eligible,
        backup_state,
        grants_resource_access: false,
        confers_root_ownership: false,
    })
}

fn verify_signature(
    public_key: &PasskeyPublicKey,
    message: &[u8],
    sig_bytes: &[u8],
) -> Result<(), ProtocolError> {
    match public_key {
        PasskeyPublicKey::Es256(key_hex) => {
            let raw_key =
                hex::decode(key_hex).map_err(|e| ProtocolError::InvalidPublicKey(e.to_string()))?;
            let vk = P256VerifyingKey::from_sec1_bytes(&raw_key)
                .map_err(|e| ProtocolError::InvalidPublicKey(e.to_string()))?;
            let sig = if sig_bytes.len() == 64 {
                P256Signature::from_slice(sig_bytes).map_err(|_| ProtocolError::InvalidSignature)?
            } else {
                P256Signature::from_der(sig_bytes).map_err(|_| ProtocolError::InvalidSignature)?
            };
            vk.verify(message, &sig)
                .map_err(|_| ProtocolError::InvalidSignature)
        }
        PasskeyPublicKey::Ed25519(key_hex) => {
            let raw_key =
                hex::decode(key_hex).map_err(|e| ProtocolError::InvalidPublicKey(e.to_string()))?;
            let key_arr: [u8; 32] = raw_key
                .try_into()
                .map_err(|_| ProtocolError::InvalidPublicKey("expected 32 bytes".to_owned()))?;
            let vk = EdVerifyingKey::from_bytes(&key_arr)
                .map_err(|e| ProtocolError::InvalidPublicKey(e.to_string()))?;
            let sig_arr: [u8; 64] = sig_bytes
                .try_into()
                .map_err(|_| ProtocolError::InvalidSignature)?;
            let sig = EdSignature::from_bytes(&sig_arr);
            vk.verify_strict(message, &sig)
                .map_err(|_| ProtocolError::InvalidSignature)
        }
    }
}

fn decode_b64url(s: &str) -> Result<Vec<u8>, ProtocolError> {
    URL_SAFE_NO_PAD
        .decode(s)
        .map_err(|e| ProtocolError::InvalidEncoding(e.to_string()))
}

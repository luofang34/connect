//! Versioned wire DTOs with strict unknown-critical-field rejection and canonical JSON codec.
use crate::error::ProtocolError;
use crate::handshake::{HandshakeConfirm, HandshakeInit, HandshakeResponse};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// Serde helper encoding `u128` as a decimal string so canonical JSON (`serde_json::Value`)
/// and browser JavaScript (`JSON.parse`) preserve all 128 bits without precision loss.
pub mod u128_str {
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    pub fn serialize<S: Serializer>(val: &u128, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&val.to_string())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<u128, D::Error> {
        let s = String::deserialize(d)?;
        s.parse::<u128>().map_err(D::Error::custom)
    }
}

/// Serde helper encoding `Option<u128>` as `Option<String>`.
pub mod opt_u128_str {
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    pub fn serialize<S: Serializer>(val: &Option<u128>, s: S) -> Result<S::Ok, S::Error> {
        match val {
            Some(v) => s.serialize_some(&v.to_string()),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<u128>, D::Error> {
        let opt = Option::<String>::deserialize(d)?;
        match opt {
            Some(s) => s.parse::<u128>().map(Some).map_err(D::Error::custom),
            None => Ok(None),
        }
    }
}

/// Current wire protocol version.
pub const PROTOCOL_VERSION: u32 = 1;

/// ALPN identifier negotiated on the QUIC transport.
pub const ALPN: &[u8] = b"sokoly/connect/1";

/// Allowlist of recognized critical extension field names in protocol version 1.
pub const KNOWN_CRITICAL_FIELDS: &[&str] = &[
    "channel_binding_v1",
    "half_open_utc_bounds",
    "explicit_revocation_commit",
    "mandatory_restrictions",
];

/// Versioned envelope carrying strict critical extension declarations and forward-compatible
/// optional descriptive metadata. Unknown top-level keys and unknown critical fields fail closed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireEnvelope<T> {
    pub protocol_version: u32,
    pub message_id: String,
    #[serde(default)]
    pub critical_fields: Vec<String>,
    #[serde(default)]
    pub optional_fields: BTreeMap<String, Value>,
    pub payload: T,
}

impl<T> WireEnvelope<T> {
    #[must_use]
    pub fn new(message_id: impl Into<String>, payload: T) -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION,
            message_id: message_id.into(),
            critical_fields: Vec::new(),
            optional_fields: BTreeMap::new(),
            payload,
        }
    }

    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.protocol_version != PROTOCOL_VERSION {
            return Err(ProtocolError::UnsupportedVersion {
                expected: PROTOCOL_VERSION,
                found: self.protocol_version,
            });
        }
        for field in &self.critical_fields {
            if !KNOWN_CRITICAL_FIELDS.contains(&field.as_str()) {
                return Err(ProtocolError::UnknownCriticalField(field.clone()));
            }
        }
        Ok(())
    }
}

/// Wire messages exchanged over the channel-bound Iroh session.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WireMessage {
    HandshakeInit(HandshakeInit),
    HandshakeResponse(HandshakeResponse),
    HandshakeConfirm(HandshakeConfirm),
    OpenStreamRequest {
        #[serde(with = "u128_str")]
        grant_id: u128,
        #[serde(with = "u128_str")]
        session_id: u128,
        #[serde(with = "u128_str")]
        service_id: u128,
        path: String,
        method: String,
    },
    OpenStreamResponse {
        accepted: bool,
        #[serde(with = "u128_str")]
        session_id: u128,
        effective_deadline_s: u64,
        revision: u64,
        error_code: Option<String>,
    },
    RenewRequest {
        #[serde(with = "u128_str")]
        grant_id: u128,
        #[serde(with = "u128_str")]
        session_id: u128,
        requested_lease_until_s: u64,
    },
    RenewResponse {
        accepted: bool,
        #[serde(with = "u128_str")]
        session_id: u128,
        effective_deadline_s: u64,
        revision: u64,
        error_code: Option<String>,
    },
    RedeemInvitationRequest {
        #[serde(with = "u128_str")]
        invitation_id: u128,
        #[serde(with = "u128_str")]
        service_id: u128,
        idempotency_key: String,
    },
    RedeemInvitationResponse {
        accepted: bool,
        #[serde(with = "opt_u128_str")]
        grant_id: Option<u128>,
        effective_deadline_s: Option<u64>,
        revision: Option<u64>,
        idempotent_replay: bool,
        error_code: Option<String>,
    },
    ServiceDataChunk {
        #[serde(with = "u128_str")]
        session_id: u128,
        status_code: Option<u16>,
        data_b64: String,
        eof: bool,
    },
    StreamCloseNotice {
        #[serde(with = "u128_str")]
        session_id: u128,
        reason: String,
    },
    RevokeNotice {
        #[serde(with = "u128_str")]
        grant_id: u128,
        committed_revision: u64,
        reason: String,
    },
    EnforcementReceiptMsg {
        #[serde(with = "u128_str")]
        receipt_id: u128,
        #[serde(with = "u128_str")]
        grant_id: u128,
        #[serde(with = "u128_str")]
        session_id: u128,
        enforcer_id: String,
        state: String,
        committed_revision: u64,
    },
    ErrorFrame {
        code: String,
        message: String,
    },
}

/// Strictly decodes and validates a `WireEnvelope`, rejecting unknown top-level keys,
/// unsupported protocol versions, and unknown critical extension fields.
pub fn decode_envelope<T: for<'de> Deserialize<'de>>(
    bytes: &[u8],
) -> Result<WireEnvelope<T>, ProtocolError> {
    let raw: Value =
        serde_json::from_slice(bytes).map_err(|e| ProtocolError::Serialization(e.to_string()))?;
    if let Some(obj) = raw.as_object() {
        for key in obj.keys() {
            if !matches!(
                key.as_str(),
                "protocol_version"
                    | "message_id"
                    | "critical_fields"
                    | "optional_fields"
                    | "payload"
            ) {
                return Err(ProtocolError::UnknownEnvelopeField(key.clone()));
            }
        }
    }
    let env: WireEnvelope<T> =
        serde_json::from_value(raw).map_err(|e| ProtocolError::Serialization(e.to_string()))?;
    env.validate()?;
    Ok(env)
}

/// Produces deterministic sorted-key UTF-8 JSON bytes identical on native and `wasm32-unknown-unknown`.
pub fn canonical_json_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, ProtocolError> {
    let val =
        serde_json::to_value(value).map_err(|e| ProtocolError::Serialization(e.to_string()))?;
    let sorted = sort_json_value(val);
    serde_json::to_vec(&sorted).map_err(|e| ProtocolError::Serialization(e.to_string()))
}

/// Lowercase hex SHA-256 of canonical JSON encoding.
pub fn canonical_sha256_hex<T: Serialize>(value: &T) -> Result<String, ProtocolError> {
    let bytes = canonical_json_bytes(value)?;
    Ok(hex::encode(Sha256::digest(&bytes)))
}

fn sort_json_value(value: Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut sorted = BTreeMap::new();
            for (k, v) in map {
                sorted.insert(k, sort_json_value(v));
            }
            let out = sorted.into_iter().collect();
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.into_iter().map(sort_json_value).collect()),
        other => other,
    }
}

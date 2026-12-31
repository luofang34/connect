//! Canonical golden vectors for deterministic cross-platform verification (native vs WASM).
use crate::wire::{PROTOCOL_VERSION, WireEnvelope, WireMessage, canonical_sha256_hex};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoldenVectorCheck {
    pub name: &'static str,
    pub passed: bool,
    pub detail: String,
}

/// Canonical SHA-256 digest of the v1 `open_stream_request` golden envelope.
pub const GOLDEN_OPEN_ENVELOPE_SHA256: &str =
    "8177bd8760dfe8c9a94cf4571f841ae92a947c1526fed365e0d2966658c8442f";

/// Constructs the canonical `open_stream_request` golden envelope used for native-vs-WASM parity.
#[must_use]
pub fn golden_open_envelope() -> WireEnvelope<WireMessage> {
    let mut env = WireEnvelope::new(
        "vec-open-001",
        WireMessage::OpenStreamRequest {
            grant_id: 42,
            session_id: 7,
            service_id: 1,
            path: "/status".to_owned(),
            method: "GET".to_owned(),
        },
    );
    env.protocol_version = PROTOCOL_VERSION;
    env.critical_fields = vec![
        "channel_binding_v1".to_owned(),
        "half_open_utc_bounds".to_owned(),
    ];
    env
}

/// Computes the canonical SHA-256 hex digest of the golden envelope.
pub fn compute_golden_open_envelope_sha256() -> Result<String, crate::error::ProtocolError> {
    canonical_sha256_hex(&golden_open_envelope())
}

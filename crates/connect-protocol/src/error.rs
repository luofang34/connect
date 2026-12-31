//! Typed protocol error codes with stable identifiers across CLI, SDK, and docs.
use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ProtocolError {
    #[error("unsupported protocol version {found} (expected {expected})")]
    UnsupportedVersion { expected: u32, found: u32 },

    #[error("unknown critical field: {0}")]
    UnknownCriticalField(String),

    #[error("unknown top-level envelope field: {0}")]
    UnknownEnvelopeField(String),

    #[error("serialization error: {0}")]
    Serialization(String),

    #[error("invalid encoding: {0}")]
    InvalidEncoding(String),

    #[error("invalid signature")]
    InvalidSignature,

    #[error("invalid public key: {0}")]
    InvalidPublicKey(String),

    #[error("transport key mismatch: expected bound channel key")]
    TransportKeyMismatch,

    #[error("handshake transcript mismatch: {0}")]
    HandshakeMismatch(String),

    #[error("credential revoked or expired")]
    CredentialInvalid,

    #[error("device removed")]
    DeviceRemoved,

    #[error("passkey disabled or credential mismatch")]
    PasskeyMismatch,

    #[error("passkey challenge expired")]
    PasskeyChallengeExpired,

    #[error("passkey clientDataJSON invalid: {0}")]
    PasskeyClientDataInvalid(String),

    #[error("passkey RP ID hash mismatch")]
    PasskeyRpMismatch,

    #[error("passkey origin mismatch: {0}")]
    PasskeyOriginMismatch(String),

    #[error("passkey user presence (UP) flag missing")]
    PasskeyUpRequired,

    #[error("passkey user verification (UV) flag missing")]
    PasskeyUvRequired,

    #[error("passkey signCount replay or rollback: received {received}, stored {stored}")]
    PasskeySignCountReplay { received: u32, stored: u32 },

    #[error("passkey authenticator data truncated or invalid")]
    PasskeyAuthDataInvalid,

    #[error("federation entity ID invalid: {0}")]
    FederationInvalidEntityId(String),

    #[error("federation chain depth {depth} exceeds max {max}")]
    FederationDepthExceeded { depth: usize, max: usize },

    #[error("federation trust anchor is not pinned: {0}")]
    FederationUntrustedAnchor(String),

    #[error("federation statement expired or not yet valid for {0}")]
    FederationStatementExpired(String),

    #[error("federation conflicting trust paths detected: {0}")]
    FederationConflictingPaths(String),

    #[error("federation unknown critical extension: {0}")]
    FederationUnknownCriticalExtension(String),

    #[error("federation required profile URI mismatch: {0}")]
    FederationProfileMismatch(String),

    #[error("federation missing or invalid trust mark: {0}")]
    FederationTrustMarkInvalid(String),

    #[error("federation metadata policy violation: {0}")]
    FederationPolicyViolation(String),

    #[error("valid federation chain alone never grants resource access without a business grant")]
    FederationNoBusinessGrant,
}

impl ProtocolError {
    /// Stable machine-readable error code.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::UnsupportedVersion { .. } => "CONNECT_UNSUPPORTED_VERSION",
            Self::UnknownCriticalField(_) => "CONNECT_UNKNOWN_CRITICAL_FIELD",
            Self::UnknownEnvelopeField(_) => "CONNECT_UNKNOWN_ENVELOPE_FIELD",
            Self::Serialization(_) => "CONNECT_SERIALIZATION_ERROR",
            Self::InvalidEncoding(_) => "CONNECT_INVALID_ENCODING",
            Self::InvalidSignature => "CONNECT_INVALID_SIGNATURE",
            Self::InvalidPublicKey(_) => "CONNECT_INVALID_PUBLIC_KEY",
            Self::TransportKeyMismatch => "CONNECT_TRANSPORT_KEY_MISMATCH",
            Self::HandshakeMismatch(_) => "CONNECT_HANDSHAKE_MISMATCH",
            Self::CredentialInvalid => "CONNECT_CREDENTIAL_INVALID",
            Self::DeviceRemoved => "CONNECT_DEVICE_REMOVED",
            Self::PasskeyMismatch => "CONNECT_PASSKEY_MISMATCH",
            Self::PasskeyChallengeExpired => "CONNECT_PASSKEY_CHALLENGE_EXPIRED",
            Self::PasskeyClientDataInvalid(_) => "CONNECT_PASSKEY_CLIENT_DATA_INVALID",
            Self::PasskeyRpMismatch => "CONNECT_PASSKEY_RP_MISMATCH",
            Self::PasskeyOriginMismatch(_) => "CONNECT_PASSKEY_ORIGIN_MISMATCH",
            Self::PasskeyUpRequired => "CONNECT_PASSKEY_UP_REQUIRED",
            Self::PasskeyUvRequired => "CONNECT_PASSKEY_UV_REQUIRED",
            Self::PasskeySignCountReplay { .. } => "CONNECT_PASSKEY_SIGN_COUNT_REPLAY",
            Self::PasskeyAuthDataInvalid => "CONNECT_PASSKEY_AUTH_DATA_INVALID",
            Self::FederationInvalidEntityId(_) => "CONNECT_FED_INVALID_ENTITY_ID",
            Self::FederationDepthExceeded { .. } => "CONNECT_FED_DEPTH_EXCEEDED",
            Self::FederationUntrustedAnchor(_) => "CONNECT_FED_UNTRUSTED_ANCHOR",
            Self::FederationStatementExpired(_) => "CONNECT_FED_STATEMENT_EXPIRED",
            Self::FederationConflictingPaths(_) => "CONNECT_FED_CONFLICTING_PATHS",
            Self::FederationUnknownCriticalExtension(_) => "CONNECT_FED_UNKNOWN_CRITICAL_EXT",
            Self::FederationProfileMismatch(_) => "CONNECT_FED_PROFILE_MISMATCH",
            Self::FederationTrustMarkInvalid(_) => "CONNECT_FED_TRUST_MARK_INVALID",
            Self::FederationPolicyViolation(_) => "CONNECT_FED_POLICY_VIOLATION",
            Self::FederationNoBusinessGrant => "CONNECT_FED_NO_BUSINESS_GRANT",
        }
    }
}

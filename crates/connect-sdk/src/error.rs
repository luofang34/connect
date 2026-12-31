//! Typed SDK error enum with stable error codes shared by CLI, GUI, and docs.
use connect_protocol::ProtocolError;
use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SdkError {
    #[error("protocol error: {0}")]
    Protocol(#[from] ProtocolError),

    #[error("service target rejected (loopback allowlist only): {0}")]
    InvalidServiceTarget(String),

    #[error("service not found: {0}")]
    ServiceNotFound(u128),

    #[error("device not found or removed: {0}")]
    DeviceUnavailable(u128),

    #[error("invitation not found or invalid: {0}")]
    InvitationInvalid(u128),

    #[error("invitation already redeemed by a different scope or recipient")]
    InvitationAlreadyRedeemed,

    #[error("idempotency key reused with conflicting scope or recipient")]
    IdempotencyConflict,

    #[error("grant not found: {0}")]
    GrantNotFound(u128),

    #[error("grant revoked at revision {revision}")]
    GrantRevoked { revision: u64 },

    #[error("grant expired or outside half-open UTC bounds")]
    GrantExpired,

    #[error("monotonic elapsed session deadline exceeded")]
    MonotonicDeadlineExceeded,

    #[error("scope mismatch or inconsistent scope")]
    ScopeMismatch,

    #[error("mandatory restriction hook missing or rejected: {0}")]
    MandatoryRestrictionRejected(String),

    #[error("step-up verification required: {0}")]
    StepUpRequired(String),

    #[error("session not found or closed: {0}")]
    SessionUnavailable(u128),

    #[error("storage error: {0}")]
    Storage(String),

    #[error("invalid request: {0}")]
    InvalidRequest(String),
}

impl SdkError {
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Protocol(p) => p.code(),
            Self::InvalidServiceTarget(_) => "CONNECT_INVALID_SERVICE_TARGET",
            Self::ServiceNotFound(_) => "CONNECT_SERVICE_NOT_FOUND",
            Self::DeviceUnavailable(_) => "CONNECT_DEVICE_UNAVAILABLE",
            Self::InvitationInvalid(_) => "CONNECT_INVITATION_INVALID",
            Self::InvitationAlreadyRedeemed => "CONNECT_INVITATION_ALREADY_REDEEMED",
            Self::IdempotencyConflict => "CONNECT_IDEMPOTENCY_CONFLICT",
            Self::GrantNotFound(_) => "CONNECT_GRANT_NOT_FOUND",
            Self::GrantRevoked { .. } => "CONNECT_GRANT_REVOKED",
            Self::GrantExpired => "CONNECT_GRANT_EXPIRED",
            Self::MonotonicDeadlineExceeded => "CONNECT_MONOTONIC_DEADLINE_EXCEEDED",
            Self::ScopeMismatch => "CONNECT_SCOPE_MISMATCH",
            Self::MandatoryRestrictionRejected(_) => "CONNECT_MANDATORY_RESTRICTION_REJECTED",
            Self::StepUpRequired(_) => "CONNECT_STEP_UP_REQUIRED",
            Self::SessionUnavailable(_) => "CONNECT_SESSION_UNAVAILABLE",
            Self::Storage(_) => "CONNECT_STORAGE_ERROR",
            Self::InvalidRequest(_) => "CONNECT_INVALID_REQUEST",
        }
    }
}

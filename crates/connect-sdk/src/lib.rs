//! Clean, versioned public Rust SDK boundary for Sokoly Connect.
//!
//! Portable and `wasm32-unknown-unknown` compatible: zero sockets, zero databases,
//! zero vendor discovery. Embedders supply a runtime implementation (e.g. `connect-runtime`)
//! and optional `MandatoryRestrictionHook` for downstream profiles.

pub mod conformance;
pub mod error;
pub mod types;

pub use connect_domain::ids::{
    CredentialId, DeviceId, EnforcementReceiptId, GatewayId, GrantId, InvitationId, NetworkId,
    NetworkMembershipId, NetworkPolicyId, OrganizationId, PasskeyId, PrincipalId, RouteId,
    ServiceId, SessionId,
};
pub use connect_domain::scope::{Bounds, Context, Operation, Scope};
pub use connect_protocol::federation::{
    AuthorityHint, EntityId, EntityStatement, FederationPolicy, MetadataPolicy, TrustAnchor,
    TrustChain, TrustLayer, TrustMark, VerifiedFederationContext,
    evaluate_federation_resource_access, verify_trust_chain,
};
pub use connect_protocol::passkey::{
    PasskeyAlgorithm, PasskeyChallenge, PasskeyPublicKey, PasskeyPurpose,
    PasskeyVerificationResult, RegisteredPasskey, WebAuthnAssertion, verify_passkey_assertion,
};
pub use connect_protocol::wire::{PROTOCOL_VERSION, WireEnvelope, WireMessage};
pub use error::SdkError;
pub use types::{
    Clock, EnforcementReceipt, EnforcementState, GrantRecord, GrantRequest, GrantStatus,
    InvitationRecord, MandatoryRestrictionHook, ManualClock, OpenHandle, OpenRequest, RenewRequest,
    RevokeOutcome, RevokeRequest, ServiceRegistration,
};

/// Public SDK semantic version string.
pub const SDK_VERSION: &str = "0.1.0";

/// Core Sokoly Connect service-sharing SDK interface.
///
/// Separate from device pairing, organization approval workflows, Passkey step-up,
/// and OpenID Federation 1.1 metadata trust.
pub trait ConnectSdk {
    /// Registers a strictly allowlisted local service (loopback TCP/HTTP target only).
    fn register_service(
        &mut self,
        req: ServiceRegistration,
    ) -> Result<ServiceRegistration, SdkError>;

    /// Issues a scoped, time-bounded grant. Fail-closed on missing/unsatisfied mandatory restrictions.
    fn issue_grant(&mut self, req: GrantRequest) -> Result<GrantRecord, SdkError>;

    /// Opens a service session stream bound to a valid grant, revision, and transport session binding.
    fn open(&mut self, req: OpenRequest) -> Result<OpenHandle, SdkError>;

    /// Renews an active session lease without extending past grant, credential, or session deadlines.
    fn renew(&mut self, req: RenewRequest) -> Result<OpenHandle, SdkError>;

    /// Durably commits grant denial before returning acknowledgement and initiates enforcer closure.
    fn revoke(&mut self, req: RevokeRequest) -> Result<RevokeOutcome, SdkError>;

    /// Returns per-enforcer closure receipts (`pending` / `enforced` / `failed`),
    /// kept distinct from durable local denial commit.
    fn watch_enforcement(&self, grant_id: GrantId) -> Result<Vec<EnforcementReceipt>, SdkError>;
}

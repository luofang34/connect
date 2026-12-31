//! Public SDK request, response, receipt, clock, and mandatory-restriction hook types.
use crate::error::SdkError;
use connect_domain::ids::GrantId;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Monotonic + UTC second clock abstraction for deterministic testing and anti-rollback enforcement.
pub trait Clock {
    fn now_utc_s(&self) -> u64;
    fn monotonic_ms(&self) -> u64;
}

/// Deterministic controllable clock for unit and conformance tests.
#[derive(Debug, Clone)]
pub struct ManualClock {
    utc_s: u64,
    monotonic_ms: u64,
}

impl ManualClock {
    #[must_use]
    pub fn new(utc_s: u64, monotonic_ms: u64) -> Self {
        Self {
            utc_s,
            monotonic_ms,
        }
    }

    pub fn advance(&mut self, secs: u64) {
        self.utc_s = self.utc_s.saturating_add(secs);
        self.monotonic_ms = self.monotonic_ms.saturating_add(secs.saturating_mul(1000));
    }

    /// Simulates a wall-clock rollback while monotonic time continues advancing.
    pub fn rollback_utc(&mut self, secs: u64, elapsed_ms: u64) {
        self.utc_s = self.utc_s.saturating_sub(secs);
        self.monotonic_ms = self.monotonic_ms.saturating_add(elapsed_ms);
    }
}

impl Clock for ManualClock {
    fn now_utc_s(&self) -> u64 {
        self.utc_s
    }

    fn monotonic_ms(&self) -> u64 {
        self.monotonic_ms
    }
}

/// Profile hook enforcing mandatory restrictions (e.g., dual approval).
/// Missing or failing hooks MUST fail closed; they can never be bypassed by omission.
pub trait MandatoryRestrictionHook {
    fn evaluate(
        &self,
        restriction: &str,
        service_id: u128,
        recipient_principal_id: u128,
        recipient_device_id: u128,
        metadata: &BTreeMap<String, String>,
    ) -> Result<(), SdkError>;
}

/// Local service registration metadata. Target must pass strict loopback allowlist checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceRegistration {
    pub service_id: u128,
    pub name: String,
    pub local_target: String,
    pub allowed_profile_uri: Option<String>,
    #[serde(default)]
    pub mandatory_restrictions: Vec<String>,
    #[serde(default)]
    pub description: String,
}

/// Single-use Guest Pass invitation metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvitationRecord {
    pub invitation_id: u128,
    pub service_id: u128,
    pub issuer_principal_id: u128,
    pub pinned_recipient_principal_id: Option<u128>,
    pub pinned_recipient_device_id: Option<u128>,
    pub created_at_s: u64,
    pub expires_at_s: u64,
    pub max_grant_ttl_s: u64,
    pub redeemed_grant_id: Option<u128>,
    pub redeemed_by_principal_id: Option<u128>,
    pub redeemed_by_device_id: Option<u128>,
    pub idempotency_key: Option<String>,
    pub revoked: bool,
    #[serde(default)]
    pub mandatory_restrictions: Vec<String>,
}

/// Lifecycle status of a durable grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantStatus {
    Active,
    Revoked,
}

/// Request to issue a scoped, time-bounded grant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantRequest {
    pub invitation_id: Option<u128>,
    pub recipient_principal_id: u128,
    pub recipient_device_id: u128,
    pub service_id: u128,
    pub context_owner_principal_id: u128,
    pub starts_at_s: u64,
    pub grant_until_s: u64,
    pub credential_until_s: u64,
    pub session_until_s: u64,
    pub lease_until_s: u64,
    #[serde(default)]
    pub mandatory_restrictions: Vec<String>,
    #[serde(default)]
    pub restriction_metadata: BTreeMap<String, String>,
    pub idempotency_key: Option<String>,
}

/// Durable grant record returned by `issue_grant` and redemption.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantRecord {
    pub grant_id: u128,
    pub service_id: u128,
    pub context_owner_principal_id: u128,
    pub recipient_principal_id: u128,
    pub recipient_device_id: u128,
    pub revision: u64,
    pub starts_at_s: u64,
    pub grant_until_s: u64,
    pub credential_until_s: u64,
    pub session_until_s: u64,
    pub lease_until_s: u64,
    pub status: GrantStatus,
    pub created_at_s: u64,
    pub revoked_at_s: Option<u64>,
    pub revoke_reason: Option<String>,
    pub idempotency_key: Option<String>,
}

impl GrantRecord {
    #[must_use]
    pub fn effective_deadline_s(&self) -> u64 {
        self.grant_until_s
            .min(self.credential_until_s)
            .min(self.session_until_s)
            .min(self.lease_until_s)
    }

    #[must_use]
    pub fn id(&self) -> Option<GrantId> {
        core::num::NonZeroU128::new(self.grant_id).map(GrantId)
    }
}

/// Request to open an authorized service session stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenRequest {
    pub grant_id: u128,
    pub session_id: u128,
    pub service_id: u128,
    pub recipient_principal_id: u128,
    pub recipient_device_id: u128,
    pub context_owner_principal_id: u128,
    pub session_binding_id_hex: String,
    pub is_idle: bool,
}

/// Handle representing an admitted service session stream with bounded deadline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenHandle {
    pub grant_id: u128,
    pub session_id: u128,
    pub service_id: u128,
    pub effective_deadline_s: u64,
    pub revision: u64,
    pub lease_until_s: u64,
    pub opened_at_monotonic_ms: u64,
    pub max_elapsed_ms: u64,
}

/// Request to renew an active session's lease without widening grant or credential bounds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenewRequest {
    pub grant_id: u128,
    pub session_id: u128,
    pub requested_lease_until_s: u64,
}

/// Request to durably revoke a grant and initiate closure across all active and idle streams.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevokeRequest {
    pub grant_id: u128,
    pub reason: String,
    pub step_up_verified: bool,
}

/// Per-enforcer closure receipt state. Kept strictly separate from durable local denial commit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnforcementState {
    Pending,
    Enforced,
    Failed,
}

/// Closure receipt for one session/enforcer affected by a revocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnforcementReceipt {
    pub receipt_id: u128,
    pub grant_id: u128,
    pub session_id: u128,
    pub enforcer_id: String,
    pub state: EnforcementState,
    pub committed_revision: u64,
    pub updated_at_s: u64,
    pub detail: String,
}

/// Result returned by `revoke`. Clearly separates durable commit from downstream closure receipts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevokeOutcome {
    pub grant_id: u128,
    pub committed_revision: u64,
    pub durable_denial_committed: bool,
    pub committed_at_s: u64,
    pub receipts: Vec<EnforcementReceipt>,
}

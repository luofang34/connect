//! Transactional Sokoly Connect runtime engine implementing `ConnectSdk` plus device lifecycle,
//! atomic single-use Guest Pass redemption, active/idle stream revocation receipts, Passkey
//! step-up persistence, and OpenID Federation 1.1 policy boundaries.
use crate::service_policy::validate_local_target;
use crate::store::{LocalNodeIdentity, RuntimeState, RuntimeStore};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use connect_domain::ids::{DeviceId, GrantId, PrincipalId, ServiceId};
use connect_domain::scope::{Bounds, Context, Operation, Scope};
use connect_protocol::federation::{
    FederationPolicy, TrustChain, VerifiedFederationContext, evaluate_federation_resource_access,
    verify_trust_chain,
};
use connect_protocol::identity::{AppCredentialKey, DeviceIdentityRecord, TransportEndpointKey};
use connect_protocol::passkey::{
    PasskeyChallenge, PasskeyPublicKey, PasskeyPurpose, PasskeyVerificationResult,
    RegisteredPasskey, WebAuthnAssertion, verify_passkey_assertion,
};
use connect_sdk::{
    Clock, ConnectSdk, EnforcementReceipt, EnforcementState, GrantRecord, GrantRequest,
    GrantStatus, InvitationRecord, MandatoryRestrictionHook, OpenHandle, OpenRequest, RenewRequest,
    RevokeOutcome, RevokeRequest, SdkError, ServiceRegistration,
};
use std::collections::BTreeMap;
use std::num::NonZeroU128;
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::watch;

/// Production wall + monotonic clock (never lets NTP backward jumps extend elapsed stream caps).
#[derive(Debug, Clone)]
pub struct SystemClock {
    origin: Instant,
}

impl Default for SystemClock {
    fn default() -> Self {
        Self::new()
    }
}

impl SystemClock {
    #[must_use]
    pub fn new() -> Self {
        Self {
            origin: Instant::now(),
        }
    }
}

impl Clock for SystemClock {
    fn now_utc_s(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    fn monotonic_ms(&self) -> u64 {
        u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX)
    }
}

/// Active/idle session runtime record with live cancellation channel.
#[derive(Debug, Clone)]
struct LiveSession {
    grant_id: u128,
    service_id: u128,
    recipient_principal_id: u128,
    recipient_device_id: u128,
    context_owner_principal_id: u128,
    opened_at_monotonic_ms: u64,
    max_elapsed_ms: u64,
    lease_until_s: u64,
    is_idle: bool,
    closed: bool,
    enforcer_id: String,
    cancel_tx: watch::Sender<bool>,
}

/// Result of an atomic single-use Guest Pass redemption.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedeemOutcome {
    pub grant: GrantRecord,
    pub idempotent_replay: bool,
}

/// Thread-safe transactional runtime owning state store, clock, hooks, and active stream cancel handles.
pub struct ConnectRuntime<S: RuntimeStore, C: Clock> {
    store: S,
    clock: C,
    state: RuntimeState,
    live_sessions: Arc<Mutex<BTreeMap<u128, LiveSession>>>,
    restriction_hook: Option<Box<dyn MandatoryRestrictionHook + Send + Sync>>,
    pending_challenges: BTreeMap<String, PasskeyChallenge>,
}

impl<S: RuntimeStore, C: Clock> ConnectRuntime<S, C> {
    pub fn open(store: S, clock: C) -> Result<Self, SdkError> {
        let state = store.load()?;
        Ok(Self {
            store,
            clock,
            state,
            live_sessions: Arc::new(Mutex::new(BTreeMap::new())),
            restriction_hook: None,
            pending_challenges: BTreeMap::new(),
        })
    }

    pub fn with_restriction_hook(
        mut self,
        hook: Box<dyn MandatoryRestrictionHook + Send + Sync>,
    ) -> Self {
        self.restriction_hook = Some(hook);
        self
    }

    pub fn reload_from_store(&mut self) -> Result<(), SdkError> {
        self.state = self.store.load()?;
        Ok(())
    }

    #[must_use]
    pub fn state(&self) -> &RuntimeState {
        &self.state
    }

    #[must_use]
    pub fn now_utc_s(&self) -> u64 {
        self.clock.now_utc_s()
    }

    #[must_use]
    pub fn monotonic_ms(&self) -> u64 {
        self.clock.monotonic_ms()
    }

    pub fn clock_mut(&mut self) -> &mut C {
        &mut self.clock
    }

    fn persist_audit(
        &mut self,
        event: &str,
        subject_ref: &str,
        outcome: &str,
    ) -> Result<(), SdkError> {
        let now = self.clock.now_utc_s();
        self.state.append_audit(now, event, subject_ref, outcome);
        let last = self.state.audit_log.last().cloned();
        self.store.commit(&self.state, last.as_ref())
    }

    /// Stores the local node's accountless identity and registers it in `devices`.
    pub fn initialize_local_node(
        &mut self,
        identity: LocalNodeIdentity,
        app_public_key_hex: String,
    ) -> Result<DeviceIdentityRecord, SdkError> {
        let now = self.clock.now_utc_s();
        let rec = DeviceIdentityRecord {
            principal_id: identity.principal_id,
            device_id: identity.device_id,
            display_name: identity.display_name.clone(),
            active_credential: AppCredentialKey {
                credential_id: identity.credential_id,
                public_key_hex: app_public_key_hex,
                valid_from_s: now,
                valid_until_s: now.saturating_add(365 * 86_400),
                revoked: false,
            },
            previous_credentials: Vec::new(),
            active_transport_key: TransportEndpointKey {
                endpoint_key_hex: identity.transport_public_key_hex.clone(),
                bound_at_s: now,
                revoked: false,
            },
            previous_transport_keys: Vec::new(),
            removed: false,
            revision: self.state.revision,
        };
        if self.state.next_id <= identity.credential_id {
            self.state.next_id = identity.credential_id.saturating_add(10);
        }
        self.state.local_node = Some(identity);
        self.state.devices.insert(rec.device_id, rec.clone());
        self.persist_audit(
            "node.init",
            &format!("device:{}", rec.device_id),
            "initialized",
        )?;
        Ok(rec)
    }

    /// Pairs a device identity record (distinct from service sharing and network join).
    #[allow(clippy::too_many_arguments)]
    pub fn pair_device(
        &mut self,
        principal_id: u128,
        device_id: Option<u128>,
        credential_id: Option<u128>,
        display_name: String,
        app_public_key_hex: String,
        transport_key_hex: String,
        valid_ttl_s: u64,
    ) -> Result<DeviceIdentityRecord, SdkError> {
        let now = self.clock.now_utc_s();
        let dev_id = device_id.unwrap_or_else(|| self.state.alloc_id());
        let cred_id = credential_id.unwrap_or_else(|| self.state.alloc_id());
        if dev_id == 0 || cred_id == 0 || principal_id == 0 {
            return Err(SdkError::InvalidRequest("IDs must be non-zero".to_owned()));
        }
        // Validate key encodings early.
        let rec = DeviceIdentityRecord {
            principal_id,
            device_id: dev_id,
            display_name,
            active_credential: AppCredentialKey {
                credential_id: cred_id,
                public_key_hex: app_public_key_hex,
                valid_from_s: now,
                valid_until_s: now.saturating_add(valid_ttl_s.max(60)),
                revoked: false,
            },
            previous_credentials: Vec::new(),
            active_transport_key: TransportEndpointKey {
                endpoint_key_hex: transport_key_hex,
                bound_at_s: now,
                revoked: false,
            },
            previous_transport_keys: Vec::new(),
            removed: false,
            revision: self.state.revision,
        };
        rec.active_credential.verifying_key()?;
        rec.active_transport_key.as_bytes()?;

        self.state.revision = self.state.revision.saturating_add(1);
        self.state.devices.insert(dev_id, rec.clone());
        self.persist_audit("device.pair", &format!("device:{dev_id}"), "paired")?;
        Ok(rec)
    }

    /// Renames a device for display only. Never alters logical identity or rights.
    pub fn rename_device(
        &mut self,
        device_id: u128,
        new_name: String,
    ) -> Result<DeviceIdentityRecord, SdkError> {
        let rec = self
            .state
            .devices
            .get_mut(&device_id)
            .ok_or(SdkError::DeviceUnavailable(device_id))?;
        rec.rename(new_name)?;
        let out = rec.clone();
        self.persist_audit("device.rename", &format!("device:{device_id}"), "renamed")?;
        Ok(out)
    }

    /// Rotates a device's transport endpoint key while keeping `PrincipalId`/`DeviceId` unchanged.
    pub fn rotate_transport_key(
        &mut self,
        device_id: u128,
        new_transport_key: [u8; 32],
    ) -> Result<DeviceIdentityRecord, SdkError> {
        let now = self.clock.now_utc_s();
        let rec = self
            .state
            .devices
            .get_mut(&device_id)
            .ok_or(SdkError::DeviceUnavailable(device_id))?;
        rec.rotate_transport_key(new_transport_key, now)?;
        let out = rec.clone();
        self.state.revision = self.state.revision.saturating_add(1);
        self.persist_audit(
            "device.rotate_transport_key",
            &format!("device:{device_id}"),
            "rotated",
        )?;
        Ok(out)
    }

    /// Durably removes a device, revokes its credentials, grants, and live sessions.
    pub fn remove_device(&mut self, device_id: u128) -> Result<DeviceIdentityRecord, SdkError> {
        let now = self.clock.now_utc_s();
        let rec = self
            .state
            .devices
            .get_mut(&device_id)
            .ok_or(SdkError::DeviceUnavailable(device_id))?;
        rec.mark_removed();
        let out = rec.clone();
        self.state.revision = self.state.revision.saturating_add(1);
        let rev = self.state.revision;

        // Revoke all grants issued to this device.
        let affected_grants: Vec<u128> = self
            .state
            .grants
            .values()
            .filter(|g| g.recipient_device_id == device_id && g.status == GrantStatus::Active)
            .map(|g| g.grant_id)
            .collect();
        for gid in affected_grants {
            if let Some(g) = self.state.grants.get_mut(&gid) {
                g.status = GrantStatus::Revoked;
                g.revoked_at_s = Some(now);
                g.revoke_reason = Some("device_removed".to_owned());
                g.revision = rev;
            }
            self.trigger_session_cancellations(gid, rev, now, "device_removed");
        }
        self.persist_audit("device.remove", &format!("device:{device_id}"), "removed")?;
        Ok(out)
    }

    /// Creates a single-use Guest Pass invitation bound to a registered service.
    #[allow(clippy::too_many_arguments)]
    pub fn invite_guest(
        &mut self,
        issuer_principal_id: u128,
        service_id: u128,
        invite_ttl_s: u64,
        max_grant_ttl_s: u64,
        pinned_recipient_principal_id: Option<u128>,
        pinned_recipient_device_id: Option<u128>,
        mandatory_restrictions: Vec<String>,
    ) -> Result<InvitationRecord, SdkError> {
        if !self.state.services.contains_key(&service_id) {
            return Err(SdkError::ServiceNotFound(service_id));
        }
        let now = self.clock.now_utc_s();
        let inv_id = self.state.alloc_id();
        let mut restrictions = mandatory_restrictions;
        if let Some(svc) = self.state.services.get(&service_id) {
            for r in &svc.mandatory_restrictions {
                if !restrictions.contains(r) {
                    restrictions.push(r.clone());
                }
            }
        }
        let inv = InvitationRecord {
            invitation_id: inv_id,
            service_id,
            issuer_principal_id,
            pinned_recipient_principal_id,
            pinned_recipient_device_id,
            created_at_s: now,
            expires_at_s: now.saturating_add(invite_ttl_s.max(1)),
            max_grant_ttl_s: max_grant_ttl_s.max(1),
            redeemed_grant_id: None,
            redeemed_by_principal_id: None,
            redeemed_by_device_id: None,
            idempotency_key: None,
            revoked: false,
            mandatory_restrictions: restrictions,
        };
        self.state.invitations.insert(inv_id, inv.clone());
        self.persist_audit(
            "invitation.create",
            &format!("invitation:{inv_id}"),
            "created",
        )?;
        Ok(inv)
    }

    /// Atomic single-use redemption serialized against revocation and membership.
    ///
    /// - Racing duplicates produce at most one durable grant.
    /// - Lost-response retry by the SAME proven recipient (`principal_id`, `device_id`)
    ///   with IDENTICAL `service_id` and `idempotency_key` returns the ORIGINAL `grant_id`
    ///   and unchanged deadline.
    /// - Altered scope, wrong recipient, or competing retry fails closed.
    pub fn redeem_invitation(
        &mut self,
        invitation_id: u128,
        service_id: u128,
        recipient_principal_id: u128,
        recipient_device_id: u128,
        idempotency_key: &str,
        restriction_metadata: &BTreeMap<String, String>,
    ) -> Result<RedeemOutcome, SdkError> {
        let now = self.clock.now_utc_s();
        let dev = self
            .state
            .devices
            .get(&recipient_device_id)
            .ok_or(SdkError::DeviceUnavailable(recipient_device_id))?;
        if dev.removed || dev.principal_id != recipient_principal_id {
            return Err(SdkError::DeviceUnavailable(recipient_device_id));
        }
        if !dev.active_credential.is_valid_at(now) {
            return Err(SdkError::Protocol(
                connect_protocol::ProtocolError::CredentialInvalid,
            ));
        }
        let cred_until_s = dev.active_credential.valid_until_s;

        let inv = self
            .state
            .invitations
            .get(&invitation_id)
            .cloned()
            .ok_or(SdkError::InvitationInvalid(invitation_id))?;

        if inv.revoked {
            return Err(SdkError::InvitationInvalid(invitation_id));
        }
        if inv.service_id != service_id {
            return Err(SdkError::ScopeMismatch);
        }
        if let Some(pinned_p) = inv.pinned_recipient_principal_id
            && pinned_p != recipient_principal_id
        {
            return Err(SdkError::ScopeMismatch);
        }
        if let Some(pinned_d) = inv.pinned_recipient_device_id
            && pinned_d != recipient_device_id
        {
            return Err(SdkError::ScopeMismatch);
        }

        // Handle already-redeemed invitation (idempotent lost-response retry vs conflict).
        if let Some(existing_gid) = inv.redeemed_grant_id {
            let same_recipient = inv.redeemed_by_principal_id == Some(recipient_principal_id)
                && inv.redeemed_by_device_id == Some(recipient_device_id);
            let same_key = !idempotency_key.is_empty()
                && inv.idempotency_key.as_deref() == Some(idempotency_key);
            if same_recipient && same_key {
                let grant = self
                    .state
                    .grants
                    .get(&existing_gid)
                    .cloned()
                    .ok_or(SdkError::GrantNotFound(existing_gid))?;
                return Ok(RedeemOutcome {
                    grant,
                    idempotent_replay: true,
                });
            }
            return if same_recipient {
                Err(SdkError::IdempotencyConflict)
            } else {
                Err(SdkError::InvitationAlreadyRedeemed)
            };
        }

        // Fresh redemption checks invitation expiration.
        if now >= inv.expires_at_s {
            return Err(SdkError::InvitationInvalid(invitation_id));
        }

        // Enforce mandatory restrictions fail-closed.
        self.check_mandatory_restrictions(
            &inv.mandatory_restrictions,
            service_id,
            recipient_principal_id,
            recipient_device_id,
            restriction_metadata,
        )?;

        let deadline = now.saturating_add(inv.max_grant_ttl_s).min(cred_until_s);
        let grant_id = self.state.alloc_id();
        self.state.revision = self.state.revision.saturating_add(1);
        let grant = GrantRecord {
            grant_id,
            service_id,
            context_owner_principal_id: inv.issuer_principal_id,
            recipient_principal_id,
            recipient_device_id,
            revision: self.state.revision,
            starts_at_s: now,
            grant_until_s: now.saturating_add(inv.max_grant_ttl_s),
            credential_until_s: cred_until_s,
            session_until_s: deadline,
            lease_until_s: deadline,
            status: GrantStatus::Active,
            created_at_s: now,
            revoked_at_s: None,
            revoke_reason: None,
            idempotency_key: if idempotency_key.is_empty() {
                None
            } else {
                Some(idempotency_key.to_owned())
            },
        };
        self.state.grants.insert(grant_id, grant.clone());
        if let Some(inv_mut) = self.state.invitations.get_mut(&invitation_id) {
            inv_mut.redeemed_grant_id = Some(grant_id);
            inv_mut.redeemed_by_principal_id = Some(recipient_principal_id);
            inv_mut.redeemed_by_device_id = Some(recipient_device_id);
            inv_mut.idempotency_key = grant.idempotency_key.clone();
        }
        self.persist_audit(
            "invitation.redeem",
            &format!("invitation:{invitation_id}->grant:{grant_id}"),
            "redeemed",
        )?;
        Ok(RedeemOutcome {
            grant,
            idempotent_replay: false,
        })
    }

    /// Registers a live cancel watcher for an open session stream (active OR idle).
    /// Returns a `watch::Receiver<bool>` that flips to `true` immediately upon revocation or device removal.
    pub fn subscribe_session_cancel(&self, session_id: u128) -> Option<watch::Receiver<bool>> {
        self.live_sessions
            .lock()
            .ok()
            .and_then(|map| map.get(&session_id).map(|s| s.cancel_tx.subscribe()))
    }

    /// Checks whether a live session is still permitted at the current UTC + monotonic time.
    pub fn check_session_alive(&self, session_id: u128) -> Result<(), SdkError> {
        let now_s = self.clock.now_utc_s();
        let now_mono = self.clock.monotonic_ms();
        let session = self
            .live_sessions
            .lock()
            .map_err(|_| SdkError::Storage("session lock poisoned".to_owned()))?
            .get(&session_id)
            .cloned()
            .ok_or(SdkError::SessionUnavailable(session_id))?;

        if session.closed || *session.cancel_tx.borrow() {
            return Err(SdkError::SessionUnavailable(session_id));
        }
        let elapsed = now_mono.saturating_sub(session.opened_at_monotonic_ms);
        if elapsed >= session.max_elapsed_ms {
            return Err(SdkError::MonotonicDeadlineExceeded);
        }
        let grant = self
            .state
            .grants
            .get(&session.grant_id)
            .ok_or(SdkError::GrantNotFound(session.grant_id))?;
        if grant.status == GrantStatus::Revoked {
            return Err(SdkError::GrantRevoked {
                revision: grant.revision,
            });
        }
        let dev = self
            .state
            .devices
            .get(&session.recipient_device_id)
            .ok_or(SdkError::DeviceUnavailable(session.recipient_device_id))?;
        if dev.removed || !dev.active_credential.is_valid_at(now_s) {
            return Err(SdkError::DeviceUnavailable(session.recipient_device_id));
        }

        let bounds = make_bounds(grant, session.lease_until_s)?;
        let scope = make_scope(
            session.context_owner_principal_id,
            session.recipient_principal_id,
            session.recipient_device_id,
            session.service_id,
        )?;
        if !bounds.fits(scope, grant.revision, now_s) {
            return Err(SdkError::GrantExpired);
        }
        Ok(())
    }

    /// Updates a specific enforcement receipt (e.g., when a remote or local enforcer confirms stream closure).
    pub fn record_enforcement_receipt(
        &mut self,
        receipt_id: u128,
        state: EnforcementState,
        detail: String,
    ) -> Result<EnforcementReceipt, SdkError> {
        let now = self.clock.now_utc_s();
        let rec =
            self.state.receipts.get_mut(&receipt_id).ok_or_else(|| {
                SdkError::InvalidRequest(format!("receipt {receipt_id} not found"))
            })?;
        rec.state = state;
        rec.updated_at_s = now;
        rec.detail = detail;
        let out = rec.clone();
        self.persist_audit(
            "enforcement.receipt",
            &format!("receipt:{receipt_id}"),
            match state {
                EnforcementState::Pending => "pending",
                EnforcementState::Enforced => "enforced",
                EnforcementState::Failed => "failed",
            },
        )?;
        Ok(out)
    }

    /// Registers a Passkey credential for optional local vault unlock or operator step-up.
    /// Separate from root `PrincipalId`/`DeviceId` ownership.
    pub fn register_passkey(
        &mut self,
        owner_principal_id: u128,
        rp_id: String,
        allowed_origins: Vec<String>,
        credential_id_b64url: String,
        public_key: PasskeyPublicKey,
        require_uv: bool,
    ) -> Result<RegisteredPasskey, SdkError> {
        if rp_id.is_empty()
            || allowed_origins.is_empty()
            || allowed_origins.iter().any(|o| o.contains('*'))
        {
            return Err(SdkError::InvalidRequest(
                "rp_id and explicit non-wildcard allowed_origins required".to_owned(),
            ));
        }
        let passkey_id = self.state.alloc_id();
        let reg = RegisteredPasskey {
            passkey_id,
            owner_principal_id,
            rp_id,
            allowed_origins,
            credential_id_b64url,
            public_key,
            sign_count: 0,
            require_uv,
            enabled: true,
        };
        self.state.passkeys.insert(passkey_id, reg.clone());
        self.persist_audit(
            "passkey.register",
            &format!("passkey:{passkey_id}"),
            "registered",
        )?;
        Ok(reg)
    }

    /// Creates a fresh single-use Passkey challenge for vault unlock or operator step-up.
    pub fn begin_passkey_challenge(
        &mut self,
        rp_id: String,
        expected_origin: String,
        purpose: PasskeyPurpose,
        ttl_s: u64,
        nonce: [u8; 32],
    ) -> PasskeyChallenge {
        let challenge_b64url = URL_SAFE_NO_PAD.encode(nonce);
        let challenge = PasskeyChallenge {
            challenge_b64url: challenge_b64url.clone(),
            rp_id,
            expected_origin,
            purpose,
            expires_at_s: self.clock.now_utc_s().saturating_add(ttl_s.max(1)),
        };
        self.pending_challenges
            .insert(challenge_b64url, challenge.clone());
        challenge
    }

    /// Verifies a Passkey assertion and durably persists the updated monotonic `signCount`.
    pub fn verify_passkey_step_up(
        &mut self,
        passkey_id: u128,
        challenge: &PasskeyChallenge,
        assertion: &WebAuthnAssertion,
    ) -> Result<PasskeyVerificationResult, SdkError> {
        let now = self.clock.now_utc_s();
        let reg = self
            .state
            .passkeys
            .get(&passkey_id)
            .cloned()
            .ok_or_else(|| SdkError::InvalidRequest(format!("passkey {passkey_id} not found")))?;
        let res = verify_passkey_assertion(&reg, challenge, assertion, now)?;
        if let Some(entry) = self.state.passkeys.get_mut(&passkey_id) {
            entry.sign_count = res.new_sign_count;
        }
        self.pending_challenges.remove(&challenge.challenge_b64url);
        self.persist_audit(
            "passkey.verify",
            &format!("passkey:{passkey_id}"),
            "verified",
        )?;
        Ok(res)
    }

    /// Stores a pinned OpenID Federation 1.1 policy boundary.
    pub fn set_federation_policy(&mut self, policy: FederationPolicy) -> Result<(), SdkError> {
        self.state.federation_policy = Some(policy);
        self.persist_audit("federation.policy", "policy:default", "updated")
    }

    /// Verifies an OpenID Federation 1.1 chain and enforces that metadata trust alone
    /// without a business grant ALWAYS denies resource access.
    pub fn verify_federation_chain_and_access(
        &self,
        chain: &TrustChain,
        policy: &FederationPolicy,
        has_valid_business_grant: bool,
    ) -> Result<VerifiedFederationContext, SdkError> {
        let ctx = verify_trust_chain(chain, policy, self.clock.now_utc_s())?;
        evaluate_federation_resource_access(&ctx, has_valid_business_grant)?;
        Ok(ctx)
    }

    fn check_mandatory_restrictions(
        &self,
        restrictions: &[String],
        service_id: u128,
        recipient_principal_id: u128,
        recipient_device_id: u128,
        metadata: &BTreeMap<String, String>,
    ) -> Result<(), SdkError> {
        if restrictions.is_empty() {
            return Ok(());
        }
        let Some(hook) = &self.restriction_hook else {
            return Err(SdkError::MandatoryRestrictionRejected(format!(
                "no hook registered for mandatory restriction(s): {}",
                restrictions.join(", ")
            )));
        };
        for r in restrictions {
            hook.evaluate(
                r,
                service_id,
                recipient_principal_id,
                recipient_device_id,
                metadata,
            )?;
        }
        Ok(())
    }

    fn trigger_session_cancellations(
        &mut self,
        grant_id: u128,
        committed_revision: u64,
        now_s: u64,
        reason: &str,
    ) -> Vec<EnforcementReceipt> {
        let mut receipts = Vec::new();
        let Ok(mut sessions) = self.live_sessions.lock() else {
            return receipts;
        };
        let matching_ids: Vec<u128> = sessions
            .iter()
            .filter(|(_, s)| s.grant_id == grant_id && !s.closed)
            .map(|(id, _)| *id)
            .collect();
        for sid in matching_ids {
            if let Some(s) = sessions.get_mut(&sid) {
                let kind = if s.is_idle { "idle" } else { "active" };
                let sent = s.cancel_tx.send(true).is_ok();
                s.closed = true;
                let receipt_id = self.state.alloc_id();
                let receipt = EnforcementReceipt {
                    receipt_id,
                    grant_id,
                    session_id: sid,
                    enforcer_id: s.enforcer_id.clone(),
                    state: if sent {
                        EnforcementState::Pending
                    } else {
                        EnforcementState::Failed
                    },
                    committed_revision,
                    updated_at_s: now_s,
                    detail: format!(
                        "{kind} stream cancellation dispatched ({reason}); awaiting enforcer confirmation"
                    ),
                };
                self.state.receipts.insert(receipt_id, receipt.clone());
                receipts.push(receipt);
            }
        }
        receipts
    }
}

impl<S: RuntimeStore, C: Clock> ConnectSdk for ConnectRuntime<S, C> {
    fn register_service(
        &mut self,
        mut req: ServiceRegistration,
    ) -> Result<ServiceRegistration, SdkError> {
        let target = validate_local_target(&req.local_target)?;
        req.local_target = target.raw;
        if req.service_id == 0 {
            req.service_id = self.state.alloc_id();
        }
        if req.name.trim().is_empty() {
            return Err(SdkError::InvalidRequest(
                "service name must not be empty".to_owned(),
            ));
        }
        self.state.services.insert(req.service_id, req.clone());
        self.persist_audit(
            "service.register",
            &format!("service:{}", req.service_id),
            "registered",
        )?;
        Ok(req)
    }

    fn issue_grant(&mut self, req: GrantRequest) -> Result<GrantRecord, SdkError> {
        let now = self.clock.now_utc_s();
        let svc = self
            .state
            .services
            .get(&req.service_id)
            .cloned()
            .ok_or(SdkError::ServiceNotFound(req.service_id))?;
        let dev = self
            .state
            .devices
            .get(&req.recipient_device_id)
            .ok_or(SdkError::DeviceUnavailable(req.recipient_device_id))?;
        if dev.removed || dev.principal_id != req.recipient_principal_id {
            return Err(SdkError::DeviceUnavailable(req.recipient_device_id));
        }
        let dev_cred_until_s = dev.active_credential.valid_until_s;

        // Merge service mandatory restrictions with grant mandatory restrictions (never drop).
        let mut all_restrictions = svc.mandatory_restrictions;
        for r in &req.mandatory_restrictions {
            if !all_restrictions.contains(r) {
                all_restrictions.push(r.clone());
            }
        }
        self.check_mandatory_restrictions(
            &all_restrictions,
            req.service_id,
            req.recipient_principal_id,
            req.recipient_device_id,
            &req.restriction_metadata,
        )?;

        let deadline = req
            .grant_until_s
            .min(req.credential_until_s)
            .min(req.session_until_s)
            .min(req.lease_until_s);
        if req.starts_at_s >= deadline {
            return Err(SdkError::GrantExpired);
        }

        // Check idempotency key uniqueness.
        if let Some(key) = &req.idempotency_key
            && let Some(existing) = self
                .state
                .grants
                .values()
                .find(|g| g.idempotency_key.as_deref() == Some(key.as_str()))
        {
            if existing.service_id == req.service_id
                && existing.recipient_principal_id == req.recipient_principal_id
                && existing.recipient_device_id == req.recipient_device_id
            {
                return Ok(existing.clone());
            }
            return Err(SdkError::IdempotencyConflict);
        }

        let grant_id = self.state.alloc_id();
        self.state.revision = self.state.revision.saturating_add(1);
        let grant = GrantRecord {
            grant_id,
            service_id: req.service_id,
            context_owner_principal_id: req.context_owner_principal_id,
            recipient_principal_id: req.recipient_principal_id,
            recipient_device_id: req.recipient_device_id,
            revision: self.state.revision,
            starts_at_s: req.starts_at_s,
            grant_until_s: req.grant_until_s,
            credential_until_s: req.credential_until_s.min(dev_cred_until_s),
            session_until_s: req.session_until_s,
            lease_until_s: req.lease_until_s,
            status: GrantStatus::Active,
            created_at_s: now,
            revoked_at_s: None,
            revoke_reason: None,
            idempotency_key: req.idempotency_key,
        };
        self.state.grants.insert(grant_id, grant.clone());
        self.persist_audit("grant.issue", &format!("grant:{grant_id}"), "issued")?;
        Ok(grant)
    }

    fn open(&mut self, req: OpenRequest) -> Result<OpenHandle, SdkError> {
        let now_s = self.clock.now_utc_s();
        let now_mono = self.clock.monotonic_ms();
        let grant = self
            .state
            .grants
            .get(&req.grant_id)
            .cloned()
            .ok_or(SdkError::GrantNotFound(req.grant_id))?;
        if grant.status == GrantStatus::Revoked {
            return Err(SdkError::GrantRevoked {
                revision: grant.revision,
            });
        }
        let dev = self
            .state
            .devices
            .get(&req.recipient_device_id)
            .ok_or(SdkError::DeviceUnavailable(req.recipient_device_id))?;
        if dev.removed || dev.principal_id != req.recipient_principal_id {
            return Err(SdkError::DeviceUnavailable(req.recipient_device_id));
        }
        if !dev.active_credential.is_valid_at(now_s) {
            return Err(SdkError::Protocol(
                connect_protocol::ProtocolError::CredentialInvalid,
            ));
        }
        if req.session_binding_id_hex.is_empty() {
            return Err(SdkError::InvalidRequest(
                "missing channel session binding ID".to_owned(),
            ));
        }

        let bounds = make_bounds(&grant, grant.lease_until_s)?;
        let requested_scope = make_scope(
            req.context_owner_principal_id,
            req.recipient_principal_id,
            req.recipient_device_id,
            req.service_id,
        )?;
        if !bounds.fits(requested_scope, grant.revision, now_s) {
            if bounds.scope != requested_scope || !requested_scope.consistent() {
                return Err(SdkError::ScopeMismatch);
            }
            return Err(SdkError::GrantExpired);
        }

        let sid = if req.session_id == 0 {
            self.state.alloc_id()
        } else {
            req.session_id
        };
        let effective_deadline_s = bounds.effective_deadline_s();
        let max_elapsed_ms = effective_deadline_s
            .saturating_sub(now_s)
            .saturating_mul(1000);
        let (cancel_tx, _) = watch::channel(false);

        if let Ok(mut map) = self.live_sessions.lock() {
            map.insert(
                sid,
                LiveSession {
                    grant_id: grant.grant_id,
                    service_id: grant.service_id,
                    recipient_principal_id: req.recipient_principal_id,
                    recipient_device_id: req.recipient_device_id,
                    context_owner_principal_id: req.context_owner_principal_id,
                    opened_at_monotonic_ms: now_mono,
                    max_elapsed_ms,
                    lease_until_s: grant.lease_until_s,
                    is_idle: req.is_idle,
                    closed: false,
                    enforcer_id: format!("local-enforcer-session-{sid}"),
                    cancel_tx,
                },
            );
        }

        self.persist_audit(
            "session.open",
            &format!("grant:{}/session:{sid}", grant.grant_id),
            if req.is_idle {
                "opened_idle"
            } else {
                "opened_active"
            },
        )?;

        Ok(OpenHandle {
            grant_id: grant.grant_id,
            session_id: sid,
            service_id: grant.service_id,
            effective_deadline_s,
            revision: grant.revision,
            lease_until_s: grant.lease_until_s,
            opened_at_monotonic_ms: now_mono,
            max_elapsed_ms,
        })
    }

    fn renew(&mut self, req: RenewRequest) -> Result<OpenHandle, SdkError> {
        let now_s = self.clock.now_utc_s();
        let now_mono = self.clock.monotonic_ms();
        let grant = self
            .state
            .grants
            .get(&req.grant_id)
            .cloned()
            .ok_or(SdkError::GrantNotFound(req.grant_id))?;
        if grant.status == GrantStatus::Revoked {
            return Err(SdkError::GrantRevoked {
                revision: grant.revision,
            });
        }
        let max_ceiling = grant
            .grant_until_s
            .min(grant.credential_until_s)
            .min(grant.session_until_s);
        if now_s >= max_ceiling {
            return Err(SdkError::GrantExpired);
        }
        let new_lease = req.requested_lease_until_s.min(max_ceiling);
        if new_lease <= now_s {
            return Err(SdkError::GrantExpired);
        }

        let mut sessions = self
            .live_sessions
            .lock()
            .map_err(|_| SdkError::Storage("session lock poisoned".to_owned()))?;
        let s = sessions
            .get_mut(&req.session_id)
            .ok_or(SdkError::SessionUnavailable(req.session_id))?;
        if s.closed || s.grant_id != req.grant_id {
            return Err(SdkError::SessionUnavailable(req.session_id));
        }
        let elapsed = now_mono.saturating_sub(s.opened_at_monotonic_ms);
        if elapsed >= s.max_elapsed_ms {
            return Err(SdkError::MonotonicDeadlineExceeded);
        }
        s.lease_until_s = new_lease;
        s.max_elapsed_ms =
            elapsed.saturating_add(new_lease.saturating_sub(now_s).saturating_mul(1000));
        let opened_at = s.opened_at_monotonic_ms;
        let max_elapsed = s.max_elapsed_ms;
        drop(sessions);

        if let Some(g) = self.state.grants.get_mut(&req.grant_id) {
            g.lease_until_s = new_lease;
        }
        self.persist_audit(
            "session.renew",
            &format!("grant:{}/session:{}", req.grant_id, req.session_id),
            "renewed",
        )?;

        Ok(OpenHandle {
            grant_id: grant.grant_id,
            session_id: req.session_id,
            service_id: grant.service_id,
            effective_deadline_s: new_lease,
            revision: grant.revision,
            lease_until_s: new_lease,
            opened_at_monotonic_ms: opened_at,
            max_elapsed_ms: max_elapsed,
        })
    }

    fn revoke(&mut self, req: RevokeRequest) -> Result<RevokeOutcome, SdkError> {
        let now = self.clock.now_utc_s();
        if !self.state.grants.contains_key(&req.grant_id) {
            return Err(SdkError::GrantNotFound(req.grant_id));
        }
        self.state.revision = self.state.revision.saturating_add(1);
        let committed_revision = self.state.revision;
        if let Some(grant) = self.state.grants.get_mut(&req.grant_id) {
            grant.status = GrantStatus::Revoked;
            grant.revoked_at_s = Some(now);
            grant.revoke_reason = Some(req.reason.clone());
            grant.revision = committed_revision;
        }

        // 1. Durably commit denial BEFORE returning acknowledgement.
        self.persist_audit(
            "grant.revoke.commit",
            &format!("grant:{}", req.grant_id),
            "durable_denial_committed",
        )?;

        // 2. Dispatch cancellations to ALL active and idle streams; record distinct `pending` receipts.
        let receipts =
            self.trigger_session_cancellations(req.grant_id, committed_revision, now, &req.reason);
        if !receipts.is_empty() {
            self.persist_audit(
                "grant.revoke.dispatch",
                &format!("grant:{}", req.grant_id),
                &format!("dispatched_{}", receipts.len()),
            )?;
        }

        Ok(RevokeOutcome {
            grant_id: req.grant_id,
            committed_revision,
            durable_denial_committed: true,
            committed_at_s: now,
            receipts,
        })
    }

    fn watch_enforcement(&self, grant_id: GrantId) -> Result<Vec<EnforcementReceipt>, SdkError> {
        let gid = grant_id.0.get();
        let receipts: Vec<EnforcementReceipt> = self
            .state
            .receipts
            .values()
            .filter(|r| r.grant_id == gid)
            .cloned()
            .collect();
        Ok(receipts)
    }
}

fn make_scope(
    context_owner_principal_id: u128,
    recipient_principal_id: u128,
    recipient_device_id: u128,
    service_id: u128,
) -> Result<Scope, SdkError> {
    let owner = NonZeroU128::new(context_owner_principal_id)
        .map(PrincipalId)
        .ok_or(SdkError::ScopeMismatch)?;
    let subject = NonZeroU128::new(recipient_principal_id)
        .map(PrincipalId)
        .ok_or(SdkError::ScopeMismatch)?;
    let device = NonZeroU128::new(recipient_device_id)
        .map(DeviceId)
        .ok_or(SdkError::ScopeMismatch)?;
    let service = NonZeroU128::new(service_id)
        .map(ServiceId)
        .ok_or(SdkError::ScopeMismatch)?;
    Ok(Scope {
        context: Context::Personal(owner),
        subject,
        device,
        operation: Operation::OpenService(service),
    })
}

fn make_bounds(grant: &GrantRecord, lease_until_s: u64) -> Result<Bounds, SdkError> {
    let scope = make_scope(
        grant.context_owner_principal_id,
        grant.recipient_principal_id,
        grant.recipient_device_id,
        grant.service_id,
    )?;
    Ok(Bounds {
        scope,
        revision: grant.revision,
        starts_at_s: grant.starts_at_s,
        grant_until_s: grant.grant_until_s,
        credential_until_s: grant.credential_until_s,
        session_until_s: grant.session_until_s,
        lease_until_s,
    })
}

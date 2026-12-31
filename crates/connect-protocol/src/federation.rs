//! OpenID Federation 1.1 verifier boundary and trust-chain types.
//!
//! Strict layer separation:
//! - OIDC Login (`TrustLayer::OidcLogin`) authenticates a user.
//! - OpenID Federation 1.1 (`TrustLayer::OpenIdFederationMetadata`) establishes metadata trust.
//! - Protocol Federation (`TrustLayer::ProtocolFederation`) is a downstream transport/domain layer.
//!
//! A valid organizational trust chain WITHOUT an explicit business grant ALWAYS denies resource access.
use crate::error::ProtocolError;
use crate::identity::{decode_32_hex, decode_64_hex};
use crate::wire::canonical_json_bytes;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Recognized OpenID Federation 1.1 critical extensions.
pub const KNOWN_FEDERATION_CRITICAL_EXTENSIONS: &[&str] = &["metadata_policy_v1", "trust_mark_v1"];

/// Explicit trust layer discriminator preventing cross-layer privilege confusion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustLayer {
    OidcLogin,
    OpenIdFederationMetadata,
    ProtocolFederation,
}

/// Validated OpenID Federation 1.1 Entity Identifier (HTTPS URL without wildcard/userinfo/fragment).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct EntityId(pub String);

impl EntityId {
    pub fn validate(&self) -> Result<(), ProtocolError> {
        let s = self.0.as_str();
        if !s.starts_with("https://")
            || s.contains('*')
            || s.contains('@')
            || s.contains('#')
            || s.contains('?')
            || s.len() <= "https://".len()
        {
            return Err(ProtocolError::FederationInvalidEntityId(self.0.clone()));
        }
        Ok(())
    }
}

/// Authority hint pointing from a subordinate entity to a superior entity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorityHint(pub EntityId);

/// Pinned organizational Trust Anchor configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustAnchor {
    pub entity_id: EntityId,
    pub key_id: String,
    pub public_key_hex: String,
}

/// Signed OpenID Federation 1.1 Trust Mark assertion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustMark {
    pub id: String,
    pub issuer: EntityId,
    pub subject: EntityId,
    pub key_id: String,
    pub issued_at_s: u64,
    pub expires_at_s: u64,
    pub signature_hex: String,
}

#[derive(Serialize)]
struct TrustMarkPayload<'a> {
    id: &'a str,
    issuer: &'a EntityId,
    subject: &'a EntityId,
    key_id: &'a str,
    issued_at_s: u64,
    expires_at_s: u64,
}

impl TrustMark {
    pub fn signing_digest(&self) -> Result<[u8; 32], ProtocolError> {
        let payload = TrustMarkPayload {
            id: &self.id,
            issuer: &self.issuer,
            subject: &self.subject,
            key_id: &self.key_id,
            issued_at_s: self.issued_at_s,
            expires_at_s: self.expires_at_s,
        };
        let bytes = canonical_json_bytes(&payload)?;
        let mut h = Sha256::new();
        h.update(b"sokoly-openid-fed-1.1-trust-mark\0");
        h.update(&bytes);
        Ok(h.finalize().into())
    }

    pub fn sign(&mut self, signing_key: &SigningKey) -> Result<(), ProtocolError> {
        let digest = self.signing_digest()?;
        self.signature_hex = hex::encode(signing_key.sign(&digest).to_bytes());
        Ok(())
    }

    pub fn verify(&self, issuer_key: &[u8; 32]) -> Result<(), ProtocolError> {
        let digest = self.signing_digest()?;
        let vk = VerifyingKey::from_bytes(issuer_key)
            .map_err(|e| ProtocolError::InvalidPublicKey(e.to_string()))?;
        let sig = Signature::from_bytes(&decode_64_hex(&self.signature_hex)?);
        vk.verify_strict(&digest, &sig)
            .map_err(|_| ProtocolError::FederationTrustMarkInvalid(self.id.clone()))
    }
}

/// Restrictive metadata policy inherited down a federation trust chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetadataPolicy {
    pub profile_uri: Option<String>,
    pub allowed_scopes: Vec<String>,
    pub required_trust_marks: Vec<String>,
    pub forbid_implicit_forwarding: bool,
    pub max_grant_ttl_s: Option<u64>,
}

/// Signed OpenID Federation 1.1 Entity Statement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntityStatement {
    pub issuer: EntityId,
    pub subject: EntityId,
    pub key_id: String,
    pub subject_public_key_hex: String,
    pub issued_at_s: u64,
    pub expires_at_s: u64,
    #[serde(default)]
    pub authority_hints: Vec<AuthorityHint>,
    pub metadata_policy: Option<MetadataPolicy>,
    #[serde(default)]
    pub trust_marks: Vec<TrustMark>,
    #[serde(default)]
    pub critical_extensions: Vec<String>,
    pub signature_hex: String,
}

#[derive(Serialize)]
struct EntityStatementPayload<'a> {
    issuer: &'a EntityId,
    subject: &'a EntityId,
    key_id: &'a str,
    subject_public_key_hex: &'a str,
    issued_at_s: u64,
    expires_at_s: u64,
    authority_hints: &'a [AuthorityHint],
    metadata_policy: &'a Option<MetadataPolicy>,
    critical_extensions: &'a [String],
}

impl EntityStatement {
    pub fn signing_digest(&self) -> Result<[u8; 32], ProtocolError> {
        let payload = EntityStatementPayload {
            issuer: &self.issuer,
            subject: &self.subject,
            key_id: &self.key_id,
            subject_public_key_hex: &self.subject_public_key_hex,
            issued_at_s: self.issued_at_s,
            expires_at_s: self.expires_at_s,
            authority_hints: &self.authority_hints,
            metadata_policy: &self.metadata_policy,
            critical_extensions: &self.critical_extensions,
        };
        let bytes = canonical_json_bytes(&payload)?;
        let mut h = Sha256::new();
        h.update(b"sokoly-openid-fed-1.1-entity-statement\0");
        h.update(&bytes);
        Ok(h.finalize().into())
    }

    pub fn sign(&mut self, signing_key: &SigningKey) -> Result<(), ProtocolError> {
        let digest = self.signing_digest()?;
        self.signature_hex = hex::encode(signing_key.sign(&digest).to_bytes());
        Ok(())
    }

    fn verify_with_key(&self, issuer_key: &[u8; 32]) -> Result<(), ProtocolError> {
        let digest = self.signing_digest()?;
        let vk = VerifyingKey::from_bytes(issuer_key)
            .map_err(|e| ProtocolError::InvalidPublicKey(e.to_string()))?;
        let sig = Signature::from_bytes(&decode_64_hex(&self.signature_hex)?);
        vk.verify_strict(&digest, &sig)
            .map_err(|_| ProtocolError::InvalidSignature)
    }
}

/// Ordered trust chain from Trust Anchor down through intermediates to the leaf subordinate statement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustChain {
    /// Self-signed statement issued by the pinned Trust Anchor.
    pub anchor_statement: EntityStatement,
    /// Subordinate statements ordered from closest-to-anchor to closest-to-leaf.
    #[serde(default)]
    pub intermediates: Vec<EntityStatement>,
    /// Leaf entity statement issued by its immediate superior (anchor or last intermediate).
    pub leaf: EntityStatement,
}

/// Verifier configuration pinning accepted Trust Anchors and bounds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FederationPolicy {
    pub pinned_anchors: Vec<TrustAnchor>,
    pub max_chain_depth: usize,
    pub max_clock_skew_s: u64,
    pub required_profile_uri: Option<String>,
    #[serde(default)]
    pub required_trust_marks: Vec<String>,
}

/// Output of verifying an OpenID Federation 1.1 trust chain.
/// Note: never grants resource access on its own.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedFederationContext {
    pub leaf_entity: EntityId,
    pub anchor_entity: EntityId,
    pub effective_policy: MetadataPolicy,
    pub verified_trust_marks: Vec<String>,
    pub expires_at_s: u64,
    pub trust_layer: TrustLayer,
}

/// Verifies an OpenID Federation 1.1 trust chain strictly against pinned anchors and bounds.
pub fn verify_trust_chain(
    chain: &TrustChain,
    policy: &FederationPolicy,
    now_s: u64,
) -> Result<VerifiedFederationContext, ProtocolError> {
    let total_depth = chain.intermediates.len() + 2;
    if total_depth > policy.max_chain_depth {
        return Err(ProtocolError::FederationDepthExceeded {
            depth: total_depth,
            max: policy.max_chain_depth,
        });
    }

    // 1. Validate anchor matches a pinned anchor exactly.
    chain.anchor_statement.issuer.validate()?;
    chain.anchor_statement.subject.validate()?;
    if chain.anchor_statement.issuer != chain.anchor_statement.subject {
        return Err(ProtocolError::FederationConflictingPaths(
            "anchor statement must be self-signed".to_owned(),
        ));
    }
    let anchor = policy
        .pinned_anchors
        .iter()
        .find(|a| {
            a.entity_id == chain.anchor_statement.issuer
                && a.key_id == chain.anchor_statement.key_id
                && a.public_key_hex == chain.anchor_statement.subject_public_key_hex
        })
        .ok_or_else(|| {
            ProtocolError::FederationUntrustedAnchor(chain.anchor_statement.issuer.0.clone())
        })?;
    let anchor_key = decode_32_hex(&anchor.public_key_hex)?;
    check_statement_common(&chain.anchor_statement, now_s, policy.max_clock_skew_s)?;
    chain.anchor_statement.verify_with_key(&anchor_key)?;

    // Track trusted issuer keys along this single path only (never mix paths!).
    let mut trusted_issuers: Vec<(EntityId, [u8; 32])> =
        vec![(chain.anchor_statement.issuer.clone(), anchor_key)];
    let mut current_issuer = chain.anchor_statement.issuer.clone();
    let mut current_key = anchor_key;
    let mut min_expires_at_s = chain.anchor_statement.expires_at_s;
    let mut effective_policy =
        chain
            .anchor_statement
            .metadata_policy
            .clone()
            .unwrap_or(MetadataPolicy {
                profile_uri: None,
                allowed_scopes: Vec::new(),
                required_trust_marks: Vec::new(),
                forbid_implicit_forwarding: true,
                max_grant_ttl_s: None,
            });

    // 2. Walk intermediates strictly top-down with no conflicting path mixing.
    for stmt in &chain.intermediates {
        stmt.issuer.validate()?;
        stmt.subject.validate()?;
        if stmt.issuer != current_issuer {
            return Err(ProtocolError::FederationConflictingPaths(format!(
                "expected issuer {}, found {}",
                current_issuer.0, stmt.issuer.0
            )));
        }
        if !stmt.authority_hints.is_empty()
            && !stmt.authority_hints.iter().any(|h| h.0 == current_issuer)
        {
            return Err(ProtocolError::FederationConflictingPaths(format!(
                "authority_hints for {} do not include {}",
                stmt.subject.0, current_issuer.0
            )));
        }
        check_statement_common(stmt, now_s, policy.max_clock_skew_s)?;
        stmt.verify_with_key(&current_key)?;
        min_expires_at_s = min_expires_at_s.min(stmt.expires_at_s);
        if let Some(sub_pol) = &stmt.metadata_policy {
            effective_policy = merge_restrictive_policy(effective_policy, sub_pol)?;
        }
        current_issuer = stmt.subject.clone();
        current_key = decode_32_hex(&stmt.subject_public_key_hex)?;
        trusted_issuers.push((current_issuer.clone(), current_key));
    }

    // 3. Verify leaf statement.
    chain.leaf.issuer.validate()?;
    chain.leaf.subject.validate()?;
    if chain.leaf.issuer != current_issuer {
        return Err(ProtocolError::FederationConflictingPaths(format!(
            "leaf issuer {} does not match chain superior {}",
            chain.leaf.issuer.0, current_issuer.0
        )));
    }
    if !chain.leaf.authority_hints.is_empty()
        && !chain
            .leaf
            .authority_hints
            .iter()
            .any(|h| h.0 == current_issuer)
    {
        return Err(ProtocolError::FederationConflictingPaths(format!(
            "leaf authority_hints do not include {}",
            current_issuer.0
        )));
    }
    check_statement_common(&chain.leaf, now_s, policy.max_clock_skew_s)?;
    chain.leaf.verify_with_key(&current_key)?;
    min_expires_at_s = min_expires_at_s.min(chain.leaf.expires_at_s);
    if let Some(leaf_pol) = &chain.leaf.metadata_policy {
        effective_policy = merge_restrictive_policy(effective_policy, leaf_pol)?;
    }

    // 4. Enforce required profile URI.
    if let Some(req_uri) = &policy.required_profile_uri {
        match &effective_policy.profile_uri {
            Some(found) if found == req_uri => {}
            other => {
                return Err(ProtocolError::FederationProfileMismatch(format!(
                    "expected {req_uri}, got {other:?}"
                )));
            }
        }
    }

    // 5. Verify trust marks attached to leaf statement against trusted issuers on this path.
    let mut verified_marks = Vec::new();
    for tm in &chain.leaf.trust_marks {
        if tm.subject != chain.leaf.subject {
            return Err(ProtocolError::FederationTrustMarkInvalid(format!(
                "subject mismatch on {}",
                tm.id
            )));
        }
        if !in_window(
            tm.issued_at_s,
            tm.expires_at_s,
            now_s,
            policy.max_clock_skew_s,
        ) {
            return Err(ProtocolError::FederationTrustMarkInvalid(format!(
                "expired {}",
                tm.id
            )));
        }
        let Some((_, issuer_key)) = trusted_issuers.iter().find(|(id, _)| *id == tm.issuer) else {
            return Err(ProtocolError::FederationTrustMarkInvalid(format!(
                "untrusted issuer for {}",
                tm.id
            )));
        };
        tm.verify(issuer_key)?;
        min_expires_at_s = min_expires_at_s.min(tm.expires_at_s);
        if !verified_marks.contains(&tm.id) {
            verified_marks.push(tm.id.clone());
        }
    }

    for req_mark in policy
        .required_trust_marks
        .iter()
        .chain(effective_policy.required_trust_marks.iter())
    {
        if !verified_marks.contains(req_mark) {
            return Err(ProtocolError::FederationTrustMarkInvalid(format!(
                "missing required mark {req_mark}"
            )));
        }
    }

    Ok(VerifiedFederationContext {
        leaf_entity: chain.leaf.subject.clone(),
        anchor_entity: anchor.entity_id.clone(),
        effective_policy,
        verified_trust_marks: verified_marks,
        expires_at_s: min_expires_at_s,
        trust_layer: TrustLayer::OpenIdFederationMetadata,
    })
}

/// Explicitly enforces that a valid OpenID Federation 1.1 chain alone NEVER grants resource access.
pub fn evaluate_federation_resource_access(
    fed: &VerifiedFederationContext,
    has_valid_business_grant: bool,
) -> Result<(), ProtocolError> {
    if fed.trust_layer != TrustLayer::OpenIdFederationMetadata {
        return Err(ProtocolError::FederationPolicyViolation(
            "unexpected trust layer".to_owned(),
        ));
    }
    if !has_valid_business_grant {
        return Err(ProtocolError::FederationNoBusinessGrant);
    }
    Ok(())
}

fn check_statement_common(
    stmt: &EntityStatement,
    now_s: u64,
    skew_s: u64,
) -> Result<(), ProtocolError> {
    for ext in &stmt.critical_extensions {
        if !KNOWN_FEDERATION_CRITICAL_EXTENSIONS.contains(&ext.as_str()) {
            return Err(ProtocolError::FederationUnknownCriticalExtension(
                ext.clone(),
            ));
        }
    }
    if !in_window(stmt.issued_at_s, stmt.expires_at_s, now_s, skew_s) {
        return Err(ProtocolError::FederationStatementExpired(
            stmt.subject.0.clone(),
        ));
    }
    Ok(())
}

fn in_window(issued_at_s: u64, expires_at_s: u64, now_s: u64, skew_s: u64) -> bool {
    if issued_at_s >= expires_at_s {
        return false;
    }
    let start = issued_at_s.saturating_sub(skew_s);
    let end = expires_at_s.saturating_add(skew_s);
    start <= now_s && now_s < end
}

fn merge_restrictive_policy(
    superior: MetadataPolicy,
    subordinate: &MetadataPolicy,
) -> Result<MetadataPolicy, ProtocolError> {
    let profile_uri = match (&superior.profile_uri, &subordinate.profile_uri) {
        (Some(a), Some(b)) if a != b => {
            return Err(ProtocolError::FederationProfileMismatch(format!(
                "subordinate profile {b} conflicts with superior {a}"
            )));
        }
        (Some(a), _) => Some(a.clone()),
        (None, Some(b)) => Some(b.clone()),
        (None, None) => None,
    };
    if superior.forbid_implicit_forwarding && !subordinate.forbid_implicit_forwarding {
        return Err(ProtocolError::FederationPolicyViolation(
            "subordinate cannot weaken forbid_implicit_forwarding".to_owned(),
        ));
    }
    let allowed_scopes = if superior.allowed_scopes.is_empty() {
        subordinate.allowed_scopes.clone()
    } else if subordinate.allowed_scopes.is_empty() {
        superior.allowed_scopes
    } else {
        superior
            .allowed_scopes
            .into_iter()
            .filter(|s| subordinate.allowed_scopes.contains(s))
            .collect()
    };
    let mut required_trust_marks = superior.required_trust_marks;
    for mark in &subordinate.required_trust_marks {
        if !required_trust_marks.contains(mark) {
            required_trust_marks.push(mark.clone());
        }
    }
    let max_grant_ttl_s = match (superior.max_grant_ttl_s, subordinate.max_grant_ttl_s) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };
    Ok(MetadataPolicy {
        profile_uri,
        allowed_scopes,
        required_trust_marks,
        forbid_implicit_forwarding: superior.forbid_implicit_forwarding
            || subordinate.forbid_implicit_forwarding,
        max_grant_ttl_s,
    })
}

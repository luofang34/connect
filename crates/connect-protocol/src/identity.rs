//! Separation of stable logical identity (`PrincipalId`/`DeviceId`) from rotatable
//! application credentials (Ed25519) and rotatable transport endpoint keys.
use crate::error::ProtocolError;
use connect_domain::ids::{CredentialId, DeviceId, PrincipalId};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};

/// Rotatable Ed25519 application credential bound to a logical device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppCredentialKey {
    pub credential_id: u128,
    pub public_key_hex: String,
    pub valid_from_s: u64,
    pub valid_until_s: u64,
    pub revoked: bool,
}

impl AppCredentialKey {
    pub fn verifying_key(&self) -> Result<VerifyingKey, ProtocolError> {
        let bytes = decode_32_hex(&self.public_key_hex)?;
        VerifyingKey::from_bytes(&bytes).map_err(|e| ProtocolError::InvalidPublicKey(e.to_string()))
    }

    #[must_use]
    pub fn is_valid_at(&self, now_s: u64) -> bool {
        !self.revoked && self.valid_from_s <= now_s && now_s < self.valid_until_s
    }

    pub fn verify_strict(&self, message: &[u8], sig: &[u8; 64]) -> Result<(), ProtocolError> {
        let vk = self.verifying_key()?;
        let signature = Signature::from_bytes(sig);
        vk.verify_strict(message, &signature)
            .map_err(|_| ProtocolError::InvalidSignature)
    }

    #[must_use]
    pub fn id(&self) -> Option<CredentialId> {
        core::num::NonZeroU128::new(self.credential_id).map(CredentialId)
    }
}

/// Rotatable transport endpoint key (e.g. Iroh EndpointId bytes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransportEndpointKey {
    pub endpoint_key_hex: String,
    pub bound_at_s: u64,
    pub revoked: bool,
}

impl TransportEndpointKey {
    pub fn as_bytes(&self) -> Result<[u8; 32], ProtocolError> {
        decode_32_hex(&self.endpoint_key_hex)
    }

    #[must_use]
    pub fn matches_bytes(&self, actual: &[u8; 32]) -> bool {
        !self.revoked && self.as_bytes().is_ok_and(|k| k == *actual)
    }
}

/// Device ownership record keeping stable `PrincipalId`/`DeviceId` across rotations and renames.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceIdentityRecord {
    pub principal_id: u128,
    pub device_id: u128,
    pub display_name: String,
    pub active_credential: AppCredentialKey,
    pub previous_credentials: Vec<AppCredentialKey>,
    pub active_transport_key: TransportEndpointKey,
    pub previous_transport_keys: Vec<TransportEndpointKey>,
    pub removed: bool,
    pub revision: u64,
}

impl DeviceIdentityRecord {
    #[must_use]
    pub fn principal(&self) -> Option<PrincipalId> {
        core::num::NonZeroU128::new(self.principal_id).map(PrincipalId)
    }

    #[must_use]
    pub fn device(&self) -> Option<DeviceId> {
        core::num::NonZeroU128::new(self.device_id).map(DeviceId)
    }

    /// Rotates the transport endpoint key without altering logical `PrincipalId` or `DeviceId`.
    pub fn rotate_transport_key(
        &mut self,
        new_key: [u8; 32],
        at_s: u64,
    ) -> Result<(), ProtocolError> {
        if self.removed {
            return Err(ProtocolError::DeviceRemoved);
        }
        let mut old = self.active_transport_key.clone();
        old.revoked = true;
        self.previous_transport_keys.push(old);
        self.active_transport_key = TransportEndpointKey {
            endpoint_key_hex: hex::encode(new_key),
            bound_at_s: at_s,
            revoked: false,
        };
        self.revision = self.revision.saturating_add(1);
        Ok(())
    }

    /// Renames the device for presentation only; does not alter identity or rights.
    pub fn rename(&mut self, new_name: String) -> Result<(), ProtocolError> {
        if self.removed {
            return Err(ProtocolError::DeviceRemoved);
        }
        self.display_name = new_name;
        self.revision = self.revision.saturating_add(1);
        Ok(())
    }

    /// Marks the device removed and revokes active credential and transport key.
    pub fn mark_removed(&mut self) {
        self.removed = true;
        self.active_credential.revoked = true;
        self.active_transport_key.revoked = true;
        self.revision = self.revision.saturating_add(1);
    }

    /// Checks whether a live transport endpoint key matches the currently bound non-removed device.
    #[must_use]
    pub fn accepts_transport_key(&self, key: &[u8; 32]) -> bool {
        !self.removed && self.active_transport_key.matches_bytes(key)
    }
}

pub(crate) fn decode_32_hex(input: &str) -> Result<[u8; 32], ProtocolError> {
    let raw = hex::decode(input).map_err(|e| ProtocolError::InvalidEncoding(e.to_string()))?;
    raw.try_into()
        .map_err(|_| ProtocolError::InvalidEncoding("expected 32-byte hex string".to_owned()))
}

pub(crate) fn decode_64_hex(input: &str) -> Result<[u8; 64], ProtocolError> {
    let raw = hex::decode(input).map_err(|e| ProtocolError::InvalidEncoding(e.to_string()))?;
    raw.try_into()
        .map_err(|_| ProtocolError::InvalidEncoding("expected 64-byte hex string".to_owned()))
}

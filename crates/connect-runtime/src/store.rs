//! Crash-safe durable state persistence (atomic temp+fsync+rename + SHA-256 chained audit WAL)
//! plus a deterministic in-memory store sharing the same `RuntimeStore` trait.
use connect_protocol::{DeviceIdentityRecord, FederationPolicy, RegisteredPasskey};
use connect_sdk::{
    EnforcementReceipt, GrantRecord, InvitationRecord, SdkError, ServiceRegistration,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

/// Local node key material stored locally (NEVER logged in audit entries).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalNodeIdentity {
    pub principal_id: u128,
    pub device_id: u128,
    pub credential_id: u128,
    pub display_name: String,
    pub app_signing_key_hex: String,
    pub transport_secret_key_hex: String,
    pub transport_public_key_hex: String,
    pub created_at_s: u64,
}

/// Redacted append-only audit entry (never contains secrets, signatures, or nonces).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    pub seq: u64,
    pub at_s: u64,
    pub revision: u64,
    pub event: String,
    pub subject_ref: String,
    pub outcome: String,
    pub prev_hash_hex: String,
    pub entry_hash_hex: String,
}

/// Serializable transactional state snapshot.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeState {
    pub revision: u64,
    pub next_id: u128,
    pub next_audit_seq: u64,
    pub last_audit_hash_hex: String,
    pub local_node: Option<LocalNodeIdentity>,
    pub devices: BTreeMap<u128, DeviceIdentityRecord>,
    pub services: BTreeMap<u128, ServiceRegistration>,
    pub invitations: BTreeMap<u128, InvitationRecord>,
    pub grants: BTreeMap<u128, GrantRecord>,
    pub receipts: BTreeMap<u128, EnforcementReceipt>,
    pub passkeys: BTreeMap<u128, RegisteredPasskey>,
    pub federation_policy: Option<FederationPolicy>,
    pub audit_log: Vec<AuditEntry>,
    /// Explicit invariant: IP plane (TUN/routing/DNS/exit) stays OFF in P1.
    pub ip_plane_enabled: bool,
}

impl Default for RuntimeState {
    fn default() -> Self {
        Self {
            revision: 1,
            next_id: 1,
            next_audit_seq: 1,
            last_audit_hash_hex: "0".repeat(64),
            local_node: None,
            devices: BTreeMap::new(),
            services: BTreeMap::new(),
            invitations: BTreeMap::new(),
            grants: BTreeMap::new(),
            receipts: BTreeMap::new(),
            passkeys: BTreeMap::new(),
            federation_policy: None,
            audit_log: Vec::new(),
            ip_plane_enabled: false,
        }
    }
}

impl RuntimeState {
    pub fn alloc_id(&mut self) -> u128 {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        id
    }

    pub fn append_audit(&mut self, at_s: u64, event: &str, subject_ref: &str, outcome: &str) {
        let seq = self.next_audit_seq;
        self.next_audit_seq = self.next_audit_seq.saturating_add(1);
        let prev = self.last_audit_hash_hex.clone();
        let mut h = Sha256::new();
        h.update(seq.to_le_bytes());
        h.update(at_s.to_le_bytes());
        h.update(self.revision.to_le_bytes());
        h.update(event.as_bytes());
        h.update(b"\0");
        h.update(subject_ref.as_bytes());
        h.update(b"\0");
        h.update(outcome.as_bytes());
        h.update(b"\0");
        h.update(prev.as_bytes());
        let entry_hash_hex = hex::encode(h.finalize());
        self.last_audit_hash_hex.clone_from(&entry_hash_hex);
        self.audit_log.push(AuditEntry {
            seq,
            at_s,
            revision: self.revision,
            event: event.to_owned(),
            subject_ref: subject_ref.to_owned(),
            outcome: outcome.to_owned(),
            prev_hash_hex: prev,
            entry_hash_hex,
        });
    }
}

/// Abstract transactional state store.
pub trait RuntimeStore: Send {
    fn load(&self) -> Result<RuntimeState, SdkError>;
    fn commit(
        &mut self,
        state: &RuntimeState,
        wal_entry: Option<&AuditEntry>,
    ) -> Result<(), SdkError>;
}

/// Deterministic in-memory store for tests and embedded SDK usage.
#[derive(Debug, Default, Clone)]
pub struct InMemoryStore {
    state: RuntimeState,
}

impl InMemoryStore {
    #[must_use]
    pub fn new(initial: RuntimeState) -> Self {
        Self { state: initial }
    }
}

impl RuntimeStore for InMemoryStore {
    fn load(&self) -> Result<RuntimeState, SdkError> {
        Ok(self.state.clone())
    }

    fn commit(
        &mut self,
        state: &RuntimeState,
        _wal_entry: Option<&AuditEntry>,
    ) -> Result<(), SdkError> {
        self.state = state.clone();
        Ok(())
    }
}

/// Crash-safe file-backed durable store using atomic temp-file + fsync + rename
/// plus an append-only SHA-256-chained redacted `audit.wal`.
#[derive(Debug, Clone)]
pub struct FileDurableStore {
    dir: PathBuf,
    state_path: PathBuf,
    tmp_path: PathBuf,
    wal_path: PathBuf,
    lock_path: PathBuf,
}

impl FileDurableStore {
    pub fn open(dir: impl Into<PathBuf>) -> Result<Self, SdkError> {
        let dir = dir.into();
        fs::create_dir_all(&dir).map_err(|e| SdkError::Storage(e.to_string()))?;
        Ok(Self {
            state_path: dir.join("state.json"),
            tmp_path: dir.join("state.json.tmp"),
            wal_path: dir.join("audit.wal"),
            lock_path: dir.join("state.lock"),
            dir,
        })
    }

    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    #[must_use]
    pub fn state_path(&self) -> &Path {
        &self.state_path
    }

    #[must_use]
    pub fn wal_path(&self) -> &Path {
        &self.wal_path
    }

    fn acquire_lock(&self) -> Result<File, SdkError> {
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&self.lock_path)
            .map_err(|e| SdkError::Storage(e.to_string()))?;
        file.lock()
            .map_err(|e| SdkError::Storage(format!("failed to lock store: {e}")))?;
        Ok(file)
    }

    fn sync_dir(&self) -> Result<(), SdkError> {
        if let Ok(dir_file) = File::open(&self.dir) {
            let _ = dir_file.sync_all();
        }
        Ok(())
    }
}

impl RuntimeStore for FileDurableStore {
    fn load(&self) -> Result<RuntimeState, SdkError> {
        let _lock = self.acquire_lock()?;
        if !self.state_path.exists() {
            return Ok(RuntimeState::default());
        }
        let bytes = fs::read(&self.state_path).map_err(|e| SdkError::Storage(e.to_string()))?;
        let state: RuntimeState = serde_json::from_slice(&bytes)
            .map_err(|e| SdkError::Storage(format!("corrupt state.json: {e}")))?;
        if state.ip_plane_enabled {
            return Err(SdkError::Storage(
                "IP plane cannot be enabled in P1".to_owned(),
            ));
        }
        Ok(state)
    }

    fn commit(
        &mut self,
        state: &RuntimeState,
        wal_entry: Option<&AuditEntry>,
    ) -> Result<(), SdkError> {
        let _lock = self.acquire_lock()?;
        let bytes = serde_json::to_vec_pretty(state)
            .map_err(|e| SdkError::Storage(format!("serialize state failed: {e}")))?;

        // 1. Write temp file and fsync.
        {
            let mut tmp = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&self.tmp_path)
                .map_err(|e| SdkError::Storage(e.to_string()))?;
            tmp.write_all(&bytes)
                .map_err(|e| SdkError::Storage(e.to_string()))?;
            tmp.sync_all()
                .map_err(|e| SdkError::Storage(e.to_string()))?;
        }

        // 2. Atomic rename into place and sync directory.
        fs::rename(&self.tmp_path, &self.state_path)
            .map_err(|e| SdkError::Storage(format!("atomic rename failed: {e}")))?;
        self.sync_dir()?;

        // 3. Append redacted entry to SHA-256 chained audit WAL.
        if let Some(entry) = wal_entry {
            let line =
                serde_json::to_string(entry).map_err(|e| SdkError::Storage(e.to_string()))?;
            let mut wal = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.wal_path)
                .map_err(|e| SdkError::Storage(e.to_string()))?;
            writeln!(wal, "{line}").map_err(|e| SdkError::Storage(e.to_string()))?;
            wal.sync_all()
                .map_err(|e| SdkError::Storage(e.to_string()))?;
        }
        Ok(())
    }
}

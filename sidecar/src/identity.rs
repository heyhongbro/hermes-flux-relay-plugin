use std::collections::HashSet;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use ed25519_dalek::SigningKey;
use rand_core::OsRng;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};

#[derive(Debug, Error)]
pub enum IdentityError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AntiRollbackState {
    pub manifest_version: u64,
    pub last_applied_cmd_epoch: u64,
    #[serde(default)]
    pub last_applied_policy_version: u64,
    #[serde(default)]
    pub pinned_root_vk_hex: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CachedManifestRecord {
    manifest_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CachedPolicyRecord {
    envelope_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RevokedDeviceRecord {
    pub client_pub_key_hex: String,
    pub revocation_epoch: u64,
    pub reason: String,
}

pub struct SidecarIdentity {
    pub identity_signing_key: SigningKey,
    pub noise_static_secret: StaticSecret,
}

impl SidecarIdentity {
    pub fn generate() -> Self {
        let identity_signing_key = SigningKey::generate(&mut OsRng);
        let noise_static_secret = StaticSecret::random_from_rng(OsRng);
        Self {
            identity_signing_key,
            noise_static_secret,
        }
    }

    pub fn from_seeds(ed_seed: [u8; 32], x_seed: [u8; 32]) -> Self {
        Self {
            identity_signing_key: SigningKey::from_bytes(&ed_seed),
            noise_static_secret: StaticSecret::from(x_seed),
        }
    }

    pub fn noise_static_pub_bytes(&self) -> [u8; 32] {
        X25519PublicKey::from(&self.noise_static_secret).to_bytes()
    }
}

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

pub struct SidecarStateStore {
    state_dir: PathBuf,
    anti_rollback_lock: Mutex<()>,
}

impl SidecarStateStore {
    pub fn new(state_dir: impl Into<PathBuf>) -> Result<Self, IdentityError> {
        let dir = state_dir.into();
        fs::create_dir_all(&dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
        }
        Ok(Self {
            state_dir: dir,
            anti_rollback_lock: Mutex::new(()),
        })
    }

    fn atomic_write(&self, filename: &str, bytes: &[u8]) -> Result<(), IdentityError> {
        let target = self.state_dir.join(filename);
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = self
            .state_dir
            .join(format!("{filename}.{}.{seq}.tmp", std::process::id()));
        let write_res = (|| -> Result<(), IdentityError> {
            let mut opts = fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts.open(&tmp)?;
            f.write_all(bytes)?;
            f.sync_all()?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
            }
            fs::rename(&tmp, &target)?;
            Ok(())
        })();
        if write_res.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        write_res
    }

    pub fn load_authorized_clients(&self) -> Result<HashSet<[u8; 32]>, IdentityError> {
        let path = self.state_dir.join("authorized_devices.json");
        if !path.exists() {
            return Ok(HashSet::new());
        }
        let raw: Vec<String> = serde_json::from_str(&fs::read_to_string(path)?)?;
        let mut out = HashSet::new();
        for h in raw {
            if let Ok(bytes) = hex::decode(h.trim()) {
                if let Ok(arr) = <[u8; 32]>::try_from(bytes.as_slice()) {
                    out.insert(arr);
                }
            }
        }
        Ok(out)
    }

    pub fn save_authorized_clients(&self, set: &HashSet<[u8; 32]>) -> Result<(), IdentityError> {
        let list: Vec<String> = set.iter().map(hex::encode).collect();
        self.atomic_write("authorized_devices.json", &serde_json::to_vec_pretty(&list)?)
    }

    pub fn load_revoked_devices(&self) -> Result<Vec<RevokedDeviceRecord>, IdentityError> {
        let path = self.state_dir.join("revoked_devices.json");
        if !path.exists() {
            return Ok(Vec::new());
        }
        Ok(serde_json::from_str(&fs::read_to_string(path)?)?)
    }

    pub fn append_revoked_device(&self, rec: RevokedDeviceRecord) -> Result<(), IdentityError> {
        let mut list = self.load_revoked_devices()?;
        if !list
            .iter()
            .any(|r| r.client_pub_key_hex == rec.client_pub_key_hex && r.revocation_epoch >= rec.revocation_epoch)
        {
            list.push(rec);
            self.atomic_write("revoked_devices.json", &serde_json::to_vec_pretty(&list)?)?;
        }
        Ok(())
    }

    pub fn load_anti_rollback(&self) -> Result<AntiRollbackState, IdentityError> {
        let path = self.state_dir.join("anti_rollback.json");
        if !path.exists() {
            return Ok(AntiRollbackState::default());
        }
        Ok(serde_json::from_str(&fs::read_to_string(path)?)?)
    }

    pub fn save_anti_rollback(&self, state: &AntiRollbackState) -> Result<(), IdentityError> {
        let _guard = self
            .anti_rollback_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let existing = self.load_anti_rollback().unwrap_or_default();
        let merged = AntiRollbackState {
            manifest_version: existing.manifest_version.max(state.manifest_version),
            last_applied_cmd_epoch: existing
                .last_applied_cmd_epoch
                .max(state.last_applied_cmd_epoch),
            last_applied_policy_version: existing
                .last_applied_policy_version
                .max(state.last_applied_policy_version),
            pinned_root_vk_hex: state
                .pinned_root_vk_hex
                .clone()
                .or(existing.pinned_root_vk_hex),
        };
        self.atomic_write("anti_rollback.json", &serde_json::to_vec_pretty(&merged)?)
    }

    /// Persist last known good signed PopManifest (base64 protobuf) for offline startup during CP outage.
    pub fn save_cached_manifest(&self, manifest_b64: &str) -> Result<(), IdentityError> {
        let rec = CachedManifestRecord {
            manifest_b64: manifest_b64.to_string(),
        };
        self.atomic_write("last_known_good_catalog.json", &serde_json::to_vec_pretty(&rec)?)
    }

    pub fn load_cached_manifest(&self) -> Result<Option<String>, IdentityError> {
        let path = self.state_dir.join("last_known_good_catalog.json");
        if !path.exists() {
            return Ok(None);
        }
        let rec: CachedManifestRecord = serde_json::from_str(&fs::read_to_string(path)?)?;
        if rec.manifest_b64.trim().is_empty() {
            return Ok(None);
        }
        Ok(Some(rec.manifest_b64))
    }

    pub fn save_cached_policy(&self, envelope_b64: &str) -> Result<(), IdentityError> {
        let rec = CachedPolicyRecord {
            envelope_b64: envelope_b64.to_string(),
        };
        self.atomic_write("runtime_policy.json", &serde_json::to_vec_pretty(&rec)?)
    }

    pub fn load_cached_policy(&self) -> Result<Option<String>, IdentityError> {
        let path = self.state_dir.join("runtime_policy.json");
        if !path.exists() {
            return Ok(None);
        }
        let rec: CachedPolicyRecord = serde_json::from_str(&fs::read_to_string(path)?)?;
        if rec.envelope_b64.trim().is_empty() {
            return Ok(None);
        }
        Ok(Some(rec.envelope_b64))
    }

    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }
}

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

pub struct SidecarStateStore {
    state_dir: PathBuf,
}

impl SidecarStateStore {
    pub fn new(state_dir: impl Into<PathBuf>) -> Result<Self, IdentityError> {
        let dir = state_dir.into();
        fs::create_dir_all(&dir)?;
        Ok(Self { state_dir: dir })
    }

    fn atomic_write(&self, filename: &str, bytes: &[u8]) -> Result<(), IdentityError> {
        let target = self.state_dir.join(filename);
        let tmp = self.state_dir.join(format!("{filename}.tmp"));
        {
            let mut f = fs::File::create(&tmp)?;
            f.write_all(bytes)?;
            f.sync_all()?;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
        }
        if target.exists() {
            let _ = fs::remove_file(&target);
        }
        fs::rename(&tmp, &target)?;
        Ok(())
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
        self.atomic_write("anti_rollback.json", &serde_json::to_vec_pretty(state)?)
    }

    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }
}

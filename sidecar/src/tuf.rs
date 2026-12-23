use std::collections::{HashMap, HashSet};

use ed25519_dalek::VerifyingKey;
use hermes_relay_protocol::envelope::{verify_and_decode, verify_envelope_raw};
use hermes_relay_protocol::wire::{
    control_command::Command, ControlCommand, DelegatedSigningKey, PopManifest, SignedEnvelope,
};
use hermes_relay_protocol::{DOMAIN_CONTROL_CMD, DOMAIN_POP_MANIFEST, DOMAIN_RUNTIME_POLICY};
use thiserror::Error;

use crate::identity::AntiRollbackState;
use crate::policy::SidecarRuntimePolicy;

#[derive(Debug, Error)]
pub enum TufError {
    #[error("signature verification failed")]
    InvalidSignature,
    #[error("manifest expired")]
    ManifestExpired,
    #[error("manifest version rollback detected")]
    ManifestRollback,
    #[error("unknown signing key_id: {0}")]
    UnknownKeyId(String),
    #[error("signing key expired or not yet valid")]
    SigningKeyExpired,
    #[error("command target instance_id or gw_pub_key mismatch")]
    TargetMismatch,
    #[error("command expired")]
    CommandExpired,
    #[error("command epoch replay/rollback detected")]
    CommandEpochReplay,
    #[error("migrate target pop_id not present in verified PopManifest: {0}")]
    UntrustedTargetPop(String),
    #[error("runtime policy validation failed: {0}")]
    InvalidPolicy(String),
    #[error("runtime policy version rollback detected")]
    PolicyRollback,
}

impl TufError {
    pub fn error_code(&self) -> &'static str {
        match self {
            Self::InvalidSignature => "TUF_INVALID_SIGNATURE",
            Self::ManifestExpired => "TUF_MANIFEST_EXPIRED",
            Self::ManifestRollback => "TUF_MANIFEST_ROLLBACK",
            Self::UnknownKeyId(_) => "TUF_UNKNOWN_KEY_ID",
            Self::SigningKeyExpired => "TUF_SIGNING_KEY_EXPIRED",
            Self::TargetMismatch => "TUF_TARGET_MISMATCH",
            Self::CommandExpired => "TUF_COMMAND_EXPIRED",
            Self::CommandEpochReplay => "TUF_CMD_EPOCH_REPLAY",
            Self::UntrustedTargetPop(_) => "TUF_UNTRUSTED_TARGET_POP",
            Self::InvalidPolicy(_) => "TUF_INVALID_POLICY",
            Self::PolicyRollback => "TUF_POLICY_ROLLBACK",
        }
    }
}

pub fn format_url_host(host: &str) -> String {
    let trimmed = host.trim();
    if trimmed.contains(':') && !trimmed.starts_with('[') {
        format!("[{trimmed}]")
    } else {
        trimmed.to_string()
    }
}

pub fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim();
    if trimmed.is_empty() {
        return false;
    }
    if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return inner
            .parse::<std::net::Ipv6Addr>()
            .map(|ip| ip.is_loopback())
            .unwrap_or(false);
    }
    if trimmed.eq_ignore_ascii_case("localhost") {
        return true;
    }
    trimmed
        .parse::<std::net::IpAddr>()
        .map(|ip| ip.is_loopback())
        .unwrap_or(false)
}

fn normalize_host_for_match(host: &str) -> String {
    let trimmed = host.trim();
    let bare = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    if let Ok(ip) = bare.parse::<std::net::IpAddr>() {
        return ip.to_string();
    }
    bare.trim_end_matches('.').to_ascii_lowercase()
}

fn parse_ws_authority_host_port(ws_url: &str) -> Option<(String, u16)> {
    let (scheme_raw, rest) = ws_url.split_once("://")?;
    let default_port = if scheme_raw.eq_ignore_ascii_case("wss") {
        443u16
    } else if scheme_raw.eq_ignore_ascii_case("ws") {
        80u16
    } else {
        return None;
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    if let Some(after_open) = authority.strip_prefix('[') {
        let close = after_open.find(']')?;
        let host = &after_open[..close];
        host.parse::<std::net::Ipv6Addr>().ok()?;
        let after_close = &after_open[close + 1..];
        let port = if after_close.is_empty() {
            default_port
        } else {
            after_close.strip_prefix(':')?.parse::<u16>().ok()?
        };
        return (port > 0).then(|| (normalize_host_for_match(host), port));
    }
    if let Some((host, port_str)) = authority.rsplit_once(':') {
        if host.is_empty() || host.contains(':') {
            return None;
        }
        let port = port_str.parse::<u16>().ok()?;
        return (port > 0).then(|| (normalize_host_for_match(host), port));
    }
    Some((normalize_host_for_match(authority), default_port))
}

pub struct TufVerifier {
    root_pub_key: VerifyingKey,
    extra_root_pub_keys: Vec<VerifyingKey>,
    expected_instance_id: String,
    expected_gw_pub_key: [u8; 32],
    state: AntiRollbackState,
    known_pops: HashSet<String>,
    pop_endpoints: HashMap<String, (String, u32)>,
    pop_regions: HashMap<String, String>,
    pop_pins: HashMap<String, String>,
    pop_plaintext: HashSet<String>,
    delegated_keys: HashMap<String, (VerifyingKey, u64, u64)>,
}

impl TufVerifier {
    pub fn new(
        root_pub_key: VerifyingKey,
        expected_instance_id: String,
        expected_gw_pub_key: [u8; 32],
        initial_state: AntiRollbackState,
    ) -> Self {
        Self {
            root_pub_key,
            extra_root_pub_keys: Vec::new(),
            expected_instance_id,
            expected_gw_pub_key,
            state: initial_state,
            known_pops: HashSet::new(),
            pop_endpoints: HashMap::new(),
            pop_regions: HashMap::new(),
            pop_pins: HashMap::new(),
            pop_plaintext: HashSet::new(),
            delegated_keys: HashMap::new(),
        }
    }

    pub fn with_root_keyring(mut self, keys: Vec<VerifyingKey>) -> Self {
        for vk in keys {
            self.add_trusted_root_key(vk);
        }
        self
    }

    pub fn add_trusted_root_key(&mut self, vk: VerifyingKey) {
        if vk != self.root_pub_key && !self.extra_root_pub_keys.contains(&vk) {
            self.extra_root_pub_keys.push(vk);
        }
    }

    pub fn has_pop(&self, pop_id: &str) -> bool {
        self.known_pops.contains(pop_id)
    }

    pub fn pop_region(&self, pop_id: &str) -> Option<&str> {
        self.pop_regions.get(pop_id).map(String::as_str)
    }

    pub fn pop_pin(&self, pop_id: &str) -> Option<&str> {
        self.pop_pins.get(pop_id).map(String::as_str)
    }

    pub fn pop_pins(&self) -> &HashMap<String, String> {
        &self.pop_pins
    }

    pub fn pop_allows_plaintext(&self, pop_id: &str) -> bool {
        self.pop_plaintext.contains(pop_id)
    }

    pub fn pop_plaintext_ids(&self) -> &HashSet<String> {
        &self.pop_plaintext
    }

    pub fn ws_url_allows_plaintext(&self, ws_url: &str) -> bool {
        if !ws_url.get(..5).is_some_and(|p| p.eq_ignore_ascii_case("ws://")) {
            return false;
        }
        let Some((target_host, target_port)) = parse_ws_authority_host_port(ws_url) else {
            return false;
        };
        if target_port == 443 {
            return false;
        }
        for (pop_id, (host, port)) in &self.pop_endpoints {
            if u16::try_from(*port).ok() == Some(target_port)
                && normalize_host_for_match(host) == target_host
            {
                return self.pop_plaintext.contains(pop_id);
            }
        }
        false
    }

    pub fn pop_pin_for_ws_url(&self, ws_url: &str) -> Option<&str> {
        if !ws_url.get(..6).is_some_and(|p| p.eq_ignore_ascii_case("wss://")) {
            return None;
        }
        let (target_host, target_port) = parse_ws_authority_host_port(ws_url)?;
        for (pop_id, (host, port)) in &self.pop_endpoints {
            if u16::try_from(*port).ok() == Some(target_port)
                && normalize_host_for_match(host) == target_host
            {
                return self.pop_pin(pop_id);
            }
        }
        None
    }

    pub fn pop_endpoints(&self) -> Vec<(String, String, u16)> {
        let mut eps: Vec<(String, String, u16)> = self
            .pop_endpoints
            .iter()
            .filter_map(|(pop_id, (host, port))| {
                u16::try_from(*port)
                    .ok()
                    .filter(|&p| p > 0)
                    .map(|p| (pop_id.clone(), host.clone(), p))
            })
            .collect();
        eps.sort_by(|a, b| a.0.cmp(&b.0));
        eps
    }

    pub fn resolve_pop_ws_url(&self, pop_id: &str) -> Option<String> {
        let (host, port) = self.pop_endpoints.get(pop_id)?;
        let scheme = if *port != 443 && (is_loopback_host(host) || self.pop_plaintext.contains(pop_id)) {
            "ws"
        } else {
            "wss"
        };
        let formatted_host = format_url_host(host);
        Some(format!("{scheme}://{formatted_host}:{port}"))
    }

    pub fn anti_rollback_state(&self) -> &AntiRollbackState {
        &self.state
    }

    pub fn sync_anti_rollback_floor(&mut self, disk: &AntiRollbackState) {
        self.state.manifest_version = self.state.manifest_version.max(disk.manifest_version);
        self.state.last_applied_cmd_epoch = self
            .state
            .last_applied_cmd_epoch
            .max(disk.last_applied_cmd_epoch);
        self.state.last_applied_policy_version = self
            .state
            .last_applied_policy_version
            .max(disk.last_applied_policy_version);
        if self.state.pinned_root_vk_hex.is_none() {
            self.state.pinned_root_vk_hex = disk.pinned_root_vk_hex.clone();
        }
    }

    pub fn apply_manifest(
        &mut self,
        envelope: &SignedEnvelope,
        now_ms: u64,
    ) -> Result<PopManifest, TufError> {
        self.apply_manifest_inner(envelope, now_ms, false)
    }

    pub fn load_bootstrap_manifest(
        &mut self,
        envelope: &SignedEnvelope,
        now_ms: u64,
    ) -> Result<PopManifest, TufError> {
        self.apply_manifest_inner(envelope, now_ms, true)
    }

    fn apply_manifest_inner(
        &mut self,
        envelope: &SignedEnvelope,
        now_ms: u64,
        allow_equal_version: bool,
    ) -> Result<PopManifest, TufError> {
        let manifest: PopManifest = std::iter::once(&self.root_pub_key)
            .chain(self.extra_root_pub_keys.iter())
            .find_map(|vk| verify_and_decode(vk, DOMAIN_POP_MANIFEST, envelope).ok())
            .ok_or(TufError::InvalidSignature)?;
        if now_ms > manifest.expires_at_ms {
            return Err(TufError::ManifestExpired);
        }
        let is_rollback = if allow_equal_version {
            manifest.manifest_version < self.state.manifest_version
        } else {
            manifest.manifest_version <= self.state.manifest_version
        };
        if is_rollback {
            return Err(TufError::ManifestRollback);
        }

        let mut next_keys = HashMap::new();
        for DelegatedSigningKey {
            key_id,
            ed25519_pub_key,
            not_before_ms,
            expires_at_ms,
        } in &manifest.cmd_signing_keys
        {
            if let Ok(arr) = <[u8; 32]>::try_from(ed25519_pub_key.as_slice()) {
                if let Ok(vk) = VerifyingKey::from_bytes(&arr) {
                    next_keys.insert(key_id.clone(), (vk, *not_before_ms, *expires_at_ms));
                }
            }
        }

        self.known_pops = manifest.pops.iter().map(|p| p.pop_id.clone()).collect();
        self.pop_endpoints = manifest
            .pops
            .iter()
            .map(|p| (p.pop_id.clone(), (p.wss_host.clone(), p.port)))
            .collect();
        self.pop_regions = manifest
            .pops
            .iter()
            .filter(|p| !p.region_id.trim().is_empty())
            .map(|p| (p.pop_id.clone(), p.region_id.clone()))
            .collect();
        self.pop_pins = manifest
            .pops
            .iter()
            .filter(|p| !p.spki_pin_sha256.trim().is_empty())
            .map(|p| (p.pop_id.clone(), p.spki_pin_sha256.clone()))
            .collect();
        let mut next_plaintext = HashSet::new();
        for p in &manifest.pops {
            if !p.allow_plaintext {
                continue;
            }
            if !p.spki_pin_sha256.trim().is_empty() || p.port == 443 {
                tracing::warn!(
                    pop_id = %p.pop_id,
                    port = p.port,
                    "ignoring allow_plaintext on POP with spki_pin_sha256 or port 443; keeping TLS fail-closed"
                );
                continue;
            }
            next_plaintext.insert(p.pop_id.clone());
        }
        self.pop_plaintext = next_plaintext;
        self.delegated_keys = next_keys;
        self.state.manifest_version = manifest.manifest_version;
        Ok(manifest)
    }

    pub fn verify_command(
        &mut self,
        envelope: &SignedEnvelope,
        now_ms: u64,
    ) -> Result<ControlCommand, TufError> {
        let (vk, not_before, expires) = self
            .delegated_keys
            .get(&envelope.key_id)
            .ok_or_else(|| TufError::UnknownKeyId(envelope.key_id.clone()))?;
        if now_ms < *not_before || now_ms > *expires {
            return Err(TufError::SigningKeyExpired);
        }

        let cmd: ControlCommand = verify_and_decode(vk, DOMAIN_CONTROL_CMD, envelope)
            .map_err(|_| TufError::InvalidSignature)?;
        if cmd.instance_id != self.expected_instance_id
            || cmd.gw_pub_key.as_slice() != self.expected_gw_pub_key
        {
            return Err(TufError::TargetMismatch);
        }
        if now_ms > cmd.expires_at_ms {
            return Err(TufError::CommandExpired);
        }
        if cmd.cmd_epoch <= self.state.last_applied_cmd_epoch {
            return Err(TufError::CommandEpochReplay);
        }
        if let Some(Command::MigratePop(m)) = &cmd.command {
            if !self.known_pops.contains(&m.target_pop_id) {
                return Err(TufError::UntrustedTargetPop(m.target_pop_id.clone()));
            }
        }
        if let Some(Command::UpdatePolicy(up)) = &cmd.command {
            let parsed = SidecarRuntimePolicy::parse_and_clamp(&up.policy_json)
                .map_err(TufError::InvalidPolicy)?;
            let eff_ver = up.policy_version.max(parsed.policy_version);
            if eff_ver < self.state.last_applied_policy_version {
                return Err(TufError::PolicyRollback);
            }
            self.state.last_applied_policy_version = eff_ver;
        }
        self.state.last_applied_cmd_epoch = cmd.cmd_epoch;
        Ok(cmd)
    }

    pub fn verify_runtime_policy(
        &mut self,
        envelope: &SignedEnvelope,
        now_ms: u64,
    ) -> Result<SidecarRuntimePolicy, TufError> {
        let (vk, not_before, expires) = self
            .delegated_keys
            .get(&envelope.key_id)
            .ok_or_else(|| TufError::UnknownKeyId(envelope.key_id.clone()))?;
        if now_ms < *not_before || now_ms > *expires {
            return Err(TufError::SigningKeyExpired);
        }
        verify_envelope_raw(vk, DOMAIN_RUNTIME_POLICY, envelope)
            .map_err(|_| TufError::InvalidSignature)?;
        let raw_str = std::str::from_utf8(&envelope.payload_bytes)
            .map_err(|e| TufError::InvalidPolicy(e.to_string()))?;
        let policy = SidecarRuntimePolicy::parse_and_clamp(raw_str)
            .map_err(TufError::InvalidPolicy)?;
        if policy.policy_version < self.state.last_applied_policy_version {
            return Err(TufError::PolicyRollback);
        }
        self.state.last_applied_policy_version = policy.policy_version;
        Ok(policy)
    }

    pub fn verify_cached_policy_command(
        &self,
        envelope: &SignedEnvelope,
    ) -> Result<SidecarRuntimePolicy, TufError> {
        let (vk, _, _) = self
            .delegated_keys
            .get(&envelope.key_id)
            .ok_or_else(|| TufError::UnknownKeyId(envelope.key_id.clone()))?;
        let cmd: ControlCommand = verify_and_decode(vk, DOMAIN_CONTROL_CMD, envelope)
            .map_err(|_| TufError::InvalidSignature)?;
        if cmd.instance_id != self.expected_instance_id
            || cmd.gw_pub_key.as_slice() != self.expected_gw_pub_key
        {
            return Err(TufError::TargetMismatch);
        }
        let Some(Command::UpdatePolicy(up)) = cmd.command else {
            return Err(TufError::InvalidPolicy("cached command is not UpdatePolicy".into()));
        };
        let mut parsed = SidecarRuntimePolicy::parse_and_clamp(&up.policy_json)
            .map_err(TufError::InvalidPolicy)?;
        parsed.policy_version = up.policy_version.max(parsed.policy_version);
        if parsed.policy_version < self.state.last_applied_policy_version {
            return Err(TufError::PolicyRollback);
        }
        Ok(parsed)
    }
}

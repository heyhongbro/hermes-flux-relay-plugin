use std::net::SocketAddr;
use std::sync::Arc;

use ed25519_dalek::VerifyingKey;
use hermes_flux_relay_sidecar::identity::{SidecarIdentity, SidecarStateStore};
use hermes_flux_relay_sidecar::tunnel::{
    decode_base64, start_sidecar, start_sidecar_supervisor, SidecarConfig, SidecarSupervisorConfig,
};
use hermes_relay_protocol::wire::SignedEnvelope;
use prost::Message;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    tracing_subscriber::fmt::init();

    let instance_id = std::env::var("HERMES_RELAY_INSTANCE_ID")?;
    let gateway_addr: SocketAddr = std::env::var("HERMES_GATEWAY_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:18789".to_string())
        .parse()?;
    let state_dir = std::env::var("HERMES_RELAY_STATE_DIR")
        .unwrap_or_else(|_| ".hermes-relay-state".to_string());
    let root_vk_hex = match option_env!("HERMES_RELAY_PINNED_ROOT_VK_HEX") {
        Some(pinned) => {
            if let Ok(env_vk) = std::env::var("HERMES_RELAY_ROOT_VK_HEX") {
                if !env_vk.trim().eq_ignore_ascii_case(pinned.trim()) {
                    return Err("HERMES_RELAY_ROOT_VK_HEX does not match pinned TUF root key".into());
                }
            }
            pinned.trim().to_string()
        }
        None => std::env::var("HERMES_RELAY_ROOT_VK_HEX")?,
    };
    let root_vk_arr: [u8; 32] = hex::decode(root_vk_hex)?
        .try_into()
        .map_err(|_| "expected 32-byte root pubkey")?;
    let root_verifying_key = VerifyingKey::from_bytes(&root_vk_arr)?;

    let identity = match (
        std::env::var("HERMES_RELAY_ED25519_SEED_HEX").ok(),
        std::env::var("HERMES_RELAY_X25519_SEED_HEX").ok(),
    ) {
        (Some(ed_hex), Some(x_hex)) => {
            let ed_seed: [u8; 32] = hex::decode(ed_hex)?
                .try_into()
                .map_err(|_| "expected 32-byte Ed25519 seed")?;
            let x_seed: [u8; 32] = hex::decode(x_hex)?
                .try_into()
                .map_err(|_| "expected 32-byte X25519 seed")?;
            Arc::new(SidecarIdentity::from_seeds(ed_seed, x_seed))
        }
        _ => Arc::new(SidecarIdentity::generate()),
    };
    let state_store = Arc::new(SidecarStateStore::new(state_dir)?);
    let gateway_token = std::env::var("HERMES_RELAY_GATEWAY_TOKEN")
        .ok()
        .filter(|s| !s.trim().is_empty());

    if let Ok(control_plane_url) = std::env::var("HERMES_RELAY_CONTROL_PLANE_URL") {
        let manifest_b64 = std::env::var("HERMES_RELAY_POP_MANIFEST_B64")?;
        let manifest_raw = decode_base64(&manifest_b64).ok_or("invalid HERMES_RELAY_POP_MANIFEST_B64")?;
        let initial_manifest = SignedEnvelope::decode(manifest_raw.as_slice())?;
        let heartbeat_interval_ms: u64 = std::env::var("HERMES_RELAY_HEARTBEAT_MS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(3000);
        let blackhole_timeout_ms: u64 = std::env::var("HERMES_RELAY_BLACKHOLE_TIMEOUT_MS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(12000);

        let _sup = start_sidecar_supervisor(SidecarSupervisorConfig {
            instance_id,
            control_plane_url,
            gateway_token,
            gateway_addr,
            identity,
            state_store,
            root_verifying_key,
            initial_manifest,
            heartbeat_interval_ms,
            blackhole_timeout_ms,
        })
        .await?;
        tokio::signal::ctrl_c().await?;
        return Ok(());
    }

    let pop_ws_url = std::env::var("HERMES_RELAY_POP_WS_URL")?;
    let pop_ticket_hex = std::env::var("HERMES_RELAY_POP_TICKET_HEX")?;
    let pop_ticket = hex::decode(pop_ticket_hex)?;

    let _handle = start_sidecar(SidecarConfig {
        instance_id,
        pop_ws_url,
        pop_ticket,
        gateway_addr,
        identity,
        state_store,
        root_verifying_key,
        initial_manifest: None,
        control_plane_url: None,
        gateway_token,
    })
    .await?;

    tokio::signal::ctrl_c().await?;
    Ok(())
}

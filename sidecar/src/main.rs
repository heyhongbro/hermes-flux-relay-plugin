use std::net::SocketAddr;
use std::sync::Arc;

use ed25519_dalek::VerifyingKey;
use hermes_flux_relay_sidecar::identity::{SidecarIdentity, SidecarStateStore};
use hermes_flux_relay_sidecar::tunnel::{start_sidecar, SidecarConfig};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    tracing_subscriber::fmt::init();

    let instance_id = std::env::var("HERMES_RELAY_INSTANCE_ID")?;
    let pop_ws_url = std::env::var("HERMES_RELAY_POP_WS_URL")?;
    let pop_ticket_hex = std::env::var("HERMES_RELAY_POP_TICKET_HEX")?;
    let pop_ticket = hex::decode(pop_ticket_hex)?;
    let gateway_addr: SocketAddr = std::env::var("HERMES_GATEWAY_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:18789".to_string())
        .parse()?;
    let state_dir = std::env::var("HERMES_RELAY_STATE_DIR")
        .unwrap_or_else(|_| ".hermes-relay-state".to_string());
    let root_vk_hex = std::env::var("HERMES_RELAY_ROOT_VK_HEX")?;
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

    let _handle = start_sidecar(SidecarConfig {
        instance_id,
        pop_ws_url,
        pop_ticket,
        gateway_addr,
        identity,
        state_store,
        root_verifying_key,
        initial_manifest: None,
    })
    .await?;

    tokio::signal::ctrl_c().await?;
    Ok(())
}

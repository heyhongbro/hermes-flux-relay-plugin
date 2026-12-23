use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use ed25519_dalek::VerifyingKey;
use hermes_flux_relay_sidecar::identity::{SidecarIdentity, SidecarStateStore};
use hermes_flux_relay_sidecar::telemetry::{
    install_panic_hook, is_telemetry_effectively_enabled, take_pending_crash_report,
    SharedRuntimeDiag, SidecarTelemetryCollector,
};
use hermes_flux_relay_sidecar::tunnel::{
    decode_base64, send_telemetry_startup_ping, start_sidecar,
    start_sidecar_supervisor_with_options, SidecarConfig, SidecarSupervisorConfig,
    SupervisorOptions,
};
use hermes_relay_protocol::wire::SignedEnvelope;
use prost::Message;
use tokio::io::AsyncReadExt;

const EXIT_CODE_TERMINAL_STOP: i32 = 78;
const DEFAULT_PLUGIN_MANIFEST_POLL_MS: u64 = 3_000;

fn resolve_watch_plugin_manifest(env_val: Option<&str>) -> Option<PathBuf> {
    let trimmed = env_val.map(str::trim).filter(|s| !s.is_empty())?;
    let path = PathBuf::from(trimmed);
    if path.exists() {
        Some(path)
    } else {
        None
    }
}

async fn wait_plugin_manifest_removed_with<F, Fut>(mut exists: F, interval: std::time::Duration)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = std::io::Result<bool>>,
{
    let mut missing_streak: u32 = 0;
    loop {
        tokio::time::sleep(interval).await;
        match exists().await {
            Ok(false) => {
                missing_streak = missing_streak.saturating_add(1);
                if missing_streak >= 2 {
                    return;
                }
            }
            Ok(true) => {
                missing_streak = 0;
            }
            Err(_) => {}
        }
    }
}

async fn wait_plugin_manifest_removed(path: PathBuf, interval: std::time::Duration) {
    wait_plugin_manifest_removed_with(
        move || {
            let p = path.clone();
            async move { tokio::fs::try_exists(&p).await }
        },
        interval,
    )
    .await;
}

async fn wait_stdin_eof() {
    let mut stdin = tokio::io::stdin();
    let mut buf = [0u8; 64];
    loop {
        match stdin.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
    }
}

async fn wait_shutdown_signal(
    watch_stdin_eof: bool,
    watch_plugin_manifest: Option<(PathBuf, std::time::Duration)>,
) -> &'static str {
    #[cfg(unix)]
    let mut term_sig =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();

    tokio::select! {
        _ = tokio::signal::ctrl_c() => "ctrl_c",
        _ = async {
            #[cfg(unix)]
            {
                if let Some(ref mut sig) = term_sig {
                    sig.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            }
            #[cfg(not(unix))]
            {
                std::future::pending::<()>().await;
            }
        } => "sigterm",
        _ = async {
            if watch_stdin_eof {
                wait_stdin_eof().await;
            } else {
                std::future::pending::<()>().await;
            }
        } => "stdin_eof",
        _ = async {
            if let Some((path, interval)) = watch_plugin_manifest {
                wait_plugin_manifest_removed(path, interval).await;
            } else {
                std::future::pending::<()>().await;
            }
        } => "plugin_uninstalled",
    }
}

fn resolve_root_vk_hex(
    pinned: Option<&str>,
    env_vk: Option<&str>,
) -> Result<String, &'static str> {
    let pinned_non_empty = pinned.map(str::trim).filter(|s| !s.is_empty());
    let env_non_empty = env_vk.map(str::trim).filter(|s| !s.is_empty());
    match pinned_non_empty {
        Some(p) => {
            if let Some(ev) = env_non_empty {
                if !ev.eq_ignore_ascii_case(p) {
                    return Err("HERMES_RELAY_ROOT_VK_HEX does not match pinned TUF root key");
                }
            }
            Ok(p.to_string())
        }
        None => env_non_empty
            .map(ToString::to_string)
            .ok_or("HERMES_RELAY_ROOT_VK_HEX is required when no TUF root key is pinned"),
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    tracing_subscriber::fmt::init();

    let watch_stdin_eof = std::env::var("HERMES_RELAY_WATCH_STDIN_EOF").as_deref() == Ok("1");
    let manifest_poll_ms = std::env::var("HERMES_RELAY_WATCH_PLUGIN_INTERVAL_MS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(|v| v.clamp(50, 60_000))
        .unwrap_or(DEFAULT_PLUGIN_MANIFEST_POLL_MS);
    let watch_plugin_manifest = resolve_watch_plugin_manifest(
        std::env::var("HERMES_RELAY_WATCH_PLUGIN_MANIFEST").ok().as_deref(),
    )
    .map(|p| (p, std::time::Duration::from_millis(manifest_poll_ms)));
    let instance_id = std::env::var("HERMES_RELAY_INSTANCE_ID")?;
    let gateway_addr: SocketAddr = std::env::var("HERMES_GATEWAY_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:9119".to_string())
        .parse()?;
    let state_dir = std::env::var("HERMES_RELAY_STATE_DIR")
        .unwrap_or_else(|_| ".hermes-relay-state".to_string());
    let root_vk_hex = resolve_root_vk_hex(
        option_env!("HERMES_RELAY_PINNED_ROOT_VK_HEX"),
        std::env::var("HERMES_RELAY_ROOT_VK_HEX").ok().as_deref(),
    )?;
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
    let state_dir_path = PathBuf::from(&state_dir);
    let state_store = Arc::new(SidecarStateStore::new(state_dir)?);
    let telemetry_enabled = is_telemetry_effectively_enabled();
    let telemetry_id = std::env::var("HERMES_RELAY_TELEMETRY_ID")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let shared_diag = Arc::new(Mutex::new(SharedRuntimeDiag::default()));
    if telemetry_enabled {
        install_panic_hook(state_dir_path.clone(), Arc::clone(&shared_diag));
    }
    let gateway_token = std::env::var("HERMES_RELAY_GATEWAY_TOKEN")
        .ok()
        .filter(|s| !s.trim().is_empty());

    if let Ok(control_plane_url) = std::env::var("HERMES_RELAY_CONTROL_PLANE_URL") {
        let manifest_b64 = std::env::var("HERMES_RELAY_POP_MANIFEST_B64")?;
        let manifest_raw = decode_base64(&manifest_b64).ok_or("invalid HERMES_RELAY_POP_MANIFEST_B64")?;
        let initial_manifest = SignedEnvelope::decode(manifest_raw.as_slice())?;
        let hb_override_ms: Option<u64> = std::env::var("HERMES_RELAY_HEARTBEAT_MS")
            .ok()
            .and_then(|v| v.parse().ok())
            .filter(|&v| v > 0);
        let bh_override_ms: Option<u64> = std::env::var("HERMES_RELAY_BLACKHOLE_TIMEOUT_MS")
            .ok()
            .and_then(|v| v.parse().ok())
            .filter(|&v| v > 0);
        let preferred_pop_id = std::env::var("HERMES_RELAY_PREFERRED_POP")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());
        let preferred_region = std::env::var("HERMES_RELAY_PREFERRED_REGION")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());

        let telemetry_collector = SidecarTelemetryCollector::new(
            Some(control_plane_url.clone()),
            telemetry_id.clone(),
            telemetry_enabled,
        );
        let had_pending_crash = if telemetry_enabled {
            if let Some(crash) = take_pending_crash_report(&state_dir_path) {
                telemetry_collector.record_pending_crash(crash);
                true
            } else {
                false
            }
        } else {
            let _ = take_pending_crash_report(&state_dir_path);
            false
        };

        let sup = start_sidecar_supervisor_with_options(
            SidecarSupervisorConfig {
                instance_id,
                control_plane_url: control_plane_url.clone(),
                gateway_token,
                gateway_addr,
                identity,
                state_store,
                root_verifying_key,
                initial_manifest,
                heartbeat_interval_ms: hb_override_ms.unwrap_or(0),
                blackhole_timeout_ms: bh_override_ms.unwrap_or(0),
                preferred_pop_id,
                preferred_region,
            },
            SupervisorOptions {
                hb_override_ms,
                bh_override_ms,
                telemetry: Some(Arc::clone(&telemetry_collector)),
                shared_diag: Some(Arc::clone(&shared_diag)),
                skip_cold_start_probe_if_unseeded: true,
                ..Default::default()
            },
        )
        .await?;

        let (tel_shutdown_tx, tel_shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        telemetry_collector.spawn_flush_loop(sup.policy_watch(), tel_shutdown_rx);

        if telemetry_enabled {
            if had_pending_crash {
                let pol = sup.current_policy();
                let tc = Arc::clone(&telemetry_collector);
                tokio::spawn(async move {
                    tc.flush_now(pol.telemetry.max_unique_errors_per_flush, pol.telemetry.include_backtrace)
                        .await;
                });
            }
            if let Some(anon_id) = telemetry_id {
                let cp_for_ping = control_plane_url;
                tokio::spawn(async move {
                    send_telemetry_startup_ping(&cp_for_ping, &anon_id).await;
                });
            }
        }
        tokio::select! {
            sig_reason = wait_shutdown_signal(watch_stdin_eof, watch_plugin_manifest.clone()) => {
                tracing::info!(reason = sig_reason, "sidecar shutting down cleanly");
                let _ = tel_shutdown_tx.send(());
                sup.shutdown();
                if sig_reason == "plugin_uninstalled" {
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    std::process::exit(EXIT_CODE_TERMINAL_STOP);
                }
                return Ok(());
            }
            term_reason = async {
                match sup.wait_terminal_stop().await {
                    Some(reason) => reason,
                    None => std::future::pending::<String>().await,
                }
            } => {
                tracing::error!(reason = %term_reason, "sidecar stopping with terminal exit code");
                let _ = tel_shutdown_tx.send(());
                sup.shutdown();
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                std::process::exit(EXIT_CODE_TERMINAL_STOP);
            }
        }
    }

    let pop_ws_url = std::env::var("HERMES_RELAY_POP_WS_URL")?;
    let pop_ticket_hex = std::env::var("HERMES_RELAY_POP_TICKET_HEX")?;
    let pop_ticket = hex::decode(pop_ticket_hex)?;

    let handle = start_sidecar(SidecarConfig {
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

    let sig_reason = wait_shutdown_signal(watch_stdin_eof, watch_plugin_manifest).await;
    tracing::info!(reason = sig_reason, "direct sidecar shutting down cleanly");
    handle.shutdown();
    if sig_reason == "plugin_uninstalled" {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        std::process::exit(EXIT_CODE_TERMINAL_STOP);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::resolve_root_vk_hex;

    const SAMPLE_VK: &str = "544f352904f8fec9b4f1a633402fbb6240c232050559edea4a6be4cb0757416e";

    #[test]
    fn empty_or_whitespace_compile_time_pin_falls_back_to_runtime_env() {
        assert_eq!(
            resolve_root_vk_hex(Some(""), Some(SAMPLE_VK)).unwrap(),
            SAMPLE_VK
        );
        assert_eq!(
            resolve_root_vk_hex(Some("   \n"), Some(SAMPLE_VK)).unwrap(),
            SAMPLE_VK
        );
    }

    #[test]
    fn resolve_watch_plugin_manifest_requires_existing_file_at_boot() {
        let dir = std::env::temp_dir().join(format!(
            "hermes-relay-manifest-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let manifest = dir.join("plugin.yaml");

        assert!(super::resolve_watch_plugin_manifest(None).is_none());
        assert!(super::resolve_watch_plugin_manifest(Some("   ")).is_none());
        assert!(super::resolve_watch_plugin_manifest(Some(manifest.to_str().unwrap())).is_none());

        std::fs::write(&manifest, "name: hermes-flux-relay\n").unwrap();
        let resolved = super::resolve_watch_plugin_manifest(Some(manifest.to_str().unwrap()));
        assert_eq!(resolved, Some(manifest));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(start_paused = true)]
    async fn wait_plugin_manifest_removed_debounces_transient_and_triggers_on_confirm() {
        use std::sync::{Arc, Mutex};
        use std::collections::VecDeque;

        let seq = Arc::new(Mutex::new(VecDeque::from([
            Ok(false), // 1st miss
            Ok(true),  // restore resets streak
            Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "busy")), // transient err ignored
            Ok(false), // 1st miss after reset (must NOT finish!)
            Ok(false), // 2nd consecutive miss -> finishes
        ])));
        let interval = std::time::Duration::from_millis(20);
        let seq_clone = Arc::clone(&seq);
        let handle = tokio::spawn(async move {
            super::wait_plugin_manifest_removed_with(
                move || {
                    let next = seq_clone.lock().unwrap().pop_front().unwrap_or(Ok(false));
                    async move { next }
                },
                interval,
            )
            .await;
        });

        // Let the spawned task register its initial sleep before advancing fake time
        tokio::task::yield_now().await;
        for step in 1..=4 {
            tokio::time::advance(interval).await;
            tokio::task::yield_now().await;
            assert!(!handle.is_finished(), "must not trigger shutdown at step {step}");
        }
        tokio::time::advance(interval).await;
        tokio::task::yield_now().await;
        assert!(handle.is_finished(), "2nd consecutive miss must trigger shutdown");
        handle.await.unwrap();

        // Also smoke-test the real filesystem wrapper completes once the file is removed
        let dir = std::env::temp_dir().join(format!(
            "hermes-relay-manifest-wait-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let manifest = dir.join("plugin.yaml");
        std::fs::write(&manifest, "name: hermes-flux-relay\n").unwrap();
        std::fs::remove_file(&manifest).unwrap();
        let real_handle = tokio::spawn(super::wait_plugin_manifest_removed(
            manifest,
            std::time::Duration::from_millis(5),
        ));
        let mut ticks = 0;
        while !real_handle.is_finished() && ticks < 200 {
            tokio::task::yield_now().await;
            tokio::time::advance(std::time::Duration::from_millis(5)).await;
            tokio::task::yield_now().await;
            ticks += 1;
        }
        assert!(real_handle.is_finished(), "real fs wrapper must finish after removal");
        real_handle.await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn non_empty_pin_accepts_case_insensitive_match_or_absent_env() {
        assert_eq!(
            resolve_root_vk_hex(Some(SAMPLE_VK), Some(&SAMPLE_VK.to_uppercase())).unwrap(),
            SAMPLE_VK
        );
        assert_eq!(
            resolve_root_vk_hex(Some(SAMPLE_VK), None).unwrap(),
            SAMPLE_VK
        );
    }

    #[test]
    fn non_empty_pin_rejects_mismatched_runtime_env() {
        let err = resolve_root_vk_hex(Some(SAMPLE_VK), Some("deadbeef")).unwrap_err();
        assert_eq!(err, "HERMES_RELAY_ROOT_VK_HEX does not match pinned TUF root key");
    }

    #[test]
    fn missing_both_pin_and_runtime_env_fails() {
        assert!(resolve_root_vk_hex(None, None).is_err());
        assert!(resolve_root_vk_hex(Some(""), Some("  ")).is_err());
    }
}

use serde::{Deserialize, Serialize};

pub const MAX_POLICY_JSON_BYTES: usize = 16 * 1024;
pub const POP_GATEWAY_IDLE_READ_TIMEOUT_MS: u64 = 180_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeMode {
    PassiveOnly,
    Hybrid,
    Disabled,
}

impl Default for ProbeMode {
    fn default() -> Self {
        Self::PassiveOnly
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeMethod {
    HttpPingKeepalive,
    WsUpgrade,
}

impl Default for ProbeMethod {
    fn default() -> Self {
        Self::HttpPingKeepalive
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicySource {
    ControlPlaneLive,
    ControlPlaneCached,
    LocalFallback,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TelemetryPolicy {
    pub enabled: bool,
    pub flush_interval_sec: u64,
    pub max_unique_errors_per_flush: usize,
    pub include_backtrace: bool,
    pub perf_sample_interval_sec: u64,
}

impl Default for TelemetryPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            flush_interval_sec: 900,
            max_unique_errors_per_flush: 20,
            include_backtrace: true,
            perf_sample_interval_sec: 60,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SidecarRuntimePolicy {
    pub policy_version: u64,
    pub idle_heartbeat_ms: u64,
    pub idle_blackhole_timeout_ms: u64,
    pub active_heartbeat_ms: u64,
    pub active_blackhole_timeout_ms: u64,
    pub active_grace_window_ms: u64,
    pub heartbeat_jitter_pct: u8,
    pub ping_timeout_ms: u64,
    pub suppress_heartbeat_on_traffic: bool,
    pub rtt_sample_floor_ms: u64,

    pub probe_mode: ProbeMode,
    pub degraded_rtt_threshold_ms: u32,
    pub degraded_consecutive_rtt_count: u8,
    pub health_window_size: usize,
    pub degraded_loss_count_in_window: usize,
    pub all_bad_backoff_schedule_sec: Vec<u64>,
    pub min_reprobe_interval_sec: u64,
    pub good_rtt_skip_ms: u32,
    pub periodic_reprobe_interval_sec: u64,
    pub periodic_reprobe_jitter_pct: u8,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe_candidate_pop_ids: Option<Vec<String>>,
    pub max_probe_candidates: usize,
    pub probe_method: ProbeMethod,
    pub probe_samples: usize,
    pub probe_single_timeout_ms: u64,
    pub probe_total_timeout_ms: u64,
    pub probe_concurrency: usize,
    pub allow_probe_when_active: bool,

    pub migrate_min_delta_ms: u32,
    pub migrate_max_rtt_ratio: f64,
    pub migrate_required_streak: u8,
    pub proactive_switch_cooldown_sec: u64,
    pub migrate_require_idle: bool,

    pub max_session_sec: u64,
    pub max_session_jitter_sec: u64,
    pub rotation_busy_retry_sec: u64,
    pub rotation_reprobe: bool,
    pub reconnect_backoff_schedule_ms: Vec<u64>,
    pub reconnect_jitter_pct: u8,

    pub telemetry: TelemetryPolicy,
}

impl Default for SidecarRuntimePolicy {
    fn default() -> Self {
        Self::local_fallback()
    }
}

impl SidecarRuntimePolicy {
    pub fn local_fallback() -> Self {
        Self {
            policy_version: 0,
            idle_heartbeat_ms: 45_000,
            idle_blackhole_timeout_ms: 105_000,
            active_heartbeat_ms: 10_000,
            active_blackhole_timeout_ms: 30_000,
            active_grace_window_ms: 30_000,
            heartbeat_jitter_pct: 15,
            ping_timeout_ms: 5_000,
            suppress_heartbeat_on_traffic: true,
            rtt_sample_floor_ms: 60_000,

            probe_mode: ProbeMode::PassiveOnly,
            degraded_rtt_threshold_ms: 150,
            degraded_consecutive_rtt_count: 3,
            health_window_size: 5,
            degraded_loss_count_in_window: 2,
            all_bad_backoff_schedule_sec: vec![300, 900, 1800, 3600],
            min_reprobe_interval_sec: 120,
            good_rtt_skip_ms: 80,
            periodic_reprobe_interval_sec: 0,
            periodic_reprobe_jitter_pct: 20,

            probe_candidate_pop_ids: None,
            max_probe_candidates: 3,
            probe_method: ProbeMethod::HttpPingKeepalive,
            probe_samples: 3,
            probe_single_timeout_ms: 1_500,
            probe_total_timeout_ms: 5_000,
            probe_concurrency: 4,
            allow_probe_when_active: false,

            migrate_min_delta_ms: 50,
            migrate_max_rtt_ratio: 0.65,
            migrate_required_streak: 1,
            proactive_switch_cooldown_sec: 1_800,
            migrate_require_idle: true,

            max_session_sec: 86_400,
            max_session_jitter_sec: 7_200,
            rotation_busy_retry_sec: 60,
            rotation_reprobe: false,
            reconnect_backoff_schedule_ms: vec![1_000, 2_000, 5_000, 15_000, 30_000, 60_000],
            reconnect_jitter_pct: 25,

            telemetry: TelemetryPolicy::default(),
        }
    }

    pub fn parse_and_clamp(json_str: &str) -> Result<Self, String> {
        if json_str.len() > MAX_POLICY_JSON_BYTES {
            return Err("runtime policy JSON exceeds 16KB limit".into());
        }
        let parsed: Self = serde_json::from_str(json_str).map_err(|e| format!("invalid runtime policy JSON: {e}"))?;
        Ok(parsed.clamp())
    }

    pub fn clamp(mut self) -> Self {
        self.idle_heartbeat_ms = self.idle_heartbeat_ms.clamp(10_000, 120_000);
        self.idle_blackhole_timeout_ms = self
            .idle_blackhole_timeout_ms
            .clamp(15_000, 300_000)
            .max(self.idle_heartbeat_ms.saturating_mul(2));
        self.active_heartbeat_ms = self.active_heartbeat_ms.clamp(3_000, 60_000);
        self.active_blackhole_timeout_ms = self
            .active_blackhole_timeout_ms
            .clamp(8_000, 120_000)
            .max(self.active_heartbeat_ms.saturating_mul(2));
        self.active_grace_window_ms = self.active_grace_window_ms.clamp(5_000, 300_000);
        self.heartbeat_jitter_pct = self.heartbeat_jitter_pct.min(30);
        self.ping_timeout_ms = self
            .ping_timeout_ms
            .clamp(1_000, (self.active_heartbeat_ms / 2).max(1_000));
        self.rtt_sample_floor_ms = self.rtt_sample_floor_ms.clamp(10_000, 300_000);

        self.degraded_rtt_threshold_ms = self.degraded_rtt_threshold_ms.clamp(50, 5_000);
        self.degraded_consecutive_rtt_count = self.degraded_consecutive_rtt_count.clamp(1, 20);
        self.health_window_size = self.health_window_size.clamp(3, 20);
        self.degraded_loss_count_in_window = self
            .degraded_loss_count_in_window
            .clamp(1, self.health_window_size.min(10));
        self.all_bad_backoff_schedule_sec = if self.all_bad_backoff_schedule_sec.is_empty() {
            vec![300, 900, 1800, 3600]
        } else {
            self.all_bad_backoff_schedule_sec
                .into_iter()
                .take(6)
                .map(|v| v.clamp(60, 86_400))
                .collect()
        };
        self.min_reprobe_interval_sec = self.min_reprobe_interval_sec.clamp(60, 3_600);
        self.good_rtt_skip_ms = self.good_rtt_skip_ms.min(1_000);
        self.periodic_reprobe_interval_sec = if self.periodic_reprobe_interval_sec == 0 {
            if self.probe_mode == ProbeMode::Hybrid {
                21_600
            } else {
                0
            }
        } else {
            self.periodic_reprobe_interval_sec.clamp(600, 604_800)
        };
        self.periodic_reprobe_jitter_pct = self.periodic_reprobe_jitter_pct.min(40);

        self.max_probe_candidates = self.max_probe_candidates.clamp(1, 8);
        if let Some(ref mut ids) = self.probe_candidate_pop_ids {
            ids.retain(|s| {
                let t = s.trim();
                !t.is_empty() && t.len() <= 48
            });
            ids.truncate(self.max_probe_candidates);
        }
        self.probe_samples = self.probe_samples.clamp(1, 5);
        self.probe_single_timeout_ms = self.probe_single_timeout_ms.clamp(300, 5_000);
        self.probe_total_timeout_ms = self
            .probe_total_timeout_ms
            .clamp(500, 10_000)
            .max(self.probe_single_timeout_ms);
        self.probe_concurrency = self.probe_concurrency.clamp(1, 4);

        self.migrate_min_delta_ms = self.migrate_min_delta_ms.clamp(10, 1_000);
        self.migrate_max_rtt_ratio = if self.migrate_max_rtt_ratio.is_finite() {
            self.migrate_max_rtt_ratio.clamp(0.30, 0.95)
        } else {
            0.65
        };
        self.migrate_required_streak = self.migrate_required_streak.clamp(1, 10);
        self.proactive_switch_cooldown_sec = self.proactive_switch_cooldown_sec.clamp(60, 86_400);

        self.max_session_sec = self.max_session_sec.clamp(3_600, 604_800);
        let max_allowed_jitter = (self.max_session_sec / 4).max(60);
        self.max_session_jitter_sec = self.max_session_jitter_sec.clamp(60, max_allowed_jitter);
        self.rotation_busy_retry_sec = self.rotation_busy_retry_sec.clamp(10, 600);
        self.reconnect_backoff_schedule_ms = if self.reconnect_backoff_schedule_ms.is_empty() {
            vec![1_000, 2_000, 5_000, 15_000, 30_000, 60_000]
        } else {
            self.reconnect_backoff_schedule_ms
                .into_iter()
                .take(8)
                .map(|v| v.clamp(250, 300_000))
                .collect()
        };
        self.reconnect_jitter_pct = self.reconnect_jitter_pct.min(50);

        self.telemetry.flush_interval_sec = self.telemetry.flush_interval_sec.clamp(60, 86_400);
        self.telemetry.max_unique_errors_per_flush =
            self.telemetry.max_unique_errors_per_flush.clamp(1, 50);
        self.telemetry.perf_sample_interval_sec =
            self.telemetry.perf_sample_interval_sec.clamp(10, 3_600);

        self
    }

    pub fn should_migrate_by_hysteresis(&self, current_rtt_ms: u32, candidate_rtt_ms: u32) -> bool {
        candidate_rtt_ms.saturating_add(self.migrate_min_delta_ms) <= current_rtt_ms
            && (candidate_rtt_ms as f64) <= (current_rtt_ms as f64) * self.migrate_max_rtt_ratio
    }
}

#[cfg(test)]
mod tests {
    use super::SidecarRuntimePolicy;

    #[test]
    fn local_fallback_uses_parallel_probe_defaults() {
        let pol = SidecarRuntimePolicy::local_fallback();
        assert_eq!(pol.probe_concurrency, 4);
        assert_eq!(pol.probe_total_timeout_ms, 5_000);
        assert_eq!(pol.degraded_rtt_threshold_ms, 150);
    }
}

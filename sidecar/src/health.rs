use std::collections::VecDeque;
use std::time::Duration;
use tokio::time::Instant;

use crate::policy::{ProbeMode, SidecarRuntimePolicy};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HealthTriggerReason {
    Healthy,
    HighRtt,
    PingTimeout,
    SuppressedByBackoff,
    SuppressedByMinCooldown,
    Disabled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HealthDecision {
    pub degraded: bool,
    pub reason: HealthTriggerReason,
    pub consecutive_high_rtt: u8,
    pub loss_count_in_window: usize,
}

/// Passive tunnel health monitor modeled after client `RouteHealthMonitor`.
/// Consumes existing PingPong RTT samples and per-ping timeout failures without
/// sending extra background traffic.
pub struct TunnelHealthMonitor {
    probe_mode: ProbeMode,
    high_rtt_ms: u32,
    consecutive_high_rtt_count: u8,
    window_size: usize,
    loss_trigger_count: usize,
    backoff_schedule_sec: Vec<u64>,
    min_reprobe_interval_sec: u64,
    proactive_switch_cooldown_sec: u64,

    window: VecDeque<bool>,
    consecutive_high_rtt: u8,
    all_bad_failure_count: u32,
    backoff_until: Option<Instant>,
    last_reprobe_at: Option<Instant>,
    last_switch_at: Option<Instant>,
}

impl TunnelHealthMonitor {
    pub fn new(policy: &SidecarRuntimePolicy) -> Self {
        Self {
            probe_mode: policy.probe_mode,
            high_rtt_ms: policy.degraded_rtt_threshold_ms,
            consecutive_high_rtt_count: policy.degraded_consecutive_rtt_count,
            window_size: policy.health_window_size.max(1),
            loss_trigger_count: policy.degraded_loss_count_in_window.max(1),
            backoff_schedule_sec: policy.all_bad_backoff_schedule_sec.clone(),
            min_reprobe_interval_sec: policy.min_reprobe_interval_sec,
            proactive_switch_cooldown_sec: policy.proactive_switch_cooldown_sec,
            window: VecDeque::with_capacity(policy.health_window_size.max(1)),
            consecutive_high_rtt: 0,
            all_bad_failure_count: 0,
            backoff_until: None,
            last_reprobe_at: None,
            last_switch_at: None,
        }
    }

    pub fn update_policy(&mut self, policy: &SidecarRuntimePolicy) {
        self.probe_mode = policy.probe_mode;
        self.high_rtt_ms = policy.degraded_rtt_threshold_ms;
        self.consecutive_high_rtt_count = policy.degraded_consecutive_rtt_count;
        self.window_size = policy.health_window_size.max(1);
        self.loss_trigger_count = policy.degraded_loss_count_in_window.max(1);
        self.backoff_schedule_sec = policy.all_bad_backoff_schedule_sec.clone();
        self.min_reprobe_interval_sec = policy.min_reprobe_interval_sec;
        self.proactive_switch_cooldown_sec = policy.proactive_switch_cooldown_sec;
        while self.window.len() > self.window_size {
            self.window.pop_front();
        }
    }

    pub fn record_sample(&mut self, ok: bool, rtt_ms: Option<u32>, now: Instant) -> HealthDecision {
        if self.probe_mode == ProbeMode::Disabled {
            return HealthDecision {
                degraded: false,
                reason: HealthTriggerReason::Disabled,
                consecutive_high_rtt: 0,
                loss_count_in_window: 0,
            };
        }

        if self.window.len() >= self.window_size {
            self.window.pop_front();
        }
        self.window.push_back(ok);

        if ok && rtt_ms.is_some_and(|ms| ms > self.high_rtt_ms) {
            self.consecutive_high_rtt = self.consecutive_high_rtt.saturating_add(1);
        } else {
            self.consecutive_high_rtt = 0;
        }

        let loss_count_in_window = self.window.iter().filter(|&&v| !v).count();
        let loss_triggered = loss_count_in_window >= self.loss_trigger_count;
        let high_rtt_triggered = self.consecutive_high_rtt >= self.consecutive_high_rtt_count;

        if !loss_triggered && !high_rtt_triggered {
            return HealthDecision {
                degraded: false,
                reason: HealthTriggerReason::Healthy,
                consecutive_high_rtt: self.consecutive_high_rtt,
                loss_count_in_window,
            };
        }

        if let Some(last_rep) = self.last_reprobe_at {
            if now.saturating_duration_since(last_rep)
                < Duration::from_secs(self.min_reprobe_interval_sec)
            {
                return HealthDecision {
                    degraded: false,
                    reason: HealthTriggerReason::SuppressedByMinCooldown,
                    consecutive_high_rtt: self.consecutive_high_rtt,
                    loss_count_in_window,
                };
            }
        }

        if !loss_triggered {
            if let Some(until) = self.backoff_until {
                if now < until {
                    return HealthDecision {
                        degraded: false,
                        reason: HealthTriggerReason::SuppressedByBackoff,
                        consecutive_high_rtt: self.consecutive_high_rtt,
                        loss_count_in_window,
                    };
                }
            }
        }

        HealthDecision {
            degraded: true,
            reason: if loss_triggered {
                HealthTriggerReason::PingTimeout
            } else {
                HealthTriggerReason::HighRtt
            },
            consecutive_high_rtt: self.consecutive_high_rtt,
            loss_count_in_window,
        }
    }

    pub fn in_switch_cooldown(&self, now: Instant) -> bool {
        self.last_switch_at.is_some_and(|t| {
            now.saturating_duration_since(t)
                < Duration::from_secs(self.proactive_switch_cooldown_sec)
        })
    }

    pub fn mark_reprobe_checked_non_failed(&mut self, now: Instant) {
        self.last_reprobe_at = Some(now);
        self.window.clear();
        self.consecutive_high_rtt = 0;
    }

    pub fn record_reprobe_outcome(&mut self, switched: bool, now: Instant) {
        self.last_reprobe_at = Some(now);
        self.window.clear();
        self.consecutive_high_rtt = 0;
        if switched {
            self.all_bad_failure_count = 0;
            self.backoff_until = None;
            self.last_switch_at = Some(now);
        } else {
            self.all_bad_failure_count = self.all_bad_failure_count.saturating_add(1);
            let idx = (self.all_bad_failure_count as usize - 1)
                .min(self.backoff_schedule_sec.len().saturating_sub(1));
            let delay_secs = self.backoff_schedule_sec.get(idx).copied().unwrap_or(300);
            self.backoff_until = Some(now + Duration::from_secs(delay_secs));
        }
    }

    pub fn on_network_or_session_reset(&mut self) {
        self.window.clear();
        self.consecutive_high_rtt = 0;
        self.all_bad_failure_count = 0;
        self.backoff_until = None;
        self.last_reprobe_at = None;
    }
}

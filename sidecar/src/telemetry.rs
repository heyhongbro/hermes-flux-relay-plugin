use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tokio::sync::watch;

use crate::policy::SidecarRuntimePolicy;

const RTT_BUCKET_BOUNDS_MS: [u64; 27] = [
    5, 8, 12, 16, 20, 25, 32, 40, 50, 65, 80, 100, 125, 160, 200, 250, 320, 400, 500, 650, 800,
    1000, 1300, 1800, 2500, 3500, 5500,
];

const MAX_BUFFERED_ERROR_GROUPS: usize = 50;
const FATAL_IMMEDIATE_COOLDOWN: Duration = Duration::from_secs(60);

pub fn build_id() -> &'static str {
    option_env!("HERMES_RELAY_BUILD_ID").unwrap_or("dev")
}

pub fn is_telemetry_effectively_enabled() -> bool {
    if std::env::var("DO_NOT_TRACK").as_deref() == Ok("1") {
        return false;
    }
    if std::env::var("HERMES_TELEMETRY").as_deref() == Ok("0") {
        return false;
    }
    std::env::var("HERMES_RELAY_TELEMETRY_ENABLED").as_deref() == Ok("1")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScrubbedStackFrame {
    pub file: String,
    pub line: u32,
    pub col: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fn_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rel_addr: Option<String>,
}

impl ScrubbedStackFrame {
    pub fn to_ingest_json(&self) -> serde_json::Value {
        let mut obj = serde_json::Map::new();
        obj.insert("file".into(), serde_json::json!(self.file));
        obj.insert("line".into(), serde_json::json!(self.line));
        obj.insert("col".into(), serde_json::json!(self.col));
        if let Some(ref f) = self.fn_name {
            obj.insert("fn".into(), serde_json::json!(f));
        }
        if let Some(ref addr) = self.rel_addr {
            obj.insert("rel_addr".into(), serde_json::json!(addr));
        }
        serde_json::Value::Object(obj)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DiagnosticContext {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pop_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ws_close_code: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_status: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_version: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_streams: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failover_attempt: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reprobe_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_errno: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
}

impl DiagnosticContext {
    pub fn to_ingest_json(&self) -> serde_json::Value {
        let mut obj = serde_json::Map::new();
        if let Some(ref pop) = self.pop_id {
            let clean: String = pop
                .trim()
                .to_ascii_lowercase()
                .chars()
                .filter(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '_' || *c == '-')
                .take(32)
                .collect();
            if !clean.is_empty() {
                obj.insert("pop_id".into(), serde_json::json!(clean));
            }
        }
        if let Some(ref stage) = self.stage {
            obj.insert("stage".into(), serde_json::json!(stage));
        }
        if let Some(v) = self.ws_close_code {
            obj.insert("ws_close_code".into(), serde_json::json!(v));
        }
        if let Some(v) = self.http_status {
            obj.insert("http_status".into(), serde_json::json!(v));
        }
        if let Some(v) = self.policy_version {
            obj.insert("policy_version".into(), serde_json::json!(v));
        }
        if let Some(v) = self.rtt_ms {
            obj.insert("rtt_ms".into(), serde_json::json!(v));
        }
        if let Some(v) = self.active_streams {
            obj.insert("active_streams".into(), serde_json::json!(v));
        }
        if let Some(v) = self.failover_attempt {
            obj.insert("failover_attempt".into(), serde_json::json!(v));
        }
        if let Some(ref r) = self.reprobe_reason {
            let clean: String = r
                .trim()
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | ':' | '-'))
                .take(48)
                .collect();
            if !clean.is_empty() {
                obj.insert("reprobe_reason".into(), serde_json::json!(clean));
            }
        }
        if let Some(v) = self.os_errno {
            obj.insert("os_errno".into(), serde_json::json!(v));
        }
        if let Some(v) = self.exit_code {
            obj.insert("exit_code".into(), serde_json::json!(v));
        }
        obj.insert("build_id".into(), serde_json::json!(build_id()));
        serde_json::Value::Object(obj)
    }
}

pub fn scrub_rust_path(raw: &str) -> String {
    let parts: Vec<&str> = raw
        .split(['/', '\\'])
        .filter(|s| !s.is_empty())
        .collect();
    if let Some(src_idx) = parts.iter().rposition(|&p| p == "src") {
        let slice = &parts[src_idx..];
        if slice.len() <= 4 {
            return slice.join("/");
        }
    }
    parts.last().copied().unwrap_or("unknown").to_string()
}

pub fn capture_scrubbed_backtrace(
    caller: Option<&'static std::panic::Location<'static>>,
    max_frames: usize,
) -> Vec<ScrubbedStackFrame> {
    let mut frames = Vec::new();
    if let Some(loc) = caller {
        frames.push(ScrubbedStackFrame {
            file: scrub_rust_path(loc.file()),
            line: loc.line(),
            col: loc.column(),
            fn_name: Some("caller_location".into()),
            rel_addr: None,
        });
    }

    let bt = backtrace::Backtrace::new();
    let self_fn_addr = capture_scrubbed_backtrace as *const () as usize;
    let self_mod_base = bt
        .frames()
        .iter()
        .filter_map(|f| {
            let mb = f.module_base_address().map(|p| p as usize)?;
            (mb > 0 && mb <= self_fn_addr).then_some(mb)
        })
        .max();
    for bt_frame in bt.frames() {
        if frames.len() >= max_frames.min(32) {
            break;
        }
        let ip = bt_frame.ip() as usize;
        let mod_base = bt_frame.module_base_address().map(|p| p as usize);
        let rel_addr = match (ip, mod_base, self_mod_base) {
            (ip_val, Some(mb), Some(main_mb)) if ip_val >= mb && mb > 0 && mb == main_mb => {
                Some(format!("0x{:x}", ip_val - mb))
            }
            _ => None,
        };
        let symbols = bt_frame.symbols();
        if symbols.is_empty() {
            if rel_addr.is_some() {
                frames.push(ScrubbedStackFrame {
                    file: "unknown".into(),
                    line: 0,
                    col: 0,
                    fn_name: None,
                    rel_addr,
                });
            }
            continue;
        }
        for sym in symbols {
            if frames.len() >= max_frames.min(32) {
                break;
            }
            let fn_name = sym.name().map(|n| {
                let s = n.to_string();
                let trimmed = s.split("::h").next().unwrap_or(&s);
                trimmed
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | ':' | '$' | '<' | '>' | '-'))
                    .take(160)
                    .collect::<String>()
            });
            if let Some(ref f) = fn_name {
                if f.starts_with("backtrace::") || f.starts_with("std::panicking::") || f.starts_with("core::panicking::") {
                    continue;
                }
            }
            let file = sym
                .filename()
                .and_then(|p| p.to_str())
                .map(scrub_rust_path)
                .unwrap_or_else(|| "unknown".into());
            let line = sym.lineno().unwrap_or(0);
            let col = sym.colno().unwrap_or(0);
            frames.push(ScrubbedStackFrame {
                file,
                line,
                col,
                fn_name: fn_name.filter(|s| !s.is_empty()),
                rel_addr: rel_addr.clone(),
            });
        }
    }
    frames
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingCrashReport {
    pub category: String,
    pub code: String,
    pub cause_chain: Vec<String>,
    pub context: DiagnosticContext,
    pub stack: Vec<ScrubbedStackFrame>,
    pub occurred_at_ms: u64,
}

#[derive(Debug, Clone, Default)]
pub struct SharedRuntimeDiag {
    pub pop_id: Option<String>,
    pub stage: String,
    pub policy_version: u64,
}

pub fn install_panic_hook(state_dir: PathBuf, shared_diag: Arc<Mutex<SharedRuntimeDiag>>) {
    let prev = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let diag = shared_diag.lock().map(|g| g.clone()).unwrap_or_default();
        let stack = capture_scrubbed_backtrace(info.location(), 32);
        let report = PendingCrashReport {
            category: "sidecar_panic".into(),
            code: "PANIC_UNCAUGHT".into(),
            cause_chain: vec!["SIDECAR_PANIC".into()],
            context: DiagnosticContext {
                pop_id: diag.pop_id,
                stage: Some(if diag.stage.is_empty() {
                    "tunnel".into()
                } else {
                    diag.stage
                }),
                policy_version: Some(diag.policy_version),
                ..Default::default()
            },
            stack,
            occurred_at_ms: now_ms(),
        };
        let _ = write_crash_report_atomic(&state_dir, &report);
        prev(info);
    }));
}

fn write_crash_report_atomic(state_dir: &Path, report: &PendingCrashReport) -> std::io::Result<()> {
    fs::create_dir_all(state_dir)?;
    let target = state_dir.join("last_crash_report.json");
    let tmp = state_dir.join(format!("last_crash_report.{}.tmp", std::process::id()));
    let bytes = serde_json::to_vec(report).unwrap_or_default();
    fs::write(&tmp, &bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, &target)?;
    Ok(())
}

pub fn take_pending_crash_report(state_dir: &Path) -> Option<PendingCrashReport> {
    let target = state_dir.join("last_crash_report.json");
    if !target.exists() {
        return None;
    }
    let raw = fs::read_to_string(&target).ok();
    let _ = fs::remove_file(&target);
    raw.and_then(|s| serde_json::from_str(&s).ok())
}

#[derive(Debug, Clone)]
struct BufferedError {
    category: String,
    code: String,
    cause_chain: Vec<String>,
    context: DiagnosticContext,
    stack: Vec<ScrubbedStackFrame>,
    count: u32,
}

#[derive(Debug, Clone)]
struct PerfAgg {
    count: u64,
    sum_ms: u64,
    buckets: [u64; 28],
}

impl Default for PerfAgg {
    fn default() -> Self {
        Self {
            count: 0,
            sum_ms: 0,
            buckets: [0; 28],
        }
    }
}

impl PerfAgg {
    fn record(&mut self, val_ms: u64) {
        let clamped = val_ms.min(600_000);
        self.count = self.count.saturating_add(1);
        self.sum_ms = self.sum_ms.saturating_add(clamped);
        let idx = RTT_BUCKET_BOUNDS_MS
            .iter()
            .position(|&bound| clamped <= bound)
            .unwrap_or(27);
        self.buckets[idx] = self.buckets[idx].saturating_add(1);
    }
}

#[derive(Default)]
struct CollectorInner {
    errors: HashMap<String, BufferedError>,
    perf: HashMap<String, PerfAgg>,
    last_immediate_flush_at: Option<std::time::Instant>,
}

pub struct SidecarTelemetryCollector {
    cp_url: Option<String>,
    anon_id: Option<String>,
    enabled: bool,
    inner: Mutex<CollectorInner>,
}

impl SidecarTelemetryCollector {
    pub fn new(cp_url: Option<String>, anon_id: Option<String>, enabled: bool) -> Arc<Self> {
        Arc::new(Self {
            cp_url,
            anon_id,
            enabled,
            inner: Mutex::new(CollectorInner::default()),
        })
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled && self.cp_url.is_some() && self.anon_id.is_some()
    }

    pub fn record_perf(&self, metric_name: &str, val_ms: u64) {
        if !self.is_enabled() {
            return;
        }
        if let Ok(mut g) = self.inner.lock() {
            g.perf.entry(metric_name.to_string()).or_default().record(val_ms);
        }
        if metric_name == "sidecar_event_loop_lag_ms" && val_ms >= 250 {
            self.record_error(
                "sidecar_perf_degraded",
                "EVENT_LOOP_LAG_HIGH",
                vec!["EVENT_LOOP_LAG_HIGH".into()],
                DiagnosticContext {
                    stage: Some("tunnel".into()),
                    rtt_ms: Some(val_ms.min(600_000) as u32),
                    ..Default::default()
                },
                false,
            );
        } else if metric_name == "sidecar_loopback_rtt_ms" && val_ms >= 1_000 {
            self.record_error(
                "sidecar_perf_degraded",
                "LOOPBACK_RTT_HIGH",
                vec!["LOOPBACK_RTT_HIGH".into()],
                DiagnosticContext {
                    stage: Some("proxy".into()),
                    rtt_ms: Some(val_ms.min(600_000) as u32),
                    ..Default::default()
                },
                false,
            );
        }
    }

    #[track_caller]
    pub fn record_error(
        &self,
        category: &str,
        code: &str,
        cause_chain: Vec<String>,
        context: DiagnosticContext,
        include_backtrace: bool,
    ) {
        if !self.is_enabled() {
            return;
        }
        let loc = std::panic::Location::caller();
        let stack = if include_backtrace {
            capture_scrubbed_backtrace(Some(loc), 32)
        } else {
            vec![ScrubbedStackFrame {
                file: scrub_rust_path(loc.file()),
                line: loc.line(),
                col: loc.column(),
                fn_name: Some("caller_location".into()),
                rel_addr: None,
            }]
        };
        let key = format!("{category}|{code}|{}|{}", loc.file(), loc.line());
        if let Ok(mut g) = self.inner.lock() {
            if let Some(existing) = g.errors.get_mut(&key) {
                existing.count = existing.count.saturating_add(1).min(1000);
                existing.context = context;
            } else if g.errors.len() < MAX_BUFFERED_ERROR_GROUPS {
                g.errors.insert(
                    key,
                    BufferedError {
                        category: category.to_string(),
                        code: code.to_string(),
                        cause_chain: cause_chain.into_iter().take(6).collect(),
                        context,
                        stack,
                        count: 1,
                    },
                );
            }
        }
    }

    pub fn record_pending_crash(&self, report: PendingCrashReport) {
        if !self.is_enabled() {
            return;
        }
        let key = format!("{}|{}|crash", report.category, report.code);
        if let Ok(mut g) = self.inner.lock() {
            g.errors.insert(
                key,
                BufferedError {
                    category: report.category,
                    code: report.code,
                    cause_chain: report.cause_chain,
                    context: report.context,
                    stack: report.stack,
                    count: 1,
                },
            );
        }
    }

    pub fn build_ingest_payload(&self, max_errors: usize, include_backtrace: bool) -> Option<serde_json::Value> {
        let anon_id = self.anon_id.as_ref()?;
        let (errors, perf) = {
            let mut g = self.inner.lock().ok()?;
            let errs: Vec<BufferedError> = g.errors.drain().map(|(_, v)| v).take(max_errors.min(20)).collect();
            let perfs: Vec<(String, PerfAgg)> = g.perf.drain().collect();
            (errs, perfs)
        };
        if errors.is_empty() && perf.is_empty() {
            return None;
        }
        let arch = match std::env::consts::ARCH {
            "x86_64" => "x86_64",
            "aarch64" => "arm64",
            "x86" => "ia32",
            "arm" => "arm",
            _ => "unknown",
        };
        let error_json: Vec<serde_json::Value> = errors
            .into_iter()
            .map(|e| {
                let stack_json: Vec<serde_json::Value> = if include_backtrace {
                    e.stack.iter().take(32).map(ScrubbedStackFrame::to_ingest_json).collect()
                } else {
                    e.stack.iter().take(3).map(ScrubbedStackFrame::to_ingest_json).collect()
                };
                serde_json::json!({
                    "category": e.category,
                    "code": e.code,
                    "count": e.count,
                    "cause_chain": e.cause_chain,
                    "context": e.context.to_ingest_json(),
                    "stack": stack_json,
                })
            })
            .collect();
        let perf_json: Vec<serde_json::Value> = perf
            .into_iter()
            .filter(|(_, p)| p.count > 0)
            .take(16)
            .map(|(metric, p)| {
                serde_json::json!({
                    "metric": metric,
                    "count": p.count,
                    "sum_ms": p.sum_ms,
                    "buckets": p.buckets.to_vec(),
                })
            })
            .collect();
        Some(serde_json::json!({
            "schema_version": 1,
            "anon_id": anon_id,
            "entity_type": "plugin",
            "platform": "gateway_host",
            "arch": arch,
            "os_major": std::env::consts::OS,
            "app_version": env!("CARGO_PKG_VERSION"),
            "gateway_version": std::env::var("HERMES_GATEWAY_VERSION").unwrap_or_else(|_| env!("CARGO_PKG_VERSION").to_string()),
            "build_id": build_id(),
            "perf": perf_json,
            "errors": error_json,
        }))
    }

    pub fn should_flush_fatal_now(&self) -> bool {
        if !self.is_enabled() {
            return false;
        }
        if let Ok(mut g) = self.inner.lock() {
            let now = std::time::Instant::now();
            if g.last_immediate_flush_at
                .is_some_and(|t| now.saturating_duration_since(t) < FATAL_IMMEDIATE_COOLDOWN)
            {
                return false;
            }
            g.last_immediate_flush_at = Some(now);
            true
        } else {
            false
        }
    }

    pub async fn flush_now(&self, max_errors: usize, include_backtrace: bool) {
        let Some(cp_url) = self.cp_url.as_deref() else {
            return;
        };
        let Some(payload) = self.build_ingest_payload(max_errors, include_backtrace) else {
            return;
        };
        let url = format!("{}/v1/telemetry/ingest", cp_url.trim_end_matches('/'));
        let _ = crate::tunnel::post_telemetry_json(&url, &payload).await;
    }

    pub fn spawn_flush_loop(
        self: &Arc<Self>,
        mut policy_rx: watch::Receiver<SidecarRuntimePolicy>,
        mut shutdown_rx: tokio::sync::oneshot::Receiver<()>,
    ) {
        let collector = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                let pol = policy_rx.borrow().telemetry.clone();
                let wait = Duration::from_secs(pol.flush_interval_sec.max(60));
                tokio::select! {
                    _ = &mut shutdown_rx => {
                        if pol.enabled {
                            collector.flush_now(pol.max_unique_errors_per_flush, pol.include_backtrace).await;
                        }
                        break;
                    }
                    _ = policy_rx.changed() => {}
                    _ = tokio::time::sleep(wait) => {
                        let cur = policy_rx.borrow().telemetry.clone();
                        if cur.enabled {
                            collector.flush_now(cur.max_unique_errors_per_flush, cur.include_backtrace).await;
                        }
                    }
                }
            }
        });
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

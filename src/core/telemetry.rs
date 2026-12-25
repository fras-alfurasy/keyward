use opentelemetry::metrics::{Counter, Histogram};
use opentelemetry::{global, KeyValue};
use opentelemetry_otlp::WithExportConfig;
use opentelemetry_sdk::metrics::{PeriodicReader, SdkMeterProvider};
use opentelemetry_sdk::Resource;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tracing::{info, warn};

/// Initialize OpenTelemetry metrics pipeline.
/// When `otlp_endpoint` is set, exports metrics over OTLP/HTTP; otherwise keeps
/// a local SDK meter provider active with zero network overhead.
pub fn init_otel_metrics(otlp_endpoint: Option<&str>) -> SdkMeterProvider {
    let resource = Resource::builder().with_service_name("keyward").build();

    if let Some(endpoint) = otlp_endpoint.filter(|s| !s.trim().is_empty()) {
        match opentelemetry_otlp::MetricExporter::builder()
            .with_http()
            .with_endpoint(endpoint)
            .build()
        {
            Ok(exporter) => {
                let reader = PeriodicReader::builder(exporter)
                    .with_interval(Duration::from_secs(15))
                    .build();
                let provider = SdkMeterProvider::builder()
                    .with_resource(resource)
                    .with_reader(reader)
                    .build();
                global::set_meter_provider(provider.clone());
                info!(%endpoint, "OpenTelemetry OTLP metrics exporter enabled");
                return provider;
            }
            Err(err) => {
                warn!(%endpoint, error = %err, "failed to configure OTLP metrics exporter; falling back to local meter provider");
            }
        }
    }

    let provider = SdkMeterProvider::builder()
        .with_resource(resource)
        .build();
    global::set_meter_provider(provider.clone());
    provider
}

#[derive(Default)]
struct PromCounters {
    tokens_issued_ok: AtomicU64,
    tokens_issued_err: AtomicU64,
    login_attempts_ok: AtomicU64,
    login_attempts_failed: AtomicU64,
    wasm_hooks_allow: AtomicU64,
    wasm_hooks_deny: AtomicU64,
    wasm_hooks_error: AtomicU64,
    rate_limit_rejected_ip: AtomicU64,
    rate_limit_rejected_account: AtomicU64,
    db_pings_ok: AtomicU64,
    db_pings_err: AtomicU64,
    expired_rows_purged: AtomicU64,
}

#[derive(Clone)]
pub struct KeywardMetrics {
    tokens_issued: Counter<u64>,
    login_attempts: Counter<u64>,
    wasm_hook_duration_ms: Histogram<f64>,
    db_ping_duration_ms: Histogram<f64>,
    rate_limit_rejected: Counter<u64>,
    prom: Arc<PromCounters>,
}

impl KeywardMetrics {
    pub fn new() -> Self {
        let meter = global::meter("keyward");
        Self {
            tokens_issued: meter
                .u64_counter("keyward.tokens.issued")
                .with_description("Total OAuth 2.1 / OIDC tokens issued")
                .build(),
            login_attempts: meter
                .u64_counter("keyward.auth.login_attempts")
                .with_description("Authentication attempts by method and outcome")
                .build(),
            wasm_hook_duration_ms: meter
                .f64_histogram("keyward.wasm.hook_duration_ms")
                .with_description(
                    "Sandboxed Wasmtime lifecycle hook execution duration in milliseconds",
                )
                .build(),
            db_ping_duration_ms: meter
                .f64_histogram("keyward.db.ping_duration_ms")
                .with_description("Database connectivity check latency in milliseconds")
                .build(),
            rate_limit_rejected: meter
                .u64_counter("keyward.rate_limit.rejected")
                .with_description("Requests rejected by per-IP or per-account rate limiting")
                .build(),
            prom: Arc::new(PromCounters::default()),
        }
    }

    pub fn record_token_issued(&self, grant_type: &'static str, outcome: &'static str) {
        if outcome == "ok" || outcome == "succeeded" {
            self.prom.tokens_issued_ok.fetch_add(1, Ordering::Relaxed);
        } else {
            self.prom.tokens_issued_err.fetch_add(1, Ordering::Relaxed);
        }
        self.tokens_issued.add(
            1,
            &[
                KeyValue::new("grant_type", grant_type),
                KeyValue::new("outcome", outcome),
            ],
        );
    }

    pub fn record_login_attempt(&self, method: &str, outcome: &'static str) {
        if outcome == "succeeded" || outcome == "ok" {
            self.prom.login_attempts_ok.fetch_add(1, Ordering::Relaxed);
        } else {
            self.prom
                .login_attempts_failed
                .fetch_add(1, Ordering::Relaxed);
        }
        self.login_attempts.add(
            1,
            &[
                KeyValue::new("method", method.to_string()),
                KeyValue::new("outcome", outcome),
            ],
        );
    }

    pub fn record_wasm_hook_duration(
        &self,
        hook_type: &'static str,
        outcome: &'static str,
        duration_ms: f64,
    ) {
        match outcome {
            "allow" => {
                self.prom.wasm_hooks_allow.fetch_add(1, Ordering::Relaxed);
            }
            "deny" => {
                self.prom.wasm_hooks_deny.fetch_add(1, Ordering::Relaxed);
            }
            _ => {
                self.prom.wasm_hooks_error.fetch_add(1, Ordering::Relaxed);
            }
        }
        self.wasm_hook_duration_ms.record(
            duration_ms,
            &[
                KeyValue::new("hook_type", hook_type),
                KeyValue::new("outcome", outcome),
            ],
        );
    }

    pub fn record_db_ping(&self, status: &'static str, duration_ms: f64) {
        if status == "ok" {
            self.prom.db_pings_ok.fetch_add(1, Ordering::Relaxed);
        } else {
            self.prom.db_pings_err.fetch_add(1, Ordering::Relaxed);
        }
        self.db_ping_duration_ms
            .record(duration_ms, &[KeyValue::new("status", status)]);
    }

    pub fn record_rate_limit_rejected(&self, bucket: &'static str, path: &'static str) {
        if bucket == "ip" {
            self.prom
                .rate_limit_rejected_ip
                .fetch_add(1, Ordering::Relaxed);
        } else {
            self.prom
                .rate_limit_rejected_account
                .fetch_add(1, Ordering::Relaxed);
        }
        self.rate_limit_rejected.add(
            1,
            &[KeyValue::new("bucket", bucket), KeyValue::new("path", path)],
        );
    }

    pub fn record_expired_rows_purged(&self, count: u64) {
        self.prom
            .expired_rows_purged
            .fetch_add(count, Ordering::Relaxed);
    }

    /// Render Prometheus text exposition format (`text/plain; version=0.0.4`).
    pub fn render_prometheus(&self) -> String {
        let p = &self.prom;
        format!(
            concat!(
                "# HELP keyward_tokens_issued_total Total OAuth 2.1 / OIDC tokens issued\n",
                "# TYPE keyward_tokens_issued_total counter\n",
                "keyward_tokens_issued_total{{outcome=\"ok\"}} {}\n",
                "keyward_tokens_issued_total{{outcome=\"error\"}} {}\n",
                "# HELP keyward_login_attempts_total Total authentication attempts\n",
                "# TYPE keyward_login_attempts_total counter\n",
                "keyward_login_attempts_total{{outcome=\"ok\"}} {}\n",
                "keyward_login_attempts_total{{outcome=\"failed\"}} {}\n",
                "# HELP keyward_wasm_hooks_total Total sandboxed Wasmtime hook executions\n",
                "# TYPE keyward_wasm_hooks_total counter\n",
                "keyward_wasm_hooks_total{{outcome=\"allow\"}} {}\n",
                "keyward_wasm_hooks_total{{outcome=\"deny\"}} {}\n",
                "keyward_wasm_hooks_total{{outcome=\"error\"}} {}\n",
                "# HELP keyward_rate_limit_rejected_total Total requests rejected by rate limiting\n",
                "# TYPE keyward_rate_limit_rejected_total counter\n",
                "keyward_rate_limit_rejected_total{{bucket=\"ip\"}} {}\n",
                "keyward_rate_limit_rejected_total{{bucket=\"account\"}} {}\n",
                "# HELP keyward_db_pings_total Total readiness database pings\n",
                "# TYPE keyward_db_pings_total counter\n",
                "keyward_db_pings_total{{status=\"ok\"}} {}\n",
                "keyward_db_pings_total{{status=\"error\"}} {}\n",
                "# HELP keyward_expired_rows_purged_total Total expired ephemeral DB rows purged by reaper\n",
                "# TYPE keyward_expired_rows_purged_total counter\n",
                "keyward_expired_rows_purged_total {}\n",
            ),
            p.tokens_issued_ok.load(Ordering::Relaxed),
            p.tokens_issued_err.load(Ordering::Relaxed),
            p.login_attempts_ok.load(Ordering::Relaxed),
            p.login_attempts_failed.load(Ordering::Relaxed),
            p.wasm_hooks_allow.load(Ordering::Relaxed),
            p.wasm_hooks_deny.load(Ordering::Relaxed),
            p.wasm_hooks_error.load(Ordering::Relaxed),
            p.rate_limit_rejected_ip.load(Ordering::Relaxed),
            p.rate_limit_rejected_account.load(Ordering::Relaxed),
            p.db_pings_ok.load(Ordering::Relaxed),
            p.db_pings_err.load(Ordering::Relaxed),
            p.expired_rows_purged.load(Ordering::Relaxed),
        )
    }
}

impl Default for KeywardMetrics {
    fn default() -> Self {
        Self::new()
    }
}

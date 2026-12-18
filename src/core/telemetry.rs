use opentelemetry::metrics::{Counter, Histogram};
use opentelemetry::{global, KeyValue};
use opentelemetry_otlp::WithExportConfig;
use opentelemetry_sdk::metrics::{PeriodicReader, SdkMeterProvider};
use opentelemetry_sdk::Resource;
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

#[derive(Clone)]
pub struct KeywardMetrics {
    tokens_issued: Counter<u64>,
    login_attempts: Counter<u64>,
    wasm_hook_duration_ms: Histogram<f64>,
    db_ping_duration_ms: Histogram<f64>,
    rate_limit_rejected: Counter<u64>,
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
                .with_description("Sandboxed Wasmtime lifecycle hook execution duration in milliseconds")
                .build(),
            db_ping_duration_ms: meter
                .f64_histogram("keyward.db.ping_duration_ms")
                .with_description("Database connectivity check latency in milliseconds")
                .build(),
            rate_limit_rejected: meter
                .u64_counter("keyward.rate_limit.rejected")
                .with_description("Requests rejected by per-IP or per-account rate limiting")
                .build(),
        }
    }

    pub fn record_token_issued(&self, grant_type: &'static str, outcome: &'static str) {
        self.tokens_issued.add(
            1,
            &[
                KeyValue::new("grant_type", grant_type),
                KeyValue::new("outcome", outcome),
            ],
        );
    }

    pub fn record_login_attempt(&self, method: &str, outcome: &'static str) {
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
        self.wasm_hook_duration_ms.record(
            duration_ms,
            &[
                KeyValue::new("hook_type", hook_type),
                KeyValue::new("outcome", outcome),
            ],
        );
    }

    pub fn record_db_ping(&self, status: &'static str, duration_ms: f64) {
        self.db_ping_duration_ms
            .record(duration_ms, &[KeyValue::new("status", status)]);
    }

    pub fn record_rate_limit_rejected(&self, bucket: &'static str, path: &'static str) {
        self.rate_limit_rejected.add(
            1,
            &[KeyValue::new("bucket", bucket), KeyValue::new("path", path)],
        );
    }
}

impl Default for KeywardMetrics {
    fn default() -> Self {
        Self::new()
    }
}

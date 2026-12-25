pub mod gitops;
pub mod keycloak_import;

use crate::domain::oauth::SigningAlgorithm;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use url::Url;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum RootMode {
    /// Serve the embedded Keyward product landing page at `/` (default — ideal for VPS hosting).
    #[default]
    Landing,
    /// Redirect `/` directly to `/login` (ideal when embedding Keyward as an app's auth domain).
    Login,
    /// Redirect `/` directly to `/admin`.
    Admin,
}

impl FromStr for RootMode {
    type Err = String;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "landing" => Ok(Self::Landing),
            "login" => Ok(Self::Login),
            "admin" => Ok(Self::Admin),
            other => Err(format!(
                "invalid root_mode '{other}' (expected 'landing', 'login', or 'admin')"
            )),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    pub listen_addr: SocketAddr,
    pub database_url: String,
    pub issuer_url: Url,
    pub admin_api_key: Option<String>,
    pub signing_algorithm: SigningAlgorithm,
    pub signing_key_path: Option<PathBuf>,
    pub signing_key_kid: Option<String>,
    pub otlp_endpoint: Option<String>,
    pub root_mode: RootMode,
    pub bootstrap_config: Option<PathBuf>,
    pub cors_origins: Vec<String>,
    pub db_max_connections: u32,
    pub encryption_key: Option<String>,
    pub trust_proxy_headers: bool,
    pub cleanup_interval_secs: u64,
    pub key_sync_interval_secs: u64,
    pub max_request_body_bytes: usize,
    pub tokens: TokenConfig,
    pub rate_limit: RateLimitConfig,
    pub smtp: SmtpConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmtpConfig {
    pub host: Option<String>,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
    pub from_email: String,
    pub dev_outbox_enabled: bool,
}

impl Default for SmtpConfig {
    fn default() -> Self {
        Self {
            host: None,
            port: 587,
            username: None,
            password: None,
            from_email: "noreply@keyward.local".to_string(),
            dev_outbox_enabled: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RateLimitConfig {
    pub ip_per_minute: u32,
    pub account_per_minute: u32,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            ip_per_minute: 120,
            account_per_minute: 30,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenConfig {
    /// Short-lived access token TTL in seconds (enforced 300..=900).
    pub access_token_ttl_secs: u64,
    pub id_token_ttl_secs: u64,
    pub refresh_token_ttl_secs: u64,
    pub auth_code_ttl_secs: u64,
    pub session_ttl_secs: u64,
}

impl Default for TokenConfig {
    fn default() -> Self {
        Self {
            access_token_ttl_secs: 600,
            id_token_ttl_secs: 600,
            refresh_token_ttl_secs: 2_592_000,
            auth_code_ttl_secs: 120,
            session_ttl_secs: 86_400,
        }
    }
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            listen_addr: SocketAddr::from(([127, 0, 0, 1], 8080)),
            database_url: default_database_url(),
            issuer_url: Url::parse("http://127.0.0.1:8080").expect("valid default issuer URL"),
            admin_api_key: None,
            signing_algorithm: SigningAlgorithm::EdDSA,
            signing_key_path: None,
            signing_key_kid: None,
            otlp_endpoint: None,
            root_mode: RootMode::Landing,
            bootstrap_config: None,
            cors_origins: Vec::new(),
            db_max_connections: 16,
            encryption_key: None,
            trust_proxy_headers: false,
            cleanup_interval_secs: 900,
            key_sync_interval_secs: 30,
            max_request_body_bytes: 4 * 1024 * 1024,
            tokens: TokenConfig::default(),
            rate_limit: RateLimitConfig::default(),
            smtp: SmtpConfig::default(),
        }
    }
}

fn default_database_url() -> String {
    #[cfg(feature = "sqlite")]
    {
        "sqlite://keyward.db?mode=rwc".to_string()
    }
    #[cfg(all(not(feature = "sqlite"), feature = "postgres"))]
    {
        "postgres://postgres:postgres@127.0.0.1:5432/keyward".to_string()
    }
    #[cfg(all(not(feature = "sqlite"), not(feature = "postgres")))]
    {
        compile_error!("Enable at least one database feature: `sqlite` or `postgres`.");
    }
}

#[derive(Debug, Default, Deserialize)]
struct PartialAppConfig {
    listen_addr: Option<SocketAddr>,
    database_url: Option<String>,
    issuer_url: Option<Url>,
    admin_api_key: Option<String>,
    signing_algorithm: Option<SigningAlgorithm>,
    signing_key_path: Option<PathBuf>,
    signing_key_kid: Option<String>,
    otlp_endpoint: Option<String>,
    root_mode: Option<RootMode>,
    bootstrap_config: Option<PathBuf>,
    cors_origins: Option<Vec<String>>,
    db_max_connections: Option<u32>,
    encryption_key: Option<String>,
    trust_proxy_headers: Option<bool>,
    cleanup_interval_secs: Option<u64>,
    key_sync_interval_secs: Option<u64>,
    max_request_body_bytes: Option<usize>,
    tokens: Option<PartialTokenConfig>,
    rate_limit: Option<PartialRateLimitConfig>,
    smtp: Option<PartialSmtpConfig>,
}

#[derive(Debug, Default, Deserialize)]
struct PartialSmtpConfig {
    host: Option<String>,
    port: Option<u16>,
    username: Option<String>,
    password: Option<String>,
    from_email: Option<String>,
    dev_outbox_enabled: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
struct PartialRateLimitConfig {
    ip_per_minute: Option<u32>,
    account_per_minute: Option<u32>,
}

#[derive(Debug, Default, Deserialize)]
struct PartialTokenConfig {
    access_token_ttl_secs: Option<u64>,
    id_token_ttl_secs: Option<u64>,
    refresh_token_ttl_secs: Option<u64>,
    auth_code_ttl_secs: Option<u64>,
    session_ttl_secs: Option<u64>,
}

impl AppConfig {
    pub fn load(config_file: Option<&Path>) -> Result<Self> {
        let mut cfg = Self::default();

        if let Some(path) = config_file {
            let raw = std::fs::read_to_string(path)
                .with_context(|| format!("failed to read config file '{}'", path.display()))?;
            let file_cfg: PartialAppConfig = toml::from_str(&raw)
                .with_context(|| format!("failed to parse TOML config '{}'", path.display()))?;
            cfg.apply_partial(file_cfg);
        }

        cfg.apply_env()?;
        cfg.validate()?;
        Ok(cfg)
    }

    fn apply_partial(&mut self, partial: PartialAppConfig) {
        if let Some(v) = partial.listen_addr {
            self.listen_addr = v;
        }
        if let Some(v) = partial.database_url {
            self.database_url = v;
        }
        if let Some(v) = partial.issuer_url {
            self.issuer_url = v;
        }
        if let Some(v) = partial.admin_api_key {
            self.admin_api_key = Some(v);
        }
        if let Some(v) = partial.signing_algorithm {
            self.signing_algorithm = v;
        }
        if let Some(v) = partial.signing_key_path {
            self.signing_key_path = Some(v);
        }
        if let Some(v) = partial.signing_key_kid {
            self.signing_key_kid = Some(v);
        }
        if let Some(v) = partial.otlp_endpoint {
            self.otlp_endpoint = Some(v);
        }
        if let Some(v) = partial.root_mode {
            self.root_mode = v;
        }
        if let Some(v) = partial.bootstrap_config {
            self.bootstrap_config = Some(v);
        }
        if let Some(v) = partial.cors_origins {
            self.cors_origins = v;
        }
        if let Some(v) = partial.db_max_connections {
            self.db_max_connections = v.clamp(1, 256);
        }
        if let Some(v) = partial.encryption_key {
            if !v.trim().is_empty() {
                self.encryption_key = Some(v);
            }
        }
        if let Some(v) = partial.trust_proxy_headers {
            self.trust_proxy_headers = v;
        }
        if let Some(v) = partial.cleanup_interval_secs {
            self.cleanup_interval_secs = v;
        }
        if let Some(v) = partial.key_sync_interval_secs {
            self.key_sync_interval_secs = v;
        }
        if let Some(v) = partial.max_request_body_bytes {
            self.max_request_body_bytes = v.clamp(64 * 1024, 32 * 1024 * 1024);
        }
        if let Some(rl) = partial.rate_limit {
            if let Some(v) = rl.ip_per_minute {
                self.rate_limit.ip_per_minute = v;
            }
            if let Some(v) = rl.account_per_minute {
                self.rate_limit.account_per_minute = v;
            }
        }
        if let Some(tokens) = partial.tokens {
            if let Some(v) = tokens.access_token_ttl_secs {
                self.tokens.access_token_ttl_secs = v;
            }
            if let Some(v) = tokens.id_token_ttl_secs {
                self.tokens.id_token_ttl_secs = v;
            }
            if let Some(v) = tokens.refresh_token_ttl_secs {
                self.tokens.refresh_token_ttl_secs = v;
            }
            if let Some(v) = tokens.auth_code_ttl_secs {
                self.tokens.auth_code_ttl_secs = v;
            }
            if let Some(v) = tokens.session_ttl_secs {
                self.tokens.session_ttl_secs = v;
            }
        }
        if let Some(smtp) = partial.smtp {
            if let Some(v) = smtp.host {
                self.smtp.host = Some(v);
            }
            if let Some(v) = smtp.port {
                self.smtp.port = v;
            }
            if let Some(v) = smtp.username {
                self.smtp.username = Some(v);
            }
            if let Some(v) = smtp.password {
                self.smtp.password = Some(v);
            }
            if let Some(v) = smtp.from_email {
                self.smtp.from_email = v;
            }
            if let Some(v) = smtp.dev_outbox_enabled {
                self.smtp.dev_outbox_enabled = v;
            }
        }
    }

    fn apply_env(&mut self) -> Result<()> {
        if let Ok(v) = std::env::var("KEYWARD_LISTEN_ADDR") {
            self.listen_addr = v
                .parse()
                .with_context(|| format!("invalid KEYWARD_LISTEN_ADDR '{v}'"))?;
        }
        if let Ok(v) = std::env::var("KEYWARD_DATABASE_URL") {
            self.database_url = v;
        }
        if let Ok(v) = std::env::var("KEYWARD_ISSUER_URL") {
            self.issuer_url = Url::parse(&v)
                .with_context(|| format!("invalid KEYWARD_ISSUER_URL '{v}'"))?;
        }
        if let Ok(v) = std::env::var("KEYWARD_ADMIN_API_KEY") {
            if !v.is_empty() {
                self.admin_api_key = Some(v);
            }
        }
        if let Ok(v) = std::env::var("KEYWARD_SIGNING_ALGORITHM") {
            self.signing_algorithm = SigningAlgorithm::from_str(&v)
                .map_err(|e| anyhow::anyhow!("{e}"))
                .with_context(|| format!("invalid KEYWARD_SIGNING_ALGORITHM '{v}'"))?;
        }
        if let Ok(v) = std::env::var("KEYWARD_SIGNING_KEY_PATH") {
            if !v.is_empty() {
                self.signing_key_path = Some(PathBuf::from(v));
            }
        }
        if let Ok(v) = std::env::var("KEYWARD_SIGNING_KEY_KID") {
            if !v.is_empty() {
                self.signing_key_kid = Some(v);
            }
        }
        if let Ok(v) = std::env::var("KEYWARD_OTLP_ENDPOINT")
            .or_else(|_| std::env::var("OTEL_EXPORTER_OTLP_ENDPOINT"))
        {
            if !v.is_empty() {
                self.otlp_endpoint = Some(v);
            }
        }
        if let Ok(v) = std::env::var("KEYWARD_ROOT_MODE") {
            if !v.trim().is_empty() {
                self.root_mode = RootMode::from_str(&v)
                    .map_err(|e| anyhow::anyhow!("{e}"))
                    .with_context(|| format!("invalid KEYWARD_ROOT_MODE '{v}'"))?;
            }
        }
        if let Ok(v) = std::env::var("KEYWARD_BOOTSTRAP_CONFIG") {
            if !v.trim().is_empty() {
                self.bootstrap_config = Some(PathBuf::from(v.trim()));
            }
        }
        if let Ok(v) = std::env::var("KEYWARD_CORS_ORIGINS") {
            let origins: Vec<String> = v
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            if !origins.is_empty() {
                self.cors_origins = origins;
            }
        }
        if let Ok(v) = std::env::var("KEYWARD_DB_MAX_CONNECTIONS") {
            let n: u32 = v
                .parse()
                .with_context(|| format!("invalid KEYWARD_DB_MAX_CONNECTIONS '{v}'"))?;
            self.db_max_connections = n.clamp(1, 256);
        }
        if let Ok(v) = std::env::var("KEYWARD_ENCRYPTION_KEY") {
            if !v.trim().is_empty() {
                self.encryption_key = Some(v);
            }
        }
        if let Ok(v) = std::env::var("KEYWARD_TRUST_PROXY_HEADERS") {
            self.trust_proxy_headers = matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            );
        }
        if let Ok(v) = std::env::var("KEYWARD_CLEANUP_INTERVAL_SECS") {
            self.cleanup_interval_secs = v.parse()?;
        }
        if let Ok(v) = std::env::var("KEYWARD_KEY_SYNC_INTERVAL_SECS") {
            self.key_sync_interval_secs = v.parse()?;
        }
        if let Ok(v) = std::env::var("KEYWARD_MAX_BODY_BYTES") {
            let n: usize = v.parse()?;
            self.max_request_body_bytes = n.clamp(64 * 1024, 32 * 1024 * 1024);
        }
        if let Ok(v) = std::env::var("KEYWARD_RATE_LIMIT_IP_PER_MINUTE") {
            self.rate_limit.ip_per_minute = v.parse()?;
        }
        if let Ok(v) = std::env::var("KEYWARD_RATE_LIMIT_ACCOUNT_PER_MINUTE") {
            self.rate_limit.account_per_minute = v.parse()?;
        }
        if let Ok(v) = std::env::var("KEYWARD_ACCESS_TOKEN_TTL_SECS") {
            self.tokens.access_token_ttl_secs = v.parse()?;
        }
        if let Ok(v) = std::env::var("KEYWARD_ID_TOKEN_TTL_SECS") {
            self.tokens.id_token_ttl_secs = v.parse()?;
        }
        if let Ok(v) = std::env::var("KEYWARD_REFRESH_TOKEN_TTL_SECS") {
            self.tokens.refresh_token_ttl_secs = v.parse()?;
        }
        if let Ok(v) = std::env::var("KEYWARD_AUTH_CODE_TTL_SECS") {
            self.tokens.auth_code_ttl_secs = v.parse()?;
        }
        if let Ok(v) = std::env::var("KEYWARD_SESSION_TTL_SECS") {
            self.tokens.session_ttl_secs = v.parse()?;
        }
        if let Ok(v) = std::env::var("KEYWARD_SMTP_HOST") {
            if !v.trim().is_empty() {
                self.smtp.host = Some(v);
            }
        }
        if let Ok(v) = std::env::var("KEYWARD_SMTP_PORT") {
            self.smtp.port = v.parse()?;
        }
        if let Ok(v) = std::env::var("KEYWARD_SMTP_USERNAME") {
            if !v.trim().is_empty() {
                self.smtp.username = Some(v);
            }
        }
        if let Ok(v) = std::env::var("KEYWARD_SMTP_PASSWORD") {
            if !v.trim().is_empty() {
                self.smtp.password = Some(v);
            }
        }
        if let Ok(v) = std::env::var("KEYWARD_SMTP_FROM") {
            if !v.trim().is_empty() {
                self.smtp.from_email = v;
            }
        }
        if let Ok(v) = std::env::var("KEYWARD_DEV_OUTBOX_ENABLED") {
            self.smtp.dev_outbox_enabled = matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            );
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<()> {
        if !(300..=900).contains(&self.tokens.access_token_ttl_secs) {
            bail!(
                "access_token_ttl_secs must be between 300 and 900 seconds (5-15 min), got {}",
                self.tokens.access_token_ttl_secs
            );
        }
        if !(60..=3600).contains(&self.tokens.id_token_ttl_secs) {
            bail!("id_token_ttl_secs must be between 60 and 3600 seconds");
        }
        if self.tokens.refresh_token_ttl_secs < 60 {
            bail!("refresh_token_ttl_secs must be at least 60 seconds");
        }
        if !(30..=600).contains(&self.tokens.auth_code_ttl_secs) {
            bail!("auth_code_ttl_secs must be between 30 and 600 seconds");
        }
        if self.tokens.session_ttl_secs < 60 {
            bail!("session_ttl_secs must be at least 60 seconds");
        }
        if self.database_url.trim().is_empty() {
            bail!("database_url cannot be empty");
        }
        Ok(())
    }

    /// Canonical issuer string without trailing slash (RFC 8414 / OIDC Core).
    pub fn issuer(&self) -> String {
        self.issuer_url.as_str().trim_end_matches('/').to_string()
    }

    /// Whether session cookies must carry the `Secure` attribute.
    /// True everywhere except explicit localhost HTTP development.
    pub fn secure_cookies(&self) -> bool {
        if self.issuer_url.scheme() == "https" {
            return true;
        }
        !matches!(
            self.issuer_url.host_str(),
            Some("localhost") | Some("127.0.0.1") | Some("::1") | Some("[::1]")
        )
    }
}

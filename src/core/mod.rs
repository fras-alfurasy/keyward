pub mod audit;
pub mod auth;
pub mod crypto;
pub mod flow;
pub mod gitops;
pub mod keys;
pub mod ldap;
pub mod lifecycle;
pub mod notifier;
pub mod oidc;
pub mod passkey;
pub mod rate_limit;
pub mod saml;
pub mod scim;
pub mod sso;
pub mod telemetry;
pub mod totp;
pub mod wasm;

use crate::config::AppConfig;
use crate::core::audit::AuditService;
use crate::core::auth::AuthService;
use crate::core::flow::FlowService;
use crate::core::gitops::GitOpsService;
use crate::core::keys::KeyManager;
use crate::core::ldap::LdapService;
use crate::core::lifecycle::LifecycleService;
use crate::core::notifier::NotifierService;
use crate::core::oidc::OidcService;
use crate::core::passkey::PasskeyService;
use crate::core::rate_limit::RateLimiter;
use crate::core::saml::SamlService;
use crate::core::scim::ScimService;
use crate::core::sso::SsoService;
use crate::core::telemetry::KeywardMetrics;
use crate::core::totp::TotpService;
use crate::core::wasm::WasmRunner;
use crate::storage::Storage;
use anyhow::Result;
use std::sync::Arc;

#[derive(Clone)]
pub struct CoreServices {
    pub config: Arc<AppConfig>,
    pub storage: Storage,
    pub keys: Arc<KeyManager>,
    pub audit: AuditService,
    pub metrics: KeywardMetrics,
    pub rate_limiter: RateLimiter,
    pub wasm: WasmRunner,
    pub auth: AuthService,
    pub oidc: OidcService,
    pub passkeys: PasskeyService,
    pub totp: TotpService,
    pub gitops: GitOpsService,
    pub flows: FlowService,
    pub notifier: NotifierService,
    pub lifecycle: LifecycleService,
    pub sso: SsoService,
    pub scim: ScimService,
    pub ldap: LdapService,
    pub saml: SamlService,
}

impl CoreServices {
    pub async fn initialize(config: AppConfig, storage: Storage) -> Result<Self> {
        let config = Arc::new(config);
        let metrics = KeywardMetrics::new();
        let rate_limiter = RateLimiter::new(config.rate_limit.clone(), metrics.clone());
        let audit = AuditService::new(storage.audit_logs.clone());
        let wasm = WasmRunner::new(storage.wasm_hooks.clone(), audit.clone(), metrics.clone())?;
        let keys = Arc::new(
            KeyManager::initialize(&config, storage.signing_keys.clone(), audit.clone()).await?,
        );
        let auth = AuthService::new(
            config.clone(),
            storage.clone(),
            wasm.clone(),
            audit.clone(),
            metrics.clone(),
        );
        let oidc = OidcService::new(
            config.clone(),
            storage.clone(),
            keys.clone(),
            wasm.clone(),
            audit.clone(),
            metrics.clone(),
        );
        let passkeys = PasskeyService::new(
            config.clone(),
            storage.clone(),
            auth.clone(),
            audit.clone(),
        );
        let totp = TotpService::new(storage.clone(), audit.clone());
        let gitops = GitOpsService::new(storage.clone(), audit.clone());
        let flows = FlowService::new(
            storage.clone(),
            auth.clone(),
            oidc.clone(),
            passkeys.clone(),
            totp.clone(),
            wasm.clone(),
            audit.clone(),
        );

        let notifier = NotifierService::new(config.clone(), storage.clone());
        let lifecycle = LifecycleService::new(
            config.clone(),
            storage.clone(),
            auth.clone(),
            notifier.clone(),
            audit.clone(),
        );

        let sso = SsoService::new(
            config.clone(),
            storage.clone(),
            auth.clone(),
            notifier.clone(),
            audit.clone(),
        );
        let scim = ScimService::new(storage.clone(), audit.clone());
        let ldap = LdapService::new(storage.clone(), audit.clone());
        let saml = SamlService::initialize(
            config.clone(),
            storage.clone(),
            auth.clone(),
            audit.clone(),
        )
        .await?;

        Ok(Self {
            config,
            storage,
            keys,
            audit,
            metrics,
            rate_limiter,
            wasm,
            auth,
            oidc,
            passkeys,
            totp,
            gitops,
            flows,
            notifier,
            lifecycle,
            sso,
            scim,
            ldap,
            saml,
        })
    }
}

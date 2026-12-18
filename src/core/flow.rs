use crate::core::audit::AuditService;
use crate::core::auth::{AuthService, LoginContext};
use crate::core::crypto::{hash_secret, verify_secret};
use crate::core::oidc::{AuthorizeParams, OidcService, RequestMeta, ValidatedAuthorizeRequest};
use crate::core::passkey::{PasskeyAuthenticationStart, PasskeyService};
use crate::core::totp::TotpService;
use crate::core::wasm::WasmRunner;
use crate::domain::audit::AuditLogEntry;
use crate::domain::error::DomainError;
use crate::domain::ids::{FlowId, OrgId, SessionId, WebAuthnChallengeId};
use crate::domain::session::{AuthFlowRecord, FlowStep};
use crate::domain::user::User;
use crate::storage::Storage;
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use url::Url;
use webauthn_rs::prelude::PublicKeyCredential;

#[derive(Clone)]
pub struct FlowService {
    storage: Storage,
    auth: AuthService,
    oidc: OidcService,
    passkeys: PasskeyService,
    totp: TotpService,
    wasm: WasmRunner,
    audit: AuditService,
}

#[derive(Debug, Clone, Deserialize)]
pub struct StartFlowInput {
    pub org_id: Option<OrgId>,
    pub org_slug: Option<String>,
    pub identifier: Option<String>,
    pub oauth: Option<FlowOAuthInput>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct FlowOAuthInput {
    pub response_type: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub scope: Option<String>,
    pub state: Option<String>,
    pub nonce: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum FlowSubmitInput {
    Password {
        identifier: String,
        password: String,
    },
    PasskeyStart {
        identifier: String,
    },
    Passkey {
        challenge_id: WebAuthnChallengeId,
        credential: PublicKeyCredential,
    },
    Totp {
        code: String,
    },
    Consent {
        approve: bool,
    },
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct FlowInternalState {
    #[serde(default)]
    completed_factors: Vec<String>,
    #[serde(default)]
    has_passkeys: bool,
    #[serde(default)]
    result: Option<FlowResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlowResult {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<SessionId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub csrf_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_expires_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authorization_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub redirect_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(default)]
    pub denied: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct FlowView {
    pub flow_id: FlowId,
    pub org_id: OrgId,
    pub step: FlowStep,
    pub available_actions: Vec<String>,
    pub completed_factors: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<User>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oauth: Option<ValidatedAuthorizeRequest>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub passkey_challenge: Option<PasskeyAuthenticationStart>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<FlowResult>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct FlowStepOutcome {
    pub view: FlowView,
    /// Present when completing the flow created a new authenticated session.
    pub new_session_token: Option<String>,
}

impl FlowService {
    pub fn new(
        storage: Storage,
        auth: AuthService,
        oidc: OidcService,
        passkeys: PasskeyService,
        totp: TotpService,
        wasm: WasmRunner,
        audit: AuditService,
    ) -> Self {
        Self {
            storage,
            auth,
            oidc,
            passkeys,
            totp,
            wasm,
            audit,
        }
    }

    pub async fn start(&self, input: StartFlowInput) -> Result<FlowView, DomainError> {
        let org = match (input.org_id, input.org_slug.as_deref()) {
            (Some(id), _) => self.storage.orgs.get_by_id(id).await?,
            (None, Some(slug)) => self.storage.orgs.get_by_slug(slug).await?,
            (None, None) => {
                return Err(DomainError::InvalidRequest(
                    "either org_id or org_slug is required".to_string(),
                ))
            }
        }
        .ok_or_else(|| DomainError::NotFound("organization not found".to_string()))?;

        let validated_oauth = if let Some(oauth_in) = input.oauth {
            let params = AuthorizeParams {
                response_type: oauth_in.response_type,
                client_id: oauth_in.client_id,
                redirect_uri: oauth_in.redirect_uri,
                scope: oauth_in.scope,
                state: oauth_in.state,
                nonce: oauth_in.nonce,
                code_challenge: oauth_in.code_challenge,
                code_challenge_method: oauth_in.code_challenge_method,
            };
            let validated = self.oidc.validate_authorize_request(&params).await?;
            if validated.org_id != org.id {
                return Err(DomainError::AccessDenied(
                    "oauth client does not belong to the specified organization".to_string(),
                ));
            }
            Some(validated)
        } else {
            None
        };

        let mut has_passkeys = false;
        let mut initial_step = FlowStep::Password;
        if let Some(ident) = input.identifier.as_deref().filter(|s| !s.trim().is_empty()) {
            let user_opt = if ident.contains('@') {
                self.storage.users.get_by_email(org.id, ident).await?
            } else {
                self.storage.users.get_by_username(org.id, ident).await?
            };
            if let Some(user) = user_opt {
                let pks = self.storage.passkeys.list_user_passkeys(user.id).await?;
                if !pks.is_empty() {
                    has_passkeys = true;
                    initial_step = FlowStep::Passkey;
                }
            }
        }

        let now = Utc::now();
        let internal = FlowInternalState {
            completed_factors: Vec::new(),
            has_passkeys,
            result: None,
        };

        let record = AuthFlowRecord {
            id: FlowId::new(),
            org_id: org.id,
            user_id: None,
            current_step: initial_step,
            oauth_params_json: validated_oauth
                .as_ref()
                .map(serde_json::to_value)
                .transpose()
                .map_err(|e| DomainError::Internal(e.to_string()))?,
            state_json: serde_json::to_value(&internal)
                .map_err(|e| DomainError::Internal(e.to_string()))?,
            expires_at: now + Duration::minutes(15),
            completed_at: None,
            created_at: now,
            updated_at: now,
        };

        self.storage.auth_flows.create(&record).await?;

        self.audit
            .record(AuditLogEntry::new(
                Some(org.id),
                None,
                "flow.started",
                json!({
                    "flow_id": record.id,
                    "initial_step": record.current_step.as_str(),
                    "has_oauth": validated_oauth.is_some(),
                }),
            ))
            .await;

        self.render_view(&record, None).await
    }

    pub async fn get(&self, flow_id: FlowId) -> Result<FlowView, DomainError> {
        let record = self.load_valid_flow(flow_id).await?;
        self.render_view(&record, None).await
    }

    pub async fn submit(
        &self,
        flow_id: FlowId,
        input: FlowSubmitInput,
        ctx: LoginContext,
    ) -> Result<FlowStepOutcome, DomainError> {
        let mut record = self.load_valid_flow(flow_id).await?;
        if record.current_step == FlowStep::Complete {
            return Err(DomainError::InvalidRequest(
                "authentication flow is already complete".to_string(),
            ));
        }

        let mut internal: FlowInternalState = serde_json::from_value(record.state_json.clone())
            .map_err(|e| DomainError::Internal(format!("corrupt flow state: {e}")))?;

        match input {
            FlowSubmitInput::Password {
                identifier,
                password,
            } => {
                if !matches!(record.current_step, FlowStep::Password | FlowStep::Passkey) {
                    return Err(DomainError::InvalidRequest(format!(
                        "action 'password' is not valid in step '{}'",
                        record.current_step
                    )));
                }

                let user = self
                    .verify_password_for_flow(record.org_id, &identifier, &password, &ctx)
                    .await?;

                self.wasm
                    .run_post_login(
                        user.org_id,
                        json!({
                            "org_id": user.org_id,
                            "user_id": user.id,
                            "email": user.email,
                            "username": user.username,
                            "method": "password",
                            "ip_address": ctx.ip_address,
                            "user_agent": ctx.user_agent,
                        }),
                    )
                    .await?;

                record.user_id = Some(user.id);
                if !internal.completed_factors.iter().any(|f| f == "password") {
                    internal.completed_factors.push("password".to_string());
                }

                self.advance_after_primary_auth(&mut record, &mut internal, user, ctx)
                    .await
            }
            FlowSubmitInput::PasskeyStart { identifier } => {
                if !matches!(record.current_step, FlowStep::Password | FlowStep::Passkey) {
                    return Err(DomainError::InvalidRequest(format!(
                        "action 'passkey_start' is not valid in step '{}'",
                        record.current_step
                    )));
                }
                let challenge = self
                    .passkeys
                    .start_authentication(Some(record.org_id), None, &identifier)
                    .await?;
                record.current_step = FlowStep::Passkey;
                record.updated_at = Utc::now();
                internal.has_passkeys = true;
                record.state_json = serde_json::to_value(&internal)
                    .map_err(|e| DomainError::Internal(e.to_string()))?;
                self.storage.auth_flows.update(&record).await?;
                let view = self.render_view(&record, Some(challenge)).await?;
                Ok(FlowStepOutcome {
                    view,
                    new_session_token: None,
                })
            }
            FlowSubmitInput::Passkey {
                challenge_id,
                credential,
            } => {
                if !matches!(record.current_step, FlowStep::Password | FlowStep::Passkey) {
                    return Err(DomainError::InvalidRequest(format!(
                        "action 'passkey' is not valid in step '{}'",
                        record.current_step
                    )));
                }
                let login = self
                    .passkeys
                    .finish_authentication(challenge_id, credential, ctx.clone())
                    .await?;
                if login.user.org_id != record.org_id {
                    return Err(DomainError::AccessDenied(
                        "passkey user does not match flow organization".to_string(),
                    ));
                }
                self.wasm
                    .run_post_login(
                        login.user.org_id,
                        json!({
                            "org_id": login.user.org_id,
                            "user_id": login.user.id,
                            "email": login.user.email,
                            "username": login.user.username,
                            "method": "passkey",
                            "ip_address": ctx.ip_address,
                            "user_agent": ctx.user_agent,
                        }),
                    )
                    .await?;
                record.user_id = Some(login.user.id);
                if !internal.completed_factors.iter().any(|f| f == "passkey") {
                    internal.completed_factors.push("passkey".to_string());
                }
                self.advance_after_primary_auth(&mut record, &mut internal, login.user, ctx)
                    .await
            }
            FlowSubmitInput::Totp { code } => {
                if record.current_step != FlowStep::Totp {
                    return Err(DomainError::InvalidRequest(format!(
                        "action 'totp' is not valid in step '{}'",
                        record.current_step
                    )));
                }
                let user_id = record.user_id.ok_or_else(|| {
                    DomainError::InvalidRequest("flow has no authenticated user yet".to_string())
                })?;

                self.totp.verify(user_id, &code, ctx.clone()).await?;
                if !internal.completed_factors.iter().any(|f| f == "totp") {
                    internal.completed_factors.push("totp".to_string());
                }

                if record.oauth_params_json.is_some() {
                    record.current_step = FlowStep::Consent;
                    record.updated_at = Utc::now();
                    record.state_json = serde_json::to_value(&internal)
                        .map_err(|e| DomainError::Internal(e.to_string()))?;
                    self.storage.auth_flows.update(&record).await?;
                    let view = self.render_view(&record, None).await?;
                    Ok(FlowStepOutcome {
                        view,
                        new_session_token: None,
                    })
                } else {
                    let user = self
                        .storage
                        .users
                        .get_by_id(user_id)
                        .await?
                        .ok_or_else(|| DomainError::NotFound("user not found".to_string()))?;
                    self.finalize_flow(&mut record, &mut internal, user, None, ctx)
                        .await
                }
            }
            FlowSubmitInput::Consent { approve } => {
                if record.current_step != FlowStep::Consent {
                    return Err(DomainError::InvalidRequest(format!(
                        "action 'consent' is not valid in step '{}'",
                        record.current_step
                    )));
                }
                let user_id = record.user_id.ok_or_else(|| {
                    DomainError::InvalidRequest("flow has no authenticated user".to_string())
                })?;
                let oauth: ValidatedAuthorizeRequest = record
                    .oauth_params_json
                    .clone()
                    .ok_or_else(|| {
                        DomainError::InvalidRequest("flow has no OAuth authorization request".to_string())
                    })
                    .and_then(|v| {
                        serde_json::from_value(v)
                            .map_err(|e| DomainError::Internal(format!("invalid oauth state: {e}")))
                    })?;

                if !approve {
                    let mut url = Url::parse(&oauth.redirect_uri)
                        .map_err(|e| DomainError::InvalidRequest(format!("invalid redirect_uri: {e}")))?;
                    {
                        let mut pairs = url.query_pairs_mut();
                        pairs.append_pair("error", "access_denied");
                        pairs.append_pair("error_description", "resource owner denied the request");
                        if let Some(st) = &oauth.state {
                            pairs.append_pair("state", st);
                        }
                    }
                    let now = Utc::now();
                    record.current_step = FlowStep::Complete;
                    record.completed_at = Some(now);
                    record.updated_at = now;
                    internal.result = Some(FlowResult {
                        session_id: None,
                        csrf_token: None,
                        session_expires_at: None,
                        authorization_code: None,
                        redirect_url: Some(url.into()),
                        state: oauth.state.clone(),
                        denied: true,
                    });
                    record.state_json = serde_json::to_value(&internal)
                        .map_err(|e| DomainError::Internal(e.to_string()))?;
                    self.storage.auth_flows.update(&record).await?;
                    let view = self.render_view(&record, None).await?;
                    return Ok(FlowStepOutcome {
                        view,
                        new_session_token: None,
                    });
                }

                let user = self
                    .storage
                    .users
                    .get_by_id(user_id)
                    .await?
                    .ok_or_else(|| DomainError::NotFound("user not found".to_string()))?;
                self.finalize_flow(&mut record, &mut internal, user, Some(oauth), ctx)
                    .await
            }
        }
    }

    async fn advance_after_primary_auth(
        &self,
        record: &mut AuthFlowRecord,
        internal: &mut FlowInternalState,
        user: User,
        ctx: LoginContext,
    ) -> Result<FlowStepOutcome, DomainError> {
        let totp_enabled = self
            .storage
            .totp
            .get_totp(user.id)
            .await?
            .is_some_and(|t| t.enabled);

        if totp_enabled {
            record.current_step = FlowStep::Totp;
            record.updated_at = Utc::now();
            record.state_json = serde_json::to_value(&internal)
                .map_err(|e| DomainError::Internal(e.to_string()))?;
            self.storage.auth_flows.update(record).await?;
            let view = self.render_view(record, None).await?;
            return Ok(FlowStepOutcome {
                view,
                new_session_token: None,
            });
        }

        if record.oauth_params_json.is_some() {
            record.current_step = FlowStep::Consent;
            record.updated_at = Utc::now();
            record.state_json = serde_json::to_value(&internal)
                .map_err(|e| DomainError::Internal(e.to_string()))?;
            self.storage.auth_flows.update(record).await?;
            let view = self.render_view(record, None).await?;
            return Ok(FlowStepOutcome {
                view,
                new_session_token: None,
            });
        }

        self.finalize_flow(record, internal, user, None, ctx).await
    }

    async fn finalize_flow(
        &self,
        record: &mut AuthFlowRecord,
        internal: &mut FlowInternalState,
        user: User,
        oauth: Option<ValidatedAuthorizeRequest>,
        ctx: LoginContext,
    ) -> Result<FlowStepOutcome, DomainError> {
        let method = internal.completed_factors.join("+");
        let login = self
            .auth
            .create_session_for_user(
                user.clone(),
                if method.is_empty() { "flow" } else { &method },
                ctx.clone(),
            )
            .await?;

        let (authorization_code, redirect_url, state) = if let Some(req) = oauth {
            let redirect = self
                .oidc
                .issue_authorization_code(
                    &req,
                    user.id,
                    user.org_id,
                    RequestMeta {
                        ip_address: ctx.ip_address.clone(),
                        user_agent: ctx.user_agent.clone(),
                    },
                )
                .await?;
            let parsed = Url::parse(&redirect)
                .map_err(|e| DomainError::Internal(format!("invalid redirect url: {e}")))?;
            let code = parsed
                .query_pairs()
                .find(|(k, _)| k == "code")
                .map(|(_, v)| v.into_owned());
            (code, Some(redirect), req.state)
        } else {
            (None, None, None)
        };

        let now = Utc::now();
        record.current_step = FlowStep::Complete;
        record.completed_at = Some(now);
        record.updated_at = now;
        internal.result = Some(FlowResult {
            session_id: Some(login.session_id),
            csrf_token: Some(login.csrf_token),
            session_expires_at: Some(login.expires_at),
            authorization_code,
            redirect_url,
            state,
            denied: false,
        });
        record.state_json = serde_json::to_value(&internal)
            .map_err(|e| DomainError::Internal(e.to_string()))?;
        self.storage.auth_flows.update(record).await?;

        self.audit
            .record(
                AuditLogEntry::new(
                    Some(record.org_id),
                    Some(user.id.to_string()),
                    "flow.completed",
                    json!({
                        "flow_id": record.id,
                        "completed_factors": internal.completed_factors,
                    }),
                )
                .with_request_context(ctx.ip_address, ctx.user_agent),
            )
            .await;

        let view = self.render_view(record, None).await?;
        Ok(FlowStepOutcome {
            view,
            new_session_token: Some(login.session_token),
        })
    }

    async fn verify_password_for_flow(
        &self,
        org_id: OrgId,
        identifier: &str,
        password: &str,
        ctx: &LoginContext,
    ) -> Result<User, DomainError> {
        let user_opt = if identifier.contains('@') {
            self.storage.users.get_by_email(org_id, identifier).await?
        } else {
            self.storage
                .users
                .get_by_username(org_id, identifier)
                .await?
        };

        let Some(user) = user_opt else {
            let _ = hash_secret("dummy-timing-equalizer");
            self.audit
                .record(
                    AuditLogEntry::new(
                        Some(org_id),
                        None,
                        "auth.login_failed",
                        json!({ "reason": "unknown_user", "flow": true }),
                    )
                    .with_request_context(ctx.ip_address.clone(), ctx.user_agent.clone()),
                )
                .await;
            return Err(DomainError::Unauthorized("invalid credentials".to_string()));
        };

        if !user.active {
            return Err(DomainError::Unauthorized(
                "user account is inactive".to_string(),
            ));
        }

        let cred = self
            .storage
            .users
            .get_credential(user.id)
            .await?
            .ok_or_else(|| DomainError::Unauthorized("invalid credentials".to_string()))?;

        if !verify_secret(password, &cred.password_hash)? {
            self.audit
                .record(
                    AuditLogEntry::new(
                        Some(org_id),
                        Some(user.id.to_string()),
                        "auth.login_failed",
                        json!({ "reason": "invalid_password", "flow": true }),
                    )
                    .with_request_context(ctx.ip_address.clone(), ctx.user_agent.clone()),
                )
                .await;
            return Err(DomainError::Unauthorized("invalid credentials".to_string()));
        }

        Ok(user)
    }

    async fn load_valid_flow(&self, flow_id: FlowId) -> Result<AuthFlowRecord, DomainError> {
        let record = self
            .storage
            .auth_flows
            .get_by_id(flow_id)
            .await?
            .ok_or_else(|| DomainError::NotFound(format!("flow '{flow_id}' not found")))?;

        if record.completed_at.is_none() && record.expires_at <= Utc::now() {
            return Err(DomainError::InvalidGrant(
                "authentication flow has expired".to_string(),
            ));
        }

        Ok(record)
    }

    async fn render_view(
        &self,
        record: &AuthFlowRecord,
        passkey_challenge: Option<PasskeyAuthenticationStart>,
    ) -> Result<FlowView, DomainError> {
        let internal: FlowInternalState = serde_json::from_value(record.state_json.clone())
            .map_err(|e| DomainError::Internal(format!("corrupt flow state: {e}")))?;

        let user = match record.user_id {
            Some(uid) => self.storage.users.get_by_id(uid).await?,
            None => None,
        };

        let oauth: Option<ValidatedAuthorizeRequest> = record
            .oauth_params_json
            .clone()
            .map(serde_json::from_value)
            .transpose()
            .map_err(|e| DomainError::Internal(format!("corrupt flow oauth params: {e}")))?;

        let available_actions = match record.current_step {
            FlowStep::Password => vec!["password".to_string(), "passkey_start".to_string()],
            FlowStep::Passkey => vec![
                "passkey_start".to_string(),
                "passkey".to_string(),
                "password".to_string(),
            ],
            FlowStep::Totp => vec!["totp".to_string()],
            FlowStep::Consent => vec!["consent".to_string()],
            FlowStep::Complete => Vec::new(),
        };

        Ok(FlowView {
            flow_id: record.id,
            org_id: record.org_id,
            step: record.current_step,
            available_actions,
            completed_factors: internal.completed_factors,
            user,
            oauth,
            passkey_challenge,
            result: internal.result,
            expires_at: record.expires_at,
        })
    }
}

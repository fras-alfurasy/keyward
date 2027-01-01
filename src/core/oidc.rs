use crate::config::AppConfig;
use crate::core::audit::AuditService;
use crate::core::crypto::{
    generate_random_token, sha256_b64url, validate_pkce_challenge, verify_pkce_s256,
    verify_secret_async,
};
use crate::core::keys::KeyManager;
use crate::core::telemetry::KeywardMetrics;
use crate::core::wasm::WasmRunner;
use crate::domain::audit::AuditLogEntry;
use crate::domain::error::DomainError;
use crate::domain::federation::{DeviceCodeRecord, DeviceCodeStatus};
use crate::domain::ids::{
    AgentDelegationId, DeviceCodeId, OrgId, RefreshTokenId, SessionId, TokenFamilyId, UserId,
};
use crate::domain::oauth::{
    AgentDelegation, AuthorizationCode, ClientType, OAuthClient, RefreshToken,
};
use crate::storage::Storage;
use base64::Engine;
use chrono::{Duration, Utc};
use rand::rngs::OsRng;
use rand::Rng;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::sync::Arc;
use url::Url;
use uuid::Uuid;

pub const GRANT_TYPE_TOKEN_EXCHANGE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
pub const GRANT_TYPE_DEVICE_CODE: &str = "urn:ietf:params:oauth:grant-type:device_code";
pub const CLIENT_ASSERTION_TYPE_JWT_BEARER: &str =
    "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
pub const TOKEN_TYPE_ACCESS_TOKEN: &str = "urn:ietf:params:oauth:token-type:access_token";
pub const TOKEN_TYPE_JWT: &str = "urn:ietf:params:oauth:token-type:jwt";

#[derive(Clone)]
pub struct OidcService {
    config: Arc<AppConfig>,
    storage: Storage,
    keys: Arc<KeyManager>,
    wasm: WasmRunner,
    audit: AuditService,
    metrics: KeywardMetrics,
}

#[derive(Debug, Clone)]
pub struct RequestMeta {
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
}

#[derive(Debug, Clone)]
pub struct AuthorizeParams {
    pub response_type: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub scope: Option<String>,
    pub state: Option<String>,
    pub nonce: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub resource: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidatedAuthorizeRequest {
    pub client_id: String,
    pub client_name: String,
    pub org_id: OrgId,
    pub redirect_uri: String,
    pub scopes: Vec<String>,
    pub state: Option<String>,
    pub nonce: Option<String>,
    pub code_challenge: String,
    pub code_challenge_method: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
}

/// RFC 8693 §4.1 Actor (`act`) claim representing delegated machine/AI agent identity.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ActorClaim {
    pub sub: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub act: Option<Box<ActorClaim>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessTokenClaims {
    pub iss: String,
    pub sub: String,
    pub aud: String,
    pub exp: i64,
    pub iat: i64,
    pub jti: String,
    pub client_id: String,
    pub org_id: String,
    pub scope: String,
    pub token_use: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roles: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub permissions: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub act: Option<ActorClaim>,
    #[serde(flatten, default)]
    pub extra: Map<String, Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdTokenClaims {
    pub iss: String,
    pub sub: String,
    pub aud: String,
    pub exp: i64,
    pub iat: i64,
    pub auth_time: i64,
    pub org_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email_verified: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preferred_username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roles: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub permissions: Vec<String>,
    #[serde(flatten, default)]
    pub extra: Map<String, Value>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TokenResponse {
    pub access_token: String,
    pub token_type: &'static str,
    pub expires_in: u64,
    pub scope: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issued_token_type: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id_token: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct UserInfoResponse {
    pub sub: String,
    pub org_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preferred_username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email_verified: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roles: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub permissions: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct IntrospectResponse {
    pub active: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sub: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iss: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exp: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iat: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub org_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub act: Option<ActorClaim>,
}

impl OidcService {
    pub fn new(
        config: Arc<AppConfig>,
        storage: Storage,
        keys: Arc<KeyManager>,
        wasm: WasmRunner,
        audit: AuditService,
        metrics: KeywardMetrics,
    ) -> Self {
        Self {
            config,
            storage,
            keys,
            wasm,
            audit,
            metrics,
        }
    }

    pub async fn discovery_document(&self) -> serde_json::Value {
        let issuer = self.config.issuer();
        let algs = self.keys.supported_algorithms().await;
        json!({
            "issuer": issuer,
            "authorization_endpoint": format!("{issuer}/oauth2/authorize"),
            "token_endpoint": format!("{issuer}/oauth2/token"),
            "userinfo_endpoint": format!("{issuer}/oauth2/userinfo"),
            "jwks_uri": format!("{issuer}/.well-known/jwks.json"),
            "revocation_endpoint": format!("{issuer}/oauth2/revoke"),
            "introspection_endpoint": format!("{issuer}/oauth2/introspect"),
            "registration_endpoint": format!("{issuer}/oauth2/register"),
            "device_authorization_endpoint": format!("{issuer}/oauth2/device_authorization"),
            "end_session_endpoint": format!("{issuer}/oauth2/logout"),
            "resource_indicators_supported": true,
            "backchannel_logout_supported": true,
            "backchannel_logout_session_supported": true,
            "response_types_supported": ["code"],
            "response_modes_supported": ["query"],
            "claims_parameter_supported": false,
            "request_parameter_supported": false,
            "grant_types_supported": [
                "authorization_code",
                "client_credentials",
                "refresh_token",
                GRANT_TYPE_TOKEN_EXCHANGE,
                GRANT_TYPE_DEVICE_CODE
            ],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": algs,
            "token_endpoint_auth_methods_supported": [
                "client_secret_basic",
                "client_secret_post",
                "private_key_jwt",
                "none"
            ],
            "code_challenge_methods_supported": ["S256"],
            "scopes_supported": ["openid", "profile", "email", "offline_access"],
            "claims_supported": [
                "sub",
                "iss",
                "aud",
                "exp",
                "iat",
                "auth_time",
                "nonce",
                "email",
                "email_verified",
                "preferred_username",
                "name",
                "org_id",
                "roles",
                "permissions"
            ]
        })
    }

    pub async fn jwks(&self) -> serde_json::Value {
        self.keys.public_jwks().await
    }

    /// Verifies that `client_id` exists and `redirect_uri` is an exact registered callback.
    /// Per RFC 6749 §4.1.2.1 & OIDC Core §3.1.2.6, authorization errors may ONLY be redirected
    /// to `redirect_uri` after this check succeeds.
    pub async fn validate_client_and_redirect_uri(
        &self,
        client_id: &str,
        redirect_uri: &str,
    ) -> Result<OAuthClient, DomainError> {
        let client = self
            .storage
            .clients
            .get_by_client_id(client_id)
            .await?
            .ok_or_else(|| DomainError::InvalidClient("unknown client_id".to_string()))?;

        if !client.allows_redirect_uri(redirect_uri) {
            return Err(DomainError::InvalidRequest(
                "redirect_uri is not registered for this client".to_string(),
            ));
        }

        Ok(client)
    }

    pub async fn validate_authorize_request(
        &self,
        params: &AuthorizeParams,
    ) -> Result<ValidatedAuthorizeRequest, DomainError> {
        if params.response_type != "code" {
            return Err(DomainError::UnsupportedResponseType(
                "only response_type=code is supported".to_string(),
            ));
        }

        let client = self
            .storage
            .clients
            .get_by_client_id(&params.client_id)
            .await?
            .ok_or_else(|| DomainError::InvalidClient("unknown client_id".to_string()))?;

        if client.agent_suspended {
            return Err(DomainError::AccessDenied(
                "client/agent is currently suspended by administrator".to_string(),
            ));
        }

        if !client.supports_grant("authorization_code") {
            return Err(DomainError::UnauthorizedClient(
                "client is not authorized for authorization_code grant".to_string(),
            ));
        }

        if !client.allows_redirect_uri(&params.redirect_uri) {
            return Err(DomainError::InvalidRequest(
                "redirect_uri is not registered for this client".to_string(),
            ));
        }

        let validated_resource = match params.resource.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(res_uri) => {
                validate_resource_uri(res_uri)?;
                if !client.allows_resource(res_uri) {
                    return Err(DomainError::AccessDenied(format!(
                        "resource '{res_uri}' is not allowed for client '{}'",
                        client.client_id
                    )));
                }
                Some(res_uri.to_string())
            }
            None => None,
        };

        // OAuth 2.1 invariant: mandatory PKCE with S256 only.
        let method = params.code_challenge_method.as_deref().unwrap_or("");
        if method != "S256" {
            return Err(DomainError::InvalidRequest(
                "PKCE code_challenge_method=S256 is required".to_string(),
            ));
        }
        let challenge = params.code_challenge.as_deref().ok_or_else(|| {
            DomainError::InvalidRequest("PKCE code_challenge is required".to_string())
        })?;
        validate_pkce_challenge(challenge)?;

        let requested_scopes = parse_scope_list(params.scope.as_deref());
        let scopes = client.validate_scopes(&requested_scopes)?;

        Ok(ValidatedAuthorizeRequest {
            client_id: client.client_id,
            client_name: client.name,
            org_id: client.org_id,
            redirect_uri: params.redirect_uri.clone(),
            scopes,
            state: params.state.clone(),
            nonce: params.nonce.clone(),
            code_challenge: challenge.to_string(),
            code_challenge_method: "S256".to_string(),
            resource: validated_resource,
        })
    }

    pub async fn issue_authorization_code(
        &self,
        req: &ValidatedAuthorizeRequest,
        user_id: UserId,
        user_org_id: OrgId,
        auth_time: chrono::DateTime<Utc>,
        meta: RequestMeta,
    ) -> Result<String, DomainError> {
        if user_org_id != req.org_id {
            return Err(DomainError::AccessDenied(
                "authenticated user does not belong to the client's organization".to_string(),
            ));
        }

        let raw_code = generate_random_token(32);
        let now = Utc::now();
        let expires_at = now + Duration::seconds(self.config.tokens.auth_code_ttl_secs as i64);

        let record = AuthorizationCode {
            code_hash: sha256_b64url(&raw_code),
            client_id: req.client_id.clone(),
            user_id,
            org_id: req.org_id,
            redirect_uri: req.redirect_uri.clone(),
            scope: req.scopes.join(" "),
            code_challenge: req.code_challenge.clone(),
            code_challenge_method: req.code_challenge_method.clone(),
            nonce: req.nonce.clone(),
            resource: req.resource.clone(),
            auth_time: Some(auth_time),
            expires_at,
            used_at: None,
            created_at: now,
        };

        self.storage.auth_codes.create(&record).await?;

        self.audit
            .record(
                AuditLogEntry::new(
                    Some(req.org_id),
                    Some(user_id.to_string()),
                    "oauth.auth_code_issued",
                    json!({
                        "client_id": req.client_id,
                        "scope": record.scope,
                    }),
                )
                .with_request_context(meta.ip_address, meta.user_agent),
            )
            .await;

        build_redirect_with_code(&req.redirect_uri, &raw_code, req.state.as_deref())
    }

    pub async fn authenticate_client(
        &self,
        client_id: Option<&str>,
        client_secret: Option<&str>,
    ) -> Result<OAuthClient, DomainError> {
        self.authenticate_client_full(client_id, client_secret, None, None)
            .await
    }

    /// Authenticates an OAuth 2.1 client via `client_secret_basic`, `client_secret_post`,
    /// `none` (public PKCE), or RFC 7523 `private_key_jwt` (`client_assertion`).
    pub async fn authenticate_client_full(
        &self,
        client_id: Option<&str>,
        client_secret: Option<&str>,
        client_assertion_type: Option<&str>,
        client_assertion: Option<&str>,
    ) -> Result<OAuthClient, DomainError> {
        // RFC 7523 private_key_jwt authentication
        if let Some(assertion) = client_assertion.filter(|s| !s.trim().is_empty()) {
            let assertion_type = client_assertion_type.unwrap_or("");
            if assertion_type != CLIENT_ASSERTION_TYPE_JWT_BEARER {
                return Err(DomainError::InvalidClient(
                    "unsupported client_assertion_type; expected jwt-bearer".to_string(),
                ));
            }
            return self.verify_private_key_jwt(client_id, assertion).await;
        }

        let client_id = client_id
            .filter(|s| !s.is_empty())
            .ok_or_else(|| DomainError::InvalidClient("missing client_id".to_string()))?;

        let client = self
            .storage
            .clients
            .get_by_client_id(client_id)
            .await?
            .ok_or_else(|| DomainError::InvalidClient("invalid client credentials".to_string()))?;

        if client.agent_suspended {
            return Err(DomainError::AccessDenied(
                "AI agent is currently suspended by administrator".to_string(),
            ));
        }

        match client.client_type {
            ClientType::Confidential => {
                let provided_secret = client_secret.ok_or_else(|| {
                    DomainError::InvalidClient(
                        "client_secret or private_key_jwt client_assertion is required".to_string(),
                    )
                })?;
                let stored_hash = client.client_secret_hash.as_deref().ok_or_else(|| {
                    DomainError::InvalidClient("client secret not configured".to_string())
                })?;
                if !verify_secret_async(provided_secret.to_string(), stored_hash.to_string()).await? {
                    return Err(DomainError::InvalidClient(
                        "invalid client credentials".to_string(),
                    ));
                }
            }
            ClientType::Public => {
                if client_secret.is_some_and(|s| !s.is_empty()) {
                    return Err(DomainError::InvalidClient(
                        "public clients must not send client_secret".to_string(),
                    ));
                }
            }
        }

        Ok(client)
    }

    async fn verify_private_key_jwt(
        &self,
        explicit_client_id: Option<&str>,
        assertion: &str,
    ) -> Result<OAuthClient, DomainError> {
        #[derive(Deserialize)]
        struct AssertionClaims {
            iss: String,
            sub: String,
            aud: serde_json::Value,
            #[allow(dead_code)]
            exp: i64,
        }

        let header = jsonwebtoken::decode_header(assertion)
            .map_err(|_| DomainError::InvalidClient("malformed client_assertion JWT".to_string()))?;

        // Extract unverified sub to locate client_id if explicit client_id omitted
        let parts: Vec<&str> = assertion.split('.').collect();
        if parts.len() != 3 {
            return Err(DomainError::InvalidClient("invalid client_assertion format".to_string()));
        }
        let payload_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(parts[1])
            .map_err(|_| DomainError::InvalidClient("invalid client_assertion payload".to_string()))?;
        let unverified: AssertionClaims = serde_json::from_slice(&payload_bytes)
            .map_err(|_| DomainError::InvalidClient("invalid client_assertion claims".to_string()))?;

        let cid = explicit_client_id
            .filter(|s| !s.is_empty())
            .unwrap_or(&unverified.sub);

        if unverified.iss != cid || unverified.sub != cid {
            return Err(DomainError::InvalidClient(
                "client_assertion iss and sub must match client_id".to_string(),
            ));
        }

        let client = self
            .storage
            .clients
            .get_by_client_id(cid)
            .await?
            .ok_or_else(|| DomainError::InvalidClient("unknown client_id".to_string()))?;

        if client.client_type != ClientType::Confidential {
            return Err(DomainError::InvalidClient(
                "private_key_jwt requires a confidential client".to_string(),
            ));
        }

        let pem = client.public_key_pem.as_deref().ok_or_else(|| {
            DomainError::InvalidClient(
                "client has no registered public_key_pem for private_key_jwt".to_string(),
            )
        })?;

        let decoding_key = match header.alg {
            jsonwebtoken::Algorithm::EdDSA => jsonwebtoken::DecodingKey::from_ed_pem(pem.as_bytes()),
            jsonwebtoken::Algorithm::ES256 => jsonwebtoken::DecodingKey::from_ec_pem(pem.as_bytes()),
            jsonwebtoken::Algorithm::RS256 => jsonwebtoken::DecodingKey::from_rsa_pem(pem.as_bytes()),
            _ => {
                return Err(DomainError::InvalidClient(
                    "unsupported client_assertion alg; use EdDSA, ES256, or RS256".to_string(),
                ));
            }
        }
        .map_err(|e| DomainError::InvalidClient(format!("invalid client public_key_pem: {e}")))?;

        let mut validation = jsonwebtoken::Validation::new(header.alg);
        validation.validate_exp = true;
        validation.validate_aud = false;
        validation.set_issuer(&[cid]);

        let token_data = jsonwebtoken::decode::<AssertionClaims>(assertion, &decoding_key, &validation)
            .map_err(|e| {
                DomainError::InvalidClient(format!("invalid client_assertion signature/claims: {e}"))
            })?;

        let expected_token_ep = format!("{}/oauth2/token", self.config.issuer());
        let expected_issuer = self.config.issuer();
        let aud_valid = match &token_data.claims.aud {
            Value::String(s) => s == &expected_token_ep || s == &expected_issuer,
            Value::Array(arr) => arr.iter().any(|v| {
                v.as_str()
                    .is_some_and(|s| s == expected_token_ep || s == expected_issuer)
            }),
            _ => false,
        };
        if !aud_valid {
            return Err(DomainError::InvalidClient(format!(
                "client_assertion aud must match '{expected_token_ep}'"
            )));
        }

        Ok(client)
    }

    #[tracing::instrument(name = "oidc.exchange_authorization_code", skip(self, client, raw_code, code_verifier, meta), fields(client_id = %client.client_id))]
    pub async fn exchange_authorization_code(
        &self,
        client: &OAuthClient,
        raw_code: &str,
        redirect_uri: &str,
        code_verifier: &str,
        meta: RequestMeta,
    ) -> Result<TokenResponse, DomainError> {
        if !client.supports_grant("authorization_code") {
            return Err(DomainError::UnauthorizedClient(
                "client is not authorized for authorization_code grant".to_string(),
            ));
        }

        let code_hash = sha256_b64url(raw_code);
        let code = self
            .storage
            .auth_codes
            .get_by_hash(&code_hash)
            .await?
            .ok_or_else(|| DomainError::InvalidGrant("invalid authorization code".to_string()))?;

        if code.client_id != client.client_id {
            return Err(DomainError::InvalidGrant(
                "authorization code was issued to a different client".to_string(),
            ));
        }
        if code.redirect_uri != redirect_uri {
            return Err(DomainError::InvalidGrant(
                "redirect_uri does not match authorization request".to_string(),
            ));
        }
        let now = Utc::now();
        if code.expires_at <= now {
            return Err(DomainError::InvalidGrant(
                "authorization code has expired".to_string(),
            ));
        }
        if code.used_at.is_some() {
            return Err(DomainError::InvalidGrant(
                "authorization code has already been used".to_string(),
            ));
        }
        if code.code_challenge_method != "S256"
            || !verify_pkce_s256(code_verifier, &code.code_challenge)?
        {
            return Err(DomainError::InvalidGrant(
                "PKCE code_verifier verification failed".to_string(),
            ));
        }

        // Atomic single-use transition
        if !self.storage.auth_codes.mark_used(&code_hash, now).await? {
            return Err(DomainError::InvalidGrant(
                "authorization code has already been used".to_string(),
            ));
        }

        let user = self
            .storage
            .users
            .get_by_id(code.user_id)
            .await?
            .ok_or_else(|| DomainError::InvalidGrant("user no longer exists".to_string()))?;

        if !user.active {
            return Err(DomainError::InvalidGrant("user is inactive".to_string()));
        }

        let access = self
            .storage
            .permissions
            .resolve_effective_access(user.id, client.project_id)
            .await?;

        let scopes = parse_scope_list(Some(&code.scope));
        let custom_claims = self
            .wasm
            .run_pre_token_issue(
                client.org_id,
                json!({
                    "org_id": client.org_id,
                    "user_id": user.id,
                    "client_id": client.client_id,
                    "scope": code.scope,
                    "roles": access.roles,
                    "permissions": access.permissions,
                    "grant_type": "authorization_code",
                }),
            )
            .await?;

        let access_token = self
            .issue_user_access_token(
                &user.id.to_string(),
                client,
                code.resource.as_deref(),
                &code.scope,
                access.roles.clone(),
                access.permissions.clone(),
                None,
                custom_claims.clone(),
            )
            .await?;

        let id_token = if scopes.iter().any(|s| s == "openid") {
            Some(
                self.issue_id_token(
                    &user,
                    client,
                    &scopes,
                    code.nonce.clone(),
                    code.auth_time.unwrap_or(code.created_at).timestamp(),
                    access.roles,
                    access.permissions,
                    custom_claims,
                )
                .await?,
            )
        } else {
            None
        };

        let refresh_token = if client.supports_grant("refresh_token") {
            let raw_rt = generate_random_token(40);
            let rt_record = RefreshToken {
                id: RefreshTokenId::new(),
                token_hash: sha256_b64url(&raw_rt),
                family_id: TokenFamilyId::new(),
                client_id: client.client_id.clone(),
                user_id: user.id,
                org_id: client.org_id,
                scope: code.scope.clone(),
                expires_at: now + Duration::seconds(self.config.tokens.refresh_token_ttl_secs as i64),
                revoked_at: None,
                replaced_by_id: None,
                created_at: now,
            };
            self.storage.refresh_tokens.create(&rt_record).await?;
            Some(raw_rt)
        } else {
            None
        };

        self.metrics
            .record_token_issued("authorization_code", "ok");
        self.audit
            .record(
                AuditLogEntry::new(
                    Some(client.org_id),
                    Some(user.id.to_string()),
                    "oauth.token_issued",
                    json!({
                        "grant_type": "authorization_code",
                        "client_id": client.client_id,
                        "scope": code.scope,
                    }),
                )
                .with_request_context(meta.ip_address, meta.user_agent),
            )
            .await;

        Ok(TokenResponse {
            access_token,
            token_type: "Bearer",
            expires_in: self.config.tokens.access_token_ttl_secs,
            scope: code.scope,
            issued_token_type: None,
            refresh_token,
            id_token,
        })
    }

    #[tracing::instrument(name = "oidc.client_credentials_grant", skip(self, client, meta), fields(client_id = %client.client_id))]
    pub async fn client_credentials_grant(
        &self,
        client: &OAuthClient,
        requested_scope: Option<&str>,
        meta: RequestMeta,
    ) -> Result<TokenResponse, DomainError> {
        if client.client_type != ClientType::Confidential {
            return Err(DomainError::UnauthorizedClient(
                "client_credentials grant requires a confidential client".to_string(),
            ));
        }
        if !client.supports_grant("client_credentials") {
            return Err(DomainError::UnauthorizedClient(
                "client is not authorized for client_credentials grant".to_string(),
            ));
        }

        let requested = parse_scope_list(requested_scope);
        let validated = client.validate_scopes(&requested)?;
        let scope_str = validated.join(" ");

        let custom_claims = self
            .wasm
            .run_pre_token_issue(
                client.org_id,
                json!({
                    "org_id": client.org_id,
                    "user_id": serde_json::Value::Null,
                    "client_id": client.client_id,
                    "scope": scope_str,
                    "roles": [],
                    "grant_type": "client_credentials",
                }),
            )
            .await?;

        let access_token = self
            .issue_user_access_token(
                &client.client_id,
                client,
                None,
                &scope_str,
                Vec::new(),
                Vec::new(),
                None,
                custom_claims,
            )
            .await?;

        self.metrics
            .record_token_issued("client_credentials", "ok");
        self.audit
            .record(
                AuditLogEntry::new(
                    Some(client.org_id),
                    Some(client.client_id.clone()),
                    "oauth.token_issued",
                    json!({
                        "grant_type": "client_credentials",
                        "client_id": client.client_id,
                        "scope": scope_str,
                    }),
                )
                .with_request_context(meta.ip_address, meta.user_agent),
            )
            .await;

        Ok(TokenResponse {
            access_token,
            token_type: "Bearer",
            expires_in: self.config.tokens.access_token_ttl_secs,
            scope: scope_str,
            issued_token_type: None,
            refresh_token: None,
            id_token: None,
        })
    }

    /// RFC 8693 OAuth 2.0 Token Exchange for AI Agent & Machine Delegation.
    /// Preserves the human `sub`, embeds the `act` (actor) delegation chain,
    /// enforces strict scope intersection (zero privilege escalation), and logs
    /// the full delegation chain in `audit_logs`.
    #[tracing::instrument(name = "oidc.token_exchange_grant", skip(self, agent_client, subject_token, meta), fields(agent_client_id = %agent_client.client_id))]
    #[allow(clippy::too_many_arguments)]
    pub async fn token_exchange_grant(
        &self,
        agent_client: &OAuthClient,
        subject_token: &str,
        subject_token_type: &str,
        requested_token_type: Option<&str>,
        requested_scope: Option<&str>,
        audience: Option<&str>,
        meta: RequestMeta,
    ) -> Result<TokenResponse, DomainError> {
        if agent_client.agent_suspended {
            return Err(DomainError::AccessDenied(
                "AI agent is currently suspended by administrator".to_string(),
            ));
        }

        if let Some(aud) = audience.map(str::trim).filter(|s| !s.is_empty()) {
            if aud.contains("://") {
                validate_resource_uri(aud)?;
            }
            if !agent_client.allows_resource(aud) {
                return Err(DomainError::AccessDenied(format!(
                    "target resource/audience '{aud}' is not allowed for AI agent '{}'",
                    agent_client.client_id
                )));
            }
        }

        if agent_client.client_type != ClientType::Confidential {
            return Err(DomainError::UnauthorizedClient(
                "token-exchange grant requires a confidential client".to_string(),
            ));
        }
        if !agent_client.supports_grant(GRANT_TYPE_TOKEN_EXCHANGE) {
            return Err(DomainError::UnauthorizedClient(
                "client is not authorized for RFC 8693 token-exchange grant".to_string(),
            ));
        }

        if !matches!(
            subject_token_type,
            TOKEN_TYPE_ACCESS_TOKEN | TOKEN_TYPE_JWT
        ) {
            return Err(DomainError::InvalidRequest(format!(
                "unsupported subject_token_type '{subject_token_type}'"
            )));
        }

        if let Some(req_tt) = requested_token_type {
            if !matches!(req_tt, TOKEN_TYPE_ACCESS_TOKEN | TOKEN_TYPE_JWT) {
                return Err(DomainError::InvalidRequest(format!(
                    "unsupported requested_token_type '{req_tt}'"
                )));
            }
        }

        let subject_claims = self
            .verify_access_token(subject_token)
            .await
            .map_err(|_| DomainError::InvalidGrant("invalid or expired subject_token".to_string()))?;

        if subject_claims.org_id != agent_client.org_id.to_string() {
            return Err(DomainError::InvalidGrant(
                "subject_token does not belong to the agent's organization".to_string(),
            ));
        }

        // Compute strict intersection of subject's scopes and agent's allowed scopes
        let subject_scopes = parse_scope_list(Some(&subject_claims.scope));
        let max_delegatable: Vec<String> = subject_scopes
            .iter()
            .filter(|s| agent_client.allowed_scopes.iter().any(|allowed| allowed == *s))
            .cloned()
            .collect();

        let delegated_scopes = if let Some(req_scope_str) = requested_scope {
            let req = parse_scope_list(Some(req_scope_str));
            if req.is_empty() {
                max_delegatable
            } else {
                for scope in &req {
                    if !max_delegatable.iter().any(|allowed| allowed == scope) {
                        return Err(DomainError::InvalidScope(format!(
                            "scope '{scope}' is not permitted by the intersection of subject and agent scopes"
                        )));
                    }
                }
                req
            }
        } else {
            max_delegatable
        };

        if delegated_scopes.is_empty() {
            return Err(DomainError::InvalidScope(
                "no overlapping scopes available for delegation".to_string(),
            ));
        }

        let delegated_scope_str = delegated_scopes.join(" ");
        let actor_claim = ActorClaim {
            sub: agent_client.client_id.clone(),
            scope: Some(delegated_scope_str.clone()),
            act: subject_claims.act.clone().map(Box::new),
        };

        let custom_claims = self
            .wasm
            .run_pre_token_issue(
                agent_client.org_id,
                json!({
                    "org_id": agent_client.org_id,
                    "user_id": subject_claims.sub,
                    "client_id": agent_client.client_id,
                    "scope": delegated_scope_str,
                    "roles": subject_claims.roles,
                    "permissions": subject_claims.permissions,
                    "grant_type": GRANT_TYPE_TOKEN_EXCHANGE,
                    "act": actor_claim,
                }),
            )
            .await?;

        let ttl_secs = agent_client
            .agent_max_ttl_secs
            .map(|cap| (cap.clamp(30, 900) as u64).min(self.config.tokens.access_token_ttl_secs))
            .unwrap_or(self.config.tokens.access_token_ttl_secs);

        let (access_token, token_jti, token_exp) = self
            .issue_user_access_token_with_meta(
                &subject_claims.sub,
                agent_client,
                audience,
                &delegated_scope_str,
                subject_claims.roles.clone(),
                subject_claims.permissions.clone(),
                Some(actor_claim.clone()),
                custom_claims,
                Some(ttl_secs),
            )
            .await?;

        if let Ok(human_user_id) = subject_claims.sub.parse::<UserId>() {
            let delegation = AgentDelegation {
                id: AgentDelegationId::new(),
                org_id: agent_client.org_id,
                user_id: human_user_id,
                agent_client_id: agent_client.client_id.clone(),
                token_jti,
                scope: delegated_scope_str.clone(),
                resource: audience.map(str::to_string),
                actor_chain: serde_json::to_value(&actor_claim).unwrap_or_else(|_| json!({})),
                expires_at: token_exp,
                revoked_at: None,
                revoked_by: None,
                created_at: Utc::now(),
            };
            self.storage.agent_delegations.create(&delegation).await?;
        }

        self.metrics.record_token_issued("token_exchange", "ok");
        self.audit
            .record(
                AuditLogEntry::new(
                    Some(agent_client.org_id),
                    Some(agent_client.client_id.clone()),
                    "oauth.token_exchanged",
                    json!({
                        "sub": subject_claims.sub,
                        "act": actor_claim,
                        "subject_client_id": subject_claims.client_id,
                        "agent_client_id": agent_client.client_id,
                        "subject_scopes": subject_scopes,
                        "delegated_scopes": delegated_scopes,
                        "audience": audience.unwrap_or(&agent_client.client_id),
                        "expires_in": ttl_secs,
                    }),
                )
                .with_request_context(meta.ip_address, meta.user_agent),
            )
            .await;

        Ok(TokenResponse {
            access_token,
            token_type: "Bearer",
            expires_in: ttl_secs,
            scope: delegated_scope_str,
            issued_token_type: Some(TOKEN_TYPE_ACCESS_TOKEN),
            refresh_token: None,
            id_token: None,
        })
    }

    #[tracing::instrument(name = "oidc.refresh_token_grant", skip(self, client, raw_refresh_token, meta), fields(client_id = %client.client_id))]
    pub async fn refresh_token_grant(
        &self,
        client: &OAuthClient,
        raw_refresh_token: &str,
        requested_scope: Option<&str>,
        meta: RequestMeta,
    ) -> Result<TokenResponse, DomainError> {
        if !client.supports_grant("refresh_token") {
            return Err(DomainError::UnauthorizedClient(
                "client is not authorized for refresh_token grant".to_string(),
            ));
        }

        let token_hash = sha256_b64url(raw_refresh_token);
        let existing = self
            .storage
            .refresh_tokens
            .get_by_hash(&token_hash)
            .await?
            .ok_or_else(|| DomainError::InvalidGrant("invalid refresh token".to_string()))?;

        if existing.client_id != client.client_id {
            return Err(DomainError::InvalidGrant(
                "refresh token was not issued to this client".to_string(),
            ));
        }

        let now = Utc::now();

        // Reuse detection: presenting an already-rotated or revoked token revokes the entire family.
        if existing.revoked_at.is_some() || existing.replaced_by_id.is_some() {
            let revoked_count = self
                .storage
                .refresh_tokens
                .revoke_family(existing.family_id, now)
                .await?;

            self.audit
                .record(
                    AuditLogEntry::new(
                        Some(existing.org_id),
                        Some(existing.user_id.to_string()),
                        "oauth.refresh_token_reuse_detected",
                        json!({
                            "client_id": existing.client_id,
                            "family_id": existing.family_id,
                            "reused_token_id": existing.id,
                            "revoked_count": revoked_count,
                        }),
                    )
                    .with_request_context(meta.ip_address, meta.user_agent),
                )
                .await;

            return Err(DomainError::InvalidGrant(
                "refresh token reuse detected; token family revoked".to_string(),
            ));
        }

        if existing.expires_at <= now {
            return Err(DomainError::InvalidGrant(
                "refresh token has expired".to_string(),
            ));
        }

        let granted_scopes = parse_scope_list(Some(&existing.scope));
        let effective_scopes = if let Some(req_scope) = requested_scope {
            let req = parse_scope_list(Some(req_scope));
            for s in &req {
                if !granted_scopes.iter().any(|g| g == s) {
                    return Err(DomainError::InvalidScope(format!(
                        "requested scope '{s}' exceeds originally granted scope"
                    )));
                }
            }
            req
        } else {
            granted_scopes
        };
        let scope_str = effective_scopes.join(" ");

        let user = self
            .storage
            .users
            .get_by_id(existing.user_id)
            .await?
            .ok_or_else(|| DomainError::InvalidGrant("user no longer exists".to_string()))?;

        if !user.active {
            let _ = self
                .storage
                .refresh_tokens
                .revoke_family(existing.family_id, now)
                .await;
            return Err(DomainError::InvalidGrant("user is inactive".to_string()));
        }

        let new_raw_rt = generate_random_token(40);
        let new_rt = RefreshToken {
            id: RefreshTokenId::new(),
            token_hash: sha256_b64url(&new_raw_rt),
            family_id: existing.family_id,
            client_id: client.client_id.clone(),
            user_id: user.id,
            org_id: existing.org_id,
            scope: scope_str.clone(),
            expires_at: now + Duration::seconds(self.config.tokens.refresh_token_ttl_secs as i64),
            revoked_at: None,
            replaced_by_id: None,
            created_at: now,
        };

        // Atomic rotation prevents concurrent double-spend; if lost, treat as reuse and revoke family.
        let rotated = self
            .storage
            .refresh_tokens
            .rotate(existing.id, &new_rt, now)
            .await?;
        if !rotated {
            let revoked_count = self
                .storage
                .refresh_tokens
                .revoke_family(existing.family_id, now)
                .await?;
            self.audit
                .record(
                    AuditLogEntry::new(
                        Some(existing.org_id),
                        Some(existing.user_id.to_string()),
                        "oauth.refresh_token_reuse_detected",
                        json!({
                            "client_id": existing.client_id,
                            "family_id": existing.family_id,
                            "reused_token_id": existing.id,
                            "revoked_count": revoked_count,
                        }),
                    )
                    .with_request_context(meta.ip_address, meta.user_agent),
                )
                .await;
            return Err(DomainError::InvalidGrant(
                "refresh token reuse detected; token family revoked".to_string(),
            ));
        }

        let access = self
            .storage
            .permissions
            .resolve_effective_access(user.id, client.project_id)
            .await?;

        let custom_claims = self
            .wasm
            .run_pre_token_issue(
                client.org_id,
                json!({
                    "org_id": client.org_id,
                    "user_id": user.id,
                    "client_id": client.client_id,
                    "scope": scope_str,
                    "roles": access.roles,
                    "permissions": access.permissions,
                    "grant_type": "refresh_token",
                }),
            )
            .await?;

        let access_token = self
            .issue_user_access_token(
                &user.id.to_string(),
                client,
                None,
                &scope_str,
                access.roles.clone(),
                access.permissions.clone(),
                None,
                custom_claims.clone(),
            )
            .await?;

        let id_token = if effective_scopes.iter().any(|s| s == "openid") {
            Some(
                self.issue_id_token(
                    &user,
                    client,
                    &effective_scopes,
                    None,
                    now.timestamp(),
                    access.roles,
                    access.permissions,
                    custom_claims,
                )
                .await?,
            )
        } else {
            None
        };

        self.metrics.record_token_issued("refresh_token", "ok");
        self.audit
            .record(
                AuditLogEntry::new(
                    Some(existing.org_id),
                    Some(user.id.to_string()),
                    "oauth.token_refreshed",
                    json!({
                        "client_id": client.client_id,
                        "family_id": existing.family_id,
                        "new_token_id": new_rt.id,
                    }),
                )
                .with_request_context(meta.ip_address, meta.user_agent),
            )
            .await;

        Ok(TokenResponse {
            access_token,
            token_type: "Bearer",
            expires_in: self.config.tokens.access_token_ttl_secs,
            scope: scope_str,
            issued_token_type: None,
            refresh_token: Some(new_raw_rt),
            id_token,
        })
    }

    pub async fn revoke_token(
        &self,
        client: &OAuthClient,
        raw_token: &str,
        meta: RequestMeta,
    ) -> Result<(), DomainError> {
        let token_hash = sha256_b64url(raw_token);
        if let Some(rt) = self.storage.refresh_tokens.get_by_hash(&token_hash).await? {
            if rt.client_id == client.client_id {
                let now = Utc::now();
                let revoked = self
                    .storage
                    .refresh_tokens
                    .revoke_family(rt.family_id, now)
                    .await?;
                self.audit
                    .record(
                        AuditLogEntry::new(
                            Some(rt.org_id),
                            Some(rt.user_id.to_string()),
                            "oauth.token_revoked",
                            json!({
                                "client_id": client.client_id,
                                "family_id": rt.family_id,
                                "revoked_count": revoked,
                            }),
                        )
                        .with_request_context(meta.ip_address, meta.user_agent),
                    )
                    .await;
            }
        }
        // Per RFC 7009 §2.2, unknown/invalid tokens still succeed with 200 OK.
        Ok(())
    }

    pub async fn introspect_token(
        &self,
        raw_token: &str,
    ) -> Result<IntrospectResponse, DomainError> {
        let issuer = self.config.issuer();

        if let Ok(claims) = self.keys.verify_jwt::<AccessTokenClaims>(raw_token, &issuer).await {
            if claims.token_use == "access" {
                if claims.act.is_some() && !self.is_agent_delegation_active(&claims).await? {
                    return Ok(IntrospectResponse {
                        active: false,
                        scope: None,
                        client_id: None,
                        sub: None,
                        iss: None,
                        exp: None,
                        iat: None,
                        token_type: None,
                        org_id: None,
                        act: None,
                    });
                }
                return Ok(IntrospectResponse {
                    active: true,
                    scope: Some(claims.scope),
                    client_id: Some(claims.client_id),
                    sub: Some(claims.sub),
                    iss: Some(claims.iss),
                    exp: Some(claims.exp),
                    iat: Some(claims.iat),
                    token_type: Some("Bearer".to_string()),
                    org_id: Some(claims.org_id),
                    act: claims.act,
                });
            }
        }

        let token_hash = sha256_b64url(raw_token);
        if let Some(rt) = self.storage.refresh_tokens.get_by_hash(&token_hash).await? {
            let now = Utc::now();
            if rt.revoked_at.is_none() && rt.replaced_by_id.is_none() && rt.expires_at > now {
                return Ok(IntrospectResponse {
                    active: true,
                    scope: Some(rt.scope),
                    client_id: Some(rt.client_id),
                    sub: Some(rt.user_id.to_string()),
                    iss: Some(issuer),
                    exp: Some(rt.expires_at.timestamp()),
                    iat: Some(rt.created_at.timestamp()),
                    token_type: Some("refresh_token".to_string()),
                    org_id: Some(rt.org_id.to_string()),
                    act: None,
                });
            }
        }

        if raw_token.starts_with("kw_pat_") && raw_token.len() >= 18 {
            let prefix = &raw_token[..15];
            if let Ok(candidates) = self.storage.pats.list_by_prefix(prefix).await {
                let now = Utc::now();
                for pat in candidates {
                    if pat.revoked_at.is_some()
                        || pat.expires_at.is_some_and(|exp| exp <= now)
                    {
                        continue;
                    }
                    if verify_secret_async(raw_token.to_string(), pat.token_hash.clone())
                        .await
                        .unwrap_or(false)
                    {
                        return Ok(IntrospectResponse {
                            active: true,
                            scope: Some(pat.scopes.join(" ")),
                            client_id: Some(format!("pat:{}", pat.name)),
                            sub: Some(pat.user_id.to_string()),
                            iss: Some(issuer),
                            exp: pat.expires_at.map(|e| e.timestamp()),
                            iat: Some(pat.created_at.timestamp()),
                            token_type: Some("pat".to_string()),
                            org_id: Some(pat.org_id.to_string()),
                            act: None,
                        });
                    }
                }
            }
        }

        Ok(IntrospectResponse {
            active: false,
            scope: None,
            client_id: None,
            sub: None,
            iss: None,
            exp: None,
            iat: None,
            token_type: None,
            org_id: None,
            act: None,
        })
    }

    pub async fn userinfo(&self, access_token: &str) -> Result<UserInfoResponse, DomainError> {
        let claims = self.verify_access_token(access_token).await?;

        let scopes = parse_scope_list(Some(&claims.scope));
        if !scopes.iter().any(|s| s == "openid") {
            return Err(DomainError::AccessDenied(
                "openid scope is required for userinfo".to_string(),
            ));
        }

        let user_id: UserId = claims
            .sub
            .parse()
            .map_err(|_| DomainError::Unauthorized("token does not represent a user".to_string()))?;

        let user = self
            .storage
            .users
            .get_by_id(user_id)
            .await?
            .ok_or_else(|| DomainError::Unauthorized("user not found".to_string()))?;

        if !user.active {
            return Err(DomainError::Unauthorized("user is inactive".to_string()));
        }

        let include_profile = scopes.iter().any(|s| s == "profile");
        let include_email = scopes.iter().any(|s| s == "email");

        Ok(UserInfoResponse {
            sub: user.id.to_string(),
            org_id: user.org_id.to_string(),
            preferred_username: include_profile.then_some(user.username),
            name: if include_profile {
                user.display_name
            } else {
                None
            },
            email: include_email.then_some(user.email),
            email_verified: include_email.then_some(user.email_verified),
            roles: claims.roles,
            permissions: claims.permissions,
        })
    }

    pub async fn userinfo_for_pat(
        &self,
        pat: &crate::domain::policy::PersonalAccessToken,
        user: &crate::domain::user::User,
    ) -> Result<UserInfoResponse, DomainError> {
        let include_profile = pat.scopes.iter().any(|s| s == "profile");
        let include_email = pat.scopes.iter().any(|s| s == "email");
        let roles: Vec<String> = self
            .storage
            .roles
            .list_user_roles(user.id, None)
            .await?
            .into_iter()
            .map(|r| r.name)
            .collect();
        Ok(UserInfoResponse {
            sub: user.id.to_string(),
            org_id: user.org_id.to_string(),
            preferred_username: include_profile.then(|| user.username.clone()),
            name: if include_profile {
                user.display_name.clone()
            } else {
                None
            },
            email: include_email.then(|| user.email.clone()),
            email_verified: include_email.then_some(user.email_verified),
            roles,
            permissions: Vec::new(),
        })
    }

    async fn is_agent_delegation_active(
        &self,
        claims: &AccessTokenClaims,
    ) -> Result<bool, DomainError> {
        if let Some(client) = self.storage.clients.get_by_client_id(&claims.client_id).await? {
            if client.agent_suspended {
                return Ok(false);
            }
        }
        if let Some(delegation) = self
            .storage
            .agent_delegations
            .get_by_jti(&claims.jti)
            .await?
        {
            if delegation.revoked_at.is_some() {
                return Ok(false);
            }
        }
        Ok(true)
    }

    pub async fn verify_access_token(&self, token: &str) -> Result<AccessTokenClaims, DomainError> {
        let issuer = self.config.issuer();
        let claims = self
            .keys
            .verify_jwt::<AccessTokenClaims>(token, &issuer)
            .await?;
        if claims.token_use != "access" {
            return Err(DomainError::Unauthorized("invalid token type".to_string()));
        }
        if claims.act.is_some() && !self.is_agent_delegation_active(&claims).await? {
            return Err(DomainError::Unauthorized(
                "delegated AI agent token has been revoked or agent is suspended".to_string(),
            ));
        }
        Ok(claims)
    }

    #[allow(clippy::too_many_arguments)]
    async fn issue_user_access_token(
        &self,
        sub: &str,
        client: &OAuthClient,
        audience: Option<&str>,
        scope: &str,
        roles: Vec<String>,
        permissions: Vec<String>,
        act: Option<ActorClaim>,
        extra: Map<String, Value>,
    ) -> Result<String, DomainError> {
        let (jwt, _, _) = self
            .issue_user_access_token_with_meta(
                sub,
                client,
                audience,
                scope,
                roles,
                permissions,
                act,
                extra,
                None,
            )
            .await?;
        Ok(jwt)
    }

    #[allow(clippy::too_many_arguments)]
    async fn issue_user_access_token_with_meta(
        &self,
        sub: &str,
        client: &OAuthClient,
        audience: Option<&str>,
        scope: &str,
        roles: Vec<String>,
        permissions: Vec<String>,
        act: Option<ActorClaim>,
        extra: Map<String, Value>,
        ttl_override: Option<u64>,
    ) -> Result<(String, String, chrono::DateTime<Utc>), DomainError> {
        let now = Utc::now();
        let ttl = ttl_override.unwrap_or(self.config.tokens.access_token_ttl_secs);
        let exp = now + Duration::seconds(ttl as i64);
        let jti = Uuid::now_v7().to_string();
        let claims = AccessTokenClaims {
            iss: self.config.issuer(),
            sub: sub.to_string(),
            aud: audience.unwrap_or(&client.client_id).to_string(),
            exp: exp.timestamp(),
            iat: now.timestamp(),
            jti: jti.clone(),
            client_id: client.client_id.clone(),
            org_id: client.org_id.to_string(),
            scope: scope.to_string(),
            token_use: "access".to_string(),
            roles,
            permissions,
            act,
            extra,
        };
        let jwt = self.keys.sign_jwt(&claims).await?;
        Ok((jwt, jti, exp))
    }

    #[allow(clippy::too_many_arguments)]
    async fn issue_id_token(
        &self,
        user: &crate::domain::user::User,
        client: &OAuthClient,
        scopes: &[String],
        nonce: Option<String>,
        auth_time: i64,
        roles: Vec<String>,
        permissions: Vec<String>,
        extra: Map<String, Value>,
    ) -> Result<String, DomainError> {
        let now = Utc::now();
        let exp = now + Duration::seconds(self.config.tokens.id_token_ttl_secs as i64);
        let include_profile = scopes.iter().any(|s| s == "profile");
        let include_email = scopes.iter().any(|s| s == "email");

        let claims = IdTokenClaims {
            iss: self.config.issuer(),
            sub: user.id.to_string(),
            aud: client.client_id.clone(),
            exp: exp.timestamp(),
            iat: now.timestamp(),
            auth_time,
            org_id: user.org_id.to_string(),
            nonce,
            email: include_email.then(|| user.email.clone()),
            email_verified: include_email.then_some(user.email_verified),
            preferred_username: include_profile.then(|| user.username.clone()),
            name: if include_profile {
                user.display_name.clone()
            } else {
                None
            },
            roles,
            permissions,
            extra,
        };
        self.keys.sign_jwt(&claims).await
    }

    // =========================================================================
    // RFC 8628 OAuth 2.0 Device Authorization Grant
    // =========================================================================

    fn generate_user_code() -> String {
        const ALPHABET: &[u8] = b"BCDFGHJKLMNPQRSTVWXZ23456789";
        let mut out = String::with_capacity(9);
        for i in 0..8 {
            if i == 4 {
                out.push('-');
            }
            let idx = OsRng.gen_range(0..ALPHABET.len());
            out.push(ALPHABET[idx] as char);
        }
        out
    }

    pub async fn start_device_authorization(
        &self,
        client: &OAuthClient,
        scope: Option<&str>,
        meta: RequestMeta,
    ) -> Result<Value, DomainError> {
        if !client.supports_grant(GRANT_TYPE_DEVICE_CODE) {
            return Err(DomainError::UnauthorizedClient(
                "client is not authorized for urn:ietf:params:oauth:grant-type:device_code"
                    .to_string(),
            ));
        }

        let requested_scopes = parse_scope_list(scope);
        let scopes = client.validate_scopes(&requested_scopes)?;
        let scope_str = scopes.join(" ");

        let raw_device_code = generate_random_token(32);
        let user_code = Self::generate_user_code();
        let now = Utc::now();
        let expires_in = 600_i64;
        let interval = 5_i32;

        let record = DeviceCodeRecord {
            id: DeviceCodeId::new(),
            device_code_hash: sha256_b64url(&raw_device_code),
            user_code: user_code.clone(),
            client_id: client.client_id.clone(),
            org_id: client.org_id,
            scope: scope_str,
            status: DeviceCodeStatus::Pending,
            user_id: None,
            interval_secs: interval,
            last_polled_at: None,
            expires_at: now + Duration::seconds(expires_in),
            created_at: now,
        };
        self.storage.device_codes.create(&record).await?;

        self.audit
            .record(
                AuditLogEntry::new(
                    Some(client.org_id),
                    Some(client.client_id.clone()),
                    "oauth.device_code_issued",
                    json!({ "client_id": client.client_id, "scope": record.scope }),
                )
                .with_request_context(meta.ip_address, meta.user_agent),
            )
            .await;

        let issuer = self.config.issuer();
        Ok(json!({
            "device_code": raw_device_code,
            "user_code": user_code,
            "verification_uri": format!("{issuer}/device"),
            "verification_uri_complete": format!("{issuer}/device?user_code={user_code}"),
            "expires_in": expires_in,
            "interval": interval,
        }))
    }

    pub async fn decide_device_authorization(
        &self,
        user_code: &str,
        user_id: UserId,
        org_id: OrgId,
        approve: bool,
        meta: RequestMeta,
    ) -> Result<(), DomainError> {
        let normalized = user_code.trim().to_ascii_uppercase();
        let record = self
            .storage
            .device_codes
            .get_by_user_code(&normalized)
            .await?
            .ok_or_else(|| DomainError::NotFound("invalid or unknown user code".to_string()))?;

        if record.org_id != org_id {
            return Err(DomainError::AccessDenied(
                "device code belongs to a different organization".to_string(),
            ));
        }
        if record.expires_at <= Utc::now() {
            return Err(DomainError::ExpiredToken(
                "device verification code has expired".to_string(),
            ));
        }
        if record.status != DeviceCodeStatus::Pending {
            return Err(DomainError::InvalidRequest(
                "device code has already been processed".to_string(),
            ));
        }

        let next_status = if approve {
            DeviceCodeStatus::Approved
        } else {
            DeviceCodeStatus::Denied
        };
        let updated = self
            .storage
            .device_codes
            .update_decision(record.id, next_status, approve.then_some(user_id))
            .await?;
        if !updated {
            return Err(DomainError::InvalidRequest(
                "device code could not be updated".to_string(),
            ));
        }

        self.audit
            .record(
                AuditLogEntry::new(
                    Some(org_id),
                    Some(user_id.to_string()),
                    if approve {
                        "oauth.device_approved"
                    } else {
                        "oauth.device_denied"
                    },
                    json!({ "client_id": record.client_id, "scope": record.scope }),
                )
                .with_request_context(meta.ip_address, meta.user_agent),
            )
            .await;

        Ok(())
    }

    pub async fn device_code_grant(
        &self,
        client: &OAuthClient,
        raw_device_code: &str,
        meta: RequestMeta,
    ) -> Result<TokenResponse, DomainError> {
        if !client.supports_grant(GRANT_TYPE_DEVICE_CODE) {
            return Err(DomainError::UnauthorizedClient(
                "client is not authorized for device_code grant".to_string(),
            ));
        }

        let record = self
            .storage
            .device_codes
            .get_by_device_code_hash(&sha256_b64url(raw_device_code.trim()))
            .await?
            .ok_or_else(|| DomainError::InvalidGrant("invalid device_code".to_string()))?;

        if record.client_id != client.client_id {
            return Err(DomainError::InvalidGrant(
                "device_code does not belong to this client".to_string(),
            ));
        }

        let now = Utc::now();
        if record.expires_at <= now {
            return Err(DomainError::ExpiredToken(
                "device_code has expired".to_string(),
            ));
        }

        match record.status {
            DeviceCodeStatus::Pending => {
                let _ = self.storage.device_codes.touch_polled(record.id, now).await;
                return Err(DomainError::AuthorizationPending(
                    "authorization is still pending user approval".to_string(),
                ));
            }
            DeviceCodeStatus::Denied => {
                return Err(DomainError::AccessDenied(
                    "the end-user denied the device authorization request".to_string(),
                ));
            }
            DeviceCodeStatus::Consumed => {
                return Err(DomainError::InvalidGrant(
                    "device_code has already been redeemed".to_string(),
                ));
            }
            DeviceCodeStatus::Approved => {}
        }

        let user_id = record
            .user_id
            .ok_or_else(|| DomainError::InvalidGrant("approved device code missing user".to_string()))?;

        if !self.storage.device_codes.mark_consumed(record.id).await? {
            return Err(DomainError::InvalidGrant(
                "device_code has already been redeemed".to_string(),
            ));
        }

        let user = self
            .storage
            .users
            .get_by_id(user_id)
            .await?
            .ok_or_else(|| DomainError::InvalidGrant("user not found".to_string()))?;
        if !user.active {
            return Err(DomainError::InvalidGrant("user is inactive".to_string()));
        }

        let scopes = parse_scope_list(Some(&record.scope));
        let access = self
            .storage
            .permissions
            .resolve_effective_access(user.id, client.project_id)
            .await?;

        let extra_claims = self
            .wasm
            .run_pre_token_issue(
                user.org_id,
                json!({
                    "org_id": user.org_id,
                    "project_id": client.project_id,
                    "client_id": client.client_id,
                    "user_id": user.id,
                    "email": user.email,
                    "username": user.username,
                    "roles": access.roles,
                    "permissions": access.permissions,
                    "scope": record.scope,
                    "grant_type": GRANT_TYPE_DEVICE_CODE,
                }),
            )
            .await?;

        let access_token = self
            .issue_user_access_token(
                &user.id.to_string(),
                client,
                None,
                &record.scope,
                access.roles.clone(),
                access.permissions.clone(),
                None,
                extra_claims.clone(),
            )
            .await?;

        let id_token = if scopes.iter().any(|s| s == "openid") {
            Some(
                self.issue_id_token(
                    &user,
                    client,
                    &scopes,
                    None,
                    now.timestamp(),
                    access.roles,
                    access.permissions,
                    extra_claims,
                )
                .await?,
            )
        } else {
            None
        };

        let refresh_token = if scopes.iter().any(|s| s == "offline_access")
            && client.supports_grant("refresh_token")
        {
            let raw_rt = generate_random_token(48);
            let rt = RefreshToken {
                id: RefreshTokenId::new(),
                token_hash: sha256_b64url(&raw_rt),
                family_id: TokenFamilyId::new(),
                client_id: client.client_id.clone(),
                user_id: user.id,
                org_id: user.org_id,
                scope: record.scope.clone(),
                expires_at: now
                    + Duration::seconds(self.config.tokens.refresh_token_ttl_secs as i64),
                revoked_at: None,
                replaced_by_id: None,
                created_at: now,
            };
            self.storage.refresh_tokens.create(&rt).await?;
            Some(raw_rt)
        } else {
            None
        };

        self.metrics
            .record_token_issued(GRANT_TYPE_DEVICE_CODE, "succeeded");
        self.audit
            .record(
                AuditLogEntry::new(
                    Some(user.org_id),
                    Some(user.id.to_string()),
                    "token.issued",
                    json!({
                        "grant_type": GRANT_TYPE_DEVICE_CODE,
                        "client_id": client.client_id,
                        "scope": record.scope,
                    }),
                )
                .with_request_context(meta.ip_address, meta.user_agent),
            )
            .await;

        Ok(TokenResponse {
            access_token,
            token_type: "Bearer",
            expires_in: self.config.tokens.access_token_ttl_secs,
            scope: record.scope,
            issued_token_type: None,
            refresh_token,
            id_token,
        })
    }

    // =========================================================================
    // OIDC RP-Initiated Logout & Back-Channel Logout (RFC 8417 / OIDC Logout 1.0)
    // =========================================================================

    pub async fn sign_backchannel_logout_token(
        &self,
        client_id: &str,
        user_id: UserId,
        session_id: Option<SessionId>,
    ) -> Result<String, DomainError> {
        let now = Utc::now();
        let mut claims = json!({
            "iss": self.config.issuer(),
            "sub": user_id.to_string(),
            "aud": client_id,
            "iat": now.timestamp(),
            "exp": (now + Duration::minutes(2)).timestamp(),
            "jti": Uuid::now_v7().to_string(),
            "events": {
                "http://schemas.openid.net/event/backchannel-logout": {}
            }
        });
        if let Some(sid) = session_id {
            claims["sid"] = json!(sid.to_string());
        }
        self.keys.sign_jwt(&claims).await
    }

    pub async fn dispatch_backchannel_logouts(
        &self,
        org_id: OrgId,
        user_id: UserId,
        session_id: Option<SessionId>,
    ) -> usize {
        let clients = match self.storage.clients.list_by_org(org_id).await {
            Ok(c) => c,
            Err(err) => {
                tracing::warn!(org_id = %org_id, error = %err, "failed to load org clients for backchannel logout");
                return 0;
            }
        };

        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(5))
            .user_agent("Keyward-BackchannelLogout/1.0")
            .build()
            .expect("valid reqwest client");

        let mut delivered = 0usize;
        for client in clients {
            let Some(uri) = &client.backchannel_logout_uri else {
                continue;
            };
            let Ok(logout_token) = self
                .sign_backchannel_logout_token(&client.client_id, user_id, session_id)
                .await
            else {
                continue;
            };

            match http
                .post(uri)
                .form(&[("logout_token", logout_token.as_str())])
                .send()
                .await
            {
                Ok(resp) if resp.status().is_success() => {
                    delivered += 1;
                }
                Ok(resp) => {
                    tracing::warn!(
                        client_id = %client.client_id,
                        uri = %uri,
                        status = %resp.status(),
                        "backchannel logout RP returned non-2xx"
                    );
                }
                Err(err) => {
                    tracing::warn!(
                        client_id = %client.client_id,
                        uri = %uri,
                        error = %err,
                        "backchannel logout delivery failed"
                    );
                }
            }
        }

        delivered
    }

    pub async fn rp_initiated_logout(
        &self,
        raw_session_token: Option<&str>,
        id_token_hint: Option<&str>,
        client_id_param: Option<&str>,
        post_logout_redirect_uri: Option<&str>,
        state: Option<&str>,
        meta: RequestMeta,
    ) -> Result<(Option<String>, usize), DomainError> {
        let mut org_id: Option<OrgId> = None;
        let mut user_id: Option<UserId> = None;
        let mut session_id: Option<SessionId> = None;
        let mut hint_client_id: Option<String> = client_id_param.map(str::to_string);

        if let Some(id_tok) = id_token_hint.filter(|s| !s.trim().is_empty()) {
            let claims = self
                .keys
                .verify_jwt::<IdTokenClaims>(id_tok, &self.config.issuer())
                .await?;
            hint_client_id = Some(claims.aud.clone());
            if let Ok(uid) = claims.sub.parse::<UserId>() {
                user_id = Some(uid);
            }
            if let Ok(oid) = claims.org_id.parse::<OrgId>() {
                org_id = Some(oid);
            }
        }

        if let Some(raw) = raw_session_token {
            if let Ok(Some(sess)) = self
                .storage
                .sessions
                .get_by_token_hash(&sha256_b64url(raw))
                .await
            {
                org_id = Some(sess.org_id);
                user_id = Some(sess.user_id);
                session_id = Some(sess.id);
                let _ = self.storage.sessions.revoke(sess.id, Utc::now()).await;
            }
        }

        // Validate post_logout_redirect_uri against registered client URIs (prevent open redirects!)
        let validated_redirect = if let Some(target) = post_logout_redirect_uri.filter(|s| !s.trim().is_empty()) {
            let cid = hint_client_id.as_deref().ok_or_else(|| {
                DomainError::InvalidRequest(
                    "id_token_hint or client_id is required when post_logout_redirect_uri is provided"
                        .to_string(),
                )
            })?;
            let client = self
                .storage
                .clients
                .get_by_client_id(cid)
                .await?
                .ok_or_else(|| DomainError::InvalidClient("unknown client_id".to_string()))?;
            if !client.allows_post_logout_redirect_uri(target) {
                return Err(DomainError::InvalidRequest(
                    "post_logout_redirect_uri is not registered for this client".to_string(),
                ));
            }
            let mut url = Url::parse(target)
                .map_err(|e| DomainError::InvalidRequest(format!("invalid redirect uri: {e}")))?;
            if let Some(st) = state.filter(|s| !s.is_empty()) {
                url.query_pairs_mut().append_pair("state", st);
            }
            Some(url.to_string())
        } else {
            None
        };

        let backchannel_count = if let (Some(oid), Some(uid)) = (org_id, user_id) {
            self.dispatch_backchannel_logouts(oid, uid, session_id).await
        } else {
            0
        };

        if org_id.is_some() || user_id.is_some() {
            self.audit
                .record(
                    AuditLogEntry::new(
                        org_id,
                        user_id.map(|u| u.to_string()),
                        "oidc.rp_initiated_logout",
                        json!({
                            "session_id": session_id,
                            "backchannel_notified": backchannel_count,
                            "redirected": validated_redirect.is_some(),
                        }),
                    )
                    .with_request_context(meta.ip_address, meta.user_agent),
                )
                .await;
        }

        Ok((validated_redirect, backchannel_count))
    }
}

pub fn parse_scope_list(scope: Option<&str>) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(raw) = scope {
        for part in raw.split_whitespace() {
            if !part.is_empty() && !out.iter().any(|existing| existing == part) {
                out.push(part.to_string());
            }
        }
    }
    out
}

fn validate_resource_uri(resource: &str) -> Result<(), DomainError> {
    let parsed = Url::parse(resource).map_err(|e| {
        DomainError::InvalidRequest(format!("invalid RFC 8707 resource URI '{resource}': {e}"))
    })?;
    if !matches!(parsed.scheme(), "https" | "http") || parsed.host_str().is_none() {
        return Err(DomainError::InvalidRequest(format!(
            "RFC 8707 resource URI '{resource}' must be an absolute http/https URI"
        )));
    }
    if parsed.fragment().is_some() {
        return Err(DomainError::InvalidRequest(format!(
            "RFC 8707 resource URI '{resource}' must not contain a fragment component"
        )));
    }
    Ok(())
}

fn build_redirect_with_code(
    redirect_uri: &str,
    code: &str,
    state: Option<&str>,
) -> Result<String, DomainError> {
    let mut url = Url::parse(redirect_uri)
        .map_err(|e| DomainError::InvalidRequest(format!("invalid redirect_uri: {e}")))?;
    {
        let mut pairs = url.query_pairs_mut();
        pairs.append_pair("code", code);
        if let Some(st) = state {
            pairs.append_pair("state", st);
        }
    }
    Ok(url.into())
}

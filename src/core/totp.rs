use crate::core::audit::AuditService;
use crate::core::auth::LoginContext;
use crate::core::crypto::{hash_secret_async, verify_secret_async, SecretCipher};
use crate::domain::audit::AuditLogEntry;
use crate::domain::error::DomainError;
use crate::domain::ids::{BackupCodeId, OrgId, UserId};
use crate::domain::user::{UserBackupCode, UserTotp};
use crate::storage::Storage;
use chrono::Utc;
use rand::rngs::OsRng;
use rand::Rng;
use serde::Serialize;
use serde_json::json;
use totp_rs::{Algorithm, Secret, TOTP};

const BACKUP_CODE_COUNT: usize = 8;
const BACKUP_ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

#[derive(Clone)]
pub struct TotpService {
    storage: Storage,
    audit: AuditService,
    cipher: SecretCipher,
}

#[derive(Debug, Clone, Serialize)]
pub struct TotpEnrollmentOutput {
    pub otpauth_uri: String,
    pub secret_base32: String,
    /// Plaintext single-use recovery codes shown once on enrollment.
    pub backup_codes: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TotpStatus {
    pub enrolled: bool,
    pub enabled: bool,
    pub remaining_backup_codes: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TotpVerificationMethod {
    TotpCode,
    BackupCode,
}

impl TotpService {
    pub fn new(storage: Storage, audit: AuditService, cipher: SecretCipher) -> Self {
        Self {
            storage,
            audit,
            cipher,
        }
    }

    pub async fn enroll(
        &self,
        user_id: UserId,
        org_id: OrgId,
        ctx: LoginContext,
    ) -> Result<TotpEnrollmentOutput, DomainError> {
        let org = self
            .storage
            .orgs
            .get_by_id(org_id)
            .await?
            .ok_or_else(|| DomainError::NotFound(format!("organization '{org_id}' not found")))?;
        let user = self
            .storage
            .users
            .get_by_id(user_id)
            .await?
            .ok_or_else(|| DomainError::NotFound(format!("user '{user_id}' not found")))?;

        let secret = Secret::generate_secret();
        let secret_base32 = secret.to_encoded().to_string();
        let totp = build_totp(&secret_base32, &org.name, &user.email)?;
        let otpauth_uri = totp.get_url();

        let now = Utc::now();
        let mut plaintext_codes = Vec::with_capacity(BACKUP_CODE_COUNT);
        let mut hashed_codes = Vec::with_capacity(BACKUP_CODE_COUNT);

        for _ in 0..BACKUP_CODE_COUNT {
            let code = generate_backup_code();
            let normalized = normalize_backup_code(&code);
            let hash = hash_secret_async(normalized).await?;
            plaintext_codes.push(code);
            hashed_codes.push(UserBackupCode {
                id: BackupCodeId::new(),
                user_id,
                code_hash: hash,
                used_at: None,
                created_at: now,
            });
        }

        let encrypted_secret = self.cipher.encrypt(&secret_base32)?;
        let totp_record = UserTotp {
            user_id,
            org_id,
            secret_base32: encrypted_secret,
            enabled: false,
            created_at: now,
            verified_at: None,
        };

        self.storage
            .totp
            .upsert_totp_and_replace_backup_codes(&totp_record, &hashed_codes)
            .await?;

        self.audit
            .record(
                AuditLogEntry::new(
                    Some(org_id),
                    Some(user_id.to_string()),
                    "totp.enrollment_started",
                    json!({ "backup_codes_generated": BACKUP_CODE_COUNT }),
                )
                .with_request_context(ctx.ip_address, ctx.user_agent),
            )
            .await;

        Ok(TotpEnrollmentOutput {
            otpauth_uri,
            secret_base32,
            backup_codes: plaintext_codes,
        })
    }

    pub async fn confirm_enrollment(
        &self,
        user_id: UserId,
        code: &str,
        ctx: LoginContext,
    ) -> Result<(), DomainError> {
        let record = self
            .storage
            .totp
            .get_totp(user_id)
            .await?
            .ok_or_else(|| DomainError::InvalidRequest("TOTP enrollment not started".to_string()))?;

        let org = self
            .storage
            .orgs
            .get_by_id(record.org_id)
            .await?
            .ok_or_else(|| DomainError::NotFound("organization not found".to_string()))?;
        let user = self
            .storage
            .users
            .get_by_id(user_id)
            .await?
            .ok_or_else(|| DomainError::NotFound("user not found".to_string()))?;

        let decrypted_secret = self.cipher.decrypt(&record.secret_base32)?;
        let totp = build_totp(&decrypted_secret, &org.name, &user.email)?;
        let valid = totp
            .check_current(code.trim())
            .map_err(|e| DomainError::Crypto(format!("system clock error during TOTP check: {e}")))?;

        if !valid {
            self.audit
                .record(
                    AuditLogEntry::new(
                        Some(record.org_id),
                        Some(user_id.to_string()),
                        "totp.verification_failed",
                        json!({ "stage": "confirm_enrollment" }),
                    )
                    .with_request_context(ctx.ip_address, ctx.user_agent),
                )
                .await;
            return Err(DomainError::Unauthorized("invalid TOTP code".to_string()));
        }

        self.storage.totp.enable_totp(user_id, Utc::now()).await?;

        self.audit
            .record(
                AuditLogEntry::new(
                    Some(record.org_id),
                    Some(user_id.to_string()),
                    "totp.enrolled",
                    json!({}),
                )
                .with_request_context(ctx.ip_address, ctx.user_agent),
            )
            .await;

        Ok(())
    }

    /// Verify either a 6-digit RFC 6238 TOTP code or a single-use Argon2id-hashed backup code.
    pub async fn verify(
        &self,
        user_id: UserId,
        code: &str,
        ctx: LoginContext,
    ) -> Result<TotpVerificationMethod, DomainError> {
        let record = self
            .storage
            .totp
            .get_totp(user_id)
            .await?
            .ok_or_else(|| DomainError::InvalidRequest("TOTP is not enrolled".to_string()))?;

        if !record.enabled {
            return Err(DomainError::InvalidRequest(
                "TOTP enrollment has not been confirmed".to_string(),
            ));
        }

        let trimmed = code.trim();
        let org = self
            .storage
            .orgs
            .get_by_id(record.org_id)
            .await?
            .ok_or_else(|| DomainError::NotFound("organization not found".to_string()))?;
        let user = self
            .storage
            .users
            .get_by_id(user_id)
            .await?
            .ok_or_else(|| DomainError::NotFound("user not found".to_string()))?;

        let decrypted_secret = self.cipher.decrypt(&record.secret_base32)?;
        let totp = build_totp(&decrypted_secret, &org.name, &user.email)?;
        if trimmed.len() == 6 && trimmed.bytes().all(|b| b.is_ascii_digit()) {
            let valid = totp
                .check_current(trimmed)
                .map_err(|e| DomainError::Crypto(format!("TOTP clock error: {e}")))?;
            if valid {
                self.audit
                    .record(
                        AuditLogEntry::new(
                            Some(record.org_id),
                            Some(user_id.to_string()),
                            "totp.verified",
                            json!({ "method": "totp_code" }),
                        )
                        .with_request_context(ctx.ip_address, ctx.user_agent),
                    )
                    .await;
                return Ok(TotpVerificationMethod::TotpCode);
            }
        }

        // Fall back to single-use Argon2id-hashed recovery backup codes
        let normalized = normalize_backup_code(trimmed);
        let unused_codes = self.storage.totp.list_unused_backup_codes(user_id).await?;
        for backup in unused_codes {
            if verify_secret_async(normalized.clone(), backup.code_hash.clone()).await? {
                let consumed = self
                    .storage
                    .totp
                    .mark_backup_code_used(backup.id, Utc::now())
                    .await?;
                if consumed {
                    self.audit
                        .record(
                            AuditLogEntry::new(
                                Some(record.org_id),
                                Some(user_id.to_string()),
                                "totp.backup_code_used",
                                json!({ "backup_code_id": backup.id }),
                            )
                            .with_request_context(ctx.ip_address, ctx.user_agent),
                        )
                        .await;
                    return Ok(TotpVerificationMethod::BackupCode);
                }
            }
        }

        self.audit
            .record(
                AuditLogEntry::new(
                    Some(record.org_id),
                    Some(user_id.to_string()),
                    "totp.verification_failed",
                    json!({ "stage": "verify" }),
                )
                .with_request_context(ctx.ip_address, ctx.user_agent),
            )
            .await;

        Err(DomainError::Unauthorized(
            "invalid TOTP or backup recovery code".to_string(),
        ))
    }

    pub async fn status(&self, user_id: UserId) -> Result<TotpStatus, DomainError> {
        let Some(record) = self.storage.totp.get_totp(user_id).await? else {
            return Ok(TotpStatus {
                enrolled: false,
                enabled: false,
                remaining_backup_codes: 0,
            });
        };
        let remaining = self
            .storage
            .totp
            .list_unused_backup_codes(user_id)
            .await?
            .len();
        Ok(TotpStatus {
            enrolled: true,
            enabled: record.enabled,
            remaining_backup_codes: remaining,
        })
    }
}

pub fn build_totp(secret_base32: &str, issuer: &str, account: &str) -> Result<TOTP, DomainError> {
    let bytes = Secret::Encoded(secret_base32.to_string())
        .to_bytes()
        .map_err(|e| DomainError::Crypto(format!("invalid base32 TOTP secret: {e}")))?;
    TOTP::new(
        Algorithm::SHA1,
        6,
        1,
        30,
        bytes,
        Some(issuer.to_string()),
        account.to_string(),
    )
    .map_err(|e| DomainError::Crypto(format!("failed to construct TOTP: {e}")))
}

fn generate_backup_code() -> String {
    let mut rng = OsRng;
    let mut chars = [0u8; 8];
    for slot in &mut chars {
        let idx = rng.gen_range(0..BACKUP_ALPHABET.len());
        *slot = BACKUP_ALPHABET[idx];
    }
    format!(
        "{}-{}",
        std::str::from_utf8(&chars[..4]).unwrap(),
        std::str::from_utf8(&chars[4..]).unwrap()
    )
}

fn normalize_backup_code(code: &str) -> String {
    code.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn totp_uri_and_rfc6238_code_generation() {
        let secret = Secret::generate_secret().to_encoded().to_string();
        let totp = build_totp(&secret, "Acme Corp", "alice@acme.test").unwrap();
        let uri = totp.get_url();
        assert!(uri.starts_with("otpauth://totp/"));
        let code = totp.generate_current().unwrap();
        assert_eq!(code.len(), 6);
        assert!(totp.check_current(&code).unwrap());
    }

    #[test]
    fn backup_code_normalization() {
        let code = generate_backup_code();
        assert_eq!(code.len(), 9);
        assert_eq!(&code[4..5], "-");
        assert_eq!(normalize_backup_code(&code.to_lowercase()).len(), 8);
    }
}

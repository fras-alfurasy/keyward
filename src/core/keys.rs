use crate::config::AppConfig;
use crate::core::audit::AuditService;
use crate::core::crypto::{generate_random_token, sha256_b64url, SecretCipher};
use crate::domain::audit::AuditLogEntry;
use crate::domain::error::DomainError;
use crate::domain::oauth::{SigningAlgorithm, SigningKeyRecord};
use crate::storage::traits::SigningKeyRepository;
use anyhow::{Context, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::Utc;
use ed25519_dalek::pkcs8::{
    DecodePrivateKey as EdDecodePrivateKey, EncodePrivateKey as EdEncodePrivateKey, KeypairBytes,
    PublicKeyBytes,
};
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
use p256::elliptic_curve::sec1::ToEncodedPoint;
use pkcs8::LineEnding;
use rand::rngs::OsRng;
use rsa::pkcs1::DecodeRsaPrivateKey;
use rsa::traits::PublicKeyParts;
use rsa::RsaPrivateKey;
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::json;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;

struct LoadedKey {
    record: SigningKeyRecord,
    encoding_key: EncodingKey,
    decoding_key: DecodingKey,
    jwt_alg: Algorithm,
}

struct KeyRing {
    active_kid: String,
    keys: HashMap<String, LoadedKey>,
}

pub struct KeyManager {
    repo: Arc<dyn SigningKeyRepository>,
    audit: AuditService,
    cipher: SecretCipher,
    default_algorithm: SigningAlgorithm,
    ring: RwLock<KeyRing>,
}

impl KeyManager {
    pub async fn initialize(
        config: &AppConfig,
        repo: Arc<dyn SigningKeyRepository>,
        audit: AuditService,
        cipher: SecretCipher,
    ) -> Result<Self> {
        let mut records = repo.list_all().await?;

        if let Some(key_path) = &config.signing_key_path {
            let pem = std::fs::read_to_string(key_path).with_context(|| {
                format!("failed to read signing key PEM at '{}'", key_path.display())
            })?;
            let configured_record = load_pem_record(
                &pem,
                config.signing_algorithm,
                config.signing_key_kid.clone(),
            )?;

            let already_exists = records.iter().any(|r| r.kid == configured_record.kid);
            if !already_exists {
                repo.retire_all_active(Utc::now()).await?;
                let mut to_store = configured_record.clone();
                to_store.private_key_pem = cipher.encrypt(&to_store.private_key_pem)?;
                repo.create(&to_store).await?;
                records = repo.list_all().await?;
            }
        } else if !records.iter().any(|r| r.active) {
            let generated = generate_key_record(config.signing_algorithm)?;
            let mut to_store = generated.clone();
            to_store.private_key_pem = cipher.encrypt(&to_store.private_key_pem)?;
            repo.create(&to_store).await?;
            audit
                .record(AuditLogEntry::new(
                    None,
                    Some("system".to_string()),
                    "signing_key.generated",
                    json!({
                        "kid": generated.kid,
                        "algorithm": generated.algorithm.as_str(),
                    }),
                ))
                .await;
            records.push(to_store);
        }

        let ring = build_keyring(records, &cipher)?;

        Ok(Self {
            repo,
            audit,
            cipher,
            default_algorithm: config.signing_algorithm,
            ring: RwLock::new(ring),
        })
    }

    /// Reload all signing keys from the database so multi-replica deployments stay
    /// synchronized immediately after a key rotation on another instance.
    pub async fn reload_from_storage(&self) -> Result<(), DomainError> {
        let all_records = self.repo.list_all().await?;
        if all_records.is_empty() {
            return Ok(());
        }
        let new_ring = build_keyring(all_records, &self.cipher)
            .map_err(|e| DomainError::Crypto(format!("failed to reload keyring: {e}")))?;
        let mut guard = self.ring.write().await;
        *guard = new_ring;
        Ok(())
    }

    /// Spawn a background task that periodically syncs the signing keyring from storage
    /// for zero-downtime multi-replica key rotation.
    pub fn spawn_sync_loop(self: &Arc<Self>, interval_secs: u64) {
        if interval_secs == 0 {
            return;
        }
        let keys = Arc::clone(self);
        tokio::spawn(async move {
            let mut ticker =
                tokio::time::interval(std::time::Duration::from_secs(interval_secs.max(5)));
            ticker.tick().await; // skip immediate first tick
            loop {
                ticker.tick().await;
                if let Err(err) = keys.reload_from_storage().await {
                    tracing::warn!(error = %err, "periodic signing key sync failed");
                }
            }
        });
    }

    /// Generate a new active signing key and retire previously active keys while keeping
    /// their public JWKs available for verification until tokens expire.
    pub async fn rotate_key(&self) -> Result<String, DomainError> {
        let mut new_record = generate_key_record(self.default_algorithm)?;
        let new_kid = new_record.kid.clone();
        let now = Utc::now();

        new_record.private_key_pem = self.cipher.encrypt(&new_record.private_key_pem)?;
        self.repo.retire_all_active(now).await?;
        self.repo.create(&new_record).await?;

        self.reload_from_storage().await?;

        self.audit
            .record(AuditLogEntry::new(
                None,
                Some("system".to_string()),
                "signing_key.rotated",
                json!({
                    "kid": new_kid,
                    "algorithm": self.default_algorithm.as_str(),
                }),
            ))
            .await;

        Ok(new_kid)
    }

    pub async fn active_kid(&self) -> String {
        self.ring.read().await.active_kid.clone()
    }

    pub async fn active_algorithm(&self) -> SigningAlgorithm {
        let guard = self.ring.read().await;
        guard
            .keys
            .get(&guard.active_kid)
            .map(|k| k.record.algorithm)
            .unwrap_or(self.default_algorithm)
    }

    pub async fn supported_algorithms(&self) -> Vec<String> {
        let guard = self.ring.read().await;
        let mut algs: Vec<String> = guard
            .keys
            .values()
            .map(|k| k.record.algorithm.as_str().to_string())
            .collect();
        algs.sort();
        algs.dedup();
        algs
    }

    pub async fn public_jwks(&self) -> serde_json::Value {
        let guard = self.ring.read().await;
        let mut keys: Vec<&LoadedKey> = guard.keys.values().collect();
        keys.sort_by_key(|a| std::cmp::Reverse(a.record.created_at));
        let jwks: Vec<serde_json::Value> = keys.into_iter().map(|k| k.record.public_jwk.clone()).collect();
        json!({ "keys": jwks })
    }

    pub async fn sign_jwt<T: Serialize>(&self, claims: &T) -> Result<String, DomainError> {
        let guard = self.ring.read().await;
        let active = guard.keys.get(&guard.active_kid).ok_or_else(|| {
            DomainError::Crypto("no active signing key available".to_string())
        })?;

        let mut header = Header::new(active.jwt_alg);
        header.kid = Some(active.record.kid.clone());
        header.typ = Some("JWT".to_string());

        jsonwebtoken::encode(&header, claims, &active.encoding_key)
            .map_err(|e| DomainError::Crypto(format!("failed to sign JWT: {e}")))
    }

    pub async fn verify_jwt<T: DeserializeOwned>(
        &self,
        token: &str,
        expected_issuer: &str,
    ) -> Result<T, DomainError> {
        let header = jsonwebtoken::decode_header(token)
            .map_err(|_| DomainError::Unauthorized("malformed JWT header".to_string()))?;

        let kid = header
            .kid
            .ok_or_else(|| DomainError::Unauthorized("missing kid in JWT header".to_string()))?;

        let has_kid = { self.ring.read().await.keys.contains_key(&kid) };
        if !has_kid {
            // Multi-replica consistency: refresh keyring once from DB if rotated on another node
            let _ = self.reload_from_storage().await;
        }

        let guard = self.ring.read().await;
        let loaded = guard
            .keys
            .get(&kid)
            .ok_or_else(|| DomainError::Unauthorized("unknown signing key id".to_string()))?;

        if header.alg != loaded.jwt_alg {
            return Err(DomainError::Unauthorized(
                "JWT algorithm does not match signing key".to_string(),
            ));
        }

        let mut validation = Validation::new(loaded.jwt_alg);
        validation.validate_aud = false;
        validation.set_issuer(&[expected_issuer]);
        validation.leeway = 30;

        let token_data = jsonwebtoken::decode::<T>(token, &loaded.decoding_key, &validation)
            .map_err(|_| DomainError::Unauthorized("invalid or expired token".to_string()))?;

        Ok(token_data.claims)
    }
}

fn build_keyring(records: Vec<SigningKeyRecord>, cipher: &SecretCipher) -> Result<KeyRing> {
    let mut keys = HashMap::new();
    let mut active_kid = None;

    for mut record in records {
        record.private_key_pem = cipher
            .decrypt(&record.private_key_pem)
            .context("failed to decrypt signing key private_key_pem")?;
        let loaded = compile_loaded_key(record)?;
        if loaded.record.active && active_kid.is_none() {
            active_kid = Some(loaded.record.kid.clone());
        }
        keys.insert(loaded.record.kid.clone(), loaded);
    }

    let active_kid = active_kid
        .or_else(|| keys.keys().next().cloned())
        .context("no signing keys available")?;

    Ok(KeyRing { active_kid, keys })
}

fn compile_loaded_key(record: SigningKeyRecord) -> Result<LoadedKey> {
    match record.algorithm {
        SigningAlgorithm::EdDSA => {
            // Normalize PEM to PKCS#8 v2 so `ring` / `jsonwebtoken` always accepts it.
            let signing = ed25519_dalek::SigningKey::from_pkcs8_pem(&record.private_key_pem)
                .context("failed to parse Ed25519 private key PEM")?;
            let verifying = signing.verifying_key();
            let v2 = KeypairBytes {
                secret_key: signing.to_bytes(),
                public_key: Some(PublicKeyBytes(verifying.to_bytes())),
            };
            let v2_pem = v2
                .to_pkcs8_pem(LineEnding::LF)
                .context("failed to encode Ed25519 PKCS#8 v2 PEM")?;
            let encoding_key = EncodingKey::from_ed_pem(v2_pem.as_bytes())
                .context("failed to construct EdDSA EncodingKey")?;
            let x = URL_SAFE_NO_PAD.encode(verifying.to_bytes());
            let decoding_key = DecodingKey::from_ed_components(&x)
                .context("failed to construct EdDSA DecodingKey")?;

            Ok(LoadedKey {
                record,
                encoding_key,
                decoding_key,
                jwt_alg: Algorithm::EdDSA,
            })
        }
        SigningAlgorithm::ES256 => {
            let secret = p256::SecretKey::from_pkcs8_pem(&record.private_key_pem)
                .context("failed to parse ES256 private key PEM")?;
            let pkcs8_pem = secret
                .to_pkcs8_pem(LineEnding::LF)
                .context("failed to encode ES256 PKCS#8 PEM")?;
            let encoding_key = EncodingKey::from_ec_pem(pkcs8_pem.as_bytes())
                .context("failed to construct ES256 EncodingKey")?;
            let point = secret.public_key().to_encoded_point(false);
            let x = URL_SAFE_NO_PAD.encode(point.x().context("missing EC x coordinate")?);
            let y = URL_SAFE_NO_PAD.encode(point.y().context("missing EC y coordinate")?);
            let decoding_key = DecodingKey::from_ec_components(&x, &y)
                .context("failed to construct ES256 DecodingKey")?;

            Ok(LoadedKey {
                record,
                encoding_key,
                decoding_key,
                jwt_alg: Algorithm::ES256,
            })
        }
        SigningAlgorithm::RS256 => {
            let encoding_key = EncodingKey::from_rsa_pem(record.private_key_pem.as_bytes())
                .context("failed to construct RS256 EncodingKey")?;
            let n = record
                .public_jwk
                .get("n")
                .and_then(|v| v.as_str())
                .context("RS256 JWK missing modulus 'n'")?;
            let e = record
                .public_jwk
                .get("e")
                .and_then(|v| v.as_str())
                .context("RS256 JWK missing exponent 'e'")?;
            let decoding_key = DecodingKey::from_rsa_components(n, e)
                .context("failed to construct RS256 DecodingKey")?;

            Ok(LoadedKey {
                record,
                encoding_key,
                decoding_key,
                jwt_alg: Algorithm::RS256,
            })
        }
    }
}

fn generate_key_record(algorithm: SigningAlgorithm) -> Result<SigningKeyRecord, DomainError> {
    let kid = format!("kw-{}", generate_random_token(12));
    let now = Utc::now();

    match algorithm {
        SigningAlgorithm::EdDSA => {
            let signing = ed25519_dalek::SigningKey::generate(&mut OsRng);
            let verifying = signing.verifying_key();
            let v2 = KeypairBytes {
                secret_key: signing.to_bytes(),
                public_key: Some(PublicKeyBytes(verifying.to_bytes())),
            };
            let pem = v2
                .to_pkcs8_pem(LineEnding::LF)
                .map_err(|e| DomainError::Crypto(format!("Ed25519 PEM encoding failed: {e}")))?;
            let x = URL_SAFE_NO_PAD.encode(verifying.to_bytes());
            let public_jwk = json!({
                "kty": "OKP",
                "crv": "Ed25519",
                "x": x,
                "kid": kid,
                "use": "sig",
                "alg": "EdDSA"
            });

            Ok(SigningKeyRecord {
                kid,
                algorithm,
                public_jwk,
                private_key_pem: pem.to_string(),
                active: true,
                created_at: now,
                retired_at: None,
            })
        }
        SigningAlgorithm::ES256 => {
            let secret = p256::SecretKey::random(&mut OsRng);
            let pem = secret
                .to_pkcs8_pem(LineEnding::LF)
                .map_err(|e| DomainError::Crypto(format!("ES256 PEM encoding failed: {e}")))?;
            let point = secret.public_key().to_encoded_point(false);
            let x = URL_SAFE_NO_PAD.encode(
                point
                    .x()
                    .ok_or_else(|| DomainError::Crypto("missing EC x coordinate".to_string()))?,
            );
            let y = URL_SAFE_NO_PAD.encode(
                point
                    .y()
                    .ok_or_else(|| DomainError::Crypto("missing EC y coordinate".to_string()))?,
            );
            let public_jwk = json!({
                "kty": "EC",
                "crv": "P-256",
                "x": x,
                "y": y,
                "kid": kid,
                "use": "sig",
                "alg": "ES256"
            });

            Ok(SigningKeyRecord {
                kid,
                algorithm,
                public_jwk,
                private_key_pem: pem.to_string(),
                active: true,
                created_at: now,
                retired_at: None,
            })
        }
        SigningAlgorithm::RS256 => {
            let private_key = RsaPrivateKey::new(&mut OsRng, 2048)
                .map_err(|e| DomainError::Crypto(format!("RSA-2048 key generation failed: {e}")))?;
            let pem = private_key
                .to_pkcs8_pem(LineEnding::LF)
                .map_err(|e| DomainError::Crypto(format!("RSA PKCS#8 PEM encoding failed: {e}")))?;
            let n = URL_SAFE_NO_PAD.encode(private_key.n().to_bytes_be());
            let e = URL_SAFE_NO_PAD.encode(private_key.e().to_bytes_be());
            let public_jwk = json!({
                "kty": "RSA",
                "n": n,
                "e": e,
                "kid": kid,
                "use": "sig",
                "alg": "RS256"
            });

            Ok(SigningKeyRecord {
                kid,
                algorithm,
                public_jwk,
                private_key_pem: pem.to_string(),
                active: true,
                created_at: now,
                retired_at: None,
            })
        }
    }
}

fn load_pem_record(
    pem: &str,
    algorithm: SigningAlgorithm,
    configured_kid: Option<String>,
) -> Result<SigningKeyRecord> {
    let now = Utc::now();
    match algorithm {
        SigningAlgorithm::EdDSA => {
            let signing = ed25519_dalek::SigningKey::from_pkcs8_pem(pem)
                .context("failed to parse Ed25519 PKCS#8 PEM")?;
            let verifying = signing.verifying_key();
            let v2 = KeypairBytes {
                secret_key: signing.to_bytes(),
                public_key: Some(PublicKeyBytes(verifying.to_bytes())),
            };
            let v2_pem = v2
                .to_pkcs8_pem(LineEnding::LF)
                .context("failed to re-encode Ed25519 PEM")?;
            let x = URL_SAFE_NO_PAD.encode(verifying.to_bytes());
            let kid = configured_kid
                .unwrap_or_else(|| format!("kw-{}", &sha256_b64url(&x)[..16]));
            let public_jwk = json!({
                "kty": "OKP",
                "crv": "Ed25519",
                "x": x,
                "kid": kid,
                "use": "sig",
                "alg": "EdDSA"
            });
            Ok(SigningKeyRecord {
                kid,
                algorithm,
                public_jwk,
                private_key_pem: v2_pem.to_string(),
                active: true,
                created_at: now,
                retired_at: None,
            })
        }
        SigningAlgorithm::ES256 => {
            let secret = p256::SecretKey::from_pkcs8_pem(pem)
                .context("failed to parse ES256 PKCS#8 PEM")?;
            let point = secret.public_key().to_encoded_point(false);
            let x = URL_SAFE_NO_PAD.encode(point.x().context("missing EC x")?);
            let y = URL_SAFE_NO_PAD.encode(point.y().context("missing EC y")?);
            let kid = configured_kid
                .unwrap_or_else(|| format!("kw-{}", &sha256_b64url(&format!("{x}.{y}"))[..16]));
            let public_jwk = json!({
                "kty": "EC",
                "crv": "P-256",
                "x": x,
                "y": y,
                "kid": kid,
                "use": "sig",
                "alg": "ES256"
            });
            Ok(SigningKeyRecord {
                kid,
                algorithm,
                public_jwk,
                private_key_pem: pem.to_string(),
                active: true,
                created_at: now,
                retired_at: None,
            })
        }
        SigningAlgorithm::RS256 => {
            let private_key = RsaPrivateKey::from_pkcs8_pem(pem)
                .or_else(|_| RsaPrivateKey::from_pkcs1_pem(pem))
                .context("failed to parse RSA private key PEM (PKCS#8 or PKCS#1)")?;
            let pkcs8_pem = private_key
                .to_pkcs8_pem(LineEnding::LF)
                .context("failed to encode RSA PKCS#8 PEM")?;
            let n = URL_SAFE_NO_PAD.encode(private_key.n().to_bytes_be());
            let e = URL_SAFE_NO_PAD.encode(private_key.e().to_bytes_be());
            let kid = configured_kid
                .unwrap_or_else(|| format!("kw-{}", &sha256_b64url(&format!("{n}.{e}"))[..16]));
            let public_jwk = json!({
                "kty": "RSA",
                "n": n,
                "e": e,
                "kid": kid,
                "use": "sig",
                "alg": "RS256"
            });
            Ok(SigningKeyRecord {
                kid,
                algorithm,
                public_jwk,
                private_key_pem: pkcs8_pem.to_string(),
                active: true,
                created_at: now,
                retired_at: None,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;

    #[derive(Debug, Serialize, Deserialize, PartialEq)]
    struct TestClaims {
        iss: String,
        sub: String,
        exp: i64,
    }

    #[test]
    fn eddsa_es256_and_rs256_sign_verify_roundtrip() {
        for alg in [
            SigningAlgorithm::EdDSA,
            SigningAlgorithm::ES256,
            SigningAlgorithm::RS256,
        ] {
            let record = generate_key_record(alg).unwrap();
            let loaded = compile_loaded_key(record).unwrap();
            let claims = TestClaims {
                iss: "https://idp.example.com".to_string(),
                sub: "user-123".to_string(),
                exp: (Utc::now() + chrono::Duration::minutes(5)).timestamp(),
            };
            let mut header = Header::new(loaded.jwt_alg);
            header.kid = Some(loaded.record.kid.clone());
            let token = jsonwebtoken::encode(&header, &claims, &loaded.encoding_key).unwrap();
            let mut validation = Validation::new(loaded.jwt_alg);
            validation.validate_aud = false;
            validation.set_issuer(&["https://idp.example.com"]);
            let decoded =
                jsonwebtoken::decode::<TestClaims>(&token, &loaded.decoding_key, &validation)
                    .unwrap();
            assert_eq!(decoded.claims, claims);
        }
    }
}

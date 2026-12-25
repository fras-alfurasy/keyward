use crate::domain::error::DomainError;
use argon2::password_hash::SaltString;
use argon2::{Algorithm, Argon2, Params, PasswordHash, PasswordHasher, PasswordVerifier, Version};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use rand::rngs::OsRng;
use rand::RngCore;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use sha2::{Digest, Sha256};
use std::sync::OnceLock;
use subtle::ConstantTimeEq;
use tokio::sync::Semaphore;

const ENC_PREFIX: &str = "enc:v1:";

fn argon2_instance() -> Argon2<'static> {
    Argon2::new(Algorithm::Argon2id, Version::V0x13, Params::default())
}

fn argon2_semaphore() -> &'static Semaphore {
    static SEM: OnceLock<Semaphore> = OnceLock::new();
    SEM.get_or_init(|| {
        let permits = std::thread::available_parallelism()
            .map(|n| n.get().clamp(2, 16))
            .unwrap_or(4);
        Semaphore::new(permits)
    })
}

/// Synchronous Argon2id secret hashing (use `hash_secret_async` inside async HTTP handlers).
pub fn hash_secret(secret: &str) -> Result<String, DomainError> {
    if secret.is_empty() {
        return Err(DomainError::InvalidRequest(
            "secret cannot be empty".to_string(),
        ));
    }
    let salt = SaltString::generate(&mut OsRng);
    argon2_instance()
        .hash_password(secret.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| DomainError::Crypto(format!("argon2id hash failed: {e}")))
}

/// Synchronous Argon2id verification (use `verify_secret_async` inside async HTTP handlers).
pub fn verify_secret(secret: &str, phc_hash: &str) -> Result<bool, DomainError> {
    let parsed = PasswordHash::new(phc_hash)
        .map_err(|e| DomainError::Crypto(format!("invalid password hash format: {e}")))?;
    Ok(argon2_instance()
        .verify_password(secret.as_bytes(), &parsed)
        .is_ok())
}

/// Non-blocking Argon2id hashing offloaded to Tokio's blocking pool with bounded concurrency
/// so CPU-heavy password hashing never starves async HTTP/JWKS/health workers.
pub async fn hash_secret_async(secret: String) -> Result<String, DomainError> {
    let _permit = argon2_semaphore()
        .acquire()
        .await
        .map_err(|_| DomainError::Internal("argon2 semaphore closed".to_string()))?;
    tokio::task::spawn_blocking(move || hash_secret(&secret))
        .await
        .map_err(|e| DomainError::Internal(format!("argon2 worker failed: {e}")))?
}

/// Non-blocking Argon2id verification offloaded to Tokio's blocking pool with bounded concurrency.
pub async fn verify_secret_async(secret: String, phc_hash: String) -> Result<bool, DomainError> {
    let _permit = argon2_semaphore()
        .acquire()
        .await
        .map_err(|_| DomainError::Internal("argon2 semaphore closed".to_string()))?;
    tokio::task::spawn_blocking(move || verify_secret(&secret, &phc_hash))
        .await
        .map_err(|e| DomainError::Internal(format!("argon2 worker failed: {e}")))?
}

/// Optional AES-256-GCM envelope cipher for encrypting sensitive secrets at rest
/// (signing private keys, SAML private keys, TOTP secrets, external IdP secrets, LDAP bind passwords).
#[derive(Clone)]
pub struct SecretCipher {
    key: Option<[u8; 32]>,
}

impl SecretCipher {
    pub fn disabled() -> Self {
        Self { key: None }
    }

    /// Initialize from a configured key string:
    /// - 64 hex chars (exact 32 bytes), OR
    /// - base64 / base64url encoding of 32 bytes, OR
    /// - any passphrase of >= 16 bytes (domain-separated SHA-256 derived to 32 bytes).
    pub fn from_config(raw: Option<&str>) -> Result<Self, DomainError> {
        let Some(raw) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
            return Ok(Self::disabled());
        };

        if raw.len() == 64 {
            if let Ok(bytes) = hex::decode(raw) {
                if bytes.len() == 32 {
                    let mut key = [0u8; 32];
                    key.copy_from_slice(&bytes);
                    return Ok(Self { key: Some(key) });
                }
            }
        }

        for bytes in [URL_SAFE_NO_PAD.decode(raw), STANDARD.decode(raw)]
            .into_iter()
            .flatten()
        {
            if bytes.len() == 32 {
                let mut key = [0u8; 32];
                key.copy_from_slice(&bytes);
                return Ok(Self { key: Some(key) });
            }
        }

        if raw.len() < 16 {
            return Err(DomainError::InvalidRequest(
                "KEYWARD_ENCRYPTION_KEY must be 64 hex chars, 32-byte base64, or a passphrase of at least 16 characters"
                    .to_string(),
            ));
        }

        let mut hasher = Sha256::new();
        hasher.update(b"keyward-envelope-v1:");
        hasher.update(raw.as_bytes());
        let derived = hasher.finalize();
        let mut key = [0u8; 32];
        key.copy_from_slice(&derived);
        Ok(Self { key: Some(key) })
    }

    pub fn is_enabled(&self) -> bool {
        self.key.is_some()
    }

    /// Encrypts plaintext using AES-256-GCM (ring) with a fresh 96-bit CSPRNG nonce.
    /// Returns plaintext unchanged when encryption at rest is disabled.
    pub fn encrypt(&self, plaintext: &str) -> Result<String, DomainError> {
        let Some(key) = &self.key else {
            return Ok(plaintext.to_string());
        };
        if plaintext.starts_with(ENC_PREFIX) {
            return Ok(plaintext.to_string());
        }
        let unbound = UnboundKey::new(&AES_256_GCM, key)
            .map_err(|_| DomainError::Crypto("invalid AES-256-GCM encryption key".to_string()))?;
        let sealing_key = LessSafeKey::new(unbound);
        let mut nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);
        let mut in_out = plaintext.as_bytes().to_vec();
        sealing_key
            .seal_in_place_append_tag(nonce, Aad::empty(), &mut in_out)
            .map_err(|_| DomainError::Crypto("secret encryption failed".to_string()))?;

        let mut combined = Vec::with_capacity(12 + in_out.len());
        combined.extend_from_slice(&nonce_bytes);
        combined.extend_from_slice(&in_out);
        Ok(format!("{ENC_PREFIX}{}", URL_SAFE_NO_PAD.encode(combined)))
    }

    /// Transparently decrypts `enc:v1:...` values while remaining backward-compatible
    /// with existing unencrypted rows during zero-downtime key rollout.
    pub fn decrypt(&self, stored: &str) -> Result<String, DomainError> {
        let Some(encoded) = stored.strip_prefix(ENC_PREFIX) else {
            return Ok(stored.to_string());
        };
        let key = self.key.as_ref().ok_or_else(|| {
            DomainError::Crypto(
                "database contains encrypted secrets (enc:v1) but KEYWARD_ENCRYPTION_KEY is not set"
                    .to_string(),
            )
        })?;
        let combined = URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|e| DomainError::Crypto(format!("corrupt encrypted secret payload: {e}")))?;
        if combined.len() < 12 + AES_256_GCM.tag_len() {
            return Err(DomainError::Crypto(
                "corrupt encrypted secret payload (too short)".to_string(),
            ));
        }
        let (nonce_slice, ct) = combined.split_at(12);
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes.copy_from_slice(nonce_slice);
        let unbound = UnboundKey::new(&AES_256_GCM, key)
            .map_err(|_| DomainError::Crypto("invalid AES-256-GCM encryption key".to_string()))?;
        let opening_key = LessSafeKey::new(unbound);
        let mut buf = ct.to_vec();
        let plaintext = opening_key
            .open_in_place(Nonce::assume_unique_for_key(nonce_bytes), Aad::empty(), &mut buf)
            .map_err(|_| {
                DomainError::Crypto(
                    "failed to decrypt stored secret (wrong KEYWARD_ENCRYPTION_KEY or tampered ciphertext)"
                        .to_string(),
                )
            })?;
        String::from_utf8(plaintext.to_vec())
            .map_err(|e| DomainError::Crypto(format!("decrypted secret is not valid UTF-8: {e}")))
    }
}

/// Constant-time byte slice equality check.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    bool::from(a.ct_eq(b))
}

/// Generate a cryptographically random URL-safe base64 token.
pub fn generate_random_token(num_bytes: usize) -> String {
    let mut buf = vec![0u8; num_bytes];
    OsRng.fill_bytes(&mut buf);
    URL_SAFE_NO_PAD.encode(buf)
}

/// Compute SHA-256 of `input` and encode as unpadded base64url.
pub fn sha256_b64url(input: &str) -> String {
    let digest = Sha256::digest(input.as_bytes());
    URL_SAFE_NO_PAD.encode(digest)
}

/// Validate PKCE `code_challenge` format (RFC 7636).
pub fn validate_pkce_challenge(challenge: &str) -> Result<(), DomainError> {
    if !(43..=128).contains(&challenge.len()) {
        return Err(DomainError::InvalidRequest(
            "code_challenge must be between 43 and 128 characters".to_string(),
        ));
    }
    if !challenge
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~'))
    {
        return Err(DomainError::InvalidRequest(
            "code_challenge contains invalid characters".to_string(),
        ));
    }
    Ok(())
}

/// Verify PKCE S256 (`BASE64URL(SHA256(code_verifier)) == code_challenge`) in constant time.
pub fn verify_pkce_s256(code_verifier: &str, code_challenge: &str) -> Result<bool, DomainError> {
    if !(43..=128).contains(&code_verifier.len()) {
        return Ok(false);
    }
    if !code_verifier
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~'))
    {
        return Ok(false);
    }
    let computed = sha256_b64url(code_verifier);
    Ok(constant_time_eq(
        computed.as_bytes(),
        code_challenge.as_bytes(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn argon2_roundtrip() {
        let hash = hash_secret("correct-horse-battery-staple").unwrap();
        assert!(hash.starts_with("$argon2id$"));
        assert!(verify_secret("correct-horse-battery-staple", &hash).unwrap());
        assert!(!verify_secret("wrong-password", &hash).unwrap());
    }

    #[test]
    fn secret_cipher_encrypt_decrypt_and_legacy_passthrough() {
        let hex_key = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let cipher = SecretCipher::from_config(Some(hex_key)).unwrap();
        assert!(cipher.is_enabled());

        let ct = cipher.encrypt("super-secret-pem-key").unwrap();
        assert!(ct.starts_with("enc:v1:"));
        assert_ne!(ct, "super-secret-pem-key");
        assert_eq!(cipher.decrypt(&ct).unwrap(), "super-secret-pem-key");

        // Legacy unencrypted value passes through transparently
        assert_eq!(cipher.decrypt("legacy-plaintext").unwrap(), "legacy-plaintext");

        // Wrong key rejects tampered/encrypted payload
        let other = SecretCipher::from_config(Some("a-different-long-passphrase-key")).unwrap();
        assert!(other.decrypt(&ct).is_err());
    }

    #[test]
    fn pkce_s256_verification() {
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = sha256_b64url(verifier);
        assert!(verify_pkce_s256(verifier, &challenge).unwrap());
        assert!(!verify_pkce_s256("wrong-verifier-value-that-is-43-chars-long-xxxx", &challenge).unwrap());
    }

    #[test]
    fn constant_time_compare() {
        assert!(constant_time_eq(b"secret", b"secret"));
        assert!(!constant_time_eq(b"secret", b"secreT"));
        assert!(!constant_time_eq(b"secret", b"short"));
    }
}

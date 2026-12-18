use crate::domain::error::DomainError;
use argon2::password_hash::SaltString;
use argon2::{Algorithm, Argon2, Params, PasswordHash, PasswordHasher, PasswordVerifier, Version};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

fn argon2_instance() -> Argon2<'static> {
    Argon2::new(Algorithm::Argon2id, Version::V0x13, Params::default())
}

/// Hash a password or client secret using Argon2id with a CSPRNG salt.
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

/// Verify a plaintext secret against a PHC Argon2id hash.
pub fn verify_secret(secret: &str, phc_hash: &str) -> Result<bool, DomainError> {
    let parsed = PasswordHash::new(phc_hash)
        .map_err(|e| DomainError::Crypto(format!("invalid password hash format: {e}")))?;
    Ok(argon2_instance()
        .verify_password(secret.as_bytes(), &parsed)
        .is_ok())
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

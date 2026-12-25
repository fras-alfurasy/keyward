use crate::config::AppConfig;
use crate::core::audit::AuditService;
use crate::core::auth::{AuthService, LoginContext, LoginOutput};
use crate::core::crypto::SecretCipher;
use crate::domain::enterprise_protocols::{PublicSamlIdp, SamlServiceProvider, SamlSigningKey};
use crate::domain::error::DomainError;
use crate::domain::user::User;
use crate::storage::Storage;
use std::sync::Arc;

#[cfg(feature = "saml")]
use crate::core::crypto::{constant_time_eq, generate_random_token};
#[cfg(feature = "saml")]
use crate::domain::audit::AuditLogEntry;
#[cfg(feature = "saml")]
use crate::domain::enterprise_protocols::SamlIdentityProvider;
#[cfg(feature = "saml")]
use crate::domain::ids::{OrgId, SamlKeyId, UserId};
#[cfg(feature = "saml")]
use serde_json::json;
#[cfg(feature = "saml")]
use base64::engine::general_purpose::STANDARD as BASE64_STD;
#[cfg(feature = "saml")]
use base64::Engine;
#[cfg(feature = "saml")]
use chrono::{DateTime, Duration, Utc};
#[cfg(feature = "saml")]
use flate2::read::DeflateDecoder;
#[cfg(feature = "saml")]
use flate2::write::DeflateEncoder;
#[cfg(feature = "saml")]
use flate2::Compression;
#[cfg(feature = "saml")]
use pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey, LineEnding};
#[cfg(feature = "saml")]
use quick_xml::events::Event;
#[cfg(feature = "saml")]
use quick_xml::Reader;
#[cfg(feature = "saml")]
use rand::rngs::OsRng;
#[cfg(feature = "saml")]
use rsa::pkcs1v15::{Signature as RsaSignature, SigningKey, VerifyingKey};
#[cfg(feature = "saml")]
use rsa::signature::{RandomizedSigner, SignatureEncoding, Verifier};
#[cfg(feature = "saml")]
use rsa::{RsaPrivateKey, RsaPublicKey};
#[cfg(feature = "saml")]
use sha2::{Digest, Sha256};
#[cfg(feature = "saml")]
use std::io::{Read, Write};
#[cfg(feature = "saml")]
use url::Url;
#[cfg(feature = "saml")]
use uuid::Uuid;

#[derive(Clone)]
pub struct SamlService {
    config: Arc<AppConfig>,
    storage: Storage,
    #[cfg_attr(not(feature = "saml"), allow(dead_code))]
    auth: AuthService,
    #[cfg_attr(not(feature = "saml"), allow(dead_code))]
    audit: AuditService,
    #[cfg_attr(not(feature = "saml"), allow(dead_code))]
    cipher: SecretCipher,
}

#[derive(Debug, Clone)]
pub struct ParsedAuthnRequest {
    pub id: String,
    pub issuer: String,
    pub acs_url: Option<String>,
}

#[derive(Debug, Clone)]
pub struct SamlPostResponse {
    pub acs_url: String,
    pub saml_response_b64: String,
    pub relay_state: Option<String>,
    pub html_form: String,
}

#[derive(Debug, Clone)]
pub struct SamlSpLoginOutput {
    pub login: LoginOutput,
    pub org_slug: String,
    pub idp_slug: String,
    pub jit_created: bool,
    pub linked_existing: bool,
}

impl SamlService {
    pub async fn initialize(
        config: Arc<AppConfig>,
        storage: Storage,
        auth: AuthService,
        audit: AuditService,
        cipher: SecretCipher,
    ) -> anyhow::Result<Self> {
        Ok(Self {
            config,
            storage,
            auth,
            audit,
            cipher,
        })
    }

    #[cfg(feature = "saml")]
    async fn ensure_active_key(&self) -> Result<SamlSigningKey, DomainError> {
        if let Some(mut existing) = self.storage.saml.get_active_key().await? {
            existing.private_key_pem = self.cipher.decrypt(&existing.private_key_pem)?;
            return Ok(existing);
        }
        let key = Self::generate_x509_signing_key(&self.config.issuer())?;
        let mut to_store = key.clone();
        to_store.private_key_pem = self.cipher.encrypt(&to_store.private_key_pem)?;
        self.storage.saml.create_key(&to_store).await?;
        tracing::info!(kid = %key.kid, "generated initial SAML 2.0 X.509 RSA-2048 signing key");
        Ok(key)
    }

    pub fn is_enabled_in_build() -> bool {
        cfg!(feature = "saml")
    }

    pub fn idp_entity_id(&self, org_slug: &str) -> String {
        format!("{}/saml/idp/{org_slug}/metadata", self.config.issuer())
    }

    pub fn idp_sso_url(&self, org_slug: &str) -> String {
        format!("{}/saml/idp/{org_slug}/sso", self.config.issuer())
    }

    pub fn sp_entity_id(&self, org_slug: &str) -> String {
        format!("{}/saml/sp/{org_slug}/metadata", self.config.issuer())
    }

    pub fn sp_acs_url(&self, org_slug: &str, idp_slug: &str) -> String {
        format!("{}/saml/sp/{org_slug}/{idp_slug}/acs", self.config.issuer())
    }

    pub async fn list_public_idps(
        &self,
        org_slug: &str,
    ) -> Result<Vec<PublicSamlIdp>, DomainError> {
        let org = self
            .storage
            .orgs
            .get_by_slug(&org_slug.trim().to_ascii_lowercase())
            .await?
            .ok_or_else(|| DomainError::NotFound(format!("organization '{org_slug}' not found")))?;
        let idps = self.storage.saml.list_idps_by_org(org.id).await?;
        Ok(idps
            .iter()
            .filter(|i| i.enabled)
            .map(PublicSamlIdp::from)
            .collect())
    }

    #[cfg(feature = "saml")]
    pub fn generate_x509_signing_key(common_name: &str) -> Result<SamlSigningKey, DomainError> {
        let priv_key = RsaPrivateKey::new(&mut OsRng, 2048)
            .map_err(|e| DomainError::Crypto(format!("RSA-2048 keygen failed: {e}")))?;
        let pkcs8_pem = priv_key
            .to_pkcs8_pem(LineEnding::LF)
            .map_err(|e| DomainError::Crypto(format!("PKCS#8 PEM encode failed: {e}")))?
            .to_string();

        let key_pair = rcgen::KeyPair::from_pem(&pkcs8_pem)
            .map_err(|e| DomainError::Crypto(format!("rcgen keypair load failed: {e}")))?;

        let mut params = rcgen::CertificateParams::new(vec!["localhost".to_string()])
            .map_err(|e| DomainError::Crypto(format!("cert params error: {e}")))?;
        let mut dn = rcgen::DistinguishedName::new();
        dn.push(rcgen::DnType::CommonName, format!("Keyward SAML ({common_name})"));
        dn.push(rcgen::DnType::OrganizationName, "Keyward Identity Provider");
        params.distinguished_name = dn;

        let cert = params
            .self_signed(&key_pair)
            .map_err(|e| DomainError::Crypto(format!("self-signed X.509 generation failed: {e}")))?;
        let cert_pem = cert.pem();

        let now = Utc::now();
        Ok(SamlSigningKey {
            id: SamlKeyId::new(),
            kid: format!("saml-{}", &Uuid::now_v7().to_string()[..13]),
            cert_pem,
            private_key_pem: pkcs8_pem,
            active: true,
            created_at: now,
            retired_at: None,
        })
    }

    #[cfg(feature = "saml")]
    pub async fn rotate_signing_key(&self, actor_id: &str) -> Result<SamlSigningKey, DomainError> {
        let now = Utc::now();
        self.storage.saml.retire_all_active_keys(now).await?;
        let next = Self::generate_x509_signing_key(&self.config.issuer())?;
        let mut to_store = next.clone();
        to_store.private_key_pem = self.cipher.encrypt(&to_store.private_key_pem)?;
        self.storage.saml.create_key(&to_store).await?;

        self.audit
            .record(AuditLogEntry::new(
                None,
                Some(actor_id.to_string()),
                "saml.key_rotated",
                json!({ "kid": next.kid }),
            ))
            .await;

        Ok(next)
    }

    #[cfg(not(feature = "saml"))]
    pub async fn rotate_signing_key(&self, _actor_id: &str) -> Result<SamlSigningKey, DomainError> {
        Err(DomainError::InvalidRequest(
            "SAML feature is disabled in this build".to_string(),
        ))
    }

    // =========================================================================
    // XML-DSig RSA-SHA256 Signing & Verification (rsa + sha2 + x509-parser)
    // =========================================================================

    #[cfg(feature = "saml")]
    pub fn build_xml_signature(
        reference_id: &str,
        canonical_element_xml: &str,
        key: &SamlSigningKey,
    ) -> Result<String, DomainError> {
        let digest_bytes = Sha256::digest(canonical_element_xml.as_bytes());
        let digest_b64 = BASE64_STD.encode(digest_bytes);

        let signed_info = format!(
            concat!(
                r#"<ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">"#,
                r#"<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>"#,
                r#"<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>"#,
                r##"<ds:Reference URI="#{ref_id}">"##,
                r#"<ds:Transforms>"#,
                r#"<ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>"#,
                r#"<ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>"#,
                r#"</ds:Transforms>"#,
                r#"<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>"#,
                r#"<ds:DigestValue>{digest}</ds:DigestValue>"#,
                r#"</ds:Reference>"#,
                r#"</ds:SignedInfo>"#
            ),
            ref_id = reference_id,
            digest = digest_b64
        );

        let priv_key = RsaPrivateKey::from_pkcs8_pem(&key.private_key_pem)
            .map_err(|e| DomainError::Crypto(format!("invalid SAML RSA private key PEM: {e}")))?;
        let signing_key = SigningKey::<Sha256>::new(priv_key);
        let signature = signing_key.sign_with_rng(&mut OsRng, signed_info.as_bytes());
        let sig_b64 = BASE64_STD.encode(signature.to_bytes());
        let cert_body = key.cert_base64_body();

        Ok(format!(
            concat!(
                r#"<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">"#,
                "{signed_info}",
                "<ds:SignatureValue>{sig_b64}</ds:SignatureValue>",
                "<ds:KeyInfo><ds:X509Data><ds:X509Certificate>{cert_body}</ds:X509Certificate></ds:X509Data></ds:KeyInfo>",
                "</ds:Signature>"
            ),
            signed_info = signed_info,
            sig_b64 = sig_b64,
            cert_body = cert_body
        ))
    }

    #[cfg(feature = "saml")]
    pub fn verify_xml_signature(signed_element_xml: &str, cert_pem: &str) -> Result<(), DomainError> {
        // Locate enveloped <ds:Signature ...>...</ds:Signature>
        let sig_start = signed_element_xml
            .find("<ds:Signature")
            .ok_or_else(|| DomainError::Unauthorized("missing XML <ds:Signature>".to_string()))?;
        let sig_end_tag = "</ds:Signature>";
        let sig_end_rel = signed_element_xml[sig_start..]
            .find(sig_end_tag)
            .ok_or_else(|| DomainError::Unauthorized("malformed XML <ds:Signature>".to_string()))?;
        let sig_end = sig_start + sig_end_rel + sig_end_tag.len();
        let sig_block = &signed_element_xml[sig_start..sig_end];

        // Extract <ds:SignedInfo ...>...</ds:SignedInfo>
        let si_start = sig_block
            .find("<ds:SignedInfo")
            .ok_or_else(|| DomainError::Unauthorized("missing <ds:SignedInfo>".to_string()))?;
        let si_end_tag = "</ds:SignedInfo>";
        let si_end_rel = sig_block[si_start..]
            .find(si_end_tag)
            .ok_or_else(|| DomainError::Unauthorized("malformed <ds:SignedInfo>".to_string()))?;
        let signed_info = &sig_block[si_start..si_start + si_end_rel + si_end_tag.len()];

        // Extract DigestValue and SignatureValue
        let digest_b64 = extract_xml_tag_text(signed_info, "ds:DigestValue")
            .ok_or_else(|| DomainError::Unauthorized("missing <ds:DigestValue>".to_string()))?;
        let sig_b64 = extract_xml_tag_text(sig_block, "ds:SignatureValue")
            .ok_or_else(|| DomainError::Unauthorized("missing <ds:SignatureValue>".to_string()))?;

        // Reconstruct unsigned element (enveloped-signature transform) & verify SHA-256 digest
        let mut unsigned = String::with_capacity(signed_element_xml.len() - sig_block.len());
        unsigned.push_str(&signed_element_xml[..sig_start]);
        unsigned.push_str(&signed_element_xml[sig_end..]);
        let computed_digest = BASE64_STD.encode(Sha256::digest(unsigned.as_bytes()));
        if !constant_time_eq(computed_digest.as_bytes(), digest_b64.trim().as_bytes()) {
            return Err(DomainError::Unauthorized(
                "SAML XML digest mismatch — assertion may have been tampered with".to_string(),
            ));
        }

        // Parse X.509 cert via x509-parser and verify RSA-SHA256 signature over SignedInfo
        let (_, pem) = x509_parser::pem::parse_x509_pem(cert_pem.as_bytes())
            .map_err(|e| DomainError::Unauthorized(format!("invalid X.509 PEM certificate: {e}")))?;
        let cert = pem
            .parse_x509()
            .map_err(|e| DomainError::Unauthorized(format!("invalid X.509 DER certificate: {e}")))?;
        let spki_der = cert.public_key().raw;
        let pub_key = RsaPublicKey::from_public_key_der(spki_der)
            .map_err(|e| DomainError::Unauthorized(format!("certificate does not contain a valid RSA public key: {e}")))?;

        let sig_bytes = BASE64_STD
            .decode(sig_b64.replace(['\r', '\n', ' '], ""))
            .map_err(|_| DomainError::Unauthorized("invalid base64 SignatureValue".to_string()))?;
        let rsa_sig = RsaSignature::try_from(sig_bytes.as_slice())
            .map_err(|_| DomainError::Unauthorized("invalid RSA signature length".to_string()))?;

        let verifying_key = VerifyingKey::<Sha256>::new(pub_key);
        verifying_key
            .verify(signed_info.as_bytes(), &rsa_sig)
            .map_err(|_| {
                DomainError::Unauthorized(
                    "SAML XML RSA-SHA256 signature verification failed".to_string(),
                )
            })?;

        Ok(())
    }

    // =========================================================================
    // SAML 2.0 IdP: Metadata XML, AuthnRequest Parser & Signed Assertion Builder
    // =========================================================================

    #[cfg(feature = "saml")]
    pub async fn idp_metadata_xml(&self, org_slug: &str) -> Result<String, DomainError> {
        let _org = self
            .storage
            .orgs
            .get_by_slug(&org_slug.trim().to_ascii_lowercase())
            .await?
            .ok_or_else(|| DomainError::NotFound(format!("organization '{org_slug}' not found")))?;

        let _ = self.ensure_active_key().await?;
        let keys = self.storage.saml.list_keys().await?;
        let key_descriptors: String = keys
            .iter()
            .map(|k| {
                format!(
                    r#"<md:KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>{}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>"#,
                    k.cert_base64_body()
                )
            })
            .collect();

        let entity_id = self.idp_entity_id(org_slug);
        let sso_url = self.idp_sso_url(org_slug);

        Ok(format!(
            concat!(
                r#"<?xml version="1.0" encoding="UTF-8"?>"#,
                r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{entity_id}">"#,
                r#"<md:IDPSSODescriptor WantAuthnRequestsSigned="false" protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">"#,
                "{key_descriptors}",
                r#"<md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress</md:NameIDFormat>"#,
                r#"<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="{sso_url}"/>"#,
                r#"<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="{sso_url}"/>"#,
                r#"</md:IDPSSODescriptor>"#,
                r#"</md:EntityDescriptor>"#
            ),
            entity_id = xml_escape(&entity_id),
            key_descriptors = key_descriptors,
            sso_url = xml_escape(&sso_url)
        ))
    }

    #[cfg(not(feature = "saml"))]
    pub async fn idp_metadata_xml(&self, _org_slug: &str) -> Result<String, DomainError> {
        Err(DomainError::InvalidRequest("SAML feature is disabled".to_string()))
    }

    #[cfg(feature = "saml")]
    pub fn parse_authn_request(
        saml_request_b64: &str,
        http_redirect_deflated: bool,
    ) -> Result<ParsedAuthnRequest, DomainError> {
        let raw = BASE64_STD
            .decode(saml_request_b64.trim())
            .map_err(|e| DomainError::InvalidRequest(format!("invalid base64 SAMLRequest: {e}")))?;

        let xml = if http_redirect_deflated {
            let mut decoder = DeflateDecoder::new(raw.as_slice());
            let mut inflated = String::new();
            decoder
                .read_to_string(&mut inflated)
                .map_err(|e| DomainError::InvalidRequest(format!("failed to inflate SAMLRequest: {e}")))?;
            inflated
        } else {
            String::from_utf8(raw)
                .map_err(|e| DomainError::InvalidRequest(format!("invalid UTF-8 SAMLRequest: {e}")))?
        };

        let mut reader = Reader::from_str(&xml);
        let mut buf = Vec::new();
        let mut req_id = String::new();
        let mut acs_url: Option<String> = None;
        let mut issuer = String::new();
        let mut in_issuer = false;

        loop {
            match reader.read_event_into(&mut buf) {
                Ok(Event::Start(e)) | Ok(Event::Empty(e)) => {
                    let local = local_name_str(e.local_name().as_ref());
                    if local == "AuthnRequest" {
                        for attr in e.attributes().flatten() {
                            let k = local_name_str(attr.key.local_name().as_ref());
                            let v = attr.unescape_value().unwrap_or_default().to_string();
                            if k == "ID" {
                                req_id = v;
                            } else if k == "AssertionConsumerServiceURL" {
                                acs_url = Some(v);
                            }
                        }
                    } else if local == "Issuer" {
                        in_issuer = true;
                    }
                }
                Ok(Event::Text(e)) if in_issuer => {
                    issuer = e.unescape().unwrap_or_default().trim().to_string();
                }
                Ok(Event::End(e)) => {
                    if local_name_str(e.local_name().as_ref()) == "Issuer" {
                        in_issuer = false;
                    }
                }
                Ok(Event::Eof) => break,
                Err(e) => {
                    return Err(DomainError::InvalidRequest(format!(
                        "malformed SAML AuthnRequest XML: {e}"
                    )));
                }
                _ => {}
            }
            buf.clear();
        }

        if issuer.is_empty() {
            return Err(DomainError::InvalidRequest(
                "SAML AuthnRequest missing <Issuer>".to_string(),
            ));
        }

        Ok(ParsedAuthnRequest {
            id: req_id,
            issuer,
            acs_url,
        })
    }

    #[cfg(feature = "saml")]
    pub async fn issue_idp_saml_response(
        &self,
        org_slug: &str,
        sp: &SamlServiceProvider,
        user: &User,
        in_response_to: Option<&str>,
        relay_state: Option<String>,
    ) -> Result<SamlPostResponse, DomainError> {
        let key = self.ensure_active_key().await?;

        let roles = self.storage.roles.list_user_roles(user.id, None).await?;
        let groups = self.storage.groups.list_user_groups(user.id).await?;

        let now = Utc::now();
        let issue_instant = now.format("%Y-%m-%dT%H:%M:%SZ").to_string();
        let not_before = (now - Duration::seconds(30))
            .format("%Y-%m-%dT%H:%M:%SZ")
            .to_string();
        let not_on_or_after = (now + Duration::minutes(5))
            .format("%Y-%m-%dT%H:%M:%SZ")
            .to_string();

        let response_id = format!("_resp_{}", Uuid::now_v7().simple());
        let assertion_id = format!("_assert_{}", Uuid::now_v7().simple());
        let idp_entity = self.idp_entity_id(org_slug);

        let in_resp_attr = in_response_to
            .filter(|s| !s.is_empty())
            .map(|id| format!(r#" InResponseTo="{}""#, xml_escape(id)))
            .unwrap_or_default();

        let mut attrs_xml = String::new();
        attrs_xml.push_str(&saml_attr("email", &[user.email.as_str()]));
        attrs_xml.push_str(&saml_attr("username", &[user.username.as_str()]));
        if let Some(dn) = &user.display_name {
            attrs_xml.push_str(&saml_attr("displayName", &[dn.as_str()]));
        }
        if !roles.is_empty() {
            let role_refs: Vec<&str> = roles.iter().map(|r| r.name.as_str()).collect();
            attrs_xml.push_str(&saml_attr("roles", &role_refs));
        }
        if !groups.is_empty() {
            let group_refs: Vec<&str> = groups.iter().map(|g| g.name.as_str()).collect();
            attrs_xml.push_str(&saml_attr("groups", &group_refs));
        }

        let assertion_head = format!(
            r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{assertion_id}" Version="2.0" IssueInstant="{issue_instant}"><saml:Issuer>{idp_entity}</saml:Issuer>"#,
            assertion_id = assertion_id,
            issue_instant = issue_instant,
            idp_entity = xml_escape(&idp_entity)
        );
        let assertion_tail = format!(
            concat!(
                r#"<saml:Subject><saml:NameID Format="{name_id_fmt}">{name_id}</saml:NameID>"#,
                r#"<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">"#,
                r#"<saml:SubjectConfirmationData NotOnOrAfter="{not_on_or_after}" Recipient="{acs}"{in_resp}/>"#,
                r#"</saml:SubjectConfirmation></saml:Subject>"#,
                r#"<saml:Conditions NotBefore="{not_before}" NotOnOrAfter="{not_on_or_after}">"#,
                r#"<saml:AudienceRestriction><saml:Audience>{audience}</saml:Audience></saml:AudienceRestriction>"#,
                r#"</saml:Conditions>"#,
                r#"<saml:AuthnStatement AuthnInstant="{issue_instant}" SessionIndex="{assertion_id}">"#,
                r#"<saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext>"#,
                r#"</saml:AuthnStatement>"#,
                r#"<saml:AttributeStatement>{attrs_xml}</saml:AttributeStatement>"#,
                r#"</saml:Assertion>"#
            ),
            name_id_fmt = xml_escape(&sp.name_id_format),
            name_id = xml_escape(&user.email),
            not_on_or_after = not_on_or_after,
            acs = xml_escape(&sp.acs_url),
            in_resp = in_resp_attr,
            not_before = not_before,
            audience = xml_escape(&sp.entity_id),
            issue_instant = issue_instant,
            assertion_id = assertion_id,
            attrs_xml = attrs_xml
        );

        let unsigned_assertion = format!("{assertion_head}{assertion_tail}");
        let final_assertion = if sp.sign_assertions {
            let sig_xml = Self::build_xml_signature(&assertion_id, &unsigned_assertion, &key)?;
            format!("{assertion_head}{sig_xml}{assertion_tail}")
        } else {
            unsigned_assertion
        };

        let response_xml = format!(
            concat!(
                r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{resp_id}" Version="2.0" IssueInstant="{issue_instant}" Destination="{acs}"{in_resp}>"#,
                r#"<saml:Issuer>{idp_entity}</saml:Issuer>"#,
                r#"<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>"#,
                "{assertion}",
                r#"</samlp:Response>"#
            ),
            resp_id = response_id,
            issue_instant = issue_instant,
            acs = xml_escape(&sp.acs_url),
            in_resp = in_resp_attr,
            idp_entity = xml_escape(&idp_entity),
            assertion = final_assertion
        );

        let saml_response_b64 = BASE64_STD.encode(response_xml.as_bytes());
        let relay_input = relay_state
            .as_deref()
            .map(|r| format!(r#"<input type="hidden" name="RelayState" value="{}"/>"#, xml_escape(r)))
            .unwrap_or_default();

        let html_form = format!(
            concat!(
                r#"<!DOCTYPE html><html><body onload="document.forms[0].submit()">"#,
                r#"<form method="post" action="{acs}">"#,
                r#"<input type="hidden" name="SAMLResponse" value="{resp}"/>"#,
                "{relay}",
                r#"<noscript><button type="submit">Continue to {sp_name}</button></noscript>"#,
                r#"</form></body></html>"#
            ),
            acs = xml_escape(&sp.acs_url),
            resp = xml_escape(&saml_response_b64),
            relay = relay_input,
            sp_name = xml_escape(&sp.name)
        );

        self.audit
            .record(AuditLogEntry::new(
                Some(sp.org_id),
                Some(user.id.to_string()),
                "saml.idp_assertion_issued",
                json!({
                    "sp_id": sp.id,
                    "sp_entity_id": sp.entity_id,
                    "assertion_id": assertion_id,
                    "signed": sp.sign_assertions,
                }),
            ))
            .await;

        Ok(SamlPostResponse {
            acs_url: sp.acs_url.clone(),
            saml_response_b64,
            relay_state,
            html_form,
        })
    }

    #[cfg(not(feature = "saml"))]
    pub async fn issue_idp_saml_response(
        &self,
        _org_slug: &str,
        _sp: &SamlServiceProvider,
        _user: &User,
        _in_response_to: Option<&str>,
        _relay_state: Option<String>,
    ) -> Result<SamlPostResponse, DomainError> {
        Err(DomainError::InvalidRequest("SAML feature is disabled".to_string()))
    }

    // =========================================================================
    // SAML 2.0 SP: Metadata XML, AuthnRequest Redirect & ACS Response Consumer
    // =========================================================================

    #[cfg(feature = "saml")]
    pub async fn sp_metadata_xml(&self, org_slug: &str, idp_slug: &str) -> Result<String, DomainError> {
        let _org = self
            .storage
            .orgs
            .get_by_slug(&org_slug.trim().to_ascii_lowercase())
            .await?
            .ok_or_else(|| DomainError::NotFound(format!("organization '{org_slug}' not found")))?;

        let key = Some(self.ensure_active_key().await?);
        let key_xml = key
            .map(|k| {
                format!(
                    r#"<md:KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>{}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>"#,
                    k.cert_base64_body()
                )
            })
            .unwrap_or_default();

        let entity_id = self.sp_entity_id(org_slug);
        let acs_url = self.sp_acs_url(org_slug, idp_slug);

        Ok(format!(
            concat!(
                r#"<?xml version="1.0" encoding="UTF-8"?>"#,
                r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{entity_id}">"#,
                r#"<md:SPSSODescriptor AuthnRequestsSigned="false" WantAssertionsSigned="true" protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">"#,
                "{key_xml}",
                r#"<md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress</md:NameIDFormat>"#,
                r#"<md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="{acs_url}" index="0" isDefault="true"/>"#,
                r#"</md:SPSSODescriptor>"#,
                r#"</md:EntityDescriptor>"#
            ),
            entity_id = xml_escape(&entity_id),
            key_xml = key_xml,
            acs_url = xml_escape(&acs_url)
        ))
    }

    #[cfg(not(feature = "saml"))]
    pub async fn sp_metadata_xml(&self, _org_slug: &str, _idp_slug: &str) -> Result<String, DomainError> {
        Err(DomainError::InvalidRequest("SAML feature is disabled".to_string()))
    }

    #[cfg(feature = "saml")]
    pub async fn build_sp_authn_redirect(
        &self,
        org_slug: &str,
        idp_slug: &str,
        relay_state: Option<&str>,
    ) -> Result<String, DomainError> {
        let org = self
            .storage
            .orgs
            .get_by_slug(&org_slug.trim().to_ascii_lowercase())
            .await?
            .ok_or_else(|| DomainError::NotFound(format!("organization '{org_slug}' not found")))?;

        let idp = self
            .storage
            .saml
            .get_idp_by_org_and_slug(org.id, &idp_slug.trim().to_ascii_lowercase())
            .await?
            .ok_or_else(|| DomainError::NotFound(format!("SAML IdP '{idp_slug}' not found")))?;
        if !idp.enabled {
            return Err(DomainError::AccessDenied(
                "SAML identity provider is disabled".to_string(),
            ));
        }

        let req_id = format!("_req_{}", Uuid::now_v7().simple());
        let issue_instant = Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
        let sp_entity = self.sp_entity_id(&org.slug);
        let acs_url = self.sp_acs_url(&org.slug, &idp.slug);

        let authn_req = format!(
            concat!(
                r#"<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{req_id}" Version="2.0" IssueInstant="{issue_instant}" Destination="{sso_url}" ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" AssertionConsumerServiceURL="{acs_url}">"#,
                r#"<saml:Issuer>{sp_entity}</saml:Issuer>"#,
                r#"</samlp:AuthnRequest>"#
            ),
            req_id = req_id,
            issue_instant = issue_instant,
            sso_url = xml_escape(&idp.sso_url),
            acs_url = xml_escape(&acs_url),
            sp_entity = xml_escape(&sp_entity)
        );

        let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
        encoder
            .write_all(authn_req.as_bytes())
            .map_err(|e| DomainError::Internal(format!("deflate error: {e}")))?;
        let deflated = encoder
            .finish()
            .map_err(|e| DomainError::Internal(format!("deflate finish error: {e}")))?;
        let b64 = BASE64_STD.encode(deflated);

        let mut url = Url::parse(&idp.sso_url)
            .map_err(|e| DomainError::Internal(format!("invalid SAML IdP sso_url: {e}")))?;
        {
            let mut pairs = url.query_pairs_mut();
            pairs.append_pair("SAMLRequest", &b64);
            if let Some(rs) = relay_state.filter(|s| !s.is_empty()) {
                pairs.append_pair("RelayState", rs);
            }
        }
        Ok(url.into())
    }

    #[cfg(not(feature = "saml"))]
    pub async fn build_sp_authn_redirect(
        &self,
        _org_slug: &str,
        _idp_slug: &str,
        _relay_state: Option<&str>,
    ) -> Result<String, DomainError> {
        Err(DomainError::InvalidRequest("SAML feature is disabled".to_string()))
    }

    #[cfg(feature = "saml")]
    pub async fn consume_sp_acs_response(
        &self,
        org_slug: &str,
        idp_slug: &str,
        saml_response_b64: &str,
        ctx: LoginContext,
    ) -> Result<SamlSpLoginOutput, DomainError> {
        let org = self
            .storage
            .orgs
            .get_by_slug(&org_slug.trim().to_ascii_lowercase())
            .await?
            .ok_or_else(|| DomainError::NotFound(format!("organization '{org_slug}' not found")))?;

        let idp = self
            .storage
            .saml
            .get_idp_by_org_and_slug(org.id, &idp_slug.trim().to_ascii_lowercase())
            .await?
            .ok_or_else(|| DomainError::NotFound(format!("SAML IdP '{idp_slug}' not found")))?;
        if !idp.enabled {
            return Err(DomainError::AccessDenied(
                "SAML identity provider is disabled".to_string(),
            ));
        }

        let raw_bytes = BASE64_STD
            .decode(saml_response_b64.replace(['\r', '\n', ' '], ""))
            .map_err(|e| DomainError::InvalidRequest(format!("invalid base64 SAMLResponse: {e}")))?;
        let xml = String::from_utf8(raw_bytes)
            .map_err(|e| DomainError::InvalidRequest(format!("invalid UTF-8 SAMLResponse: {e}")))?;

        // Extract <saml:Assertion ...>...</saml:Assertion> and verify RSA-SHA256 XML-DSig!
        let a_start = xml
            .find("<saml:Assertion")
            .or_else(|| xml.find("<Assertion"))
            .ok_or_else(|| DomainError::Unauthorized("SAMLResponse missing <Assertion>".to_string()))?;
        let (a_end_tag, a_end_rel) = if let Some(rel) = xml[a_start..].find("</saml:Assertion>") {
            ("</saml:Assertion>", rel)
        } else if let Some(rel) = xml[a_start..].find("</Assertion>") {
            ("</Assertion>", rel)
        } else {
            return Err(DomainError::Unauthorized("malformed SAML <Assertion>".to_string()));
        };
        let assertion_xml = &xml[a_start..a_start + a_end_rel + a_end_tag.len()];

        Self::verify_xml_signature(assertion_xml, &idp.x509_cert_pem)?;

        // Parse NameID, Audience, Conditions, and Attributes via quick-xml
        let mut reader = Reader::from_str(assertion_xml);
        let mut buf = Vec::new();
        let mut name_id = String::new();
        let mut audience = String::new();
        let mut not_on_or_after: Option<String> = None;
        let mut current_tag = String::new();
        let mut current_attr_name = String::new();
        let mut attr_email: Option<String> = None;
        let mut attr_display_name: Option<String> = None;

        loop {
            match reader.read_event_into(&mut buf) {
                Ok(Event::Start(e)) | Ok(Event::Empty(e)) => {
                    let local = local_name_str(e.local_name().as_ref());
                    current_tag = local.clone();
                    if local == "Conditions" {
                        for a in e.attributes().flatten() {
                            if local_name_str(a.key.local_name().as_ref()) == "NotOnOrAfter" {
                                not_on_or_after =
                                    Some(a.unescape_value().unwrap_or_default().to_string());
                            }
                        }
                    } else if local == "Attribute" {
                        for a in e.attributes().flatten() {
                            if local_name_str(a.key.local_name().as_ref()) == "Name" {
                                current_attr_name = a
                                    .unescape_value()
                                    .unwrap_or_default()
                                    .to_ascii_lowercase();
                            }
                        }
                    }
                }
                Ok(Event::Text(e)) => {
                    let txt = e.unescape().unwrap_or_default().trim().to_string();
                    if txt.is_empty() {
                        continue;
                    }
                    match current_tag.as_str() {
                        "NameID" => name_id = txt,
                        "Audience" => audience = txt,
                        "AttributeValue" => {
                            if current_attr_name.contains("email") || current_attr_name == "mail" {
                                attr_email = Some(txt.to_ascii_lowercase());
                            } else if current_attr_name.contains("displayname")
                                || current_attr_name == "cn"
                            {
                                attr_display_name = Some(txt);
                            }
                        }
                        _ => {}
                    }
                }
                Ok(Event::End(_)) => {
                    current_tag.clear();
                }
                Ok(Event::Eof) => break,
                Err(e) => {
                    return Err(DomainError::Unauthorized(format!(
                        "failed to parse SAML assertion XML: {e}"
                    )));
                }
                _ => {}
            }
            buf.clear();
        }

        // Validate NotOnOrAfter expiration
        if let Some(exp_str) = &not_on_or_after {
            if let Ok(exp) = DateTime::parse_from_rfc3339(exp_str) {
                if exp.with_timezone(&Utc) <= Utc::now() {
                    return Err(DomainError::Unauthorized(
                        "SAML assertion has expired (NotOnOrAfter)".to_string(),
                    ));
                }
            }
        }

        // Validate AudienceRestriction matches Keyward SP entity_id
        let expected_audience = self.sp_entity_id(&org.slug);
        if !audience.is_empty() && audience != expected_audience {
            return Err(DomainError::Unauthorized(format!(
                "SAML Audience mismatch: expected '{expected_audience}', got '{audience}'"
            )));
        }

        let email = attr_email
            .or_else(|| name_id.contains('@').then(|| name_id.to_ascii_lowercase()))
            .ok_or_else(|| {
                DomainError::Unauthorized("SAML assertion missing user email / NameID".to_string())
            })?;

        let (user, jit_created, linked_existing) = self
            .resolve_or_provision_saml_user(org.id, &idp, &email, attr_display_name)
            .await?;

        let login = self
            .auth
            .create_session_for_user(user, &format!("saml:{}", idp.slug), ctx.clone())
            .await?;

        self.audit
            .record(
                AuditLogEntry::new(
                    Some(org.id),
                    Some(login.user.id.to_string()),
                    "saml.sp_login_succeeded",
                    json!({
                        "idp_id": idp.id,
                        "idp_slug": idp.slug,
                        "email": email,
                        "jit_created": jit_created,
                        "linked_existing": linked_existing,
                    }),
                )
                .with_request_context(ctx.ip_address, ctx.user_agent),
            )
            .await;

        Ok(SamlSpLoginOutput {
            login,
            org_slug: org.slug,
            idp_slug: idp.slug,
            jit_created,
            linked_existing,
        })
    }

    #[cfg(not(feature = "saml"))]
    pub async fn consume_sp_acs_response(
        &self,
        _org_slug: &str,
        _idp_slug: &str,
        _saml_response_b64: &str,
        _ctx: LoginContext,
    ) -> Result<SamlSpLoginOutput, DomainError> {
        Err(DomainError::InvalidRequest("SAML feature is disabled".to_string()))
    }

    #[cfg(feature = "saml")]
    async fn resolve_or_provision_saml_user(
        &self,
        org_id: OrgId,
        idp: &SamlIdentityProvider,
        email: &str,
        display_name: Option<String>,
    ) -> Result<(User, bool, bool), DomainError> {
        if let Some(existing) = self.storage.users.get_by_email(org_id, email).await? {
            if !idp.auto_link_verified_email {
                return Err(DomainError::AccessDenied(
                    "existing local account found and auto_link_verified_email is disabled for this SAML IdP".to_string(),
                ));
            }
            return Ok((existing, false, true));
        }

        if !idp.auto_create_user {
            return Err(DomainError::AccessDenied(
                "user does not exist and JIT provisioning is disabled for this SAML IdP".to_string(),
            ));
        }

        let base_username = email.split('@').next().unwrap_or("saml_user").to_string();
        let username = if self
            .storage
            .users
            .get_by_username(org_id, &base_username)
            .await?
            .is_some()
        {
            format!("{}_{}", base_username, &generate_random_token(4)[..4])
        } else {
            base_username
        };

        let now = Utc::now();
        let user = User {
            id: UserId::new(),
            org_id,
            email: email.to_string(),
            username,
            display_name,
            email_verified: true,
            active: true,
            failed_login_attempts: 0,
            locked_until: None,
            created_at: now,
            updated_at: now,
        };
        self.storage.users.create_with_credential(&user, None).await?;
        Ok((user, true, false))
    }
}

#[cfg(feature = "saml")]
fn xml_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

#[cfg(feature = "saml")]
fn saml_attr(name: &str, values: &[&str]) -> String {
    let vals: String = values
        .iter()
        .map(|v| format!("<saml:AttributeValue>{}</saml:AttributeValue>", xml_escape(v)))
        .collect();
    format!(
        r#"<saml:Attribute Name="{}">{}</saml:Attribute>"#,
        xml_escape(name),
        vals
    )
}

#[cfg(feature = "saml")]
fn local_name_str(raw: &[u8]) -> String {
    String::from_utf8_lossy(raw).to_string()
}

#[cfg(feature = "saml")]
fn extract_xml_tag_text<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)?;
    Some(&xml[start..start + end])
}

//! [`PemTrustRoot`]: CI public keys held as PEM, per organisation.

use std::collections::BTreeMap;

use async_trait::async_trait;
use p256::pkcs8::{DecodePublicKey, EncodePublicKey};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};

use super::{TrustError, TrustRoot, VerifyingKey};

/// Parse one PEM `PUBLIC KEY` (SubjectPublicKeyInfo) block, the format of
/// `cosign.pub` and of `cosign public-key`. Refuses any key that is not on the
/// P-256 curve (P-384, RSA, Ed25519, ...) with the reason, and a string
/// holding more than one PEM block (one entry is one key, so a second block
/// is never silently dropped or used).
pub fn parse_p256_public_key_pem(pem: &str) -> Result<VerifyingKey, String> {
    let blocks = pem.matches("-----BEGIN ").count();
    if blocks != 1 {
        return Err(format!("expected exactly one PEM block, found {blocks}"));
    }
    VerifyingKey::from_public_key_pem(pem.trim()).map_err(|e| e.to_string())
}

/// `sha256:<hex>` of the key's DER SubjectPublicKeyInfo: a stable name for a
/// key in logs and in a [`super::Verdict`]. (A sigstore bundle's `publicKey.hint`
/// is the base64 of the same hash.)
pub fn key_fingerprint(key: &VerifyingKey) -> String {
    match key.to_public_key_der() {
        Ok(der) => format!("sha256:{}", hex::encode(Sha256::digest(der.as_bytes()))),
        // Encoding a valid P-256 point cannot fail; keep the name total anyway.
        Err(_) => "sha256:unknown".to_string(),
    }
}

/// Configuration of a [`PemTrustRoot`]: organisation name to its PEM public
/// keys, oldest first.
///
/// ```json
/// { "orgs": { "acme": ["-----BEGIN PUBLIC KEY-----\n..."] } }
/// ```
#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PemTrustRootConfig {
    pub orgs: BTreeMap<String, Vec<String>>,
}

/// A fixed set of CI public keys per organisation, parsed once when built.
/// For tests and air-gapped installs; key rotation means building a new one.
#[derive(Debug, Clone, Default)]
pub struct PemTrustRoot {
    orgs: BTreeMap<String, Vec<VerifyingKey>>,
}

impl PemTrustRoot {
    /// Build from organisation name to PEM keys. Fails on the first key that
    /// is not an ECDSA P-256 public key, so a bad configuration is found at
    /// start-up and not at the first push.
    pub fn new<I, O, K, P>(orgs: I) -> Result<Self, TrustError>
    where
        I: IntoIterator<Item = (O, K)>,
        O: Into<String>,
        K: IntoIterator<Item = P>,
        P: AsRef<str>,
    {
        let mut parsed = BTreeMap::new();
        for (org, pems) in orgs {
            let org = org.into();
            let mut keys = Vec::new();
            for (index, pem) in pems.into_iter().enumerate() {
                let key = parse_p256_public_key_pem(pem.as_ref()).map_err(|reason| {
                    TrustError::InvalidKey {
                        org: org.clone(),
                        index,
                        reason,
                    }
                })?;
                keys.push(key);
            }
            parsed.insert(org, keys);
        }
        Ok(Self { orgs: parsed })
    }

    pub fn from_config(config: &PemTrustRootConfig) -> Result<Self, TrustError> {
        Self::new(config.orgs.iter().map(|(org, keys)| (org.clone(), keys)))
    }
}

#[async_trait]
impl TrustRoot for PemTrustRoot {
    async fn keys(&self, org: &str) -> Result<Vec<VerifyingKey>, TrustError> {
        self.orgs
            .get(org)
            .cloned()
            .ok_or_else(|| TrustError::UnknownOrg(org.to_string()))
    }
}

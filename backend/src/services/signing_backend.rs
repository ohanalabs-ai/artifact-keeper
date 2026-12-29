//! Where an RSA signing key's private half lives, and how a digest is signed
//! with it.
//!
//! Every raw-RSA signature this server mints (Conda `repodata.json.sig`, the
//! Alpine `APKINDEX` signature, the hex registry envelope and the per-artifact
//! content signature the promotion `require_signature` gate trusts) is a PKCS#1
//! v1.5 signature over a digest. [`SigningBackend`] is that one operation, with
//! two implementations selected by `signing_keys.provider` (migration 509):
//!
//! * [`LocalBackend`] (`local`, the default): the private key is
//!   `private_key_enc`, encrypted with the app secret. Byte-identical to the
//!   signing this server did before the trait existed.
//! * [`VaultTransitBackend`] (`vault_transit`): the private key never leaves
//!   HashiCorp Vault's Transit engine. Keeper sends the digest to
//!   `POST /v1/<mount>/sign/<key>/<hash>` with `prehashed: true` and
//!   `signature_algorithm: pkcs1v15`, pinned to the row's `kms_key_version`, so
//!   every signature is a Vault audit-log entry under Keeper's own policy.
//!
//! Verification never calls Vault: the public key PEM is stored on the row,
//! like a local key's. Signing through Vault fails closed: an unreachable or
//! refusing Vault is [`AppError::ServiceUnavailable`] (503), never a fallback
//! to a local key.
//!
//! OpenPGP signatures (Debian/RPM metadata, `key_type = 'gpg'`) do not go
//! through this trait: they stay local.

use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use base64::Engine as _;
use rsa::pkcs1v15::Pkcs1v15Sign;
use rsa::pkcs8::{DecodePrivateKey, DecodePublicKey};
use rsa::{RsaPrivateKey, RsaPublicKey};
use serde::Deserialize;
use sha2::{Digest, Sha256, Sha512};
use tokio::sync::Mutex;
use zeroize::Zeroizing;

use crate::config::SigningVaultConfig;
use crate::error::{AppError, Result};
use crate::models::signing_key::{SigningKey, PROVIDER_VAULT_TRANSIT};
use crate::services::encryption::CredentialEncryption;
use crate::services::signing_service::RsaDigest;

/// URI scheme of a Transit key in `signing_keys.kms_uri`, the same one
/// `cosign --key hashivault://<key>` uses.
pub const KMS_URI_SCHEME: &str = "hashivault://";

/// Signs digests with one family of keys. See the module docs.
#[async_trait]
pub trait SigningBackend: Send + Sync {
    /// Raw PKCS#1 v1.5 signature bytes over an already-computed `digest` of
    /// algorithm `hash`.
    async fn sign_digest(
        &self,
        key: &SigningKey,
        digest: &[u8],
        hash: RsaDigest,
    ) -> Result<Vec<u8>>;

    /// The public key PEM (SPKI) of `key`'s pinned version.
    async fn public_key(&self, key: &SigningKey) -> Result<String>;
}

/// The digest of `data` that a PKCS#1 v1.5 signature with `hash` covers.
pub fn digest_for(hash: RsaDigest, data: &[u8]) -> Vec<u8> {
    match hash {
        RsaDigest::Sha256 => Sha256::digest(data).to_vec(),
        RsaDigest::Sha512 => Sha512::digest(data).to_vec(),
    }
}

fn pkcs1v15_scheme(hash: RsaDigest) -> Pkcs1v15Sign {
    match hash {
        RsaDigest::Sha256 => Pkcs1v15Sign::new::<Sha256>(),
        RsaDigest::Sha512 => Pkcs1v15Sign::new::<Sha512>(),
    }
}

fn expected_digest_len(hash: RsaDigest) -> usize {
    match hash {
        RsaDigest::Sha256 => 32,
        RsaDigest::Sha512 => 64,
    }
}

fn check_digest_len(digest: &[u8], hash: RsaDigest) -> Result<()> {
    if digest.len() == expected_digest_len(hash) {
        Ok(())
    } else {
        Err(AppError::Internal(format!(
            "A {hash:?} digest is {} bytes, got {}",
            expected_digest_len(hash),
            digest.len()
        )))
    }
}

/// Verify an RSA PKCS#1 v1.5 `signature` over `data` against a public key
/// PEM, the way a client holding `GET /api/v1/signing/keys/{id}/public`
/// verifies it. One code path for keys of either provider.
pub fn verify_rsa_pkcs1v15(
    public_key_pem: &str,
    data: &[u8],
    signature: &[u8],
    hash: RsaDigest,
) -> Result<()> {
    let public_key = RsaPublicKey::from_public_key_pem(public_key_pem)
        .map_err(|e| AppError::Validation(format!("Invalid RSA public key: {e}")))?;
    public_key
        .verify(pkcs1v15_scheme(hash), &digest_for(hash, data), signature)
        .map_err(|_| AppError::Validation("RSA signature does not verify".to_string()))
}

/// A local row's encrypted private key. A row without one is a KMS key (the
/// table CHECK keeps every `local` row holding one), and asking it for local
/// material is a bug in the caller, not a configuration problem.
pub(crate) fn local_private_material(key: &SigningKey) -> Result<&[u8]> {
    key.private_key_enc.as_deref().ok_or_else(|| {
        AppError::Internal(format!(
            "Signing key {} (provider {}) has no local private key",
            key.id, key.provider
        ))
    })
}

// ---------------------------------------------------------------------------
// Local
// ---------------------------------------------------------------------------

/// The private key is `private_key_enc`, encrypted with the app secret.
pub struct LocalBackend<'a> {
    encryption: &'a CredentialEncryption,
}

impl<'a> LocalBackend<'a> {
    pub fn new(encryption: &'a CredentialEncryption) -> Self {
        Self { encryption }
    }

    /// Decrypt and parse `key`'s RSA private half.
    ///
    /// The decrypted PEM bytes are held in a `Zeroizing<Vec<u8>>` so the
    /// plaintext private-key material is wiped from memory when the buffer
    /// drops, rather than waiting for the allocator to reuse the slot
    /// (artifact-keeper #1328). The returned `RsaPrivateKey` already
    /// implements `ZeroizeOnDrop` upstream in the `rsa` crate, so it
    /// self-cleans when the caller drops it.
    ///
    /// Single source for every RSA signing path so the zeroization discipline
    /// cannot drift between them.
    pub(crate) fn load_rsa_private_key(&self, key: &SigningKey) -> Result<RsaPrivateKey> {
        let private_pem: Zeroizing<Vec<u8>> = Zeroizing::new(
            self.encryption
                .decrypt(local_private_material(key)?)
                .map_err(|e| AppError::Internal(format!("Failed to decrypt private key: {}", e)))?,
        );

        RsaPrivateKey::from_pkcs8_pem(
            std::str::from_utf8(&private_pem)
                .map_err(|e| AppError::Internal(format!("Invalid UTF-8 in key: {}", e)))?,
        )
        .map_err(|e| AppError::Internal(format!("Failed to parse private key: {}", e)))
    }
}

#[async_trait]
impl SigningBackend for LocalBackend<'_> {
    async fn sign_digest(
        &self,
        key: &SigningKey,
        digest: &[u8],
        hash: RsaDigest,
    ) -> Result<Vec<u8>> {
        check_digest_len(digest, hash)?;
        let private_key = self.load_rsa_private_key(key)?;
        // The same EMSA-PKCS1-v1_5 encoding `rsa::pkcs1v15::SigningKey<D>`
        // applies after hashing; PKCS#1 v1.5 is deterministic, so the bytes
        // equal the pre-trait `SigningKey::<D>::sign(data)` output.
        private_key
            .sign(pkcs1v15_scheme(hash), digest)
            .map_err(|e| AppError::Internal(format!("RSA signing failed: {e}")))
    }

    async fn public_key(&self, key: &SigningKey) -> Result<String> {
        Ok(key.public_key_pem.clone())
    }
}

// ---------------------------------------------------------------------------
// Vault Transit
// ---------------------------------------------------------------------------

/// The Transit key name in `hashivault://<key>`.
pub fn parse_kms_uri(uri: &str) -> Result<&str> {
    let name = uri.strip_prefix(KMS_URI_SCHEME).ok_or_else(|| {
        AppError::Validation(format!(
            "kms_uri must look like {KMS_URI_SCHEME}<transit key name>"
        ))
    })?;
    validate_path_segment("Transit key name", name)?;
    Ok(name)
}

/// A Vault path segment we put into a URL: a key name or a mount. Refuses
/// anything that could change which endpoint is called.
fn validate_path_segment(what: &str, value: &str) -> Result<()> {
    let ok = !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        && value != "."
        && value != "..";
    if ok {
        Ok(())
    } else {
        Err(AppError::Validation(format!(
            "{what} may contain only letters, digits, '-', '_' and '.'"
        )))
    }
}

/// A mount path may nest (`teams/transit`), each part a plain segment.
fn validate_mount(what: &str, value: &str) -> Result<()> {
    value
        .split('/')
        .try_for_each(|part| validate_path_segment(what, part))
}

/// The Transit hash path segment for `hash`.
fn transit_hash(hash: RsaDigest) -> &'static str {
    match hash {
        RsaDigest::Sha256 => "sha2-256",
        RsaDigest::Sha512 => "sha2-512",
    }
}

/// Decode a Transit signature, `vault:v<version>:<base64>`, refusing one made
/// by any version other than the pinned one.
pub(crate) fn decode_transit_signature(signature: &str, expected_version: i32) -> Result<Vec<u8>> {
    let unavailable =
        |why: &str| AppError::ServiceUnavailable(format!("Vault Transit returned {why}"));
    let rest = signature
        .strip_prefix("vault:v")
        .ok_or_else(|| unavailable("a signature without the vault:v<n>: prefix"))?;
    let (version, b64) = rest
        .split_once(':')
        .ok_or_else(|| unavailable("a malformed signature"))?;
    let version: i32 = version
        .parse()
        .map_err(|_| unavailable("a signature with a malformed key version"))?;
    if version != expected_version {
        return Err(unavailable(&format!(
            "a signature of key version {version}, not the pinned version {expected_version}"
        )));
    }
    base64::engine::general_purpose::STANDARD
        .decode(b64)
        .map_err(|_| unavailable("a signature that is not base64"))
}

/// How Keeper authenticates to Vault.
pub enum VaultAuth {
    /// Kubernetes auth: `POST /v1/auth/<mount>/login {role, jwt}` with the
    /// projected ServiceAccount token, re-read on every login (the kubelet
    /// rotates it).
    Kubernetes {
        mount: String,
        role: String,
        jwt_path: std::path::PathBuf,
    },
    /// A fixed token. Tests only (a dev-mode Vault has no Kubernetes auth):
    /// production configuration carries no secrets.
    #[cfg(test)]
    Token(Zeroizing<String>),
}

impl std::fmt::Debug for VaultAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Kubernetes {
                mount,
                role,
                jwt_path,
            } => f
                .debug_struct("Kubernetes")
                .field("mount", mount)
                .field("role", role)
                .field("jwt_path", jwt_path)
                .finish(),
            #[cfg(test)]
            Self::Token(_) => f.write_str("Token(<redacted>)"),
        }
    }
}

/// A Vault client token and when to renew it. Never logged: `Debug` redacts.
struct VaultToken {
    value: Zeroizing<String>,
    /// Renew (or log in again) from here on.
    renew_after: Instant,
    /// The token is dead from here on; log in again.
    expires_at: Instant,
    renewable: bool,
}

impl std::fmt::Debug for VaultToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("VaultToken(<redacted>)")
    }
}

/// How long a token with no TTL (a root token in tests) is reused before it
/// is checked again.
const NON_EXPIRING_RECHECK: Duration = Duration::from_secs(3600);

impl VaultToken {
    fn new(value: String, lease_seconds: u64, renewable: bool, now: Instant) -> Self {
        let (renew_after, expires_at) = token_schedule(lease_seconds, now);
        Self {
            value: Zeroizing::new(value),
            renew_after,
            expires_at,
            renewable,
        }
    }
}

/// `(renew_after, expires_at)` for a lease of `lease_seconds`: renew once two
/// thirds of the lease has passed, and treat the token as dead ten seconds
/// before Vault does, so a request never races the expiry. Pure.
fn token_schedule(lease_seconds: u64, now: Instant) -> (Instant, Instant) {
    if lease_seconds == 0 {
        let at = now + NON_EXPIRING_RECHECK;
        return (at, at);
    }
    let lease = Duration::from_secs(lease_seconds);
    let renew_after = now + lease * 2 / 3;
    let expires_at = now + lease.saturating_sub(Duration::from_secs(10)).max(lease / 2);
    (renew_after, expires_at)
}

#[derive(Deserialize)]
struct VaultAuthResponse {
    auth: VaultAuthBody,
}

#[derive(Deserialize)]
struct VaultAuthBody {
    client_token: String,
    #[serde(default)]
    lease_duration: u64,
    #[serde(default)]
    renewable: bool,
}

#[derive(Deserialize)]
struct VaultData<T> {
    data: T,
}

#[derive(Deserialize)]
struct TransitSignData {
    signature: String,
}

#[derive(Deserialize)]
struct TransitKeyData {
    #[serde(rename = "type")]
    key_type: String,
    latest_version: i32,
    keys: std::collections::BTreeMap<String, TransitKeyVersion>,
}

#[derive(Deserialize)]
struct TransitKeyVersion {
    #[serde(default)]
    public_key: String,
}

/// A Transit key as `GET /v1/<mount>/keys/<key>` describes it.
#[derive(Debug, Clone)]
pub struct TransitKeyInfo {
    /// Transit's key type, e.g. `rsa-4096`.
    pub key_type: String,
    pub latest_version: i32,
    /// Public key PEM per version.
    pub public_keys: std::collections::BTreeMap<i32, String>,
}

impl TransitKeyInfo {
    /// Keeper's `signing_keys.algorithm` for this key, or a 400 for a key type
    /// Keeper cannot use (it signs RSA PKCS#1 v1.5 only).
    pub fn keeper_algorithm(&self) -> Result<&'static str> {
        match self.key_type.as_str() {
            "rsa-2048" => Ok("rsa2048"),
            "rsa-4096" => Ok("rsa4096"),
            other => Err(AppError::Validation(format!(
                "Transit key type {other} cannot sign for Artifact Keeper; use rsa-4096 (or rsa-2048)"
            ))),
        }
    }
}

/// Signs through HashiCorp Vault's Transit engine. See the module docs.
pub struct VaultTransitBackend {
    addr: String,
    transit_mount: String,
    auth: VaultAuth,
    http: reqwest::Client,
    token: Mutex<Option<VaultToken>>,
}

impl std::fmt::Debug for VaultTransitBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultTransitBackend")
            .field("addr", &self.addr)
            .field("transit_mount", &self.transit_mount)
            .field("auth", &self.auth)
            .finish_non_exhaustive()
    }
}

/// Timeout of one Vault request. A sign call waits for at most a login plus
/// a sign (and one retry of each after a 403).
const VAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Largest Vault error text quoted into a 503 message.
const MAX_VAULT_ERROR_CHARS: usize = 200;

impl VaultTransitBackend {
    /// A backend over `http`. Validates the mounts so no configured value can
    /// change which Vault endpoint a request reaches.
    pub fn new(
        addr: impl Into<String>,
        transit_mount: impl Into<String>,
        auth: VaultAuth,
        http: reqwest::Client,
    ) -> Result<Self> {
        let addr = addr.into().trim_end_matches('/').to_string();
        let url = url::Url::parse(&addr)
            .map_err(|e| AppError::Config(format!("SIGNING_VAULT_ADDR is not a URL: {e}")))?;
        if !matches!(url.scheme(), "https" | "http") {
            return Err(AppError::Config(
                "SIGNING_VAULT_ADDR must be an http(s) URL".to_string(),
            ));
        }
        let transit_mount = transit_mount.into().trim_matches('/').to_string();
        validate_mount("SIGNING_VAULT_TRANSIT_MOUNT", &transit_mount)
            .map_err(|e| AppError::Config(e.to_string()))?;
        // Irrefutable outside tests, where `Token` does not exist.
        #[allow(irrefutable_let_patterns)]
        if let VaultAuth::Kubernetes { mount, role, .. } = &auth {
            validate_mount("SIGNING_VAULT_K8S_AUTH_MOUNT", mount)
                .map_err(|e| AppError::Config(e.to_string()))?;
            if role.trim().is_empty() {
                return Err(AppError::Config(
                    "SIGNING_VAULT_K8S_ROLE must be set when SIGNING_VAULT_ADDR is".to_string(),
                ));
            }
        }
        Ok(Self {
            addr,
            transit_mount,
            auth,
            http,
            token: Mutex::new(None),
        })
    }

    /// The production backend for `config`, over the trusted internal-service
    /// HTTP client (operator-configured endpoint, custom CA honoured,
    /// same-origin redirects only since every request carries the token).
    pub fn from_config(config: &SigningVaultConfig) -> Result<Self> {
        let http = crate::services::http_client::credentialed_internal_service_client_builder()
            .timeout(VAULT_REQUEST_TIMEOUT)
            .build()
            .map_err(|e| AppError::Config(format!("Vault HTTP client: {e}")))?;
        Self::new(
            config.addr.clone(),
            config.transit_mount.clone(),
            VaultAuth::Kubernetes {
                mount: config.k8s_auth_mount.clone(),
                role: config.k8s_role.clone(),
                jwt_path: config.k8s_token_path.clone().into(),
            },
            http,
        )
    }

    fn url(&self, path: &str) -> String {
        format!("{}/v1/{}", self.addr, path)
    }

    /// A usable client token: the cached one, renewed once two thirds of its
    /// lease has passed, or a fresh login.
    async fn token(&self) -> Result<Zeroizing<String>> {
        let mut slot = self.token.lock().await;
        let now = Instant::now();
        if let Some(t) = slot.as_ref() {
            if now < t.renew_after {
                return Ok(t.value.clone());
            }
            if t.renewable && now < t.expires_at {
                match self.renew_self(&t.value).await {
                    Ok(lease) => {
                        let (renew_after, expires_at) = token_schedule(lease, Instant::now());
                        let t = slot.as_mut().expect("token checked above");
                        t.renew_after = renew_after;
                        t.expires_at = expires_at;
                        return Ok(t.value.clone());
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "Vault token renewal failed; logging in again");
                    }
                }
            }
        }
        *slot = None;
        let fresh = self.login().await?;
        let value = fresh.value.clone();
        *slot = Some(fresh);
        Ok(value)
    }

    /// Forget the cached token (Vault refused it).
    async fn invalidate_token(&self) {
        *self.token.lock().await = None;
    }

    async fn login(&self) -> Result<VaultToken> {
        match &self.auth {
            VaultAuth::Kubernetes {
                mount,
                role,
                jwt_path,
            } => {
                let jwt = Zeroizing::new(
                    tokio::fs::read_to_string(jwt_path)
                        .await
                        .map_err(|e| {
                            AppError::ServiceUnavailable(format!(
                                "Vault signing: cannot read the ServiceAccount token at {}: {e}",
                                jwt_path.display()
                            ))
                        })?
                        .trim()
                        .to_string(),
                );
                let body = serde_json::json!({ "role": role, "jwt": jwt.as_str() });
                let response = self
                    .http
                    .post(self.url(&format!("auth/{mount}/login")))
                    .json(&body)
                    .send()
                    .await
                    .map_err(|e| vault_unreachable("login", &e))?;
                let auth: VaultAuthResponse = read_vault_json("login", response).await?;
                tracing::debug!(
                    lease_seconds = auth.auth.lease_duration,
                    renewable = auth.auth.renewable,
                    "Logged in to Vault for Transit signing"
                );
                Ok(VaultToken::new(
                    auth.auth.client_token,
                    auth.auth.lease_duration,
                    auth.auth.renewable,
                    Instant::now(),
                ))
            }
            #[cfg(test)]
            VaultAuth::Token(token) => {
                Ok(VaultToken::new(token.to_string(), 0, false, Instant::now()))
            }
        }
    }

    /// `POST /v1/auth/token/renew-self`; the new lease in seconds.
    async fn renew_self(&self, token: &str) -> Result<u64> {
        let response = self
            .http
            .post(self.url("auth/token/renew-self"))
            .header("X-Vault-Token", token)
            .json(&serde_json::json!({}))
            .send()
            .await
            .map_err(|e| vault_unreachable("token renewal", &e))?;
        let auth: VaultAuthResponse = read_vault_json("token renewal", response).await?;
        Ok(auth.auth.lease_duration)
    }

    /// One authenticated request. A 403 drops the cached token and retries
    /// once with a fresh login: the token may have been revoked or expired
    /// early. Every failure is a 503.
    async fn call<T: serde::de::DeserializeOwned>(
        &self,
        what: &'static str,
        method: reqwest::Method,
        path: &str,
        body: Option<&serde_json::Value>,
    ) -> Result<T> {
        let mut retried = false;
        loop {
            let token = self.token().await?;
            let mut request = self
                .http
                .request(method.clone(), self.url(path))
                .header("X-Vault-Token", token.as_str());
            if let Some(body) = body {
                request = request.json(body);
            }
            let response = request
                .send()
                .await
                .map_err(|e| vault_unreachable(what, &e))?;
            if response.status() == reqwest::StatusCode::FORBIDDEN && !retried {
                retried = true;
                self.invalidate_token().await;
                continue;
            }
            return read_vault_json(what, response).await;
        }
    }

    /// `GET /v1/<mount>/keys/<key>`: the key's type, latest version and the
    /// public key of every version.
    pub async fn key_info(&self, key_name: &str) -> Result<TransitKeyInfo> {
        validate_path_segment("Transit key name", key_name)?;
        let data: VaultData<TransitKeyData> = self
            .call(
                "key lookup",
                reqwest::Method::GET,
                &format!("{}/keys/{key_name}", self.transit_mount),
                None,
            )
            .await?;
        let public_keys = data
            .data
            .keys
            .into_iter()
            .filter_map(|(v, k)| Some((v.parse().ok()?, k.public_key)))
            .filter(|(_, pem): &(i32, String)| !pem.is_empty())
            .collect();
        Ok(TransitKeyInfo {
            key_type: data.data.key_type,
            latest_version: data.data.latest_version,
            public_keys,
        })
    }
}

/// The Transit key name and pinned version of a `vault_transit` row.
fn transit_key_of(key: &SigningKey) -> Result<(&str, i32)> {
    if key.provider != PROVIDER_VAULT_TRANSIT {
        return Err(AppError::Internal(format!(
            "Signing key {} is not a Vault Transit key",
            key.id
        )));
    }
    if key.key_type != "rsa" {
        return Err(AppError::Validation(
            "Vault Transit signing supports key_type='rsa' only".to_string(),
        ));
    }
    let uri = key.kms_uri.as_deref().ok_or_else(|| {
        AppError::Internal(format!("Vault Transit key {} has no kms_uri", key.id))
    })?;
    let version = key.kms_key_version.filter(|v| *v > 0).ok_or_else(|| {
        AppError::Internal(format!("Vault Transit key {} has no key version", key.id))
    })?;
    Ok((parse_kms_uri(uri)?, version))
}

#[async_trait]
impl SigningBackend for VaultTransitBackend {
    async fn sign_digest(
        &self,
        key: &SigningKey,
        digest: &[u8],
        hash: RsaDigest,
    ) -> Result<Vec<u8>> {
        check_digest_len(digest, hash)?;
        let (name, version) = transit_key_of(key)?;
        let body = serde_json::json!({
            "input": base64::engine::general_purpose::STANDARD.encode(digest),
            "prehashed": true,
            "signature_algorithm": "pkcs1v15",
            "key_version": version,
        });
        let data: VaultData<TransitSignData> = self
            .call(
                "sign",
                reqwest::Method::POST,
                &format!("{}/sign/{name}/{}", self.transit_mount, transit_hash(hash)),
                Some(&body),
            )
            .await?;
        decode_transit_signature(&data.data.signature, version)
    }

    async fn public_key(&self, key: &SigningKey) -> Result<String> {
        let (name, version) = transit_key_of(key)?;
        self.key_info(name)
            .await?
            .public_keys
            .remove(&version)
            .ok_or_else(|| {
                AppError::NotFound(format!(
                    "Transit key {name} has no public key for version {version}"
                ))
            })
    }
}

fn vault_unreachable(what: &str, e: &reqwest::Error) -> AppError {
    // reqwest's Display names the URL (Vault's address and the path, never the
    // token, which travels in a header).
    AppError::ServiceUnavailable(format!("Vault Transit {what} failed: {e}"))
}

/// Parse a 2xx Vault response, or turn anything else into a 503 quoting
/// Vault's `errors` (bounded; Vault's error text names paths and policies,
/// never token values).
async fn read_vault_json<T: serde::de::DeserializeOwned>(
    what: &str,
    response: reqwest::Response,
) -> Result<T> {
    let status = response.status();
    if status.is_success() {
        return response.json::<T>().await.map_err(|e| {
            AppError::ServiceUnavailable(format!("Vault Transit {what}: unexpected response: {e}"))
        });
    }
    #[derive(Deserialize, Default)]
    struct VaultErrors {
        #[serde(default)]
        errors: Vec<String>,
    }
    let errors = response
        .json::<VaultErrors>()
        .await
        .unwrap_or_default()
        .errors
        .join("; ");
    let errors: String = errors.chars().take(MAX_VAULT_ERROR_CHARS).collect();
    Err(AppError::ServiceUnavailable(format!(
        "Vault Transit {what} refused ({status}){}",
        if errors.is_empty() {
            String::new()
        } else {
            format!(": {errors}")
        }
    )))
}

// ---------------------------------------------------------------------------
// Process-wide Vault backend
// ---------------------------------------------------------------------------

static VAULT_TRANSIT: OnceLock<Arc<VaultTransitBackend>> = OnceLock::new();

/// Install the process-wide Vault Transit backend, once, at startup.
/// `SigningService::new` picks it up, so the per-request services share one
/// Vault token. A second call is ignored.
pub fn install_vault_transit(backend: VaultTransitBackend) {
    if VAULT_TRANSIT.set(Arc::new(backend)).is_err() {
        tracing::warn!("Vault Transit signing backend already installed; ignoring");
    }
}

/// The installed Vault Transit backend, if `SIGNING_VAULT_ADDR` configured one.
pub fn installed_vault_transit() -> Option<Arc<VaultTransitBackend>> {
    VAULT_TRANSIT.get().cloned()
}

/// The refusal for a `vault_transit` key when no Vault is configured. Fail
/// closed: never sign such a key any other way.
pub(crate) fn vault_not_configured() -> AppError {
    AppError::ServiceUnavailable(
        "This signing key is held by Vault Transit, and Vault signing is not configured \
         (SIGNING_VAULT_ADDR, SIGNING_VAULT_K8S_ROLE)"
            .to_string(),
    )
}

#[cfg(ak_test_shard = "services-2")]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::signing_key::{SigningKey, PROVIDER_LOCAL};
    use rsa::pkcs1v15::SigningKey as RsaSigningKey;
    use rsa::pkcs8::{EncodePrivateKey, EncodePublicKey, LineEnding};
    use rsa::signature::{SignatureEncoding, Signer};
    use uuid::Uuid;
    use wiremock::matchers::{body_partial_json, header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const PASSPHRASE: &str = "signing-backend-test-passphrase";

    fn key_row(provider: &str) -> SigningKey {
        SigningKey {
            id: Uuid::new_v4(),
            repository_id: None,
            name: "k".to_string(),
            key_type: "rsa".to_string(),
            fingerprint: None,
            key_id: None,
            public_key_pem: String::new(),
            private_key_enc: None,
            algorithm: "rsa2048".to_string(),
            uid_name: None,
            uid_email: None,
            expires_at: None,
            is_active: true,
            created_at: chrono::Utc::now(),
            created_by: None,
            rotated_from: None,
            last_used_at: None,
            provider: provider.to_string(),
            kms_uri: None,
            kms_key_version: None,
        }
    }

    /// A `local` row holding `private_key`, encrypted the way
    /// `SigningService::generate_key_material` stores it.
    fn local_row(private_key: &RsaPrivateKey, encryption: &CredentialEncryption) -> SigningKey {
        let pem = private_key.to_pkcs8_pem(LineEnding::LF).unwrap();
        let mut key = key_row(PROVIDER_LOCAL);
        key.private_key_enc = Some(encryption.encrypt(pem.as_bytes()));
        key.public_key_pem = RsaPublicKey::from(private_key)
            .to_public_key_pem(LineEnding::LF)
            .unwrap();
        key
    }

    fn vault_row(key_name: &str, version: i32, public_key_pem: &str) -> SigningKey {
        let mut key = key_row(PROVIDER_VAULT_TRANSIT);
        key.kms_uri = Some(format!("{KMS_URI_SCHEME}{key_name}"));
        key.kms_key_version = Some(version);
        key.public_key_pem = public_key_pem.to_string();
        key
    }

    fn test_rsa_key() -> RsaPrivateKey {
        RsaPrivateKey::new(&mut rsa::rand_core::OsRng, 2048).unwrap()
    }

    /// What `sign_with_key_digest` produced before the trait existed: the
    /// `rsa` crate's `pkcs1v15::SigningKey<D>` over the raw data.
    fn pre_trait_signature(private_key: &RsaPrivateKey, data: &[u8], hash: RsaDigest) -> Vec<u8> {
        match hash {
            RsaDigest::Sha256 => RsaSigningKey::<Sha256>::new(private_key.clone())
                .sign(data)
                .to_bytes()
                .to_vec(),
            RsaDigest::Sha512 => RsaSigningKey::<Sha512>::new(private_key.clone())
                .sign(data)
                .to_bytes()
                .to_vec(),
        }
    }

    #[tokio::test]
    async fn local_backend_is_byte_identical_to_the_pre_trait_signer() {
        let encryption = CredentialEncryption::from_passphrase(PASSPHRASE);
        let private_key = test_rsa_key();
        let key = local_row(&private_key, &encryption);
        let backend = LocalBackend::new(&encryption);
        for hash in [RsaDigest::Sha256, RsaDigest::Sha512] {
            for data in [&b""[..], b"repodata.json", &[0xa5; 4096][..]] {
                let new = backend
                    .sign_digest(&key, &digest_for(hash, data), hash)
                    .await
                    .unwrap();
                assert_eq!(
                    new,
                    pre_trait_signature(&private_key, data, hash),
                    "{hash:?} over {} bytes",
                    data.len()
                );
                verify_rsa_pkcs1v15(&key.public_key_pem, data, &new, hash).unwrap();
            }
        }
        assert_eq!(backend.public_key(&key).await.unwrap(), key.public_key_pem);
    }

    #[tokio::test]
    async fn signing_service_signs_local_keys_byte_identically() {
        let encryption = CredentialEncryption::from_passphrase(PASSPHRASE);
        let private_key = test_rsa_key();
        let key = local_row(&private_key, &encryption);
        let service = crate::services::signing_service::SigningService::new(
            sqlx::PgPool::connect_lazy("postgresql://example.invalid/test").unwrap(),
            PASSPHRASE,
        );
        let data = b"APKINDEX segment";
        assert_eq!(
            service.sign_with_key(&key, data).await.unwrap(),
            pre_trait_signature(&private_key, data, RsaDigest::Sha256)
        );
        assert_eq!(
            service.sign_hex_registry(&key, data).await.unwrap(),
            pre_trait_signature(&private_key, data, RsaDigest::Sha512)
        );
    }

    #[tokio::test]
    async fn a_vault_key_without_vault_configured_fails_closed() {
        let service = crate::services::signing_service::SigningService::new(
            sqlx::PgPool::connect_lazy("postgresql://example.invalid/test").unwrap(),
            PASSPHRASE,
        )
        .with_vault_transit(None);
        let key = vault_row("org-keeper-content", 1, "");
        let err = service.sign_with_key(&key, b"x").await.unwrap_err();
        assert!(matches!(err, AppError::ServiceUnavailable(_)), "{err:?}");
    }

    #[tokio::test]
    async fn a_digest_of_the_wrong_length_is_refused() {
        let encryption = CredentialEncryption::from_passphrase(PASSPHRASE);
        let key = local_row(&test_rsa_key(), &encryption);
        let err = LocalBackend::new(&encryption)
            .sign_digest(&key, &[0u8; 20], RsaDigest::Sha256)
            .await
            .unwrap_err();
        assert!(matches!(err, AppError::Internal(_)), "{err:?}");
    }

    #[test]
    fn verify_rejects_tampered_data_and_the_wrong_digest() {
        let private_key = test_rsa_key();
        let pem = RsaPublicKey::from(&private_key)
            .to_public_key_pem(LineEnding::LF)
            .unwrap();
        let sig = pre_trait_signature(&private_key, b"data", RsaDigest::Sha256);
        verify_rsa_pkcs1v15(&pem, b"data", &sig, RsaDigest::Sha256).unwrap();
        assert!(verify_rsa_pkcs1v15(&pem, b"date", &sig, RsaDigest::Sha256).is_err());
        assert!(verify_rsa_pkcs1v15(&pem, b"data", &sig, RsaDigest::Sha512).is_err());
        assert!(verify_rsa_pkcs1v15("not a pem", b"data", &sig, RsaDigest::Sha256).is_err());
    }

    #[test]
    fn kms_uris_name_one_plain_transit_key() {
        assert_eq!(
            parse_kms_uri("hashivault://acme-keeper-content").unwrap(),
            "acme-keeper-content"
        );
        for bad in [
            "acme-keeper-content",
            "awskms://k",
            "hashivault://",
            "hashivault://..",
            "hashivault://a/b",
            "hashivault://a?b",
            "hashivault://a%2fb",
        ] {
            assert!(parse_kms_uri(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn transit_signatures_must_carry_the_pinned_version() {
        assert_eq!(
            decode_transit_signature("vault:v3:AQID", 3).unwrap(),
            vec![1, 2, 3]
        );
        for (sig, why) in [
            ("vault:v2:AQID", "another version"),
            ("AQID", "no prefix"),
            ("vault:v3", "no payload"),
            ("vault:vx:AQID", "bad version"),
            ("vault:v3:!!", "not base64"),
        ] {
            let err = decode_transit_signature(sig, 3).unwrap_err();
            assert!(matches!(err, AppError::ServiceUnavailable(_)), "{why}");
        }
    }

    #[test]
    fn tokens_renew_at_two_thirds_of_the_lease() {
        let now = Instant::now();
        let (renew, expire) = token_schedule(3600, now);
        assert_eq!(renew - now, Duration::from_secs(2400));
        assert_eq!(expire - now, Duration::from_secs(3590));
        let (renew, expire) = token_schedule(0, now);
        assert_eq!(renew, expire);
        assert_eq!(renew - now, NON_EXPIRING_RECHECK);
        // A very short lease still leaves the token usable for half of it.
        let (_, expire) = token_schedule(4, now);
        assert_eq!(expire - now, Duration::from_secs(2));
    }

    #[test]
    fn debug_output_never_carries_the_token() {
        let token = VaultToken::new("s.secret-token".to_string(), 60, true, Instant::now());
        assert!(!format!("{token:?}").contains("secret"));
        let auth = VaultAuth::Token(Zeroizing::new("s.secret-token".to_string()));
        assert!(!format!("{auth:?}").contains("secret"));
    }

    #[test]
    fn config_needs_a_role_with_an_address_and_defaults_the_rest() {
        use crate::config::SigningVaultConfig;
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |k: &str| {
                pairs
                    .iter()
                    .find(|(name, _)| *name == k)
                    .map(|(_, v)| v.to_string())
            }
        };
        assert_eq!(SigningVaultConfig::from_lookup(env(&[])).unwrap(), None);
        assert_eq!(
            SigningVaultConfig::from_lookup(env(&[("SIGNING_VAULT_ADDR", "  ")])).unwrap(),
            None
        );
        assert!(
            SigningVaultConfig::from_lookup(env(&[("SIGNING_VAULT_ADDR", "https://v")])).is_err()
        );
        let cfg = SigningVaultConfig::from_lookup(env(&[
            ("SIGNING_VAULT_ADDR", "https://vault.example"),
            ("SIGNING_VAULT_K8S_ROLE", "artifact-keeper-signer"),
        ]))
        .unwrap()
        .unwrap();
        assert_eq!(cfg.transit_mount, "transit");
        assert_eq!(cfg.k8s_auth_mount, "kubernetes");
        assert_eq!(
            cfg.k8s_token_path,
            "/var/run/secrets/kubernetes.io/serviceaccount/token"
        );
        assert!(VaultTransitBackend::from_config(&cfg).is_ok());
    }

    #[test]
    fn backend_refuses_mounts_that_change_the_endpoint() {
        let http = reqwest::Client::new();
        let auth = || VaultAuth::Token(Zeroizing::new("t".to_string()));
        assert!(VaultTransitBackend::new("https://v", "transit", auth(), http.clone()).is_ok());
        assert!(
            VaultTransitBackend::new("https://v", "teams/transit", auth(), http.clone()).is_ok()
        );
        assert!(VaultTransitBackend::new("https://v", "../sys", auth(), http.clone()).is_err());
        assert!(VaultTransitBackend::new("ftp://v", "transit", auth(), http.clone()).is_err());
        let k8s = VaultAuth::Kubernetes {
            mount: "kubernetes-custom".to_string(),
            role: " ".to_string(),
            jwt_path: "/nonexistent".into(),
        };
        assert!(VaultTransitBackend::new("https://v", "transit", k8s, http).is_err());
    }

    // -- Against a mock Vault ------------------------------------------------

    /// A Kubernetes-auth backend against `server`, with a JWT file.
    fn k8s_backend(server: &MockServer, jwt: &tempfile::NamedTempFile) -> VaultTransitBackend {
        VaultTransitBackend::new(
            server.uri(),
            "transit",
            VaultAuth::Kubernetes {
                mount: "kubernetes-custom".to_string(),
                role: "artifact-keeper-signer".to_string(),
                jwt_path: jwt.path().to_path_buf(),
            },
            reqwest::Client::new(),
        )
        .unwrap()
    }

    fn jwt_file() -> tempfile::NamedTempFile {
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), "header.payload.sig\n").unwrap();
        file
    }

    fn login_response(token: &str, lease: u64) -> ResponseTemplate {
        ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "auth": { "client_token": token, "lease_duration": lease, "renewable": true }
        }))
    }

    #[tokio::test]
    async fn signs_a_pinned_version_with_kubernetes_auth_and_reuses_the_token() {
        let server = MockServer::start().await;
        let jwt = jwt_file();
        let private_key = test_rsa_key();
        let data = b"artifact bytes";
        let digest = digest_for(RsaDigest::Sha256, data);
        let real = pre_trait_signature(&private_key, data, RsaDigest::Sha256);

        Mock::given(method("POST"))
            .and(path("/v1/auth/kubernetes-custom/login"))
            .and(body_partial_json(serde_json::json!({
                "role": "artifact-keeper-signer",
                "jwt": "header.payload.sig",
            })))
            .respond_with(login_response("tok-1", 3600))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v1/transit/sign/org-keeper-content/sha2-256"))
            .and(header("X-Vault-Token", "tok-1"))
            .and(body_partial_json(serde_json::json!({
                "input": base64::engine::general_purpose::STANDARD.encode(&digest),
                "prehashed": true,
                "signature_algorithm": "pkcs1v15",
                "key_version": 2,
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": {
                    "signature": format!(
                        "vault:v2:{}",
                        base64::engine::general_purpose::STANDARD.encode(&real)
                    )
                }
            })))
            .expect(2)
            .mount(&server)
            .await;

        let backend = k8s_backend(&server, &jwt);
        let pem = RsaPublicKey::from(&private_key)
            .to_public_key_pem(LineEnding::LF)
            .unwrap();
        let key = vault_row("org-keeper-content", 2, &pem);
        for _ in 0..2 {
            let sig = backend
                .sign_digest(&key, &digest, RsaDigest::Sha256)
                .await
                .unwrap();
            assert_eq!(sig, real);
            verify_rsa_pkcs1v15(&key.public_key_pem, data, &sig, RsaDigest::Sha256).unwrap();
        }
    }

    #[tokio::test]
    async fn a_refused_token_is_replaced_once_then_the_call_fails_closed() {
        let server = MockServer::start().await;
        let jwt = jwt_file();
        Mock::given(method("POST"))
            .and(path("/v1/auth/kubernetes-custom/login"))
            .respond_with(login_response("tok", 3600))
            .expect(2)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v1/transit/sign/org-keeper-content/sha2-512"))
            .respond_with(
                ResponseTemplate::new(403)
                    .set_body_json(serde_json::json!({ "errors": ["permission denied"] })),
            )
            .expect(2)
            .mount(&server)
            .await;
        let backend = k8s_backend(&server, &jwt);
        let key = vault_row("org-keeper-content", 1, "");
        let err = backend
            .sign_digest(&key, &[0u8; 64], RsaDigest::Sha512)
            .await
            .unwrap_err();
        match err {
            AppError::ServiceUnavailable(msg) => {
                assert!(msg.contains("permission denied"), "{msg}");
                assert!(!msg.contains("tok"), "the token must not leak: {msg}");
            }
            other => panic!("expected 503, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn an_unreachable_vault_or_a_failed_login_is_a_503() {
        let jwt = jwt_file();
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/auth/kubernetes-custom/login"))
            .respond_with(ResponseTemplate::new(500))
            .mount(&server)
            .await;
        let key = vault_row("org-keeper-content", 1, "");
        let err = k8s_backend(&server, &jwt)
            .sign_digest(&key, &[0u8; 32], RsaDigest::Sha256)
            .await
            .unwrap_err();
        assert!(matches!(err, AppError::ServiceUnavailable(_)), "{err:?}");

        let gone = VaultTransitBackend::new(
            "http://127.0.0.1:9",
            "transit",
            VaultAuth::Token(Zeroizing::new("t".to_string())),
            reqwest::Client::new(),
        )
        .unwrap();
        let err = gone
            .sign_digest(&key, &[0u8; 32], RsaDigest::Sha256)
            .await
            .unwrap_err();
        assert!(matches!(err, AppError::ServiceUnavailable(_)), "{err:?}");

        let no_jwt = VaultTransitBackend::new(
            server.uri(),
            "transit",
            VaultAuth::Kubernetes {
                mount: "kubernetes-custom".to_string(),
                role: "r".to_string(),
                jwt_path: "/nonexistent/token".into(),
            },
            reqwest::Client::new(),
        )
        .unwrap();
        let err = no_jwt
            .sign_digest(&key, &[0u8; 32], RsaDigest::Sha256)
            .await
            .unwrap_err();
        assert!(matches!(err, AppError::ServiceUnavailable(_)), "{err:?}");
    }

    #[tokio::test]
    async fn an_expiring_token_is_renewed_in_process() {
        let server = MockServer::start().await;
        let jwt = jwt_file();
        Mock::given(method("POST"))
            .and(path("/v1/auth/kubernetes-custom/login"))
            .respond_with(login_response("tok", 3600))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v1/auth/token/renew-self"))
            .and(header("X-Vault-Token", "tok"))
            .respond_with(login_response("tok", 3600))
            .expect(1)
            .mount(&server)
            .await;
        let backend = k8s_backend(&server, &jwt);
        backend.token().await.unwrap();
        // Age the cached token past its renewal point.
        backend.token.lock().await.as_mut().unwrap().renew_after = Instant::now();
        assert_eq!(backend.token().await.unwrap().as_str(), "tok");
        assert!(backend.token.lock().await.as_ref().unwrap().renew_after > Instant::now());
    }

    #[tokio::test]
    async fn key_info_reads_every_version_and_the_key_type() {
        let server = MockServer::start().await;
        let pem = RsaPublicKey::from(&test_rsa_key())
            .to_public_key_pem(LineEnding::LF)
            .unwrap();
        Mock::given(method("GET"))
            .and(path("/v1/transit/keys/org-keeper-content"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": {
                    "type": "rsa-4096",
                    "latest_version": 2,
                    "keys": { "1": { "public_key": "old" }, "2": { "public_key": pem } }
                }
            })))
            .mount(&server)
            .await;
        let backend = VaultTransitBackend::new(
            server.uri(),
            "transit",
            VaultAuth::Token(Zeroizing::new("t".to_string())),
            reqwest::Client::new(),
        )
        .unwrap();
        let info = backend.key_info("org-keeper-content").await.unwrap();
        assert_eq!(info.latest_version, 2);
        assert_eq!(info.keeper_algorithm().unwrap(), "rsa4096");
        assert_eq!(info.public_keys.len(), 2);
        let key = vault_row("org-keeper-content", 2, "");
        assert_eq!(backend.public_key(&key).await.unwrap(), pem);
        let missing = vault_row("org-keeper-content", 7, "");
        assert!(backend.public_key(&missing).await.is_err());
        let ecdsa = TransitKeyInfo {
            key_type: "ecdsa-p256".to_string(),
            latest_version: 1,
            public_keys: Default::default(),
        };
        assert!(ecdsa.keeper_algorithm().is_err());
    }

    // -- Against a real dev-mode Vault ----------------------------------------
    //
    // `AK_TEST_VAULT_ADDR` + `AK_TEST_VAULT_TOKEN` name a throwaway dev-mode
    // Vault (`docker run --rm -p 8200:8200 -e VAULT_DEV_ROOT_TOKEN_ID=root
    // hashicorp/vault`). Without them the test skips and passes, like the
    // DB-backed tests without DATABASE_URL; `AK_TESTS_REQUIRE_VAULT=1` turns
    // the skip into a failure.

    struct DevVault {
        addr: String,
        token: String,
        http: reqwest::Client,
    }

    impl DevVault {
        fn from_env() -> Option<Self> {
            let addr = std::env::var("AK_TEST_VAULT_ADDR").ok();
            let token = std::env::var("AK_TEST_VAULT_TOKEN").ok();
            match (addr, token) {
                (Some(addr), Some(token)) => Some(Self {
                    addr: addr.trim_end_matches('/').to_string(),
                    token,
                    http: reqwest::Client::new(),
                }),
                _ => {
                    assert!(
                        std::env::var("AK_TESTS_REQUIRE_VAULT").as_deref() != Ok("1"),
                        "AK_TESTS_REQUIRE_VAULT=1 but AK_TEST_VAULT_ADDR/AK_TEST_VAULT_TOKEN are unset"
                    );
                    None
                }
            }
        }

        async fn send(
            &self,
            method: reqwest::Method,
            path: &str,
            body: serde_json::Value,
        ) -> serde_json::Value {
            let response = self
                .http
                .request(method, format!("{}/v1/{path}", self.addr))
                .header("X-Vault-Token", &self.token)
                .json(&body)
                .send()
                .await
                .unwrap();
            let status = response.status();
            let text = response.text().await.unwrap();
            assert!(status.is_success(), "{path}: {status} {text}");
            serde_json::from_str(&text).unwrap_or(serde_json::Value::Null)
        }

        fn backend(&self, mount: &str) -> VaultTransitBackend {
            VaultTransitBackend::new(
                self.addr.clone(),
                mount,
                VaultAuth::Token(Zeroizing::new(self.token.clone())),
                reqwest::Client::new(),
            )
            .unwrap()
        }
    }

    /// The phase-1 interchangeability proof (design §5): a Transit
    /// `pkcs1v15` signature over a prehashed digest verifies with the stored
    /// PEM through the code path local RSA keys use, AND is byte-identical
    /// to the local backend's signature with the same key material (an
    /// exportable test key, exported only here).
    #[tokio::test]
    async fn dev_vault_transit_pkcs1v15_is_interchangeable_with_local_rsa() {
        let Some(vault) = DevVault::from_env() else {
            eprintln!("skipping: AK_TEST_VAULT_ADDR / AK_TEST_VAULT_TOKEN not set");
            return;
        };
        let mount = format!("ak-transit-{}", Uuid::new_v4().as_simple());
        let key_name = "org-keeper-content";
        vault
            .send(
                reqwest::Method::POST,
                &format!("sys/mounts/{mount}"),
                serde_json::json!({ "type": "transit" }),
            )
            .await;
        vault
            .send(
                reqwest::Method::POST,
                &format!("{mount}/keys/{key_name}"),
                serde_json::json!({ "type": "rsa-4096", "exportable": true }),
            )
            .await;

        let backend = vault.backend(&mount);
        let info = backend.key_info(key_name).await.unwrap();
        assert_eq!(info.key_type, "rsa-4096");
        assert_eq!(info.keeper_algorithm().unwrap(), "rsa4096");
        assert_eq!(info.latest_version, 1);
        let v1_pem = info.public_keys[&1].clone();
        let key = vault_row(key_name, 1, &v1_pem);
        assert_eq!(backend.public_key(&key).await.unwrap(), v1_pem);

        // The same key material, as a local row.
        let exported = vault
            .send(
                reqwest::Method::GET,
                &format!("{mount}/export/signing-key/{key_name}/1"),
                serde_json::json!({}),
            )
            .await;
        let private_pem = exported["data"]["keys"]["1"].as_str().unwrap();
        let private_key = {
            use rsa::pkcs1::DecodeRsaPrivateKey;
            RsaPrivateKey::from_pkcs1_pem(private_pem)
                .or_else(|_| RsaPrivateKey::from_pkcs8_pem(private_pem))
                .expect("exported Transit RSA key")
        };
        let encryption = CredentialEncryption::from_passphrase(PASSPHRASE);
        let local = local_row(&private_key, &encryption);
        assert_eq!(
            RsaPublicKey::from_public_key_pem(&local.public_key_pem).unwrap(),
            RsaPublicKey::from_public_key_pem(&v1_pem).unwrap(),
            "Transit's public key is the exported key's"
        );

        for hash in [RsaDigest::Sha256, RsaDigest::Sha512] {
            let data = b"Artifact Keeper content signed through Vault Transit";
            let digest = digest_for(hash, data);
            let transit = backend.sign_digest(&key, &digest, hash).await.unwrap();
            verify_rsa_pkcs1v15(&v1_pem, data, &transit, hash)
                .unwrap_or_else(|e| panic!("{hash:?}: Transit signature must verify: {e}"));
            let local_sig = LocalBackend::new(&encryption)
                .sign_digest(&local, &digest, hash)
                .await
                .unwrap();
            assert_eq!(
                transit, local_sig,
                "{hash:?}: byte-identical to the local signer"
            );
            assert_eq!(transit, pre_trait_signature(&private_key, data, hash));
        }

        // A Transit rotation does not move a pinned row.
        vault
            .send(
                reqwest::Method::POST,
                &format!("{mount}/keys/{key_name}/rotate"),
                serde_json::json!({}),
            )
            .await;
        let info = backend.key_info(key_name).await.unwrap();
        assert_eq!(info.latest_version, 2);
        let data = b"after rotation";
        let pinned = backend
            .sign_digest(
                &key,
                &digest_for(RsaDigest::Sha256, data),
                RsaDigest::Sha256,
            )
            .await
            .unwrap();
        verify_rsa_pkcs1v15(&v1_pem, data, &pinned, RsaDigest::Sha256).unwrap();
        assert!(
            verify_rsa_pkcs1v15(&info.public_keys[&2], data, &pinned, RsaDigest::Sha256).is_err()
        );

        vault
            .send(
                reqwest::Method::DELETE,
                &format!("sys/mounts/{mount}"),
                serde_json::json!({}),
            )
            .await;
    }
}

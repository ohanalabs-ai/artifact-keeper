//! Proof that an OCI image manifest was signed by an organisation's CI key.
//!
//! A CI pipeline signs every image it builds with `cosign sign --key ...`
//! using an ECDSA P-256 key. This component answers one question for a
//! manifest digest held in a repository: is there a cosign signature over that
//! exact digest, made by one of the organisation's trusted CI keys?
//!
//! Two traits keep the policy apart from the key source and the storage:
//!
//! * [`TrustRoot`]: where an organisation's CI public keys come from.
//!   [`PemTrustRoot`] holds them as PEM (tests, air-gapped installs). Every
//!   key is ECDSA P-256; any other key type is refused when the root is built.
//! * [`ImageSignatureVerifier`]: how a digest is proven signed.
//!   [`CosignVerifier`] reads the signature artifacts through a small
//!   [`SignatureSource`] trait that the OCI storage implements, and checks
//!   them with the pure functions in [`payload`], which need no database, no
//!   network and no clock.
//!
//! The cosign storage layouts understood are listed on [`SignatureLayout`];
//! `docs/operations/ci-signature-verification.md` has the details and the
//! upstream references.
//!
//! Everything fails closed: no signature, a signature no trusted key verifies,
//! a payload naming another digest or another signature type, malformed
//! input, an empty trust root or an unreachable key source are all a typed
//! [`VerifyError`], never a valid [`Verdict`].
//!
//! Signature artifacts are writable by anyone who may push to the
//! repository, so the search is bounded (the `MAX_*` constants in
//! [`verifier`] and [`payload`]): bytes read and layers examined per image,
//! referrers, layers and ECDSA checks per manifest and per image. Cheap
//! rejections (a missing annotation, a payload naming another digest or type)
//! do not use the ECDSA budget, but they do count against the byte, layer
//! and referrer bounds, and well-formed signatures from an untrusted key use
//! the ECDSA budget. So a pusher can keep a valid signature out of reach.
//! It can never get an image accepted that way: when a bound is reached, or
//! a listed object is missing from storage, and nothing verified, the result
//! is [`VerifyError::Inconclusive`] (retryable: the image stays held), not a
//! definite rejection and not a release.
//!
//! Only key-based verification is done here: the trusted CI key is the trust
//! anchor, so transparency-log entries, certificates and timestamps in a
//! signature are ignored (what `cosign verify --key ... --insecure-ignore-tlog`
//! checks). The CI key must be dedicated to signing images: anything it signs
//! in one of the accepted formats is accepted.
//!
//! What is bound to the image is the signed digest only.
//! `critical.identity.docker-reference` and `optional` are not checked, so a
//! signature copied with the same digest into another repository verifies
//! there too, by design. A legacy `.sig` manifest has no `subject`; the
//! digest inside the signed payload is the binding. The caller derives
//! [`ImageTarget::org`] from the repository (never from the pushed content).

use std::fmt;

use async_trait::async_trait;
use serde::Serialize;
use sha2::{Digest as _, Sha256};

pub mod payload;
pub mod trust_root;
pub mod verifier;

pub use payload::{
    decode_signature, dsse_pae, match_key, prepare_sigstore_bundle, simple_signing_claims,
    verify_sigstore_bundle, verify_simple_signing, KeyMatch, PreparedBundle, SignatureError,
    VerifiedSignature,
};
pub use trust_root::{
    key_fingerprint, parse_p256_public_key_pem, PemTrustRoot, PemTrustRootConfig,
};
pub use verifier::{CosignVerifier, ReferrerDescriptor, SignatureSource, SourceError};

/// An ECDSA P-256 public key, the only key type a CI trust root holds.
pub type VerifyingKey = p256::ecdsa::VerifyingKey;

/// Where an organisation's trusted CI public keys come from.
#[async_trait]
pub trait TrustRoot: Send + Sync {
    /// Every key currently trusted to sign `org`'s CI images, oldest first,
    /// so a key rotation can keep the previous key while images signed with it
    /// are still in flight. An empty list means nothing is trusted.
    async fn keys(&self, org: &str) -> Result<Vec<VerifyingKey>, TrustError>;
}

/// How a manifest digest is proven signed by its organisation's CI.
#[async_trait]
pub trait ImageSignatureVerifier: Send + Sync {
    /// A [`Verdict`] only when a signature over `target.digest` verifies with
    /// one of `target.org`'s trusted keys; every other outcome is an error.
    async fn verify(&self, target: &ImageTarget) -> Result<Verdict, VerifyError>;
}

/// The image whose signature is checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageTarget {
    /// The organisation whose CI keys must have signed the image.
    pub org: String,
    /// The repository (OCI name) holding the image and its signatures.
    pub repository: String,
    /// The manifest digest the signature must name.
    pub digest: ManifestDigest,
}

/// A `sha256:<64 lowercase hex>` manifest digest, the only form cosign's
/// signature tag scheme and payloads use for the images checked here.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(transparent)]
pub struct ManifestDigest(String);

/// The string is not a `sha256:<64 lowercase hex>` digest. Holds the value
/// passed through [`printable`], so it is safe to log.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("not a sha256 manifest digest: {0:?}")]
pub struct InvalidDigest(pub String);

impl ManifestDigest {
    /// Parse `sha256:<64 lowercase hex>`. Upper-case hex and other algorithms
    /// are refused rather than normalised, so a comparison is byte equality.
    pub fn parse(value: &str) -> Result<Self, InvalidDigest> {
        let hex = value
            .strip_prefix("sha256:")
            .ok_or_else(|| InvalidDigest(printable(value)))?;
        let lower_hex = |c: char| c.is_ascii_digit() || ('a'..='f').contains(&c);
        if hex.len() == 64 && hex.chars().all(lower_hex) {
            Ok(Self(value.to_string()))
        } else {
            Err(InvalidDigest(printable(value)))
        }
    }

    /// The digest of `bytes`.
    pub fn of_bytes(bytes: &[u8]) -> Self {
        Self(format!("sha256:{}", hex::encode(Sha256::digest(bytes))))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The 64 hex characters after `sha256:`.
    pub fn hex(&self) -> &str {
        &self.0["sha256:".len()..]
    }

    /// The tag cosign's legacy layout stores the signature manifest under:
    /// `sha256-<hex>.sig`.
    pub fn legacy_signature_tag(&self) -> String {
        format!("sha256-{}.sig", self.hex())
    }
}

impl fmt::Display for ManifestDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Where in the repository the verified signature was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureLayout {
    /// The `sha256-<hex>.sig` tag: an image manifest whose
    /// `application/vnd.dev.cosign.simplesigning.v1+json` layers carry the
    /// signature in the `dev.cosignproject.cosign/signature` annotation.
    /// cosign v1/v2 by default, cosign v3 with `--new-bundle-format=false`.
    LegacyTag,
    /// An OCI 1.1 referrer with artifact type
    /// `application/vnd.dev.cosign.artifact.sig.v1+json` and the same
    /// simple-signing layers. cosign `--registry-referrers-mode=oci-1-1`
    /// (experimental) without the new bundle format.
    ReferrerSimpleSigning,
    /// An OCI 1.1 referrer with artifact type
    /// `application/vnd.dev.sigstore.bundle.v0.3+json`: a sigstore bundle
    /// holding a DSSE envelope over an in-toto statement with predicate type
    /// `https://sigstore.dev/cosign/sign/v1`. cosign v3's default.
    ReferrerSigstoreBundle,
}

impl fmt::Display for SignatureLayout {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::LegacyTag => "legacy_tag",
            Self::ReferrerSimpleSigning => "referrer_simple_signing",
            Self::ReferrerSigstoreBundle => "referrer_sigstore_bundle",
        })
    }
}

/// What the verified signature says, after its claims were checked.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "format", rename_all = "snake_case")]
pub enum Claims {
    /// A simple-signing payload. `signature_type` is always
    /// `cosign container image signature` and `manifest_digest` the target.
    SimpleSigning {
        signature_type: String,
        manifest_digest: String,
        /// `critical.identity.docker-reference`. Informational only: cosign
        /// itself does not check it.
        docker_reference: Option<String>,
        /// The signer's free-form `optional` claims (`cosign sign -a k=v`).
        optional: Option<serde_json::Value>,
    },
    /// An in-toto statement in a DSSE envelope. `predicate_type` is always
    /// `https://sigstore.dev/cosign/sign/v1` and `subject_digest` the target.
    InTotoStatement {
        statement_type: String,
        predicate_type: String,
        subject_digest: String,
        subject_name: Option<String>,
        /// The bundle's `verificationMaterial.publicKey.hint`, base64 of the
        /// SHA-256 of the signer's DER public key. Not used to pick the key.
        key_hint: Option<String>,
    },
}

/// A signature over the target digest that a trusted key verified.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Verdict {
    /// The image manifest digest that is signed.
    pub digest: ManifestDigest,
    pub layout: SignatureLayout,
    /// The digest of the signature manifest the signature was read from.
    pub signature_manifest: ManifestDigest,
    /// The index, in the trust root's list, of the key that verified.
    pub key_index: usize,
    /// `sha256:<hex>` of that key's DER SubjectPublicKeyInfo.
    pub key_fingerprint: String,
    pub claims: Claims,
}

/// The trust root cannot say which keys are trusted.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TrustError {
    /// No keys are configured for the organisation at all.
    #[error("no CI trust root is configured for organisation {0:?}")]
    UnknownOrg(String),
    /// A configured key is not a usable ECDSA P-256 public key.
    #[error(
        "CI public key {index} of organisation {org:?} is not an ECDSA P-256 public key: {reason}"
    )]
    InvalidKey {
        org: String,
        index: usize,
        reason: String,
    },
    /// The key source could not be reached (a later, remote trust root).
    #[error("CI trust root unavailable: {0}")]
    Unavailable(String),
}

/// One signature artifact that was found and did not prove the image signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CandidateFailure {
    pub layout: SignatureLayout,
    /// Where the candidate was read from: the `.sig` tag or a validated
    /// manifest digest, with the layer index (`... layer 3`), or the
    /// position of a referrer whose digest was invalid (`referrer 7`). Never
    /// raw registry text.
    pub location: String,
    pub error: SignatureError,
}

impl fmt::Display for CandidateFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}: {}", self.layout, self.location, self.error)
    }
}

/// The image is not proven signed. See [`VerifyError::is_retryable`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum VerifyError {
    #[error(transparent)]
    Trust(#[from] TrustError),
    /// The trust root returned no keys, so no signature can be trusted.
    #[error("no CI key is trusted for organisation {org:?}")]
    NoTrustedKeys { org: String },
    /// Neither a signature tag nor a signature referrer exists for the digest.
    #[error("no cosign signature found for {digest}")]
    NoSignature { digest: ManifestDigest },
    /// Signatures exist, but none proves the digest signed by a trusted key,
    /// and every one was fully examined: a definite rejection.
    #[error("no valid CI signature for {digest}: {}", join_failures(.failures, *.more_failures))]
    Rejected {
        digest: ManifestDigest,
        /// The first [`verifier::MAX_RECORDED_FAILURES`] failures.
        failures: Vec<CandidateFailure>,
        /// How many further failures were not recorded.
        more_failures: usize,
    },
    /// Nothing verified, but the search was incomplete: an object the
    /// storage listed was missing ([`SignatureError::Missing`]) or a search
    /// bound was reached ([`SignatureError::CandidateLimit`]). Retryable: the
    /// image stays held, and a later check may find the signature.
    #[error("CI signature check incomplete for {digest}: {}", join_failures(.failures, *.more_failures))]
    Inconclusive {
        digest: ManifestDigest,
        failures: Vec<CandidateFailure>,
        more_failures: usize,
    },
    #[error(transparent)]
    Source(#[from] SourceError),
}

impl VerifyError {
    /// Whether the outcome may change without anything new being pushed
    /// (a 503 for a caller; the image stays held): the key source or the
    /// storage was unavailable, or the search was
    /// [`Inconclusive`](Self::Inconclusive). Every other error is a definite
    /// rejection (a 422).
    pub fn is_retryable(&self) -> bool {
        matches!(
            self,
            Self::Trust(TrustError::Unavailable(_)) | Self::Source(_) | Self::Inconclusive { .. }
        )
    }
}

fn join_failures(failures: &[CandidateFailure], more: usize) -> String {
    let mut out = failures
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("; ");
    if more > 0 {
        out.push_str(&format!("; and {more} more"));
    }
    out
}

/// Most characters of an untrusted string kept by [`printable`].
const PRINTABLE_MAX_CHARS: usize = 120;

/// `value` made safe for an error message or a log line: at most
/// [`PRINTABLE_MAX_CHARS`] characters, every character outside printable
/// ASCII replaced by `?`. Every string taken from registry content (a payload
/// field, a media type, a parser message) goes through this.
pub(crate) fn printable(value: &str) -> String {
    let mut out: String = value
        .chars()
        .take(PRINTABLE_MAX_CHARS)
        .map(|c| {
            if c.is_ascii_graphic() || c == ' ' {
                c
            } else {
                '?'
            }
        })
        .collect();
    if value.chars().count() > PRINTABLE_MAX_CHARS {
        out.push_str("...");
    }
    out
}

#[cfg(ak_test_shard = "services-1")]
#[cfg(test)]
mod tests;

//! [`CosignVerifier`]: finds an image's cosign signatures in its repository
//! and checks them with [`super::payload`].

use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use serde::Deserialize;

use super::payload::{
    self, SignatureError, VerifiedSignature, BUNDLE_PREDICATE_ANNOTATION,
    COSIGN_SIGNATURE_ARTIFACT_TYPE, COSIGN_SIGN_PREDICATE_TYPE, SIGNATURE_ANNOTATION,
    SIGSTORE_BUNDLE_V03_MEDIA_TYPE, SIMPLE_SIGNING_MEDIA_TYPE,
};
use super::{
    CandidateFailure, ImageSignatureVerifier, ImageTarget, ManifestDigest, SignatureLayout,
    TrustRoot, Verdict, VerifyError, VerifyingKey,
};

/// Most signature layers and bundles checked for one image. A signature
/// repository is writable only by CI, so this bounds work, not an attack.
pub const MAX_CANDIDATES: usize = 64;

/// The storage could not be read. The verifier stops: an image is never
/// judged on a partial view of its signatures.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("signature storage unavailable: {0}")]
pub struct SourceError(pub String);

/// One entry of the OCI 1.1 referrers list of a manifest (an entry of the
/// image index `GET /v2/<name>/referrers/<digest>` returns).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ReferrerDescriptor {
    pub digest: String,
    pub artifact_type: Option<String>,
    pub annotations: BTreeMap<String, String>,
}

/// Read access to one repository's OCI content, as the registry stores it.
/// Returned bytes are untrusted: the verifier checks every blob and
/// by-digest manifest against its digest.
#[async_trait]
pub trait SignatureSource: Send + Sync {
    /// The manifest tagged `tag`, or `None`.
    async fn manifest_by_tag(
        &self,
        repository: &str,
        tag: &str,
    ) -> Result<Option<Vec<u8>>, SourceError>;

    /// The manifest with digest `digest`, or `None`.
    async fn manifest_by_digest(
        &self,
        repository: &str,
        digest: &str,
    ) -> Result<Option<Vec<u8>>, SourceError>;

    /// The manifests whose `subject` is `subject`. Empty when there are none.
    async fn referrers(
        &self,
        repository: &str,
        subject: &ManifestDigest,
    ) -> Result<Vec<ReferrerDescriptor>, SourceError>;

    /// The blob with digest `digest`, or `None`.
    async fn blob(&self, repository: &str, digest: &str) -> Result<Option<Vec<u8>>, SourceError>;
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Manifest {
    #[serde(default)]
    layers: Vec<Descriptor>,
    #[serde(default)]
    subject: Option<Descriptor>,
    #[serde(default)]
    annotations: BTreeMap<String, String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Descriptor {
    media_type: String,
    digest: String,
    #[serde(default)]
    size: Option<u64>,
    #[serde(default)]
    annotations: BTreeMap<String, String>,
}

fn parse_manifest(bytes: &[u8]) -> Result<Manifest, SignatureError> {
    serde_json::from_slice(bytes)
        .map_err(|e| SignatureError::MalformedPayload(format!("signature manifest: {e}")))
}

/// Verifies cosign signatures over an image digest. See the module docs of
/// [`super`] for the layouts and the fail-closed rules.
pub struct CosignVerifier {
    trust_root: Arc<dyn TrustRoot>,
    source: Arc<dyn SignatureSource>,
}

/// The signatures found so far, and the reasons the bad ones failed.
struct Search<'a> {
    target: &'a ImageTarget,
    keys: &'a [VerifyingKey],
    failures: Vec<CandidateFailure>,
    candidates: usize,
}

impl Search<'_> {
    fn fail(&mut self, layout: SignatureLayout, location: &str, error: SignatureError) {
        self.failures.push(CandidateFailure {
            layout,
            location: location.to_string(),
            error,
        });
    }

    fn full(&self) -> bool {
        self.candidates >= MAX_CANDIDATES
    }
}

impl CosignVerifier {
    pub fn new(trust_root: Arc<dyn TrustRoot>, source: Arc<dyn SignatureSource>) -> Self {
        Self { trust_root, source }
    }

    /// A blob checked against its descriptor: present, of the stated size
    /// and with the stated digest.
    async fn checked_blob(
        &self,
        repository: &str,
        descriptor: &Descriptor,
    ) -> Result<Result<Vec<u8>, SignatureError>, SourceError> {
        let expected = match ManifestDigest::parse(&descriptor.digest) {
            Ok(digest) => digest,
            Err(e) => return Ok(Err(SignatureError::MalformedPayload(e.to_string()))),
        };
        if descriptor
            .size
            .is_some_and(|size| size > payload::MAX_PAYLOAD_BYTES as u64)
        {
            return Ok(Err(SignatureError::PayloadTooLarge {
                len: descriptor.size.unwrap_or_default() as usize,
                max: payload::MAX_PAYLOAD_BYTES,
            }));
        }
        let Some(bytes) = self.source.blob(repository, expected.as_str()).await? else {
            return Ok(Err(SignatureError::MalformedPayload(format!(
                "blob {expected} is missing"
            ))));
        };
        if ManifestDigest::of_bytes(&bytes) != expected
            || descriptor
                .size
                .is_some_and(|size| size != bytes.len() as u64)
        {
            return Ok(Err(SignatureError::MalformedPayload(format!(
                "blob {expected} does not match its descriptor"
            ))));
        }
        Ok(Ok(bytes))
    }

    /// Check every simple-signing layer of `manifest`; the first that
    /// verifies wins.
    async fn check_simple_signing_layers(
        &self,
        search: &mut Search<'_>,
        layout: SignatureLayout,
        location: &str,
        manifest: &Manifest,
    ) -> Result<Option<VerifiedSignature>, SourceError> {
        let layers: Vec<&Descriptor> = manifest
            .layers
            .iter()
            .filter(|l| l.media_type == SIMPLE_SIGNING_MEDIA_TYPE)
            .collect();
        if layers.is_empty() {
            search.fail(
                layout,
                location,
                SignatureError::MalformedPayload("no simple-signing layer".to_string()),
            );
        }
        for layer in layers {
            if search.full() {
                break;
            }
            search.candidates += 1;
            let Some(signature) = layer.annotations.get(SIGNATURE_ANNOTATION) else {
                search.fail(
                    layout,
                    location,
                    SignatureError::MalformedSignature(format!(
                        "layer {} has no {SIGNATURE_ANNOTATION} annotation",
                        layer.digest
                    )),
                );
                continue;
            };
            let outcome = match self.checked_blob(&search.target.repository, layer).await? {
                Ok(blob) => payload::verify_simple_signing(
                    &blob,
                    signature,
                    &search.target.digest,
                    search.keys,
                ),
                Err(e) => Err(e),
            };
            match outcome {
                Ok(verified) => return Ok(Some(verified)),
                Err(e) => search.fail(layout, location, e),
            }
        }
        Ok(None)
    }

    /// Check every sigstore bundle layer of `manifest`.
    async fn check_bundle_layers(
        &self,
        search: &mut Search<'_>,
        location: &str,
        manifest: &Manifest,
    ) -> Result<Option<VerifiedSignature>, SourceError> {
        let layout = SignatureLayout::ReferrerSigstoreBundle;
        let layers: Vec<&Descriptor> = manifest
            .layers
            .iter()
            .filter(|l| l.media_type == SIGSTORE_BUNDLE_V03_MEDIA_TYPE)
            .collect();
        if layers.is_empty() {
            search.fail(
                layout,
                location,
                SignatureError::MalformedPayload("no sigstore bundle layer".to_string()),
            );
        }
        for layer in layers {
            if search.full() {
                break;
            }
            search.candidates += 1;
            let outcome = match self.checked_blob(&search.target.repository, layer).await? {
                Ok(blob) => {
                    payload::verify_sigstore_bundle(&blob, &search.target.digest, search.keys)
                }
                Err(e) => Err(e),
            };
            match outcome {
                Ok(verified) => return Ok(Some(verified)),
                Err(e) => search.fail(layout, location, e),
            }
        }
        Ok(None)
    }

    /// The legacy `sha256-<hex>.sig` tag, if there is one.
    async fn check_legacy_tag(
        &self,
        search: &mut Search<'_>,
    ) -> Result<Option<(VerifiedSignature, ManifestDigest)>, SourceError> {
        let layout = SignatureLayout::LegacyTag;
        let tag = search.target.digest.legacy_signature_tag();
        let Some(bytes) = self
            .source
            .manifest_by_tag(&search.target.repository, &tag)
            .await?
        else {
            return Ok(None);
        };
        let manifest = match parse_manifest(&bytes) {
            Ok(manifest) => manifest,
            Err(e) => {
                search.fail(layout, &tag, e);
                return Ok(None);
            }
        };
        let verified = self
            .check_simple_signing_layers(search, layout, &tag, &manifest)
            .await?;
        Ok(verified.map(|v| (v, ManifestDigest::of_bytes(&bytes))))
    }

    /// One OCI 1.1 referrer of the image, if it is a cosign signature.
    async fn check_referrer(
        &self,
        search: &mut Search<'_>,
        referrer: &ReferrerDescriptor,
    ) -> Result<Option<(VerifiedSignature, SignatureLayout, ManifestDigest)>, SourceError> {
        let layout = match referrer.artifact_type.as_deref() {
            Some(COSIGN_SIGNATURE_ARTIFACT_TYPE) => SignatureLayout::ReferrerSimpleSigning,
            Some(SIGSTORE_BUNDLE_V03_MEDIA_TYPE) => SignatureLayout::ReferrerSigstoreBundle,
            // SBOMs, attestations of other kinds, ...: not signatures.
            _ => return Ok(None),
        };
        if is_other_predicate(&referrer.annotations) {
            return Ok(None);
        }
        let location = referrer.digest.clone();
        let digest = match ManifestDigest::parse(&referrer.digest) {
            Ok(digest) => digest,
            Err(e) => {
                search.fail(
                    layout,
                    &location,
                    SignatureError::MalformedPayload(e.to_string()),
                );
                return Ok(None);
            }
        };
        let fetched = self
            .source
            .manifest_by_digest(&search.target.repository, digest.as_str())
            .await?;
        let manifest = match fetched {
            None => Err(SignatureError::MalformedPayload(
                "referrer manifest is missing".to_string(),
            )),
            Some(bytes) if ManifestDigest::of_bytes(&bytes) != digest => {
                Err(SignatureError::MalformedPayload(
                    "referrer manifest does not match its digest".to_string(),
                ))
            }
            Some(bytes) => parse_manifest(&bytes),
        };
        let manifest = match manifest {
            Ok(manifest) => manifest,
            Err(e) => {
                search.fail(layout, &location, e);
                return Ok(None);
            }
        };
        let subject = manifest.subject.as_ref().map(|s| s.digest.as_str());
        if subject != Some(search.target.digest.as_str()) {
            search.fail(
                layout,
                &location,
                SignatureError::DigestMismatch {
                    expected: search.target.digest.to_string(),
                    found: subject.unwrap_or("no subject").to_string(),
                },
            );
            return Ok(None);
        }
        if layout == SignatureLayout::ReferrerSigstoreBundle
            && is_other_predicate(&manifest.annotations)
        {
            return Ok(None);
        }
        let verified = match layout {
            SignatureLayout::ReferrerSigstoreBundle => {
                self.check_bundle_layers(search, &location, &manifest)
                    .await?
            }
            _ => {
                self.check_simple_signing_layers(search, layout, &location, &manifest)
                    .await?
            }
        };
        Ok(verified.map(|v| (v, layout, digest)))
    }
}

/// A bundle that announces a predicate other than `cosign sign`'s is an
/// attestation (`cosign attest`), not a signature: skipped, not a failure.
fn is_other_predicate(annotations: &BTreeMap<String, String>) -> bool {
    annotations
        .get(BUNDLE_PREDICATE_ANNOTATION)
        .is_some_and(|p| p != COSIGN_SIGN_PREDICATE_TYPE)
}

fn verdict(
    target: &ImageTarget,
    layout: SignatureLayout,
    signature_manifest: ManifestDigest,
    verified: VerifiedSignature,
) -> Verdict {
    Verdict {
        digest: target.digest.clone(),
        layout,
        signature_manifest,
        key_index: verified.key.key_index,
        key_fingerprint: verified.key.key_fingerprint,
        claims: verified.claims,
    }
}

#[async_trait]
impl ImageSignatureVerifier for CosignVerifier {
    async fn verify(&self, target: &ImageTarget) -> Result<Verdict, VerifyError> {
        let keys = self.trust_root.keys(&target.org).await?;
        if keys.is_empty() {
            return Err(VerifyError::NoTrustedKeys {
                org: target.org.clone(),
            });
        }
        let mut search = Search {
            target,
            keys: &keys,
            failures: Vec::new(),
            candidates: 0,
        };

        if let Some((verified, manifest)) = self.check_legacy_tag(&mut search).await? {
            return Ok(verdict(
                target,
                SignatureLayout::LegacyTag,
                manifest,
                verified,
            ));
        }
        let referrers = self
            .source
            .referrers(&target.repository, &target.digest)
            .await?;
        for referrer in &referrers {
            if search.full() {
                break;
            }
            if let Some((verified, layout, manifest)) =
                self.check_referrer(&mut search, referrer).await?
            {
                return Ok(verdict(target, layout, manifest, verified));
            }
        }

        if search.failures.is_empty() {
            Err(VerifyError::NoSignature {
                digest: target.digest.clone(),
            })
        } else {
            Err(VerifyError::Rejected {
                digest: target.digest.clone(),
                failures: search.failures,
            })
        }
    }
}

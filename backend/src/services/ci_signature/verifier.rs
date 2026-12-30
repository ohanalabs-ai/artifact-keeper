//! [`CosignVerifier`]: finds an image's cosign signatures in its repository
//! and checks them with [`super::payload`].
//!
//! Signature artifacts are written by whoever may push to the repository, so
//! every read and every loop is bounded by the `MAX_*` constants below: the
//! bytes read and the layers examined per image, the referrers, the layers
//! and ECDSA checks per manifest and per image. Only ECDSA verifications use
//! the signature budget: a candidate rejected by a cheap check (no
//! annotation, undecodable signature, a payload naming another digest or
//! type, a size or digest mismatch) costs nothing from it. Cheap junk still
//! counts against the layer, referrer and byte bounds, so enough of it can
//! keep a valid signature out of reach; when any bound is reached it is
//! recorded as [`SignatureError::CandidateLimit`], the search stops, and the
//! result is [`VerifyError::Inconclusive`] (retryable, the image stays held),
//! never a silent rejection and never a release.
//!
//! Within one verification every blob is fetched, size-checked and hashed at
//! most once, and its parsed payload is kept: layers that repeat a blob
//! digest cost no further reads, and a (payload, signature) pair or a bundle
//! that already failed every trusted key is not checked again.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use async_trait::async_trait;
use serde::Deserialize;

use super::payload::{
    self, check_size, PreparedBundle, SignatureError, VerifiedSignature,
    BUNDLE_PREDICATE_ANNOTATION, COSIGN_SIGNATURE_ARTIFACT_TYPE, COSIGN_SIGN_PREDICATE_TYPE,
    MAX_PAYLOAD_BYTES, SIGNATURE_ANNOTATION, SIGSTORE_BUNDLE_V03_MEDIA_TYPE,
    SIMPLE_SIGNING_MEDIA_TYPE,
};
use super::{
    printable, CandidateFailure, Claims, ImageSignatureVerifier, ImageTarget, ManifestDigest,
    SignatureLayout, TrustRoot, Verdict, VerifyError, VerifyingKey,
};

/// Largest signature manifest read (the `.sig` tag or a referrer).
pub const MAX_MANIFEST_BYTES: usize = 1024 * 1024;
/// Most referrers of the image examined.
pub const MAX_REFERRERS: usize = 256;
/// Most signature layers of one manifest examined, cheap rejections included.
pub const MAX_LAYERS_PER_MANIFEST: usize = 256;
/// Most ECDSA signature checks (each against every trusted key) for one
/// signature manifest. Per manifest, so a flooded `.sig` tag cannot use up the
/// budget of the referrers, or the other way round.
pub const MAX_SIGNATURE_CHECKS_PER_MANIFEST: usize = 64;
/// Most ECDSA signature checks for one image across all its manifests.
pub const MAX_SIGNATURE_CHECKS: usize = 512;
/// Most failures kept in [`VerifyError::Rejected`] / `Inconclusive`; the
/// rest are counted in `more_failures`.
pub const MAX_RECORDED_FAILURES: usize = 32;
/// Most bytes read from storage for one image: signature manifests and
/// blobs, each counted once (a repeated blob digest is not read again).
/// 64 full-size payloads, or thousands of real ones (a few KiB each).
pub const MAX_BYTES_READ: usize = 16 * 1024 * 1024;
/// Most signature layers examined for one image, across all its manifests,
/// cheap rejections included.
pub const MAX_LAYERS_PER_IMAGE: usize = 1024;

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
    /// The manifest's size in bytes, as the descriptor states it. Required
    /// by the OCI spec; `None` (an adapter that does not know it) makes the
    /// referrer refused, like a layer without a size. Never fill in 0.
    pub size: Option<u64>,
    pub artifact_type: Option<String>,
    pub annotations: BTreeMap<String, String>,
}

/// Read access to one repository's OCI content, as the registry stores it.
///
/// Returned bytes are untrusted: the verifier checks every blob and
/// by-digest manifest against its digest and size. `max_bytes` lets an
/// implementation stop reading early: for an object larger than that it may
/// return only its first `max_bytes + 1` bytes, which the verifier refuses as
/// too large without hashing them.
#[async_trait]
pub trait SignatureSource: Send + Sync {
    /// The manifest tagged `tag`, or `None` when there is no such tag.
    async fn manifest_by_tag(
        &self,
        repository: &str,
        tag: &str,
        max_bytes: usize,
    ) -> Result<Option<Vec<u8>>, SourceError>;

    /// The manifest with digest `digest`, or `None`.
    async fn manifest_by_digest(
        &self,
        repository: &str,
        digest: &ManifestDigest,
        max_bytes: usize,
    ) -> Result<Option<Vec<u8>>, SourceError>;

    /// The manifests whose `subject` is `subject`, at most `max_entries` of
    /// them (an implementation may stop there). Empty when there are none.
    async fn referrers(
        &self,
        repository: &str,
        subject: &ManifestDigest,
        max_entries: usize,
    ) -> Result<Vec<ReferrerDescriptor>, SourceError>;

    /// The blob with digest `digest`, or `None`.
    async fn blob(
        &self,
        repository: &str,
        digest: &ManifestDigest,
        max_bytes: usize,
    ) -> Result<Option<Vec<u8>>, SourceError>;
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
    /// Required by the OCI image spec; a descriptor without one is refused.
    #[serde(default)]
    size: Option<u64>,
    #[serde(default)]
    annotations: BTreeMap<String, String>,
}

/// A manifest's bytes, size-checked before they are hashed or parsed.
fn parse_manifest(bytes: &[u8]) -> Result<Manifest, SignatureError> {
    check_size(bytes.len(), MAX_MANIFEST_BYTES)?;
    serde_json::from_slice(bytes).map_err(|e| {
        SignatureError::MalformedPayload(format!(
            "signature manifest: {}",
            printable(&e.to_string())
        ))
    })
}

/// `bytes` are the object `digest` of `size` bytes: length first (cheap,
/// and bounds the hashing), then the digest.
fn check_content(bytes: &[u8], digest: &ManifestDigest, size: u64) -> Result<(), SignatureError> {
    if bytes.len() as u64 != size || ManifestDigest::of_bytes(bytes) != *digest {
        return Err(SignatureError::ContentMismatch {
            digest: digest.to_string(),
        });
    }
    Ok(())
}

/// Verifies cosign signatures over an image digest. See the module docs of
/// [`super`] for the layouts and the fail-closed rules.
pub struct CosignVerifier {
    trust_root: Arc<dyn TrustRoot>,
    source: Arc<dyn SignatureSource>,
}

/// A layer blob that matched its descriptor, with its digest, or why not.
type CheckedBlob = Result<(ManifestDigest, Arc<Vec<u8>>), SignatureError>;

/// A blob as first read in this verification. The digest is checked at
/// most once, and only after a descriptor's size matched the length.
struct CachedBlob {
    /// `None`: listed but missing.
    bytes: Option<Arc<Vec<u8>>>,
    digest_ok: Option<bool>,
}

/// The state of one image's search: the failures so far, the budgets, and
/// what was already read and checked.
struct Search<'a> {
    target: &'a ImageTarget,
    keys: &'a [VerifyingKey],
    failures: Vec<CandidateFailure>,
    more_failures: usize,
    /// A failure that may go away on its own (missing object, a bound).
    inconclusive: bool,
    /// A per-image bound was reached: examine nothing more.
    stopped: bool,
    /// ECDSA checks used across all manifests.
    checks: usize,
    /// Bytes read from storage across all manifests and blobs.
    bytes_read: usize,
    /// Signature layers examined across all manifests.
    layers: usize,
    blobs: HashMap<ManifestDigest, CachedBlob>,
    simple_signing_claims: HashMap<ManifestDigest, Result<Claims, SignatureError>>,
    bundles: HashMap<ManifestDigest, Result<Arc<PreparedBundle>, SignatureError>>,
    /// (payload digest, raw signature) pairs no trusted key verified.
    failed_pairs: HashSet<(ManifestDigest, Vec<u8>)>,
    /// Bundles whose every signature failed every trusted key.
    failed_bundles: HashSet<ManifestDigest>,
}

/// The ECDSA budget of one signature manifest.
struct ManifestBudget {
    checks: usize,
}

impl<'a> Search<'a> {
    fn new(target: &'a ImageTarget, keys: &'a [VerifyingKey]) -> Self {
        Self {
            target,
            keys,
            failures: Vec::new(),
            more_failures: 0,
            inconclusive: false,
            stopped: false,
            checks: 0,
            bytes_read: 0,
            layers: 0,
            blobs: HashMap::new(),
            simple_signing_claims: HashMap::new(),
            bundles: HashMap::new(),
            failed_pairs: HashSet::new(),
            failed_bundles: HashSet::new(),
        }
    }

    /// Record a per-image bound and stop the search.
    fn stop(&mut self, layout: SignatureLayout, location: &str, what: &'static str) {
        self.stopped = true;
        self.fail(layout, location, SignatureError::CandidateLimit(what));
    }

    /// Whether `len` more bytes fit in [`MAX_BYTES_READ`]. When they do not,
    /// the search stops; the caller records the bound.
    fn bytes_fit(&mut self, len: u64) -> bool {
        let len = usize::try_from(len).unwrap_or(usize::MAX);
        if self.bytes_read.saturating_add(len) > MAX_BYTES_READ {
            self.stopped = true;
            return false;
        }
        true
    }

    /// Count one examined layer; at the per-image bound, stop.
    fn take_layer(&mut self, layout: SignatureLayout, location: &str) -> bool {
        if self.layers >= MAX_LAYERS_PER_IMAGE {
            self.stop(layout, location, "layers per image");
            return false;
        }
        self.layers += 1;
        true
    }

    fn fail(&mut self, layout: SignatureLayout, location: &str, error: SignatureError) {
        if matches!(
            error,
            SignatureError::Missing(_) | SignatureError::CandidateLimit(_)
        ) {
            self.inconclusive = true;
        }
        // The bound that stopped the search is always shown: it takes the
        // last recorded slot when the list is full.
        let stopping = self.stopped && matches!(error, SignatureError::CandidateLimit(_));
        let failure = CandidateFailure {
            layout,
            location: location.to_string(),
            error,
        };
        if self.failures.len() < MAX_RECORDED_FAILURES {
            self.failures.push(failure);
        } else {
            self.more_failures += 1;
            if stopping {
                if let Some(last) = self.failures.last_mut() {
                    *last = failure;
                }
            }
        }
    }

    /// Take one ECDSA check from both budgets, or say which one is spent.
    fn take_check(&mut self, budget: &mut ManifestBudget) -> Result<(), SignatureError> {
        if budget.checks >= MAX_SIGNATURE_CHECKS_PER_MANIFEST {
            return Err(SignatureError::CandidateLimit(
                "signature checks per signature manifest",
            ));
        }
        if self.checks >= MAX_SIGNATURE_CHECKS {
            self.stopped = true;
            return Err(SignatureError::CandidateLimit("signature checks per image"));
        }
        budget.checks += 1;
        self.checks += 1;
        Ok(())
    }
}

impl CosignVerifier {
    pub fn new(trust_root: Arc<dyn TrustRoot>, source: Arc<dyn SignatureSource>) -> Self {
        Self { trust_root, source }
    }

    /// A layer blob checked against its descriptor: it has a sha256 digest
    /// and a size within [`MAX_PAYLOAD_BYTES`], it is present, and its bytes
    /// have that size and digest. Each digest is read and hashed at most once
    /// per verification; a first read counts against [`MAX_BYTES_READ`].
    async fn checked_blob(
        &self,
        search: &mut Search<'_>,
        descriptor: &Descriptor,
    ) -> Result<CheckedBlob, SourceError> {
        let Ok(digest) = ManifestDigest::parse(&descriptor.digest) else {
            return Ok(Err(SignatureError::MalformedPayload(
                "layer digest is not a sha256 digest".to_string(),
            )));
        };
        let Some(size) = descriptor.size else {
            return Ok(Err(SignatureError::MalformedPayload(format!(
                "layer {digest} has no size"
            ))));
        };
        if size > MAX_PAYLOAD_BYTES as u64 {
            return Ok(Err(SignatureError::PayloadTooLarge {
                len: usize::try_from(size).unwrap_or(usize::MAX),
                max: MAX_PAYLOAD_BYTES,
            }));
        }
        if !search.blobs.contains_key(&digest) {
            if !search.bytes_fit(size) {
                return Ok(Err(SignatureError::CandidateLimit("bytes read per image")));
            }
            let repository = &search.target.repository;
            let bytes = self
                .source
                .blob(repository, &digest, MAX_PAYLOAD_BYTES)
                .await?;
            search.bytes_read += bytes.as_ref().map_or(0, Vec::len);
            search.blobs.insert(
                digest.clone(),
                CachedBlob {
                    bytes: bytes.map(Arc::new),
                    digest_ok: None,
                },
            );
        }
        let Some(cached) = search.blobs.get_mut(&digest) else {
            return Ok(Err(SignatureError::Missing(format!("blob {digest}"))));
        };
        let Some(bytes) = cached.bytes.clone() else {
            return Ok(Err(SignatureError::Missing(format!("blob {digest}"))));
        };
        // Length first: it bounds the hashing, done once per digest.
        let matches = bytes.len() as u64 == size
            && *cached
                .digest_ok
                .get_or_insert_with(|| ManifestDigest::of_bytes(&bytes) == digest);
        if !matches {
            return Ok(Err(SignatureError::ContentMismatch {
                digest: digest.to_string(),
            }));
        }
        Ok(Ok((digest, bytes)))
    }

    /// Check the simple-signing layers of `manifest`; the first that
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
        let mut budget = ManifestBudget { checks: 0 };
        for (index, layer) in layers.into_iter().enumerate() {
            let here = format!("{location} layer {index}");
            if search.stopped || !search.take_layer(layout, &here) {
                break;
            }
            if index >= MAX_LAYERS_PER_MANIFEST {
                search.fail(
                    layout,
                    &here,
                    SignatureError::CandidateLimit("layers per signature manifest"),
                );
                break;
            }
            let Some(signature_b64) = layer.annotations.get(SIGNATURE_ANNOTATION) else {
                search.fail(
                    layout,
                    &here,
                    SignatureError::MalformedSignature(format!(
                        "no {SIGNATURE_ANNOTATION} annotation"
                    )),
                );
                continue;
            };
            let signature = match payload::decode_signature(signature_b64) {
                Ok(signature) => signature,
                Err(e) => {
                    search.fail(layout, &here, e);
                    continue;
                }
            };
            let (digest, blob) = match self.checked_blob(search, layer).await? {
                Ok(found) => found,
                Err(e) => {
                    search.fail(layout, &here, e);
                    continue;
                }
            };
            let target_digest = &search.target.digest;
            let claims = search
                .simple_signing_claims
                .entry(digest.clone())
                .or_insert_with(|| payload::simple_signing_claims(&blob, target_digest))
                .clone();
            let claims = match claims {
                Ok(claims) => claims,
                Err(e) => {
                    search.fail(layout, &here, e);
                    continue;
                }
            };
            // The same payload with the same signature already failed every key.
            let pair = (digest, signature.to_bytes().to_vec());
            if search.failed_pairs.contains(&pair) {
                search.fail(layout, &here, SignatureError::NoMatchingKey);
                continue;
            }
            if let Err(limit) = search.take_check(&mut budget) {
                search.fail(layout, &here, limit);
                break;
            }
            match payload::match_key(&blob, &signature, search.keys) {
                Ok(key) => return Ok(Some(VerifiedSignature { key, claims })),
                Err(e) => {
                    search.failed_pairs.insert(pair);
                    search.fail(layout, &here, e);
                }
            }
        }
        Ok(None)
    }

    /// Check the sigstore bundle layers of `manifest`.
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
        let mut budget = ManifestBudget { checks: 0 };
        'layers: for (index, layer) in layers.into_iter().enumerate() {
            let here = format!("{location} layer {index}");
            if search.stopped || !search.take_layer(layout, &here) {
                break;
            }
            if index >= MAX_LAYERS_PER_MANIFEST {
                search.fail(
                    layout,
                    &here,
                    SignatureError::CandidateLimit("layers per signature manifest"),
                );
                break;
            }
            let (digest, blob) = match self.checked_blob(search, layer).await? {
                Ok(found) => found,
                Err(e) => {
                    search.fail(layout, &here, e);
                    continue;
                }
            };
            let target_digest = &search.target.digest;
            let prepared = search
                .bundles
                .entry(digest.clone())
                .or_insert_with(|| {
                    payload::prepare_sigstore_bundle(&blob, target_digest).map(Arc::new)
                })
                .clone();
            let prepared = match prepared {
                Ok(prepared) => prepared,
                Err(e) => {
                    search.fail(layout, &here, e);
                    continue;
                }
            };
            // This bundle already failed every trusted key.
            if search.failed_bundles.contains(&digest) {
                search.fail(layout, &here, SignatureError::NoMatchingKey);
                continue;
            }
            for signature in &prepared.signatures {
                if let Err(limit) = search.take_check(&mut budget) {
                    search.fail(layout, &here, limit);
                    break 'layers;
                }
                if let Ok(key) = payload::match_key(&prepared.pae, signature, search.keys) {
                    return Ok(Some(VerifiedSignature {
                        key,
                        claims: prepared.claims.clone(),
                    }));
                }
            }
            let error = if prepared.truncated {
                SignatureError::CandidateLimit("signatures per DSSE envelope")
            } else {
                search.failed_bundles.insert(digest);
                SignatureError::NoMatchingKey
            };
            search.fail(layout, &here, error);
        }
        Ok(None)
    }

    /// The legacy `sha256-<hex>.sig` tag, if there is one. Its manifest has
    /// no `subject`: the digest inside the signed payload is the binding.
    async fn check_legacy_tag(
        &self,
        search: &mut Search<'_>,
    ) -> Result<Option<(VerifiedSignature, ManifestDigest)>, SourceError> {
        let layout = SignatureLayout::LegacyTag;
        let tag = search.target.digest.legacy_signature_tag();
        let Some(bytes) = self
            .source
            .manifest_by_tag(&search.target.repository, &tag, MAX_MANIFEST_BYTES)
            .await?
        else {
            return Ok(None);
        };
        search.bytes_read += bytes.len();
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
        index: usize,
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
        let Ok(digest) = ManifestDigest::parse(&referrer.digest) else {
            search.fail(
                layout,
                &format!("referrer {index}"),
                SignatureError::MalformedPayload("referrer digest is not a sha256 digest".into()),
            );
            return Ok(None);
        };
        let location = digest.to_string();
        let Some(size) = referrer.size else {
            search.fail(
                layout,
                &location,
                SignatureError::MalformedPayload("referrer descriptor has no size".to_string()),
            );
            return Ok(None);
        };
        if let Err(e) = check_size(
            usize::try_from(size).unwrap_or(usize::MAX),
            MAX_MANIFEST_BYTES,
        ) {
            search.fail(layout, &location, e);
            return Ok(None);
        }
        if !search.bytes_fit(size) {
            search.fail(
                layout,
                &location,
                SignatureError::CandidateLimit("bytes read per image"),
            );
            return Ok(None);
        }
        let fetched = self
            .source
            .manifest_by_digest(&search.target.repository, &digest, MAX_MANIFEST_BYTES)
            .await?;
        search.bytes_read += fetched.as_ref().map_or(0, Vec::len);
        let manifest = match fetched {
            None => Err(SignatureError::Missing(format!(
                "referrer manifest {digest}"
            ))),
            Some(bytes) => {
                check_content(&bytes, &digest, size).and_then(|()| parse_manifest(&bytes))
            }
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
                    found: subject.map_or_else(|| "no subject".to_string(), printable),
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
        let mut search = Search::new(target, &keys);

        if let Some((verified, manifest)) = self.check_legacy_tag(&mut search).await? {
            return Ok(verdict(
                target,
                SignatureLayout::LegacyTag,
                manifest,
                verified,
            ));
        }
        // One more than examined, to tell a full list from a longer one.
        let referrers = self
            .source
            .referrers(&target.repository, &target.digest, MAX_REFERRERS + 1)
            .await?;
        for (index, referrer) in referrers.iter().enumerate() {
            if search.stopped {
                break;
            }
            if index >= MAX_REFERRERS {
                search.stopped = true;
                search.fail(
                    SignatureLayout::ReferrerSigstoreBundle,
                    &format!("referrer {index}"),
                    SignatureError::CandidateLimit("referrers per image"),
                );
                break;
            }
            if let Some((verified, layout, manifest)) =
                self.check_referrer(&mut search, index, referrer).await?
            {
                return Ok(verdict(target, layout, manifest, verified));
            }
        }

        let digest = target.digest.clone();
        let (failures, more_failures) = (search.failures, search.more_failures);
        if failures.is_empty() && more_failures == 0 {
            Err(VerifyError::NoSignature { digest })
        } else if search.inconclusive {
            Err(VerifyError::Inconclusive {
                digest,
                failures,
                more_failures,
            })
        } else {
            Err(VerifyError::Rejected {
                digest,
                failures,
                more_failures,
            })
        }
    }
}

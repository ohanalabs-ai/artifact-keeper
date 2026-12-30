//! Unit tests of the cosign CI-signature verifier. No network, no database.
//!
//! `testdata/` holds artifacts the real `cosign` CLI (v3.1.3) wrote to a
//! throwaway local registry for one image digest, with a key pair made by
//! `cosign generate-key-pair`. Only the public key is kept; the private key
//! was deleted. See `docs/operations/ci-signature-verification.md`.
//! Signatures the CLI cannot be made to produce (wrong type, other digest,
//! rotation, floods) are made here with P-256 keys generated per test run.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::{Signature, SigningKey};

use super::payload::{
    decode_signature, dsse_pae, match_key, prepare_sigstore_bundle, verify_sigstore_bundle,
    verify_simple_signing, SignatureError, COSIGN_SIGNATURE_ARTIFACT_TYPE, IN_TOTO_PAYLOAD_TYPE,
    MAX_ENVELOPE_SIGNATURES, MAX_PAYLOAD_BYTES, SIGNATURE_ANNOTATION,
    SIGSTORE_BUNDLE_V03_MEDIA_TYPE, SIMPLE_SIGNING_MEDIA_TYPE,
};
use super::verifier::{
    MAX_BYTES_READ, MAX_LAYERS_PER_IMAGE, MAX_MANIFEST_BYTES, MAX_RECORDED_FAILURES, MAX_REFERRERS,
    MAX_SIGNATURE_CHECKS_PER_MANIFEST,
};
use super::*;

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

const COSIGN_PUB: &str = include_str!("testdata/cosign.pub");
const P384_PUB: &str = include_str!("testdata/p384.pub");
const ED25519_PUB: &str = include_str!("testdata/ed25519.pub");
/// `cosign sign --new-bundle-format=false`: the `sha256-<hex>.sig` manifest.
const LEGACY_SIG_MANIFEST: &[u8] = include_bytes!("testdata/legacy-sig-manifest.json");
/// The simple-signing payload blob both simple-signing layouts point to.
const SIMPLE_SIGNING_BLOB: &[u8] = include_bytes!("testdata/simplesigning.json");
/// `COSIGN_EXPERIMENTAL=1 cosign sign --new-bundle-format=false
/// --registry-referrers-mode=oci-1-1`: a simple-signing OCI 1.1 referrer.
const REFERRER_SS_MANIFEST: &[u8] = include_bytes!("testdata/referrer-simplesigning-manifest.json");
/// `cosign sign` (v3 defaults): a sigstore bundle OCI 1.1 referrer.
const BUNDLE_MANIFEST: &[u8] = include_bytes!("testdata/bundle-manifest.json");
const BUNDLE_BLOB: &[u8] = include_bytes!("testdata/bundle.json");
/// The registry's referrers list of the image (both referrers above).
const REFERRERS_INDEX: &str = include_str!("testdata/referrers-index.json");

/// The image all fixtures sign.
const IMAGE: &str = "sha256:bd44eb136a95dcc8dc58995e43abc40a413f2e8e3d4a2aae6bccbe94686acb05";
const OTHER_IMAGE: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000001";
const ORG: &str = "acme";
const REPO: &str = "acme/app";
const COSIGN_SIGN: &str = "https://sigstore.dev/cosign/sign/v1";
const SS_TYPE: &str = "cosign container image signature";

fn image() -> ManifestDigest {
    ManifestDigest::parse(IMAGE).unwrap()
}

fn other_image() -> ManifestDigest {
    ManifestDigest::parse(OTHER_IMAGE).unwrap()
}

fn cosign_key() -> VerifyingKey {
    parse_p256_public_key_pem(COSIGN_PUB).unwrap()
}

fn legacy_signature_b64() -> String {
    let manifest: serde_json::Value = serde_json::from_slice(LEGACY_SIG_MANIFEST).unwrap();
    manifest["layers"][0]["annotations"][SIGNATURE_ANNOTATION]
        .as_str()
        .unwrap()
        .to_string()
}

/// A fresh P-256 key for this test run (never written anywhere).
fn fresh_key() -> SigningKey {
    loop {
        let scalar: [u8; 32] = rand::random();
        if let Ok(key) = SigningKey::from_slice(&scalar) {
            return key;
        }
    }
}

fn sign_b64(key: &SigningKey, message: &[u8]) -> String {
    let signature: Signature = key.sign(message);
    BASE64.encode(signature.to_der().as_bytes())
}

fn simple_signing_payload(digest: &str, kind: &str) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "critical": {
            "identity": {"docker-reference": "registry.example/acme/app"},
            "image": {"docker-manifest-digest": digest},
            "type": kind,
        },
        "optional": {"build": "42"},
    }))
    .unwrap()
}

fn statement_with_digest(digest: serde_json::Value, statement_type: &str) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "_type": statement_type,
        "subject": [{"name": "registry.example/acme/app", "digest": digest}],
        "predicateType": COSIGN_SIGN,
        "predicate": {},
    }))
    .unwrap()
}

fn in_toto_statement(sha256_hex: &str, predicate_type: &str) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"digest": {"sha256": sha256_hex}}],
        "predicateType": predicate_type,
        "predicate": {},
    }))
    .unwrap()
}

fn bundle_with_signatures(statement: &[u8], signatures: &[String]) -> Vec<u8> {
    let sigs: Vec<serde_json::Value> = signatures
        .iter()
        .map(|s| serde_json::json!({ "sig": s }))
        .collect();
    serde_json::to_vec(&serde_json::json!({
        "mediaType": SIGSTORE_BUNDLE_V03_MEDIA_TYPE,
        "verificationMaterial": {"publicKey": {"hint": "x"}},
        "dsseEnvelope": {
            "payload": BASE64.encode(statement),
            "payloadType": IN_TOTO_PAYLOAD_TYPE,
            "signatures": sigs,
        },
    }))
    .unwrap()
}

fn pae_signature(key: &SigningKey, statement: &[u8]) -> String {
    sign_b64(key, &dsse_pae(IN_TOTO_PAYLOAD_TYPE, statement))
}

fn signed_bundle(key: &SigningKey, statement: &[u8]) -> Vec<u8> {
    bundle_with_signatures(statement, &[pae_signature(key, statement)])
}

/// A simple-signing layer descriptor for `blob`.
fn ss_layer(blob: &[u8], signature: Option<&str>) -> serde_json::Value {
    let mut layer = serde_json::json!({
        "mediaType": SIMPLE_SIGNING_MEDIA_TYPE,
        "digest": ManifestDigest::of_bytes(blob).to_string(),
        "size": blob.len(),
    });
    if let Some(signature) = signature {
        layer["annotations"] = serde_json::json!({ SIGNATURE_ANNOTATION: signature });
    }
    layer
}

fn manifest_with(layers: Vec<serde_json::Value>, subject: Option<&str>) -> Vec<u8> {
    let mut manifest = serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "layers": layers,
    });
    if let Some(subject) = subject {
        manifest["subject"] = serde_json::json!({
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "digest": subject,
            "size": 610,
        });
    }
    serde_json::to_vec(&manifest).unwrap()
}

/// The real cosign layer: the fixture payload with the fixture signature.
fn valid_layer() -> serde_json::Value {
    ss_layer(SIMPLE_SIGNING_BLOB, Some(&legacy_signature_b64()))
}

// ---------------------------------------------------------------------------
// A SignatureSource in memory
// ---------------------------------------------------------------------------

#[derive(Default)]
struct MemorySource {
    tags: HashMap<String, Vec<u8>>,
    manifests: HashMap<String, Vec<u8>>,
    blobs: HashMap<String, Vec<u8>>,
    /// Referrers by the subject they were registered for.
    referrers: HashMap<String, Vec<ReferrerDescriptor>>,
    unavailable: bool,
    /// The `max_entries` of the last `referrers` call.
    asked_referrers: Mutex<Option<usize>>,
    /// How many times each blob digest was read.
    blob_reads: Mutex<HashMap<String, usize>>,
}

impl MemorySource {
    fn check(&self) -> Result<(), SourceError> {
        if self.unavailable {
            Err(SourceError("storage down".to_string()))
        } else {
            Ok(())
        }
    }

    /// What a real adapter may do with `max_bytes`: stop after one byte more.
    fn capped(bytes: Option<&Vec<u8>>, max_bytes: usize) -> Option<Vec<u8>> {
        bytes.map(|b| b[..b.len().min(max_bytes + 1)].to_vec())
    }

    fn with_blob(mut self, bytes: &[u8]) -> Self {
        self.add_blob(bytes);
        self
    }

    fn add_blob(&mut self, bytes: &[u8]) {
        self.blobs
            .insert(ManifestDigest::of_bytes(bytes).to_string(), bytes.to_vec());
    }

    fn with_referrer(mut self, manifest: &[u8], artifact_type: &str) -> Self {
        self.add_referrer_for(IMAGE, manifest, artifact_type);
        self
    }

    fn add_referrer_for(&mut self, subject: &str, manifest: &[u8], artifact_type: &str) {
        let digest = ManifestDigest::of_bytes(manifest).to_string();
        self.manifests.insert(digest.clone(), manifest.to_vec());
        self.referrers
            .entry(subject.to_string())
            .or_default()
            .push(ReferrerDescriptor {
                digest,
                size: Some(manifest.len() as u64),
                artifact_type: Some(artifact_type.to_string()),
                ..Default::default()
            });
    }

    fn set_legacy_tag(&mut self, manifest: &[u8]) {
        self.tags
            .insert(image().legacy_signature_tag(), manifest.to_vec());
    }

    /// The registry's state after `cosign sign --new-bundle-format=false`.
    fn legacy() -> Self {
        let mut source = Self::default().with_blob(SIMPLE_SIGNING_BLOB);
        source.set_legacy_tag(LEGACY_SIG_MANIFEST);
        source
    }

    /// The registry's state after `cosign sign` (v3 default).
    fn bundle() -> Self {
        Self::default()
            .with_blob(BUNDLE_BLOB)
            .with_referrer(BUNDLE_MANIFEST, SIGSTORE_BUNDLE_V03_MEDIA_TYPE)
    }
}

#[async_trait]
impl SignatureSource for MemorySource {
    async fn manifest_by_tag(
        &self,
        repo: &str,
        tag: &str,
        max_bytes: usize,
    ) -> Result<Option<Vec<u8>>, SourceError> {
        self.check()?;
        assert_eq!(repo, REPO);
        Ok(Self::capped(self.tags.get(tag), max_bytes))
    }

    async fn manifest_by_digest(
        &self,
        repo: &str,
        digest: &ManifestDigest,
        max_bytes: usize,
    ) -> Result<Option<Vec<u8>>, SourceError> {
        self.check()?;
        assert_eq!(repo, REPO);
        Ok(Self::capped(self.manifests.get(digest.as_str()), max_bytes))
    }

    async fn referrers(
        &self,
        repo: &str,
        subject: &ManifestDigest,
        max_entries: usize,
    ) -> Result<Vec<ReferrerDescriptor>, SourceError> {
        self.check()?;
        assert_eq!(repo, REPO);
        *self.asked_referrers.lock().unwrap() = Some(max_entries);
        // Deliberately ignores `max_entries`: the verifier must bound itself.
        Ok(self
            .referrers
            .get(subject.as_str())
            .cloned()
            .unwrap_or_default())
    }

    async fn blob(
        &self,
        repo: &str,
        digest: &ManifestDigest,
        max_bytes: usize,
    ) -> Result<Option<Vec<u8>>, SourceError> {
        self.check()?;
        assert_eq!(repo, REPO);
        *self
            .blob_reads
            .lock()
            .unwrap()
            .entry(digest.to_string())
            .or_default() += 1;
        Ok(Self::capped(self.blobs.get(digest.as_str()), max_bytes))
    }
}

fn trust_root(keys: &[&str]) -> Arc<PemTrustRoot> {
    Arc::new(PemTrustRoot::new([(ORG, keys.to_vec())]).unwrap())
}

fn pem_of(key: &SigningKey) -> String {
    use p256::pkcs8::{EncodePublicKey, LineEnding};
    key.verifying_key()
        .to_public_key_pem(LineEnding::LF)
        .unwrap()
}

async fn verify_source(
    keys: &[&str],
    source: Arc<MemorySource>,
    digest: &str,
) -> Result<Verdict, VerifyError> {
    let verifier = CosignVerifier::new(trust_root(keys), source);
    verifier
        .verify(&ImageTarget {
            org: ORG.to_string(),
            repository: REPO.to_string(),
            digest: ManifestDigest::parse(digest).unwrap(),
        })
        .await
}

async fn verify_with(
    keys: &[&str],
    source: MemorySource,
    digest: &str,
) -> Result<Verdict, VerifyError> {
    verify_source(keys, Arc::new(source), digest).await
}

/// What a table-driven case expects the one failure to be.
type ExpectedError = fn(&SignatureError) -> bool;

fn rejection_reasons(result: Result<Verdict, VerifyError>) -> Vec<SignatureError> {
    match result {
        Err(VerifyError::Rejected { failures, .. }) => {
            failures.into_iter().map(|f| f.error).collect()
        }
        other => panic!("expected a rejection, got {other:?}"),
    }
}

fn inconclusive_reasons(result: Result<Verdict, VerifyError>) -> Vec<SignatureError> {
    match result {
        Err(e @ VerifyError::Inconclusive { .. }) => {
            assert!(e.is_retryable());
            match e {
                VerifyError::Inconclusive { failures, .. } => {
                    failures.into_iter().map(|f| f.error).collect()
                }
                _ => unreachable!(),
            }
        }
        other => panic!("expected an inconclusive result, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Fixtures are what cosign wrote
// ---------------------------------------------------------------------------

#[test]
fn fixture_digests_match_what_the_registry_reported() {
    let index: serde_json::Value = serde_json::from_str(REFERRERS_INDEX).unwrap();
    let listed: Vec<&str> = index["manifests"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["digest"].as_str().unwrap())
        .collect();
    assert!(listed.contains(&ManifestDigest::of_bytes(REFERRER_SS_MANIFEST).as_str()));
    assert!(listed.contains(&ManifestDigest::of_bytes(BUNDLE_MANIFEST).as_str()));
}

// ---------------------------------------------------------------------------
// ManifestDigest and printable
// ---------------------------------------------------------------------------

#[test]
fn manifest_digest_accepts_only_lowercase_sha256() {
    assert_eq!(image().hex().len(), 64);
    assert_eq!(
        image().legacy_signature_tag(),
        "sha256-bd44eb136a95dcc8dc58995e43abc40a413f2e8e3d4a2aae6bccbe94686acb05.sig"
    );
    for bad in [
        "",
        "sha256:",
        "bd44eb136a95dcc8dc58995e43abc40a413f2e8e3d4a2aae6bccbe94686acb05",
        "sha256:BD44EB136A95DCC8DC58995E43ABC40A413F2E8E3D4A2AAE6BCCBE94686ACB05",
        "sha256:bd44",
        "sha512:bd44eb136a95dcc8dc58995e43abc40a413f2e8e3d4a2aae6bccbe94686acb05",
        "sha256:bd44eb136a95dcc8dc58995e43abc40a413f2e8e3d4a2aae6bccbe94686acb0g",
    ] {
        assert!(ManifestDigest::parse(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn untrusted_strings_are_made_printable_and_short() {
    let hostile = format!("evil\n\u{1b}[31m{}", "x".repeat(500));
    let shown = printable(&hostile);
    assert!(shown.starts_with("evil??[31m"));
    assert!(shown.ends_with("..."));
    assert!(shown.len() <= 130);
    assert!(!shown.contains('\n'));
    let err = ManifestDigest::parse(&hostile).unwrap_err();
    assert!(!err.to_string().contains('\n'));
    assert!(err.to_string().len() < 200);
}

// ---------------------------------------------------------------------------
// PemTrustRoot
// ---------------------------------------------------------------------------

#[tokio::test]
async fn pem_trust_root_returns_the_configured_keys() {
    let other = pem_of(&fresh_key());
    let root = PemTrustRoot::from_config(&PemTrustRootConfig {
        orgs: [(ORG.to_string(), vec![COSIGN_PUB.to_string(), other])].into(),
    })
    .unwrap();
    let keys = root.keys(ORG).await.unwrap();
    assert_eq!(keys.len(), 2);
    assert_eq!(keys[0], cosign_key());
}

#[tokio::test]
async fn pem_trust_root_refuses_an_unknown_org() {
    let root = PemTrustRoot::new([(ORG, [COSIGN_PUB])]).unwrap();
    assert_eq!(
        root.keys("other").await,
        Err(TrustError::UnknownOrg("other".to_string()))
    );
}

#[test]
fn pem_trust_root_refuses_keys_that_are_not_p256() {
    let two_blocks = format!("{COSIGN_PUB}{}", pem_of(&fresh_key()));
    for (name, pem) in [
        ("P-384", P384_PUB),
        ("Ed25519", ED25519_PUB),
        (
            "garbage",
            "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n",
        ),
        ("empty", ""),
        ("two PEM blocks", two_blocks.as_str()),
    ] {
        let err = PemTrustRoot::new([(ORG, [COSIGN_PUB, pem])]).unwrap_err();
        assert!(
            matches!(&err, TrustError::InvalidKey { org, index: 1, .. } if org == ORG),
            "{name}: {err:?}"
        );
    }
}

#[test]
fn pem_trust_root_config_rejects_unknown_fields() {
    let err = serde_json::from_str::<PemTrustRootConfig>(r#"{"orgs":{},"extra":1}"#);
    assert!(err.is_err());
}

#[test]
fn key_fingerprint_is_the_spki_hash_cosign_hints() {
    let bundle: serde_json::Value = serde_json::from_slice(BUNDLE_BLOB).unwrap();
    let hint = bundle["verificationMaterial"]["publicKey"]["hint"]
        .as_str()
        .unwrap();
    let hint_hex = hex::encode(BASE64.decode(hint).unwrap());
    assert_eq!(key_fingerprint(&cosign_key()), format!("sha256:{hint_hex}"));
}

// ---------------------------------------------------------------------------
// The pure core: simple signing
// ---------------------------------------------------------------------------

#[test]
fn cosign_simple_signing_fixture_verifies() {
    let verified = verify_simple_signing(
        SIMPLE_SIGNING_BLOB,
        &legacy_signature_b64(),
        &image(),
        &[cosign_key()],
    )
    .unwrap();
    assert_eq!(verified.key.key_index, 0);
    match verified.claims {
        Claims::SimpleSigning {
            signature_type,
            manifest_digest,
            docker_reference,
            optional,
        } => {
            assert_eq!(signature_type, SS_TYPE);
            assert_eq!(manifest_digest, IMAGE);
            assert_eq!(docker_reference.as_deref(), Some("localhost:5055/acme/app"));
            assert_eq!(optional, None);
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_wrong_key_does_not_verify() {
    let other = *fresh_key().verifying_key();
    assert_eq!(
        verify_simple_signing(
            SIMPLE_SIGNING_BLOB,
            &legacy_signature_b64(),
            &image(),
            &[other]
        ),
        Err(SignatureError::NoMatchingKey)
    );
}

#[test]
fn a_tampered_payload_does_not_verify() {
    // One byte of whitespace changes nothing a JSON parser sees, and still
    // breaks the signature: the check is over the exact bytes.
    let mut tampered = SIMPLE_SIGNING_BLOB.to_vec();
    tampered.push(b' ');
    assert_eq!(
        verify_simple_signing(
            &tampered,
            &legacy_signature_b64(),
            &image(),
            &[cosign_key()]
        ),
        Err(SignatureError::NoMatchingKey)
    );
    // Pointing the payload at another image breaks it too.
    let retargeted = String::from_utf8(SIMPLE_SIGNING_BLOB.to_vec())
        .unwrap()
        .replace(&IMAGE[7..], &OTHER_IMAGE[7..]);
    assert_eq!(
        verify_simple_signing(
            retargeted.as_bytes(),
            &legacy_signature_b64(),
            &other_image(),
            &[cosign_key()]
        ),
        Err(SignatureError::NoMatchingKey)
    );
}

#[test]
fn a_valid_signature_for_another_digest_is_a_mismatch() {
    assert_eq!(
        verify_simple_signing(
            SIMPLE_SIGNING_BLOB,
            &legacy_signature_b64(),
            &other_image(),
            &[cosign_key()]
        ),
        Err(SignatureError::DigestMismatch {
            expected: OTHER_IMAGE.to_string(),
            found: IMAGE.to_string(),
        })
    );
}

#[test]
fn a_signed_digest_in_another_spelling_is_a_mismatch() {
    let key = fresh_key();
    let upper = format!("sha256:{}", image().hex().to_uppercase());
    let sha512 = format!("sha512:{}", image().hex());
    for spelling in [upper, sha512] {
        let payload = simple_signing_payload(&spelling, SS_TYPE);
        let result = verify_simple_signing(
            &payload,
            &sign_b64(&key, &payload),
            &image(),
            &[*key.verifying_key()],
        );
        assert!(
            matches!(result, Err(SignatureError::DigestMismatch { .. })),
            "{spelling}: {result:?}"
        );
    }
}

#[test]
fn a_signed_payload_of_another_type_is_refused() {
    let key = fresh_key();
    let payload = simple_signing_payload(IMAGE, "atomic container signature");
    let result = verify_simple_signing(
        &payload,
        &sign_b64(&key, &payload),
        &image(),
        &[*key.verifying_key()],
    );
    assert_eq!(
        result,
        Err(SignatureError::WrongType {
            expected: SS_TYPE.to_string(),
            found: "atomic container signature".to_string(),
        })
    );
}

#[test]
fn a_freshly_signed_payload_verifies_with_its_claims() {
    let key = fresh_key();
    let payload = simple_signing_payload(IMAGE, SS_TYPE);
    let verified = verify_simple_signing(
        &payload,
        &sign_b64(&key, &payload),
        &image(),
        &[*key.verifying_key()],
    )
    .unwrap();
    assert!(matches!(
        verified.claims,
        Claims::SimpleSigning { optional: Some(ref o), .. } if o["build"] == "42"
    ));
}

#[test]
fn malformed_signatures_are_typed_errors() {
    let keys = [cosign_key()];
    for bad in ["", "not base64!", "AAAA", "MEUCIQ=="] {
        let result = verify_simple_signing(SIMPLE_SIGNING_BLOB, bad, &image(), &keys);
        assert!(
            matches!(result, Err(SignatureError::MalformedSignature(_))),
            "{bad:?}: {result:?}"
        );
    }
    // A raw (r||s) signature, not DER, is refused too.
    let der = BASE64.decode(legacy_signature_b64()).unwrap();
    let raw = Signature::from_der(&der).unwrap().to_bytes();
    let result = verify_simple_signing(SIMPLE_SIGNING_BLOB, &BASE64.encode(raw), &image(), &keys);
    assert!(
        matches!(result, Err(SignatureError::MalformedSignature(_))),
        "{result:?}"
    );
}

#[test]
fn a_signed_payload_that_is_not_simple_signing_json_is_malformed() {
    let key = fresh_key();
    let good = String::from_utf8(simple_signing_payload(IMAGE, SS_TYPE)).unwrap();
    let payloads: Vec<Vec<u8>> = vec![
        b"not json".to_vec(),
        br#"{"critical":{}}"#.to_vec(),
        b"[]".to_vec(),
        // A repeated field: a second `critical` must not override the first.
        format!(r#"{{"critical":{{"type":"{SS_TYPE}","image":{{"docker-manifest-digest":"{OTHER_IMAGE}"}}}},"critical":{{"type":"{SS_TYPE}","image":{{"docker-manifest-digest":"{IMAGE}"}}}}}}"#).into_bytes(),
        // A repeated `type` inside `critical`.
        format!(r#"{{"critical":{{"type":"x","type":"{SS_TYPE}","image":{{"docker-manifest-digest":"{IMAGE}"}}}}}}"#).into_bytes(),
        // Bytes after the JSON document.
        format!("{good}{{}}").into_bytes(),
        format!("{good}trailing").into_bytes(),
    ];
    for payload in payloads {
        let result = verify_simple_signing(
            &payload,
            &sign_b64(&key, &payload),
            &image(),
            &[*key.verifying_key()],
        );
        assert!(
            matches!(result, Err(SignatureError::MalformedPayload(_))),
            "{}: {result:?}",
            String::from_utf8_lossy(&payload)
        );
    }
}

#[test]
fn a_hostile_payload_type_is_sanitized_in_the_error() {
    let key = fresh_key();
    let kind = format!("evil\ntype{}", "y".repeat(1000));
    let payload = simple_signing_payload(IMAGE, &kind);
    let err = verify_simple_signing(
        &payload,
        &sign_b64(&key, &payload),
        &image(),
        &[*key.verifying_key()],
    )
    .unwrap_err();
    let text = err.to_string();
    assert!(!text.contains('\n'), "{text}");
    assert!(text.len() < 300, "{}", text.len());
}

#[test]
fn the_second_key_of_a_rotation_matches() {
    let old = *fresh_key().verifying_key();
    let verified = verify_simple_signing(
        SIMPLE_SIGNING_BLOB,
        &legacy_signature_b64(),
        &image(),
        &[old, cosign_key()],
    )
    .unwrap();
    assert_eq!(verified.key.key_index, 1);
    assert_eq!(verified.key.key_fingerprint, key_fingerprint(&cosign_key()));
}

#[test]
fn no_keys_verify_nothing() {
    assert_eq!(
        verify_simple_signing(SIMPLE_SIGNING_BLOB, &legacy_signature_b64(), &image(), &[]),
        Err(SignatureError::EmptyTrustRoot)
    );
    assert_eq!(
        verify_sigstore_bundle(BUNDLE_BLOB, &image(), &[]),
        Err(SignatureError::EmptyTrustRoot)
    );
    let signature = decode_signature(&legacy_signature_b64()).unwrap();
    assert_eq!(
        match_key(SIMPLE_SIGNING_BLOB, &signature, &[]),
        Err(SignatureError::EmptyTrustRoot)
    );
}

#[test]
fn an_oversized_payload_is_refused_before_parsing() {
    let big = vec![b' '; MAX_PAYLOAD_BYTES + 1];
    assert!(matches!(
        verify_simple_signing(&big, &legacy_signature_b64(), &image(), &[cosign_key()]),
        Err(SignatureError::PayloadTooLarge { .. })
    ));
    assert!(matches!(
        verify_sigstore_bundle(&big, &image(), &[cosign_key()]),
        Err(SignatureError::PayloadTooLarge { .. })
    ));
}

// ---------------------------------------------------------------------------
// The pure core: sigstore bundles (DSSE)
// ---------------------------------------------------------------------------

#[test]
fn dsse_pae_matches_the_spec_example() {
    // github.com/secure-systems-lab/dsse protocol.md, "Test vectors".
    assert_eq!(
        dsse_pae("http://example.com/HelloWorld", b"hello world"),
        b"DSSEv1 29 http://example.com/HelloWorld 11 hello world".to_vec()
    );
}

#[test]
fn cosign_bundle_fixture_verifies() {
    let verified = verify_sigstore_bundle(BUNDLE_BLOB, &image(), &[cosign_key()]).unwrap();
    assert_eq!(verified.key.key_index, 0);
    match verified.claims {
        Claims::InTotoStatement {
            statement_type,
            predicate_type,
            subject_digest,
            key_hint,
            ..
        } => {
            assert_eq!(statement_type, "https://in-toto.io/Statement/v1");
            assert_eq!(predicate_type, COSIGN_SIGN);
            assert_eq!(subject_digest, IMAGE);
            assert!(key_hint.is_some());
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_bundle_for_another_digest_or_key_is_refused() {
    assert!(matches!(
        verify_sigstore_bundle(BUNDLE_BLOB, &other_image(), &[cosign_key()]),
        Err(SignatureError::DigestMismatch { .. })
    ));
    assert_eq!(
        verify_sigstore_bundle(BUNDLE_BLOB, &image(), &[*fresh_key().verifying_key()]),
        Err(SignatureError::NoMatchingKey)
    );
}

#[test]
fn a_tampered_bundle_does_not_verify() {
    let mut bundle: serde_json::Value = serde_json::from_slice(BUNDLE_BLOB).unwrap();
    let statement = BASE64
        .decode(bundle["dsseEnvelope"]["payload"].as_str().unwrap())
        .unwrap();
    let retargeted = String::from_utf8(statement)
        .unwrap()
        .replace(&IMAGE[7..], &OTHER_IMAGE[7..]);
    bundle["dsseEnvelope"]["payload"] = BASE64.encode(retargeted).into();
    let bytes = serde_json::to_vec(&bundle).unwrap();
    assert_eq!(
        verify_sigstore_bundle(&bytes, &other_image(), &[cosign_key()]),
        Err(SignatureError::NoMatchingKey)
    );
}

#[test]
fn a_bundle_with_another_predicate_or_payload_type_is_refused() {
    let key = fresh_key();
    let keys = [*key.verifying_key()];
    let slsa = signed_bundle(
        &key,
        &in_toto_statement(image().hex(), "https://slsa.dev/provenance/v1"),
    );
    assert!(matches!(
        verify_sigstore_bundle(&slsa, &image(), &keys),
        Err(SignatureError::WrongType { ref found, .. }) if found == "https://slsa.dev/provenance/v1"
    ));

    let mut bundle: serde_json::Value = serde_json::from_slice(&signed_bundle(
        &key,
        &in_toto_statement(image().hex(), COSIGN_SIGN),
    ))
    .unwrap();
    bundle["dsseEnvelope"]["payloadType"] = "text/plain".into();
    assert!(matches!(
        verify_sigstore_bundle(&serde_json::to_vec(&bundle).unwrap(), &image(), &keys),
        Err(SignatureError::WrongType { .. })
    ));
}

#[test]
fn statement_types_v1_and_v0_1_are_accepted_others_refused() {
    let key = fresh_key();
    let keys = [*key.verifying_key()];
    let digest = serde_json::json!({ "sha256": image().hex() });
    for accepted in [
        "https://in-toto.io/Statement/v1",
        "https://in-toto.io/Statement/v0.1",
    ] {
        let bundle = signed_bundle(&key, &statement_with_digest(digest.clone(), accepted));
        assert!(
            verify_sigstore_bundle(&bundle, &image(), &keys).is_ok(),
            "{accepted}"
        );
    }
    for refused in ["https://in-toto.io/Statement/v2", "", "Statement/v1"] {
        let bundle = signed_bundle(&key, &statement_with_digest(digest.clone(), refused));
        assert!(
            matches!(
                verify_sigstore_bundle(&bundle, &image(), &keys),
                Err(SignatureError::WrongType { .. })
            ),
            "{refused}"
        );
    }
}

#[test]
fn statement_subject_digests_are_matched_exactly() {
    let key = fresh_key();
    let keys = [*key.verifying_key()];
    let v1 = "https://in-toto.io/Statement/v1";
    let check = |digest: serde_json::Value| {
        let bundle = signed_bundle(&key, &statement_with_digest(digest, v1));
        verify_sigstore_bundle(&bundle, &image(), &keys)
    };
    // sha256 with another algorithm next to it: sha256 is what binds.
    assert!(check(serde_json::json!({"sha256": image().hex(), "sha512": "00"})).is_ok());
    for (name, digest) in [
        ("only sha512", serde_json::json!({"sha512": image().hex()})),
        ("no algorithm", serde_json::json!({})),
        (
            "upper-case hex",
            serde_json::json!({"sha256": image().hex().to_uppercase()}),
        ),
        (
            "another image",
            serde_json::json!({"sha256": other_image().hex()}),
        ),
    ] {
        assert!(
            matches!(check(digest), Err(SignatureError::DigestMismatch { .. })),
            "{name}"
        );
    }
    // A repeated sha256 key must not let the last value win.
    let repeated = format!(
        r#"{{"_type":"{v1}","subject":[{{"digest":{{"sha256":"{}","sha256":"{}"}}}}],"predicateType":"{COSIGN_SIGN}","predicate":{{}}}}"#,
        other_image().hex(),
        image().hex()
    );
    let bundle = signed_bundle(&key, repeated.as_bytes());
    assert!(matches!(
        verify_sigstore_bundle(&bundle, &image(), &keys),
        Err(SignatureError::MalformedPayload(_))
    ));
}

#[test]
fn a_freshly_signed_bundle_verifies() {
    let key = fresh_key();
    let bundle = signed_bundle(&key, &in_toto_statement(image().hex(), COSIGN_SIGN));
    assert!(verify_sigstore_bundle(&bundle, &image(), &[*key.verifying_key()]).is_ok());
}

#[test]
fn dsse_signatures_are_tried_in_order_up_to_the_limit() {
    let key = fresh_key();
    let keys = [*key.verifying_key()];
    let statement = in_toto_statement(image().hex(), COSIGN_SIGN);
    let good = pae_signature(&key, &statement);
    let untrusted = pae_signature(&fresh_key(), &statement);

    // A bad then a good signature.
    let bundle = bundle_with_signatures(&statement, &[untrusted.clone(), good.clone()]);
    assert!(verify_sigstore_bundle(&bundle, &image(), &keys).is_ok());
    // A malformed then a good signature.
    let bundle = bundle_with_signatures(&statement, &["!!".to_string(), good.clone()]);
    assert!(verify_sigstore_bundle(&bundle, &image(), &keys).is_ok());

    // The good one is the last that is tried.
    let mut sigs = vec![untrusted.clone(); MAX_ENVELOPE_SIGNATURES - 1];
    sigs.push(good.clone());
    let bundle = bundle_with_signatures(&statement, &sigs);
    assert!(verify_sigstore_bundle(&bundle, &image(), &keys).is_ok());

    // The good one is past the limit: a bound, not a rejection.
    let mut sigs = vec![untrusted; MAX_ENVELOPE_SIGNATURES];
    sigs.push(good);
    let bundle = bundle_with_signatures(&statement, &sigs);
    assert_eq!(
        verify_sigstore_bundle(&bundle, &image(), &keys),
        Err(SignatureError::CandidateLimit(
            "signatures per DSSE envelope"
        ))
    );
}

#[test]
fn unsupported_or_malformed_bundles_are_typed_errors() {
    let keys = [cosign_key()];
    let message = serde_json::to_vec(&serde_json::json!({
        "mediaType": SIGSTORE_BUNDLE_V03_MEDIA_TYPE,
        "messageSignature": {"signature": "AAAA"},
    }))
    .unwrap();
    assert!(matches!(
        verify_sigstore_bundle(&message, &image(), &keys),
        Err(SignatureError::UnsupportedBundle(_))
    ));
    let old = String::from_utf8(BUNDLE_BLOB.to_vec())
        .unwrap()
        .replace("bundle.v0.3+json", "bundle+json;version=0.1");
    assert!(matches!(
        verify_sigstore_bundle(old.as_bytes(), &image(), &keys),
        Err(SignatureError::UnsupportedBundle(_))
    ));
    for bad in [
        &b"{}"[..],
        b"null",
        b"{\"mediaType\":\"application/vnd.dev.sigstore.bundle.v0.3+json\"}",
    ] {
        assert!(matches!(
            verify_sigstore_bundle(bad, &image(), &keys),
            Err(SignatureError::MalformedPayload(_))
        ));
    }
    // Both a DSSE envelope and a message signature.
    let mut both: serde_json::Value = serde_json::from_slice(BUNDLE_BLOB).unwrap();
    both["messageSignature"] = serde_json::json!({"signature": "AAAA"});
    assert!(matches!(
        verify_sigstore_bundle(&serde_json::to_vec(&both).unwrap(), &image(), &keys),
        Err(SignatureError::MalformedPayload(_))
    ));
    // An envelope with no signatures.
    let statement = in_toto_statement(image().hex(), COSIGN_SIGN);
    let empty = bundle_with_signatures(&statement, &[]);
    assert!(matches!(
        verify_sigstore_bundle(&empty, &image(), &keys),
        Err(SignatureError::MalformedPayload(_))
    ));
    // Two subjects: not the one-image statement cosign sign writes.
    let key = fresh_key();
    let mut two: serde_json::Value = serde_json::from_slice(&statement).unwrap();
    two["subject"] = serde_json::json!([
        {"digest": {"sha256": image().hex()}},
        {"digest": {"sha256": image().hex()}},
    ]);
    let two = signed_bundle(&key, &serde_json::to_vec(&two).unwrap());
    assert!(matches!(
        verify_sigstore_bundle(&two, &image(), &[*key.verifying_key()]),
        Err(SignatureError::MalformedPayload(_))
    ));
}

#[test]
fn bundle_claims_are_checked_before_any_signature() {
    // A bundle for another image is refused without an ECDSA check: there is
    // no signature at all to check.
    let statement = in_toto_statement(other_image().hex(), COSIGN_SIGN);
    let bundle = bundle_with_signatures(&statement, &["!!".to_string()]);
    assert!(matches!(
        prepare_sigstore_bundle(&bundle, &image()),
        Err(SignatureError::DigestMismatch { .. })
    ));
}

// ---------------------------------------------------------------------------
// CosignVerifier over a SignatureSource
// ---------------------------------------------------------------------------

#[tokio::test]
async fn verifier_accepts_the_legacy_sig_tag() {
    let verdict = verify_with(&[COSIGN_PUB], MemorySource::legacy(), IMAGE)
        .await
        .unwrap();
    assert_eq!(verdict.layout, SignatureLayout::LegacyTag);
    assert_eq!(verdict.digest, image());
    assert_eq!(verdict.key_index, 0);
    assert_eq!(
        verdict.signature_manifest,
        ManifestDigest::of_bytes(LEGACY_SIG_MANIFEST)
    );
}

#[tokio::test]
async fn verifier_accepts_a_simple_signing_referrer() {
    let source = MemorySource::default()
        .with_blob(SIMPLE_SIGNING_BLOB)
        .with_referrer(REFERRER_SS_MANIFEST, COSIGN_SIGNATURE_ARTIFACT_TYPE);
    let verdict = verify_with(&[COSIGN_PUB], source, IMAGE).await.unwrap();
    assert_eq!(verdict.layout, SignatureLayout::ReferrerSimpleSigning);
    assert_eq!(
        verdict.signature_manifest,
        ManifestDigest::of_bytes(REFERRER_SS_MANIFEST)
    );
}

#[tokio::test]
async fn verifier_accepts_a_sigstore_bundle_referrer() {
    let source = Arc::new(MemorySource::bundle());
    let verdict = verify_source(&[COSIGN_PUB], source.clone(), IMAGE)
        .await
        .unwrap();
    assert_eq!(verdict.layout, SignatureLayout::ReferrerSigstoreBundle);
    assert!(matches!(verdict.claims, Claims::InTotoStatement { .. }));
    // The verifier asks for one referrer more than it examines.
    assert_eq!(
        *source.asked_referrers.lock().unwrap(),
        Some(MAX_REFERRERS + 1)
    );
    // The verdict serializes for an audit record.
    let json = serde_json::to_value(&verdict).unwrap();
    assert_eq!(json["layout"], "referrer_sigstore_bundle");
    assert_eq!(json["claims"]["format"], "in_toto_statement");
}

#[tokio::test]
async fn verifier_matches_the_second_key_of_a_rotation() {
    let old = pem_of(&fresh_key());
    let verdict = verify_with(&[&old, COSIGN_PUB], MemorySource::legacy(), IMAGE)
        .await
        .unwrap();
    assert_eq!(verdict.key_index, 1);
}

#[tokio::test]
async fn verifier_with_the_wrong_key_rejects() {
    let other = pem_of(&fresh_key());
    let result = verify_with(&[&other], MemorySource::legacy(), IMAGE).await;
    assert!(!result.as_ref().unwrap_err().is_retryable());
    assert_eq!(
        rejection_reasons(result),
        vec![SignatureError::NoMatchingKey]
    );
}

#[tokio::test]
async fn verifier_with_an_empty_trust_root_rejects() {
    // The org is configured, with an empty key list.
    let result = verify_with(&[], MemorySource::legacy(), IMAGE).await;
    assert_eq!(
        result,
        Err(VerifyError::NoTrustedKeys {
            org: ORG.to_string()
        })
    );
    assert!(!result.unwrap_err().is_retryable());
}

#[tokio::test]
async fn verifier_for_an_unknown_org_rejects() {
    let verifier = CosignVerifier::new(trust_root(&[COSIGN_PUB]), Arc::new(MemorySource::legacy()));
    let result = verifier
        .verify(&ImageTarget {
            org: "other".to_string(),
            repository: REPO.to_string(),
            digest: image(),
        })
        .await;
    assert_eq!(
        result,
        Err(VerifyError::Trust(TrustError::UnknownOrg(
            "other".to_string()
        )))
    );
}

#[tokio::test]
async fn verifier_without_any_signature_says_so() {
    assert_eq!(
        verify_with(&[COSIGN_PUB], MemorySource::default(), IMAGE).await,
        Err(VerifyError::NoSignature { digest: image() })
    );
}

#[tokio::test]
async fn referrers_of_unknown_artifact_types_are_not_signatures() {
    let mut source = MemorySource::default();
    source.referrers.insert(
        IMAGE.to_string(),
        vec![
            ReferrerDescriptor {
                digest: OTHER_IMAGE.to_string(),
                size: Some(10),
                artifact_type: Some("application/spdx+json".to_string()),
                ..Default::default()
            },
            ReferrerDescriptor {
                digest: OTHER_IMAGE.to_string(),
                size: Some(10),
                artifact_type: None,
                ..Default::default()
            },
        ],
    );
    assert_eq!(
        verify_with(&[COSIGN_PUB], source, IMAGE).await,
        Err(VerifyError::NoSignature { digest: image() })
    );
}

#[tokio::test]
async fn attestation_bundles_are_skipped_by_their_predicate_annotation() {
    // Announced on the referrers list entry: not even fetched.
    let mut source = MemorySource::default();
    source.referrers.insert(
        IMAGE.to_string(),
        vec![ReferrerDescriptor {
            digest: OTHER_IMAGE.to_string(),
            size: Some(10),
            artifact_type: Some(SIGSTORE_BUNDLE_V03_MEDIA_TYPE.to_string()),
            annotations: [(
                "dev.sigstore.bundle.predicateType".to_string(),
                "https://slsa.dev/provenance/v1".to_string(),
            )]
            .into(),
        }],
    );
    assert_eq!(
        verify_with(&[COSIGN_PUB], source, IMAGE).await,
        Err(VerifyError::NoSignature { digest: image() })
    );

    // Announced only on the fetched manifest.
    let mut manifest: serde_json::Value = serde_json::from_slice(BUNDLE_MANIFEST).unwrap();
    manifest["annotations"]["dev.sigstore.bundle.predicateType"] =
        "https://slsa.dev/provenance/v1".into();
    let source = MemorySource::default()
        .with_blob(BUNDLE_BLOB)
        .with_referrer(
            &serde_json::to_vec(&manifest).unwrap(),
            SIGSTORE_BUNDLE_V03_MEDIA_TYPE,
        );
    assert_eq!(
        verify_with(&[COSIGN_PUB], source, IMAGE).await,
        Err(VerifyError::NoSignature { digest: image() })
    );
}

#[tokio::test]
async fn verifier_rejects_a_signature_tag_for_another_digest() {
    // The tag of OTHER_IMAGE holds a signature that names IMAGE.
    let mut source = MemorySource::default().with_blob(SIMPLE_SIGNING_BLOB);
    source.tags.insert(
        other_image().legacy_signature_tag(),
        LEGACY_SIG_MANIFEST.to_vec(),
    );
    let reasons = rejection_reasons(verify_with(&[COSIGN_PUB], source, OTHER_IMAGE).await);
    assert!(matches!(
        reasons[..],
        [SignatureError::DigestMismatch { .. }]
    ));
}

#[tokio::test]
async fn verifier_rejects_a_referrer_whose_subject_is_another_image() {
    // A store that lists, for OTHER_IMAGE, a referrer whose subject is IMAGE.
    let mut source = MemorySource::default().with_blob(SIMPLE_SIGNING_BLOB);
    source.add_referrer_for(
        OTHER_IMAGE,
        REFERRER_SS_MANIFEST,
        COSIGN_SIGNATURE_ARTIFACT_TYPE,
    );
    let reasons = rejection_reasons(verify_with(&[COSIGN_PUB], source, OTHER_IMAGE).await);
    assert!(matches!(
        reasons[..],
        [SignatureError::DigestMismatch { .. }]
    ));
}

#[tokio::test]
async fn verifier_rejects_storage_bytes_that_do_not_match_their_digest() {
    // A blob swapped under its digest, same length: the digest check catches it.
    let mut source = MemorySource::legacy();
    let digest = ManifestDigest::of_bytes(SIMPLE_SIGNING_BLOB).to_string();
    let mut swapped = SIMPLE_SIGNING_BLOB.to_vec();
    swapped[0] = b' ';
    source.blobs.insert(digest.clone(), swapped);
    let reasons = rejection_reasons(verify_with(&[COSIGN_PUB], source, IMAGE).await);
    assert_eq!(reasons, vec![SignatureError::ContentMismatch { digest }]);

    // A referrer manifest swapped under its digest.
    let mut source = MemorySource::default()
        .with_blob(SIMPLE_SIGNING_BLOB)
        .with_referrer(REFERRER_SS_MANIFEST, COSIGN_SIGNATURE_ARTIFACT_TYPE);
    let digest = source.referrers[IMAGE][0].digest.clone();
    let mut swapped = REFERRER_SS_MANIFEST.to_vec();
    swapped[0] = b' ';
    source.manifests.insert(digest.clone(), swapped);
    let reasons = rejection_reasons(verify_with(&[COSIGN_PUB], source, IMAGE).await);
    assert_eq!(reasons, vec![SignatureError::ContentMismatch { digest }]);
}

#[tokio::test]
async fn layer_descriptor_sizes_are_enforced() {
    let cases: Vec<(&str, serde_json::Value, ExpectedError)> = vec![
        (
            "size mismatch",
            {
                let mut layer = valid_layer();
                layer["size"] = (SIMPLE_SIGNING_BLOB.len() + 1).into();
                layer
            },
            |e| matches!(e, SignatureError::ContentMismatch { .. }),
        ),
        (
            "oversize",
            {
                let mut layer = valid_layer();
                layer["size"] = (MAX_PAYLOAD_BYTES + 1).into();
                layer
            },
            |e| matches!(e, SignatureError::PayloadTooLarge { .. }),
        ),
        (
            "missing size",
            {
                let mut layer = valid_layer();
                layer.as_object_mut().unwrap().remove("size");
                layer
            },
            |e| matches!(e, SignatureError::MalformedPayload(_)),
        ),
    ];
    for (name, layer, expected) in cases {
        let mut source = MemorySource::default().with_blob(SIMPLE_SIGNING_BLOB);
        source.set_legacy_tag(&manifest_with(vec![layer], None));
        let reasons = rejection_reasons(verify_with(&[COSIGN_PUB], source, IMAGE).await);
        assert!(
            reasons.len() == 1 && expected(&reasons[0]),
            "{name}: {reasons:?}"
        );
    }
}

#[tokio::test]
async fn an_oversized_signature_manifest_is_refused() {
    // Valid JSON padded past the limit. The source returns only the first
    // max_bytes + 1 bytes, which are refused without being hashed.
    let mut manifest = manifest_with(vec![valid_layer()], None);
    manifest.resize(MAX_MANIFEST_BYTES + 10, b' ');
    let mut source = MemorySource::default().with_blob(SIMPLE_SIGNING_BLOB);
    source.set_legacy_tag(&manifest);
    let reasons = rejection_reasons(verify_with(&[COSIGN_PUB], source, IMAGE).await);
    assert_eq!(
        reasons,
        vec![SignatureError::PayloadTooLarge {
            len: MAX_MANIFEST_BYTES + 1,
            max: MAX_MANIFEST_BYTES
        }]
    );

    // A referrer whose listed size is over the limit is not fetched.
    let mut source = MemorySource::bundle();
    source.referrers.get_mut(IMAGE).unwrap()[0].size = Some((MAX_MANIFEST_BYTES + 1) as u64);
    let reasons = rejection_reasons(verify_with(&[COSIGN_PUB], source, IMAGE).await);
    assert!(matches!(
        reasons[..],
        [SignatureError::PayloadTooLarge { .. }]
    ));
}

#[tokio::test]
async fn verifier_rejects_malformed_signature_manifests() {
    let layer_without_annotation = manifest_with(vec![ss_layer(SIMPLE_SIGNING_BLOB, None)], None);
    let cases: Vec<(&str, Vec<u8>, ExpectedError)> = vec![
        ("not JSON", b"{".to_vec(), |e| {
            matches!(e, SignatureError::MalformedPayload(_))
        }),
        (
            "no simple-signing layer",
            br#"{"schemaVersion":2,"layers":[]}"#.to_vec(),
            |e| matches!(e, SignatureError::MalformedPayload(_)),
        ),
        ("no signature annotation", layer_without_annotation, |e| {
            matches!(e, SignatureError::MalformedSignature(_))
        }),
        (
            "layer digest is not sha256",
            manifest_with(
                vec![serde_json::json!({
                    "mediaType": SIMPLE_SIGNING_MEDIA_TYPE,
                    "digest": "md5:\n\u{1b}[31mhostile",
                    "size": 10,
                    "annotations": {SIGNATURE_ANNOTATION: legacy_signature_b64()},
                })],
                None,
            ),
            |e| matches!(e, SignatureError::MalformedPayload(m) if !m.contains("hostile")),
        ),
    ];
    for (name, manifest, expected) in cases {
        let mut source = MemorySource::default().with_blob(SIMPLE_SIGNING_BLOB);
        source.set_legacy_tag(&manifest);
        let result = verify_with(&[COSIGN_PUB], source, IMAGE).await;
        let text = format!("{}", result.as_ref().unwrap_err());
        assert!(!text.contains('\n'), "{name}: {text}");
        let reasons = rejection_reasons(result);
        assert!(
            reasons.len() == 1 && expected(&reasons[0]),
            "{name}: {reasons:?}"
        );
    }
}

#[tokio::test]
async fn listed_but_missing_objects_are_inconclusive() {
    // The `.sig` manifest is there, its payload blob is not (yet).
    let mut source = MemorySource::default();
    source.set_legacy_tag(LEGACY_SIG_MANIFEST);
    let reasons = inconclusive_reasons(verify_with(&[COSIGN_PUB], source, IMAGE).await);
    assert!(
        matches!(reasons[..], [SignatureError::Missing(_)]),
        "{reasons:?}"
    );

    // A listed referrer whose manifest is not there.
    let mut source = MemorySource::bundle();
    source.manifests.clear();
    let reasons = inconclusive_reasons(verify_with(&[COSIGN_PUB], source, IMAGE).await);
    assert!(
        matches!(reasons[..], [SignatureError::Missing(_)]),
        "{reasons:?}"
    );

    // A missing blob next to a definite failure is still inconclusive.
    let mut source = MemorySource::default();
    source.set_legacy_tag(&manifest_with(
        vec![ss_layer(SIMPLE_SIGNING_BLOB, None), valid_layer()],
        None,
    ));
    let reasons = inconclusive_reasons(verify_with(&[COSIGN_PUB], source, IMAGE).await);
    assert!(matches!(
        reasons[..],
        [
            SignatureError::MalformedSignature(_),
            SignatureError::Missing(_)
        ]
    ));
}

#[tokio::test]
async fn cheap_junk_does_not_hide_a_valid_signature() {
    // 120 junk layers that fail before any ECDSA check, then the real one.
    let key = fresh_key();
    let mut source = MemorySource::default().with_blob(SIMPLE_SIGNING_BLOB);
    let mut layers = Vec::new();
    for i in 0..40 {
        let blob = format!("{{\"junk\":{i}}}").into_bytes();
        source.add_blob(&blob);
        layers.push(ss_layer(&blob, None));
    }
    for _ in 0..40 {
        let payload = simple_signing_payload(OTHER_IMAGE, SS_TYPE);
        source.add_blob(&payload);
        layers.push(ss_layer(&payload, Some(&sign_b64(&key, &payload))));
    }
    for i in 0..40 {
        let payload = simple_signing_payload(IMAGE, &format!("other type {i}"));
        source.add_blob(&payload);
        layers.push(ss_layer(&payload, Some(&sign_b64(&key, &payload))));
    }
    layers.push(valid_layer());
    source.set_legacy_tag(&manifest_with(layers, None));
    let verdict = verify_with(&[COSIGN_PUB], source, IMAGE).await.unwrap();
    assert_eq!(verdict.layout, SignatureLayout::LegacyTag);
}

/// A legacy manifest of `count` layers, each a correct payload for IMAGE
/// signed by an untrusted key: every one costs an ECDSA check.
fn costly_flood(source: &mut MemorySource, count: usize) -> Vec<serde_json::Value> {
    let untrusted = fresh_key();
    (0..count)
        .map(|i| {
            let mut payload = simple_signing_payload(IMAGE, SS_TYPE);
            // Distinct bytes per layer, same claims.
            payload.extend(std::iter::repeat_n(b' ', i));
            source.add_blob(&payload);
            ss_layer(&payload, Some(&sign_b64(&untrusted, &payload)))
        })
        .collect()
}

#[tokio::test]
async fn a_costly_flood_reaches_the_bound_and_is_inconclusive() {
    let mut source = MemorySource::default().with_blob(SIMPLE_SIGNING_BLOB);
    let mut layers = costly_flood(&mut source, MAX_SIGNATURE_CHECKS_PER_MANIFEST);
    layers.push(valid_layer());
    source.set_legacy_tag(&manifest_with(layers, None));
    let result = verify_with(&[COSIGN_PUB], source, IMAGE).await;
    match &result {
        Err(VerifyError::Inconclusive {
            failures,
            more_failures,
            ..
        }) => {
            assert_eq!(failures.len(), MAX_RECORDED_FAILURES);
            assert_eq!(
                *more_failures,
                MAX_SIGNATURE_CHECKS_PER_MANIFEST + 1 - MAX_RECORDED_FAILURES
            );
            assert!(result.as_ref().unwrap_err().is_retryable());
            assert!(result.as_ref().unwrap_err().to_string().contains("more"));
        }
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn a_flooded_sig_tag_does_not_use_up_the_referrers_budget() {
    let mut source = MemorySource::bundle();
    let layers = costly_flood(&mut source, MAX_SIGNATURE_CHECKS_PER_MANIFEST + 5);
    source.set_legacy_tag(&manifest_with(layers, None));
    let verdict = verify_with(&[COSIGN_PUB], source, IMAGE).await.unwrap();
    assert_eq!(verdict.layout, SignatureLayout::ReferrerSigstoreBundle);
}

#[tokio::test]
async fn an_untrusted_legacy_signature_then_a_valid_referrer_verifies() {
    let mut source = MemorySource::bundle();
    let layers = costly_flood(&mut source, 1);
    source.set_legacy_tag(&manifest_with(layers, None));
    let verdict = verify_with(&[COSIGN_PUB], source, IMAGE).await.unwrap();
    assert_eq!(verdict.layout, SignatureLayout::ReferrerSigstoreBundle);
}

fn junk_referrer(i: usize) -> ReferrerDescriptor {
    ReferrerDescriptor {
        digest: format!("junk-{i}"),
        size: Some(10),
        artifact_type: Some(COSIGN_SIGNATURE_ARTIFACT_TYPE.to_string()),
        ..Default::default()
    }
}

#[tokio::test]
async fn a_referrer_flood_is_bounded() {
    // Junk referrers, then the valid bundle: within the bound it is found.
    let mut source = MemorySource::default().with_blob(BUNDLE_BLOB);
    source.referrers.insert(
        IMAGE.to_string(),
        (0..MAX_REFERRERS - 1).map(junk_referrer).collect(),
    );
    source.add_referrer_for(IMAGE, BUNDLE_MANIFEST, SIGSTORE_BUNDLE_V03_MEDIA_TYPE);
    assert!(verify_with(&[COSIGN_PUB], source, IMAGE).await.is_ok());

    // Past the bound, the search stops and says so: inconclusive, held.
    let mut source = MemorySource::default().with_blob(BUNDLE_BLOB);
    source.referrers.insert(
        IMAGE.to_string(),
        (0..MAX_REFERRERS).map(junk_referrer).collect(),
    );
    source.add_referrer_for(IMAGE, BUNDLE_MANIFEST, SIGSTORE_BUNDLE_V03_MEDIA_TYPE);
    let result = verify_with(&[COSIGN_PUB], source, IMAGE).await;
    match result {
        Err(VerifyError::Inconclusive {
            failures,
            more_failures,
            ..
        }) => {
            assert_eq!(failures.len(), MAX_RECORDED_FAILURES);
            assert_eq!(more_failures, MAX_REFERRERS + 1 - MAX_RECORDED_FAILURES);
            // The bound that stopped the search is shown even past the cap.
            assert_eq!(
                failures.last().unwrap().error,
                SignatureError::CandidateLimit("referrers per image")
            );
        }
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn verifier_with_unavailable_storage_fails_retryably() {
    let mut source = MemorySource::legacy();
    source.unavailable = true;
    let result = verify_with(&[COSIGN_PUB], source, IMAGE).await;
    assert!(matches!(result, Err(VerifyError::Source(_))));
    assert!(result.unwrap_err().is_retryable());
}

#[tokio::test]
async fn verifier_with_an_unavailable_trust_root_fails_retryably() {
    struct Down;
    #[async_trait]
    impl TrustRoot for Down {
        async fn keys(&self, _org: &str) -> Result<Vec<VerifyingKey>, TrustError> {
            Err(TrustError::Unavailable("key store down".to_string()))
        }
    }
    let verifier = CosignVerifier::new(Arc::new(Down), Arc::new(MemorySource::legacy()));
    let err = verifier
        .verify(&ImageTarget {
            org: ORG.to_string(),
            repository: REPO.to_string(),
            digest: image(),
        })
        .await
        .unwrap_err();
    assert!(err.is_retryable());
}

#[tokio::test]
async fn one_bad_signature_does_not_hide_a_good_one() {
    // A junk signature tag plus a valid bundle referrer: valid.
    let mut source = MemorySource::bundle();
    source.set_legacy_tag(b"{");
    let verdict = verify_with(&[COSIGN_PUB], source, IMAGE).await.unwrap();
    assert_eq!(verdict.layout, SignatureLayout::ReferrerSigstoreBundle);
}

/// The bound recorded last in an inconclusive result.
fn stopping_bound(result: Result<Verdict, VerifyError>) -> SignatureError {
    inconclusive_reasons(result).pop().unwrap()
}

#[tokio::test]
async fn a_repeated_blob_digest_is_read_and_checked_once() {
    let key = fresh_key();
    let mut source = MemorySource::default().with_blob(SIMPLE_SIGNING_BLOB);
    // 150 layers naming one payload for another image (a cheap reject).
    let other = simple_signing_payload(OTHER_IMAGE, SS_TYPE);
    source.add_blob(&other);
    let mut layers = vec![ss_layer(&other, Some(&sign_b64(&key, &other))); 150];
    // 100 layers repeating one correct payload with one untrusted signature:
    // without the memo, 64 of them would use up the manifest's ECDSA budget.
    let mut correct = simple_signing_payload(IMAGE, SS_TYPE);
    correct.push(b' ');
    source.add_blob(&correct);
    let untrusted = sign_b64(&key, &correct);
    layers.extend(vec![ss_layer(&correct, Some(&untrusted)); 100]);
    layers.push(valid_layer());
    source.set_legacy_tag(&manifest_with(layers, None));
    let source = Arc::new(source);

    let verdict = verify_source(&[COSIGN_PUB], source.clone(), IMAGE)
        .await
        .unwrap();
    assert_eq!(verdict.layout, SignatureLayout::LegacyTag);
    let reads = source.blob_reads.lock().unwrap();
    for blob in [&other[..], &correct[..], SIMPLE_SIGNING_BLOB] {
        assert_eq!(reads[ManifestDigest::of_bytes(blob).as_str()], 1);
    }
}

#[tokio::test]
async fn a_repeated_bundle_is_read_and_checked_once() {
    // Two referrer manifests point at one bundle that no trusted key signed,
    // then the real one: the repeat costs no read and no ECDSA check.
    let key = fresh_key();
    let bundle = signed_bundle(&key, &in_toto_statement(image().hex(), COSIGN_SIGN));
    let layer = serde_json::json!({
        "mediaType": SIGSTORE_BUNDLE_V03_MEDIA_TYPE,
        "digest": ManifestDigest::of_bytes(&bundle).to_string(),
        "size": bundle.len(),
    });
    let mut source = MemorySource::default().with_blob(&bundle);
    for i in 0..2 {
        let mut manifest: serde_json::Value =
            serde_json::from_slice(&manifest_with(vec![layer.clone()], Some(IMAGE))).unwrap();
        manifest["annotations"] = serde_json::json!({ "n": i.to_string() });
        source.add_referrer_for(
            IMAGE,
            &serde_json::to_vec(&manifest).unwrap(),
            SIGSTORE_BUNDLE_V03_MEDIA_TYPE,
        );
    }
    source.add_blob(BUNDLE_BLOB);
    source.add_referrer_for(IMAGE, BUNDLE_MANIFEST, SIGSTORE_BUNDLE_V03_MEDIA_TYPE);
    let source = Arc::new(source);
    let verdict = verify_source(&[COSIGN_PUB], source.clone(), IMAGE)
        .await
        .unwrap();
    assert_eq!(
        verdict.signature_manifest,
        ManifestDigest::of_bytes(BUNDLE_MANIFEST)
    );
    let reads = source.blob_reads.lock().unwrap();
    assert_eq!(reads[ManifestDigest::of_bytes(&bundle).as_str()], 1);
}

#[tokio::test]
async fn the_bytes_read_per_image_are_bounded() {
    // Distinct near-full-size payloads for another image: cheap rejects, but
    // each one must be read and hashed. Then the real signature.
    let blob_len = 250 * 1024;
    let count = MAX_BYTES_READ / blob_len + 2;
    let mut source = MemorySource::default().with_blob(SIMPLE_SIGNING_BLOB);
    let mut layers = Vec::new();
    for i in 0..count {
        let mut payload = simple_signing_payload(OTHER_IMAGE, SS_TYPE);
        payload.resize(blob_len - i, b' ');
        source.add_blob(&payload);
        layers.push(ss_layer(&payload, Some(&legacy_signature_b64())));
    }
    layers.push(valid_layer());
    source.set_legacy_tag(&manifest_with(layers, None));
    let source = Arc::new(source);
    let result = verify_source(&[COSIGN_PUB], source.clone(), IMAGE).await;
    assert_eq!(
        stopping_bound(result),
        SignatureError::CandidateLimit("bytes read per image")
    );
    let reads = source.blob_reads.lock().unwrap();
    assert!(reads.len() < count, "{} blobs read", reads.len());
    assert!(reads.values().all(|n| *n == 1));
    // The search stopped: the real signature's blob was never read.
    assert!(!reads.contains_key(ManifestDigest::of_bytes(SIMPLE_SIGNING_BLOB).as_str()));
}

/// Referrer manifests of `per_manifest` cheap junk layers each.
fn junk_layer_referrers(source: &mut MemorySource, manifests: usize, per_manifest: usize) {
    for m in 0..manifests {
        let layers = (0..per_manifest)
            .map(|i| ss_layer(format!("junk {m} {i}").as_bytes(), None))
            .collect();
        source.add_referrer_for(
            IMAGE,
            &manifest_with(layers, Some(IMAGE)),
            COSIGN_SIGNATURE_ARTIFACT_TYPE,
        );
    }
}

#[tokio::test]
async fn the_layers_examined_per_image_are_bounded() {
    let per_manifest = 250;
    // Past the bound: the search stops before the real bundle.
    let mut source = MemorySource::default().with_blob(BUNDLE_BLOB);
    junk_layer_referrers(
        &mut source,
        MAX_LAYERS_PER_IMAGE / per_manifest + 1,
        per_manifest,
    );
    source.add_referrer_for(IMAGE, BUNDLE_MANIFEST, SIGSTORE_BUNDLE_V03_MEDIA_TYPE);
    let result = verify_with(&[COSIGN_PUB], source, IMAGE).await;
    assert_eq!(
        stopping_bound(result),
        SignatureError::CandidateLimit("layers per image")
    );

    // Under the bound, the real bundle is found.
    let mut source = MemorySource::default().with_blob(BUNDLE_BLOB);
    junk_layer_referrers(
        &mut source,
        MAX_LAYERS_PER_IMAGE / per_manifest,
        per_manifest,
    );
    source.add_referrer_for(IMAGE, BUNDLE_MANIFEST, SIGSTORE_BUNDLE_V03_MEDIA_TYPE);
    assert!(verify_with(&[COSIGN_PUB], source, IMAGE).await.is_ok());
}

#[tokio::test]
async fn a_referrer_without_a_size_is_refused_not_read_as_zero() {
    let mut source = MemorySource::bundle();
    source.referrers.get_mut(IMAGE).unwrap()[0].size = None;
    let reasons = rejection_reasons(verify_with(&[COSIGN_PUB], source, IMAGE).await);
    assert!(
        matches!(reasons[..], [SignatureError::MalformedPayload(ref m)] if m.contains("no size")),
        "{reasons:?}"
    );
    // A default descriptor has no size either, so an adapter that forgets to
    // fill it in cannot produce 0.
    assert_eq!(ReferrerDescriptor::default().size, None);
}

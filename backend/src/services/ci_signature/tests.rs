//! Unit tests of the cosign CI-signature verifier. No network, no database.
//!
//! `testdata/` holds artifacts the real `cosign` CLI (v3.1.3) wrote to a
//! throwaway local registry for one image digest, with a key pair made by
//! `cosign generate-key-pair`. Only the public key is kept; the private key
//! was deleted. See `docs/operations/ci-signature-verification.md`.
//! Signatures the CLI cannot be made to produce (wrong type, other digest,
//! rotation) are made here with P-256 keys generated per test run.

use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::{Signature, SigningKey};

use super::payload::{
    dsse_pae, match_key, verify_sigstore_bundle, verify_simple_signing, SignatureError,
    COSIGN_SIGNATURE_ARTIFACT_TYPE, IN_TOTO_PAYLOAD_TYPE, SIGNATURE_ANNOTATION,
    SIGSTORE_BUNDLE_V03_MEDIA_TYPE, SIMPLE_SIGNING_MEDIA_TYPE,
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

fn image() -> ManifestDigest {
    ManifestDigest::parse(IMAGE).unwrap()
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

fn in_toto_statement(sha256_hex: &str, predicate_type: &str) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"digest": {"sha256": sha256_hex}}],
        "predicateType": predicate_type,
        "predicate": {},
    }))
    .unwrap()
}

fn signed_bundle(key: &SigningKey, statement: &[u8]) -> Vec<u8> {
    let pae = dsse_pae(IN_TOTO_PAYLOAD_TYPE, statement);
    serde_json::to_vec(&serde_json::json!({
        "mediaType": SIGSTORE_BUNDLE_V03_MEDIA_TYPE,
        "verificationMaterial": {"publicKey": {"hint": "x"}},
        "dsseEnvelope": {
            "payload": BASE64.encode(statement),
            "payloadType": IN_TOTO_PAYLOAD_TYPE,
            "signatures": [{"sig": sign_b64(key, &pae)}],
        },
    }))
    .unwrap()
}

// ---------------------------------------------------------------------------
// A SignatureSource in memory
// ---------------------------------------------------------------------------

#[derive(Default)]
struct MemorySource {
    tags: HashMap<String, Vec<u8>>,
    manifests: HashMap<String, Vec<u8>>,
    blobs: HashMap<String, Vec<u8>>,
    referrers: Vec<ReferrerDescriptor>,
    unavailable: bool,
}

impl MemorySource {
    fn check(&self) -> Result<(), SourceError> {
        if self.unavailable {
            Err(SourceError("storage down".to_string()))
        } else {
            Ok(())
        }
    }

    fn with_blob(mut self, bytes: &[u8]) -> Self {
        self.blobs
            .insert(ManifestDigest::of_bytes(bytes).to_string(), bytes.to_vec());
        self
    }

    fn with_referrer(mut self, manifest: &[u8], artifact_type: &str) -> Self {
        let digest = ManifestDigest::of_bytes(manifest).to_string();
        self.manifests.insert(digest.clone(), manifest.to_vec());
        self.referrers.push(ReferrerDescriptor {
            digest,
            artifact_type: Some(artifact_type.to_string()),
            ..Default::default()
        });
        self
    }

    /// The registry's state after `cosign sign --new-bundle-format=false`.
    fn legacy() -> Self {
        let mut source = Self::default().with_blob(SIMPLE_SIGNING_BLOB);
        source
            .tags
            .insert(image().legacy_signature_tag(), LEGACY_SIG_MANIFEST.to_vec());
        source
    }
}

#[async_trait]
impl SignatureSource for MemorySource {
    async fn manifest_by_tag(&self, repo: &str, tag: &str) -> Result<Option<Vec<u8>>, SourceError> {
        self.check()?;
        assert_eq!(repo, REPO);
        Ok(self.tags.get(tag).cloned())
    }

    async fn manifest_by_digest(
        &self,
        repo: &str,
        digest: &str,
    ) -> Result<Option<Vec<u8>>, SourceError> {
        self.check()?;
        assert_eq!(repo, REPO);
        Ok(self.manifests.get(digest).cloned())
    }

    async fn referrers(
        &self,
        repo: &str,
        _subject: &ManifestDigest,
    ) -> Result<Vec<ReferrerDescriptor>, SourceError> {
        self.check()?;
        assert_eq!(repo, REPO);
        Ok(self.referrers.clone())
    }

    async fn blob(&self, repo: &str, digest: &str) -> Result<Option<Vec<u8>>, SourceError> {
        self.check()?;
        assert_eq!(repo, REPO);
        Ok(self.blobs.get(digest).cloned())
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

async fn verify_with(
    keys: &[&str],
    source: MemorySource,
    digest: &str,
) -> Result<Verdict, VerifyError> {
    let verifier = CosignVerifier::new(trust_root(keys), Arc::new(source));
    verifier
        .verify(&ImageTarget {
            org: ORG.to_string(),
            repository: REPO.to_string(),
            digest: ManifestDigest::parse(digest).unwrap(),
        })
        .await
}

fn rejection_reasons(result: Result<Verdict, VerifyError>) -> Vec<SignatureError> {
    match result {
        Err(VerifyError::Rejected { failures, .. }) => {
            failures.into_iter().map(|f| f.error).collect()
        }
        other => panic!("expected a rejection, got {other:?}"),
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
// ManifestDigest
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
    for (name, pem) in [
        ("P-384", P384_PUB),
        ("Ed25519", ED25519_PUB),
        (
            "garbage",
            "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n",
        ),
        ("empty", ""),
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
            assert_eq!(signature_type, "cosign container image signature");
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
            &ManifestDigest::parse(OTHER_IMAGE).unwrap(),
            &[cosign_key()]
        ),
        Err(SignatureError::NoMatchingKey)
    );
}

#[test]
fn a_valid_signature_for_another_digest_is_a_mismatch() {
    let expected = ManifestDigest::parse(OTHER_IMAGE).unwrap();
    assert_eq!(
        verify_simple_signing(
            SIMPLE_SIGNING_BLOB,
            &legacy_signature_b64(),
            &expected,
            &[cosign_key()]
        ),
        Err(SignatureError::DigestMismatch {
            expected: OTHER_IMAGE.to_string(),
            found: IMAGE.to_string(),
        })
    );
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
            expected: "cosign container image signature".to_string(),
            found: "atomic container signature".to_string(),
        })
    );
}

#[test]
fn a_freshly_signed_payload_verifies_with_its_claims() {
    let key = fresh_key();
    let payload = simple_signing_payload(IMAGE, "cosign container image signature");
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
    for payload in [&b"not json"[..], br#"{"critical":{}}"#, br#"[]"#] {
        let result = verify_simple_signing(
            payload,
            &sign_b64(&key, payload),
            &image(),
            &[*key.verifying_key()],
        );
        assert!(
            matches!(result, Err(SignatureError::MalformedPayload(_))),
            "{result:?}"
        );
    }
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
    assert_eq!(
        match_key(b"x", b"y", &[]),
        Err(SignatureError::EmptyTrustRoot)
    );
}

#[test]
fn an_oversized_payload_is_refused_before_parsing() {
    let big = vec![b' '; payload::MAX_PAYLOAD_BYTES + 1];
    assert!(matches!(
        verify_simple_signing(&big, &legacy_signature_b64(), &image(), &[cosign_key()]),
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
            assert_eq!(predicate_type, "https://sigstore.dev/cosign/sign/v1");
            assert_eq!(subject_digest, IMAGE);
            assert!(key_hint.is_some());
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_bundle_for_another_digest_or_key_is_refused() {
    let other = ManifestDigest::parse(OTHER_IMAGE).unwrap();
    assert!(matches!(
        verify_sigstore_bundle(BUNDLE_BLOB, &other, &[cosign_key()]),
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
    let other = ManifestDigest::parse(OTHER_IMAGE).unwrap();
    assert_eq!(
        verify_sigstore_bundle(&bytes, &other, &[cosign_key()]),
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
        &in_toto_statement(image().hex(), "https://sigstore.dev/cosign/sign/v1"),
    ))
    .unwrap();
    bundle["dsseEnvelope"]["payloadType"] = "text/plain".into();
    assert!(matches!(
        verify_sigstore_bundle(&serde_json::to_vec(&bundle).unwrap(), &image(), &keys),
        Err(SignatureError::WrongType { .. })
    ));
}

#[test]
fn a_freshly_signed_bundle_verifies() {
    let key = fresh_key();
    let bundle = signed_bundle(
        &key,
        &in_toto_statement(image().hex(), "https://sigstore.dev/cosign/sign/v1"),
    );
    assert!(verify_sigstore_bundle(&bundle, &image(), &[*key.verifying_key()]).is_ok());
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
    // Two subjects: not the one-image statement cosign sign writes.
    let key = fresh_key();
    let mut statement: serde_json::Value = serde_json::from_slice(&in_toto_statement(
        image().hex(),
        "https://sigstore.dev/cosign/sign/v1",
    ))
    .unwrap();
    statement["subject"] = serde_json::json!([
        {"digest": {"sha256": image().hex()}},
        {"digest": {"sha256": image().hex()}},
    ]);
    let two = signed_bundle(&key, &serde_json::to_vec(&statement).unwrap());
    assert!(matches!(
        verify_sigstore_bundle(&two, &image(), &[*key.verifying_key()]),
        Err(SignatureError::MalformedPayload(_))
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
    let source = MemorySource::default()
        .with_blob(BUNDLE_BLOB)
        .with_referrer(BUNDLE_MANIFEST, SIGSTORE_BUNDLE_V03_MEDIA_TYPE);
    let verdict = verify_with(&[COSIGN_PUB], source, IMAGE).await.unwrap();
    assert_eq!(verdict.layout, SignatureLayout::ReferrerSigstoreBundle);
    assert!(matches!(verdict.claims, Claims::InTotoStatement { .. }));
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
    let reasons = rejection_reasons(verify_with(&[&other], MemorySource::legacy(), IMAGE).await);
    assert_eq!(reasons, vec![SignatureError::NoMatchingKey]);
}

#[tokio::test]
async fn verifier_with_an_empty_trust_root_rejects() {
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
    let mut source = MemorySource::default();
    // Unrelated referrers (an SBOM, an attestation bundle) are not signatures.
    source.referrers.push(ReferrerDescriptor {
        digest: OTHER_IMAGE.to_string(),
        artifact_type: Some("application/spdx+json".to_string()),
        ..Default::default()
    });
    source.referrers.push(ReferrerDescriptor {
        digest: OTHER_IMAGE.to_string(),
        artifact_type: Some(SIGSTORE_BUNDLE_V03_MEDIA_TYPE.to_string()),
        annotations: [(
            "dev.sigstore.bundle.predicateType".to_string(),
            "https://slsa.dev/provenance/v1".to_string(),
        )]
        .into(),
    });
    assert_eq!(
        verify_with(&[COSIGN_PUB], source, IMAGE).await,
        Err(VerifyError::NoSignature { digest: image() })
    );
}

#[tokio::test]
async fn verifier_rejects_a_signature_tag_for_another_digest() {
    // The tag of OTHER_IMAGE holds a signature that names IMAGE.
    let mut source = MemorySource::default().with_blob(SIMPLE_SIGNING_BLOB);
    let other = ManifestDigest::parse(OTHER_IMAGE).unwrap();
    source
        .tags
        .insert(other.legacy_signature_tag(), LEGACY_SIG_MANIFEST.to_vec());
    let reasons = rejection_reasons(verify_with(&[COSIGN_PUB], source, OTHER_IMAGE).await);
    assert!(matches!(
        reasons[..],
        [SignatureError::DigestMismatch { .. }]
    ));
}

#[tokio::test]
async fn verifier_rejects_a_referrer_whose_subject_is_another_image() {
    let source = MemorySource::default()
        .with_blob(SIMPLE_SIGNING_BLOB)
        .with_referrer(REFERRER_SS_MANIFEST, COSIGN_SIGNATURE_ARTIFACT_TYPE);
    let reasons = rejection_reasons(verify_with(&[COSIGN_PUB], source, OTHER_IMAGE).await);
    assert!(matches!(
        reasons[..],
        [SignatureError::DigestMismatch { .. }]
    ));
}

#[tokio::test]
async fn verifier_rejects_storage_bytes_that_do_not_match_their_digest() {
    // A blob swapped under its digest (a corrupted or hostile store).
    let mut source = MemorySource::legacy();
    let digest = ManifestDigest::of_bytes(SIMPLE_SIGNING_BLOB).to_string();
    let mut swapped = SIMPLE_SIGNING_BLOB.to_vec();
    swapped.push(b' ');
    source.blobs.insert(digest, swapped);
    let reasons = rejection_reasons(verify_with(&[COSIGN_PUB], source, IMAGE).await);
    assert!(matches!(reasons[..], [SignatureError::MalformedPayload(_)]));

    // A referrer manifest swapped under its digest.
    let mut source = MemorySource::default()
        .with_blob(SIMPLE_SIGNING_BLOB)
        .with_referrer(REFERRER_SS_MANIFEST, COSIGN_SIGNATURE_ARTIFACT_TYPE);
    let digest = source.referrers[0].digest.clone();
    source
        .manifests
        .insert(digest, LEGACY_SIG_MANIFEST.to_vec());
    let reasons = rejection_reasons(verify_with(&[COSIGN_PUB], source, IMAGE).await);
    assert!(matches!(reasons[..], [SignatureError::MalformedPayload(_)]));
}

#[tokio::test]
async fn verifier_rejects_malformed_signature_manifests() {
    let mut cases: Vec<MemorySource> = Vec::new();
    // Not JSON.
    let mut source = MemorySource::default();
    source
        .tags
        .insert(image().legacy_signature_tag(), b"{".to_vec());
    cases.push(source);
    // No simple-signing layer.
    let mut source = MemorySource::default();
    source.tags.insert(
        image().legacy_signature_tag(),
        br#"{"schemaVersion":2,"layers":[]}"#.to_vec(),
    );
    cases.push(source);
    // A simple-signing layer without the signature annotation.
    let manifest = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "layers": [{
            "mediaType": SIMPLE_SIGNING_MEDIA_TYPE,
            "digest": ManifestDigest::of_bytes(SIMPLE_SIGNING_BLOB).to_string(),
            "size": SIMPLE_SIGNING_BLOB.len(),
        }],
    }))
    .unwrap();
    let mut source = MemorySource::default().with_blob(SIMPLE_SIGNING_BLOB);
    source.tags.insert(image().legacy_signature_tag(), manifest);
    cases.push(source);
    // The payload blob is missing.
    let mut source = MemorySource::default();
    source
        .tags
        .insert(image().legacy_signature_tag(), LEGACY_SIG_MANIFEST.to_vec());
    cases.push(source);

    for source in cases {
        let result = verify_with(&[COSIGN_PUB], source, IMAGE).await;
        assert!(
            matches!(result, Err(VerifyError::Rejected { .. })),
            "{result:?}"
        );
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
    let mut source = MemorySource::default()
        .with_blob(BUNDLE_BLOB)
        .with_referrer(BUNDLE_MANIFEST, SIGSTORE_BUNDLE_V03_MEDIA_TYPE);
    source
        .tags
        .insert(image().legacy_signature_tag(), b"{".to_vec());
    let verdict = verify_with(&[COSIGN_PUB], source, IMAGE).await.unwrap();
    assert_eq!(verdict.layout, SignatureLayout::ReferrerSigstoreBundle);
}

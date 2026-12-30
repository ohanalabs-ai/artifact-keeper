//! The pure core: checks one cosign signature against a list of keys.
//!
//! No I/O. Each function takes the exact bytes read from the registry, the
//! digest the signature must name and the trusted keys, and returns which key
//! verified plus the checked claims.
//!
//! The work is split so a caller can bound the expensive part: the payload's
//! claims are parsed and checked first ([`simple_signing_claims`],
//! [`prepare_sigstore_bundle`]), the signature is decoded
//! ([`decode_signature`]), and only then is the ECDSA verification run
//! ([`match_key`]). A [`VerifiedSignature`] needs all three to pass, so the
//! order changes the cost, not the outcome. Inputs are capped at
//! [`MAX_PAYLOAD_BYTES`] before they are parsed.

use std::collections::BTreeMap;
use std::fmt;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use p256::ecdsa::signature::Verifier as _;
use p256::ecdsa::Signature;
use serde::de::{self, Deserializer, MapAccess, Visitor};
use serde::Deserialize;

use super::trust_root::key_fingerprint;
use super::{printable, Claims, ManifestDigest, VerifyingKey};

/// `critical.type` of a cosign simple-signing payload.
pub const SIMPLE_SIGNING_TYPE: &str = "cosign container image signature";
/// Media type of a simple-signing payload layer.
pub const SIMPLE_SIGNING_MEDIA_TYPE: &str = "application/vnd.dev.cosign.simplesigning.v1+json";
/// Layer annotation holding the base64 DER ECDSA signature of the payload.
pub const SIGNATURE_ANNOTATION: &str = "dev.cosignproject.cosign/signature";
/// Artifact type of a simple-signing signature pushed as an OCI 1.1 referrer.
pub const COSIGN_SIGNATURE_ARTIFACT_TYPE: &str = "application/vnd.dev.cosign.artifact.sig.v1+json";
/// Media type (and artifact type) of the sigstore bundle cosign v3 writes.
pub const SIGSTORE_BUNDLE_V03_MEDIA_TYPE: &str = "application/vnd.dev.sigstore.bundle.v0.3+json";
/// Manifest annotation naming the predicate of a bundle's in-toto statement.
pub const BUNDLE_PREDICATE_ANNOTATION: &str = "dev.sigstore.bundle.predicateType";
/// Predicate type of the statement `cosign sign` puts in a bundle.
pub const COSIGN_SIGN_PREDICATE_TYPE: &str = "https://sigstore.dev/cosign/sign/v1";
/// DSSE payload type of an in-toto statement.
pub const IN_TOTO_PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";
/// In-toto statement `_type` values accepted. cosign writes v1; v0.1 is the
/// earlier name of the same statement layout and is accepted too.
pub const IN_TOTO_STATEMENT_TYPES: &[&str] = &[
    "https://in-toto.io/Statement/v1",
    "https://in-toto.io/Statement/v0.1",
];

/// Largest payload or bundle read. Real ones are well under 16 KiB.
pub const MAX_PAYLOAD_BYTES: usize = 256 * 1024;
/// Most DSSE signatures of one envelope that are tried. cosign writes one.
pub const MAX_ENVELOPE_SIGNATURES: usize = 16;

/// Why one signature does not prove the digest signed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SignatureError {
    #[error("no trusted key was given")]
    EmptyTrustRoot,
    /// Not base64, not an ASN.1 DER ECDSA signature, or not a P-256 one.
    #[error("malformed signature: {0}")]
    MalformedSignature(String),
    /// A well-formed signature that no trusted key verifies over these exact
    /// bytes: signed by another key, or the payload was modified.
    #[error("no trusted key verifies the signature (wrong key or modified payload)")]
    NoMatchingKey,
    /// The payload, bundle or manifest is not the JSON document required.
    #[error("malformed payload: {0}")]
    MalformedPayload(String),
    /// A payload of another kind (`critical.type`, the DSSE `payloadType`,
    /// the statement's `_type` or `predicateType`): not an image signature.
    #[error("signature type is {found:?}, expected {expected:?}")]
    WrongType { expected: String, found: String },
    /// A payload for another image.
    #[error("signature is for {found}, expected {expected}")]
    DigestMismatch { expected: String, found: String },
    /// A sigstore bundle this verifier does not read.
    #[error("unsupported sigstore bundle: {0}")]
    UnsupportedBundle(String),
    #[error("object is {len} bytes, more than the {max} allowed")]
    PayloadTooLarge { len: usize, max: usize },
    /// The storage returned bytes that are not the object it listed (wrong
    /// length or wrong digest).
    #[error("{digest} does not match its descriptor")]
    ContentMismatch { digest: String },
    /// An object the storage listed is not there. It may appear later
    /// (an upload still in flight), so this makes the result retryable.
    #[error("{0} is listed but missing")]
    Missing(String),
    /// A search bound was reached before this candidate could be checked.
    /// Makes the result retryable, never a rejection.
    #[error("search limit reached: {0}")]
    CandidateLimit(&'static str),
}

/// The trusted key that verified a signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyMatch {
    /// Its index in the list passed in.
    pub key_index: usize,
    /// See [`key_fingerprint`].
    pub key_fingerprint: String,
}

/// A signature that verified and whose claims name the expected digest.
#[derive(Debug, Clone, PartialEq)]
pub struct VerifiedSignature {
    pub key: KeyMatch,
    pub claims: Claims,
}

/// `Err(PayloadTooLarge)` when `len` is over `max`. Called before any byte
/// is parsed or hashed.
pub fn check_size(len: usize, max: usize) -> Result<(), SignatureError> {
    if len > max {
        return Err(SignatureError::PayloadTooLarge { len, max });
    }
    Ok(())
}

fn malformed(what: &str, error: impl fmt::Display) -> SignatureError {
    SignatureError::MalformedPayload(format!("{what}: {}", printable(&error.to_string())))
}

/// Decode a base64 ASN.1 DER ECDSA P-256 signature. Cheap: no curve
/// arithmetic.
pub fn decode_signature(signature_b64: &str) -> Result<Signature, SignatureError> {
    let der = BASE64.decode(signature_b64).map_err(|e| {
        SignatureError::MalformedSignature(format!("not base64: {}", printable(&e.to_string())))
    })?;
    Signature::from_der(&der).map_err(|_| {
        SignatureError::MalformedSignature("not an ECDSA P-256 DER signature".to_string())
    })
}

/// The first of `keys` whose ECDSA-P256-SHA256 verification of `signature`
/// over exactly `message` succeeds. This is the expensive step: one curve
/// verification per key.
pub fn match_key(
    message: &[u8],
    signature: &Signature,
    keys: &[VerifyingKey],
) -> Result<KeyMatch, SignatureError> {
    if keys.is_empty() {
        return Err(SignatureError::EmptyTrustRoot);
    }
    keys.iter()
        .position(|key| key.verify(message, signature).is_ok())
        .map(|key_index| KeyMatch {
            key_index,
            key_fingerprint: key_fingerprint(&keys[key_index]),
        })
        .ok_or(SignatureError::NoMatchingKey)
}

#[derive(Deserialize)]
struct SimpleSigningPayload {
    critical: SimpleSigningCritical,
    #[serde(default)]
    optional: Option<serde_json::Value>,
}

#[derive(Deserialize)]
struct SimpleSigningCritical {
    #[serde(rename = "type")]
    kind: String,
    image: SimpleSigningImage,
    #[serde(default)]
    identity: Option<SimpleSigningIdentity>,
}

#[derive(Deserialize)]
struct SimpleSigningImage {
    #[serde(rename = "docker-manifest-digest")]
    docker_manifest_digest: String,
}

#[derive(Deserialize)]
struct SimpleSigningIdentity {
    #[serde(rename = "docker-reference", default)]
    docker_reference: Option<String>,
}

/// Parse a simple-signing payload and check its claims:
/// `critical.type == "cosign container image signature"` and
/// `critical.image.docker-manifest-digest == expected` (byte equality, so
/// upper-case hex or another algorithm is a mismatch). A repeated field or
/// bytes after the JSON document are malformed. Does not check a signature.
pub fn simple_signing_claims(
    payload: &[u8],
    expected: &ManifestDigest,
) -> Result<Claims, SignatureError> {
    check_size(payload.len(), MAX_PAYLOAD_BYTES)?;
    let parsed: SimpleSigningPayload =
        serde_json::from_slice(payload).map_err(|e| malformed("simple-signing payload", e))?;
    let critical = parsed.critical;
    if critical.kind != SIMPLE_SIGNING_TYPE {
        return Err(SignatureError::WrongType {
            expected: SIMPLE_SIGNING_TYPE.to_string(),
            found: printable(&critical.kind),
        });
    }
    if critical.image.docker_manifest_digest != expected.as_str() {
        return Err(SignatureError::DigestMismatch {
            expected: expected.to_string(),
            found: printable(&critical.image.docker_manifest_digest),
        });
    }
    Ok(Claims::SimpleSigning {
        signature_type: critical.kind,
        manifest_digest: critical.image.docker_manifest_digest,
        docker_reference: critical.identity.and_then(|i| i.docker_reference),
        optional: parsed.optional.filter(|v| !v.is_null()),
    })
}

/// Verify a simple-signing signature: `signature_b64` (the
/// `dev.cosignproject.cosign/signature` annotation) over exactly `payload` (the
/// layer blob), with the claims of [`simple_signing_claims`].
pub fn verify_simple_signing(
    payload: &[u8],
    signature_b64: &str,
    expected: &ManifestDigest,
    keys: &[VerifyingKey],
) -> Result<VerifiedSignature, SignatureError> {
    if keys.is_empty() {
        return Err(SignatureError::EmptyTrustRoot);
    }
    let claims = simple_signing_claims(payload, expected)?;
    let signature = decode_signature(signature_b64)?;
    let key = match_key(payload, &signature, keys)?;
    Ok(VerifiedSignature { key, claims })
}

/// DSSE pre-authentication encoding, the bytes a DSSE signature covers:
/// `"DSSEv1" SP LEN(type) SP type SP LEN(body) SP body`.
pub fn dsse_pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "DSSEv1 {} {} {} ",
        payload_type.len(),
        payload_type,
        payload.len()
    )
    .into_bytes();
    out.extend_from_slice(payload);
    out
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Bundle {
    media_type: String,
    #[serde(default)]
    verification_material: Option<VerificationMaterial>,
    #[serde(default)]
    dsse_envelope: Option<Envelope>,
    #[serde(default)]
    message_signature: Option<serde_json::Value>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct VerificationMaterial {
    #[serde(default)]
    public_key: Option<PublicKeyHint>,
}

#[derive(Deserialize)]
struct PublicKeyHint {
    #[serde(default)]
    hint: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Envelope {
    payload: String,
    payload_type: String,
    signatures: Vec<EnvelopeSignature>,
}

#[derive(Deserialize)]
struct EnvelopeSignature {
    sig: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Statement {
    #[serde(rename = "_type")]
    statement_type: String,
    subject: Vec<StatementSubject>,
    predicate_type: String,
}

#[derive(Deserialize)]
struct StatementSubject {
    #[serde(default)]
    name: Option<String>,
    #[serde(deserialize_with = "digest_set")]
    digest: BTreeMap<String, String>,
}

/// A subject's `digest` object, refusing a repeated algorithm (a plain map
/// would keep the last value silently).
fn digest_set<'de, D: Deserializer<'de>>(d: D) -> Result<BTreeMap<String, String>, D::Error> {
    struct DigestSet;
    impl<'de> Visitor<'de> for DigestSet {
        type Value = BTreeMap<String, String>;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a map of digest algorithm to hex digest")
        }
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut out = BTreeMap::new();
            while let Some((algorithm, value)) = map.next_entry::<String, String>()? {
                if out.insert(algorithm, value).is_some() {
                    return Err(de::Error::custom("repeated digest algorithm"));
                }
            }
            Ok(out)
        }
    }
    d.deserialize_map(DigestSet)
}

/// A sigstore bundle whose claims passed, with its signatures decoded and
/// not yet verified. See [`prepare_sigstore_bundle`].
#[derive(Debug, Clone)]
pub struct PreparedBundle {
    /// The DSSE PAE bytes every signature must cover.
    pub pae: Vec<u8>,
    /// The well-formed signatures, at most [`MAX_ENVELOPE_SIGNATURES`].
    pub signatures: Vec<Signature>,
    /// The envelope held more signatures than were kept.
    pub truncated: bool,
    pub claims: Claims,
}

/// Parse a sigstore bundle v0.3 as `cosign sign` (v3) writes it and check
/// its claims, without verifying a signature: exactly one of
/// `dsseEnvelope`/`messageSignature`, and it is a DSSE envelope with
/// `payloadType == application/vnd.in-toto+json`; an in-toto statement whose
/// `_type` is v1 or v0.1, whose `predicateType` is
/// `https://sigstore.dev/cosign/sign/v1`, and whose one subject has
/// `digest.sha256 == expected` (byte equality; other algorithms next to
/// sha256 are allowed and not checked; a repeated algorithm is malformed).
///
/// A `messageSignature` bundle (what `cosign sign-blob` writes) is refused:
/// it signs a blob digest, not an image.
pub fn prepare_sigstore_bundle(
    bundle: &[u8],
    expected: &ManifestDigest,
) -> Result<PreparedBundle, SignatureError> {
    check_size(bundle.len(), MAX_PAYLOAD_BYTES)?;
    let parsed: Bundle =
        serde_json::from_slice(bundle).map_err(|e| malformed("sigstore bundle", e))?;
    if parsed.media_type != SIGSTORE_BUNDLE_V03_MEDIA_TYPE {
        return Err(SignatureError::UnsupportedBundle(format!(
            "media type {:?}",
            printable(&parsed.media_type)
        )));
    }
    let envelope = match (parsed.dsse_envelope, parsed.message_signature) {
        (Some(envelope), None) => envelope,
        (None, Some(_)) => {
            return Err(SignatureError::UnsupportedBundle(
                "a messageSignature bundle signs a blob, not an image".to_string(),
            ))
        }
        _ => {
            return Err(SignatureError::MalformedPayload(
                "a bundle holds exactly one of dsseEnvelope or messageSignature".to_string(),
            ))
        }
    };
    if envelope.payload_type != IN_TOTO_PAYLOAD_TYPE {
        return Err(SignatureError::WrongType {
            expected: IN_TOTO_PAYLOAD_TYPE.to_string(),
            found: printable(&envelope.payload_type),
        });
    }
    let payload = BASE64
        .decode(&envelope.payload)
        .map_err(|e| malformed("DSSE payload is not base64", e))?;

    let statement: Statement =
        serde_json::from_slice(&payload).map_err(|e| malformed("in-toto statement", e))?;
    if !IN_TOTO_STATEMENT_TYPES.contains(&statement.statement_type.as_str()) {
        return Err(SignatureError::WrongType {
            expected: IN_TOTO_STATEMENT_TYPES[0].to_string(),
            found: printable(&statement.statement_type),
        });
    }
    if statement.predicate_type != COSIGN_SIGN_PREDICATE_TYPE {
        return Err(SignatureError::WrongType {
            expected: COSIGN_SIGN_PREDICATE_TYPE.to_string(),
            found: printable(&statement.predicate_type),
        });
    }
    let [subject] = <[StatementSubject; 1]>::try_from(statement.subject).map_err(|subjects| {
        SignatureError::MalformedPayload(format!(
            "an image signature statement has exactly one subject, found {}",
            subjects.len()
        ))
    })?;
    match subject.digest.get("sha256") {
        Some(found) if found == expected.hex() => {}
        Some(found) => {
            return Err(SignatureError::DigestMismatch {
                expected: expected.to_string(),
                found: format!("sha256:{}", printable(found)),
            })
        }
        None => {
            return Err(SignatureError::DigestMismatch {
                expected: expected.to_string(),
                found: "no sha256 subject digest".to_string(),
            })
        }
    }

    if envelope.signatures.is_empty() {
        return Err(SignatureError::MalformedPayload(
            "DSSE envelope has no signatures".to_string(),
        ));
    }
    let truncated = envelope.signatures.len() > MAX_ENVELOPE_SIGNATURES;
    let mut signatures = Vec::new();
    let mut first_error = None;
    for signature in envelope.signatures.iter().take(MAX_ENVELOPE_SIGNATURES) {
        match decode_signature(&signature.sig) {
            Ok(decoded) => signatures.push(decoded),
            Err(e) => {
                first_error.get_or_insert(e);
            }
        }
    }
    if signatures.is_empty() && !truncated {
        return Err(first_error.unwrap_or(SignatureError::NoMatchingKey));
    }
    Ok(PreparedBundle {
        pae: dsse_pae(&envelope.payload_type, &payload),
        signatures,
        truncated,
        claims: Claims::InTotoStatement {
            statement_type: statement.statement_type,
            predicate_type: statement.predicate_type,
            subject_digest: expected.to_string(),
            subject_name: subject.name,
            key_hint: parsed
                .verification_material
                .and_then(|m| m.public_key)
                .and_then(|k| k.hint),
        },
    })
}

/// Verify a sigstore bundle: the claims of [`prepare_sigstore_bundle`], and
/// one of its DSSE signatures over the PAE verifies with a trusted key.
pub fn verify_sigstore_bundle(
    bundle: &[u8],
    expected: &ManifestDigest,
    keys: &[VerifyingKey],
) -> Result<VerifiedSignature, SignatureError> {
    if keys.is_empty() {
        return Err(SignatureError::EmptyTrustRoot);
    }
    let prepared = prepare_sigstore_bundle(bundle, expected)?;
    for signature in &prepared.signatures {
        if let Ok(key) = match_key(&prepared.pae, signature, keys) {
            return Ok(VerifiedSignature {
                key,
                claims: prepared.claims,
            });
        }
    }
    if prepared.truncated {
        Err(SignatureError::CandidateLimit(
            "signatures per DSSE envelope",
        ))
    } else {
        Err(SignatureError::NoMatchingKey)
    }
}

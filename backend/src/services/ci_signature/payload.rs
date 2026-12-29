//! The pure core: checks one cosign signature against a list of keys.
//!
//! No I/O. Each function takes the exact bytes read from the registry, the
//! digest the signature must name and the trusted keys, and returns which key
//! verified plus the checked claims. The signature is verified over the exact
//! bytes first; the payload is parsed and its claims checked only after that.

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use p256::ecdsa::signature::Verifier as _;
use p256::ecdsa::Signature;
use serde::Deserialize;

use super::trust_root::key_fingerprint;
use super::{Claims, ManifestDigest, VerifyingKey};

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
/// In-toto statement `_type` values accepted (v1 is what cosign writes).
pub const IN_TOTO_STATEMENT_TYPES: &[&str] = &[
    "https://in-toto.io/Statement/v1",
    "https://in-toto.io/Statement/v0.1",
];

/// Largest payload or bundle read. Real ones are well under 16 KiB.
pub const MAX_PAYLOAD_BYTES: usize = 256 * 1024;
/// Most DSSE signatures tried in one envelope.
const MAX_ENVELOPE_SIGNATURES: usize = 16;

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
    /// The signed payload is not the JSON document the layout requires.
    #[error("malformed payload: {0}")]
    MalformedPayload(String),
    /// A validly signed payload of another kind (`critical.type` or the
    /// statement's `predicateType`): not an image signature.
    #[error("signature type is {found:?}, expected {expected:?}")]
    WrongType { expected: String, found: String },
    /// A validly signed payload for another image.
    #[error("signature is for {found}, expected {expected}")]
    DigestMismatch { expected: String, found: String },
    /// A sigstore bundle this verifier does not read.
    #[error("unsupported sigstore bundle: {0}")]
    UnsupportedBundle(String),
    #[error("payload is {len} bytes, more than the {max} allowed")]
    PayloadTooLarge { len: usize, max: usize },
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

fn check_size(bytes: &[u8]) -> Result<(), SignatureError> {
    if bytes.len() > MAX_PAYLOAD_BYTES {
        return Err(SignatureError::PayloadTooLarge {
            len: bytes.len(),
            max: MAX_PAYLOAD_BYTES,
        });
    }
    Ok(())
}

fn decode_base64(value: &str, what: &str) -> Result<Vec<u8>, SignatureError> {
    BASE64
        .decode(value)
        .map_err(|e| SignatureError::MalformedSignature(format!("{what} is not base64: {e}")))
}

/// The first of `keys` whose ECDSA-P256-SHA256 verification of the ASN.1 DER
/// `signature_der` over exactly `message` succeeds.
pub fn match_key(
    message: &[u8],
    signature_der: &[u8],
    keys: &[VerifyingKey],
) -> Result<KeyMatch, SignatureError> {
    if keys.is_empty() {
        return Err(SignatureError::EmptyTrustRoot);
    }
    let signature = Signature::from_der(signature_der).map_err(|e| {
        SignatureError::MalformedSignature(format!("not an ECDSA P-256 DER signature: {e}"))
    })?;
    keys.iter()
        .position(|key| key.verify(message, &signature).is_ok())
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

/// Verify a simple-signing signature: `signature_b64` (the
/// `dev.cosignproject.cosign/signature` annotation) over exactly `payload` (the
/// layer blob), then require `critical.type == "cosign container image
/// signature"` and `critical.image.docker-manifest-digest == expected`.
pub fn verify_simple_signing(
    payload: &[u8],
    signature_b64: &str,
    expected: &ManifestDigest,
    keys: &[VerifyingKey],
) -> Result<VerifiedSignature, SignatureError> {
    check_size(payload)?;
    let signature = decode_base64(signature_b64, "signature annotation")?;
    let key = match_key(payload, &signature, keys)?;

    let parsed: SimpleSigningPayload = serde_json::from_slice(payload)
        .map_err(|e| SignatureError::MalformedPayload(format!("simple-signing payload: {e}")))?;
    let critical = parsed.critical;
    if critical.kind != SIMPLE_SIGNING_TYPE {
        return Err(SignatureError::WrongType {
            expected: SIMPLE_SIGNING_TYPE.to_string(),
            found: critical.kind,
        });
    }
    if critical.image.docker_manifest_digest != expected.as_str() {
        return Err(SignatureError::DigestMismatch {
            expected: expected.to_string(),
            found: critical.image.docker_manifest_digest,
        });
    }
    Ok(VerifiedSignature {
        key,
        claims: Claims::SimpleSigning {
            signature_type: critical.kind,
            manifest_digest: critical.image.docker_manifest_digest,
            docker_reference: critical.identity.and_then(|i| i.docker_reference),
            optional: parsed.optional.filter(|v| !v.is_null()),
        },
    })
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
    digest: std::collections::BTreeMap<String, String>,
}

/// Verify a sigstore bundle v0.3 as `cosign sign` (v3) writes it: a DSSE
/// envelope whose signature over the PAE of an in-toto statement verifies
/// with a trusted key; the statement's `predicateType` is
/// `https://sigstore.dev/cosign/sign/v1` and its one subject has
/// `digest.sha256 == expected`.
///
/// A `messageSignature` bundle (what `cosign sign-blob` writes) is refused:
/// it signs a blob digest, not an image.
pub fn verify_sigstore_bundle(
    bundle: &[u8],
    expected: &ManifestDigest,
    keys: &[VerifyingKey],
) -> Result<VerifiedSignature, SignatureError> {
    check_size(bundle)?;
    if keys.is_empty() {
        return Err(SignatureError::EmptyTrustRoot);
    }
    let parsed: Bundle = serde_json::from_slice(bundle)
        .map_err(|e| SignatureError::MalformedPayload(format!("sigstore bundle: {e}")))?;
    if parsed.media_type != SIGSTORE_BUNDLE_V03_MEDIA_TYPE {
        return Err(SignatureError::UnsupportedBundle(format!(
            "media type {:?}",
            parsed.media_type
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
            found: envelope.payload_type,
        });
    }
    let payload = BASE64.decode(&envelope.payload).map_err(|e| {
        SignatureError::MalformedPayload(format!("DSSE payload is not base64: {e}"))
    })?;
    if envelope.signatures.is_empty() {
        return Err(SignatureError::MalformedPayload(
            "DSSE envelope has no signatures".to_string(),
        ));
    }
    let pae = dsse_pae(&envelope.payload_type, &payload);
    let mut first_error = None;
    let mut key = None;
    for signature in envelope.signatures.iter().take(MAX_ENVELOPE_SIGNATURES) {
        match decode_base64(&signature.sig, "DSSE signature")
            .and_then(|der| match_key(&pae, &der, keys))
        {
            Ok(found) => {
                key = Some(found);
                break;
            }
            Err(e) => {
                first_error.get_or_insert(e);
            }
        }
    }
    let key = match key {
        Some(key) => key,
        None => return Err(first_error.unwrap_or(SignatureError::NoMatchingKey)),
    };

    let statement: Statement = serde_json::from_slice(&payload)
        .map_err(|e| SignatureError::MalformedPayload(format!("in-toto statement: {e}")))?;
    if !IN_TOTO_STATEMENT_TYPES.contains(&statement.statement_type.as_str()) {
        return Err(SignatureError::WrongType {
            expected: IN_TOTO_STATEMENT_TYPES[0].to_string(),
            found: statement.statement_type,
        });
    }
    if statement.predicate_type != COSIGN_SIGN_PREDICATE_TYPE {
        return Err(SignatureError::WrongType {
            expected: COSIGN_SIGN_PREDICATE_TYPE.to_string(),
            found: statement.predicate_type,
        });
    }
    let [subject] = <[StatementSubject; 1]>::try_from(statement.subject).map_err(|subjects| {
        SignatureError::MalformedPayload(format!(
            "an image signature statement has exactly one subject, found {}",
            subjects.len()
        ))
    })?;
    let found = subject.digest.get("sha256").cloned().unwrap_or_default();
    if found != expected.hex() {
        return Err(SignatureError::DigestMismatch {
            expected: expected.to_string(),
            found: format!("sha256:{found}"),
        });
    }
    Ok(VerifiedSignature {
        key,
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

# Verifying CI cosign signatures on images

`backend/src/services/ci_signature/` answers one question: is this image manifest digest signed by one of
the organisation's trusted CI keys? It is a library component. Nothing calls it yet: holding pushed images
until their signature arrives, and checking signatures at promotion, are later changes.

## Model

- A CI pipeline signs each image it builds with `cosign sign --key <key> <image>@<digest>`, using an
  **ECDSA P-256** key.
- A `TrustRoot` returns the trusted public keys of an organisation, oldest first. To rotate a key, add the new
  key and keep the old one until no image signed with it is still waiting. `PemTrustRoot` holds the keys as
  PEM (`cosign.pub` format), from a constructor or from this configuration:

  ```json
  { "orgs": { "acme": ["-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----\n"] } }
  ```

  A key that is not P-256 (P-384, RSA, Ed25519), or an entry holding more than one PEM block, makes the trust
  root fail to build (`TrustError::InvalidKey`), so a bad configuration shows up at start-up and never reaches
  `verify`.
- The CI key must be **dedicated to signing images**. Anything it signs in one of the accepted formats is
  accepted, so do not use the same key to sign blobs, attestations or other payloads.
- The caller derives the organisation (`ImageTarget::org`) from the repository the image was pushed to, never from
  anything in the pushed content.
- `CosignVerifier` reads the signature artifacts of the image in the same repository through a
  `SignatureSource`, which the OCI storage implements. It checks every blob and by-digest manifest against its
  size and digest, and every descriptor must state a `size`. A verified signature gives a `Verdict`: the layout,
  the signature manifest, the index and fingerprint (`sha256:` of the DER public key) of the key that matched,
  and the checked claims.

## Supported cosign layouts

Checked against cosign v3.1.3, run against a local `registry:2`:

| Layout | Written by | What is checked |
|---|---|---|
| `legacy_tag`: tag `sha256-<hex>.sig`, an image manifest with `application/vnd.dev.cosign.simplesigning.v1+json` layers | cosign v1/v2 by default; v3 with `--new-bundle-format=false` | Base64 DER ECDSA signature in the layer annotation `dev.cosignproject.cosign/signature`, over the exact layer bytes. The payload must have `critical.type == "cosign container image signature"` and `critical.image.docker-manifest-digest == <digest>`. |
| `referrer_simple_signing`: OCI 1.1 referrer, artifact type `application/vnd.dev.cosign.artifact.sig.v1+json` | `COSIGN_EXPERIMENTAL=1 cosign sign --new-bundle-format=false --registry-referrers-mode=oci-1-1` | The same checks, and the manifest's `subject` must be the image. |
| `referrer_sigstore_bundle`: OCI 1.1 referrer, artifact type `application/vnd.dev.sigstore.bundle.v0.3+json` | cosign v3 by default | The bundle's DSSE envelope: an ECDSA signature over `PAE(payloadType, payload)`, with `payloadType == application/vnd.in-toto+json`. The in-toto statement has `_type` `https://in-toto.io/Statement/v1` (or the older `v0.1`), `predicateType == https://sigstore.dev/cosign/sign/v1`, and exactly one subject with `digest.sha256 == <hex>`. Other algorithms next to `sha256` are allowed and not checked; a repeated algorithm is malformed. The manifest's `subject` must be the image. |

The verifier does **not** read:

- `messageSignature` bundles, which `cosign sign-blob` writes for blobs;
- bundle media types other than v0.3;
- digests other than `sha256`;
- the referrers tag schema fallback (an index tagged `sha256-<hex>`), which cosign uses only when a registry has
  no referrers API. The `SignatureSource` must list referrers itself.

Bundles whose `dev.sigstore.bundle.predicateType` names another predicate (for example `cosign attest`
provenance) are attestations, not signatures. They are skipped.

Only the key is checked. Transparency-log entries, Fulcio certificates and timestamps in a signature are
ignored, which is what `cosign verify --key <pub> --insecure-ignore-tlog=true` checks.

What binds a signature to an image is the **signed digest only**:

- Digests are compared byte for byte. Upper-case hex or another algorithm in a signed payload is a mismatch.
- `critical.identity.docker-reference` and `optional` are not checked. A signature copied with the same digest
  into another repository verifies there too, by design: it is the same image.
- A legacy `.sig` manifest has no `subject`. The tag name only says where to look; the digest inside the signed
  payload is the binding. A referrer's `subject` must be the image as well.
- In a signed simple-signing payload, a repeated field or bytes after the JSON document make it malformed.

References:

- Cosign signature spec: https://github.com/sigstore/cosign/blob/main/specs/SIGNATURE_SPEC.md
- Media types and annotations in cosign: https://github.com/sigstore/cosign/blob/main/pkg/types/media.go and
  https://github.com/sigstore/cosign/blob/main/pkg/oci/static/signature.go
- Sigstore bundle format: https://docs.sigstore.dev/about/bundle/ and
  https://github.com/sigstore/protobuf-specs/blob/main/protos/sigstore_bundle.proto
- DSSE protocol (PAE): https://github.com/secure-systems-lab/dsse/blob/master/protocol.md
- OCI 1.1 referrers: https://github.com/opencontainers/distribution-spec/blob/main/spec.md#listing-referrers
- Cosign 3.0 release notes: https://blog.sigstore.dev/cosign-3-0-available/

## Failure modes

The verifier fails closed. Each outcome is a typed `VerifyError`, and none of them is a valid `Verdict`:

| Error | Meaning | `is_retryable()` |
|---|---|---|
| `NoSignature` | no signature tag and no signature referrer for the digest | no |
| `Rejected { failures, more_failures }` | signatures exist, every one was examined, and none verifies. Each failure says why: `NoMatchingKey` (a wrong key or a modified payload), `DigestMismatch`, `WrongType`, `MalformedSignature`, `MalformedPayload`, `UnsupportedBundle`, `PayloadTooLarge`, `ContentMismatch` (storage bytes that are not the listed object) | no |
| `Inconclusive { failures, more_failures }` | nothing verified, but the search was incomplete: a listed blob or manifest is `Missing` (an upload may still be in flight), or a search bound was reached (`CandidateLimit`). The image stays held, and a later check may succeed | yes |
| `NoTrustedKeys` | the organisation is configured with an empty key list | no |
| `Trust(UnknownOrg)` | the organisation is not configured | no |
| `Trust(Unavailable)`, `Source` | the key source or the storage could not be read | yes |

A retryable error maps to 503 for a caller and the image stays held; every other error is a definite rejection
(422). Neither one releases the image.

One valid signature is enough, and invalid signatures next to it never turn it into a rejection. They can keep it
out of reach, though. Cheap rejections (a missing annotation, an undecodable signature, a payload naming another
digest or type, a size or digest mismatch) use no ECDSA check, but each still counts against the layer, referrer and
byte bounds below. A well-formed signature over a correct payload made by an untrusted key also uses an ECDSA
check, and such a signature costs a pusher nothing to make. Signature artifacts are writable by anyone who may
push to the repository, so when any bound is reached before the valid signature, the search stops and the result
is `Inconclusive`: retryable, the image stays held. It is never a rejection and never a release.

## Bounds

| Bound | Value |
|---|---|
| Payload or bundle blob | 256 KiB (`payload::MAX_PAYLOAD_BYTES`) |
| Signature manifest (`.sig` tag or referrer) | 1 MiB (`verifier::MAX_MANIFEST_BYTES`) |
| Referrers examined per image | 256 (`MAX_REFERRERS`); the source is asked for one more, to detect a longer list |
| Signature layers examined per manifest, cheap rejections included | 256 (`MAX_LAYERS_PER_MANIFEST`) |
| ECDSA checks per signature manifest | 64 (`MAX_SIGNATURE_CHECKS_PER_MANIFEST`), so a flooded `.sig` tag cannot use up the referrers' budget |
| ECDSA checks per image | 512 (`MAX_SIGNATURE_CHECKS`); each check tries every trusted key |
| DSSE signatures tried per envelope | 16 (`payload::MAX_ENVELOPE_SIGNATURES`) |
| Bytes read from storage per image (signature manifests and blobs) | 16 MiB (`MAX_BYTES_READ`), so at most 64 full-size payloads or thousands of real ones |
| Signature layers examined per image, cheap rejections included | 1024 (`MAX_LAYERS_PER_IMAGE`) |
| Failures kept in an error | 32 (`MAX_RECORDED_FAILURES`); the rest are counted in `more_failures`, and the bound that stopped the search is always the last one shown |

Within one verification, each blob digest is read, size-checked and hashed at most once, and its parsed payload or
bundle is kept. Layers that repeat a blob cost no further read. A payload with the same signature, or a bundle,
that already failed every trusted key is not checked again. So the worst case of one verification is bounded by
the byte and layer budgets, not by referrers × layers × payload size.

Sizes are checked before any byte is hashed or parsed. Every descriptor must state its size: a layer without
`size`, or a `ReferrerDescriptor` whose `size` is `None`, is refused. An adapter must never fill in 0 for a size it
does not know. The `SignatureSource` methods take a `max_bytes` (or
`max_entries`), so an adapter can stop reading early: for a larger object it may return the first `max_bytes + 1`
bytes, which are refused as too large. Every string taken from registry content that appears in an error (a
payload field, a media type, a parser message) is cut to 120 characters, with characters outside printable ASCII
replaced by `?`. Failure locations name only the `.sig` tag, validated digests and positions.

## Obligations of the storage adapter (phase 2)

The `SignatureSource` that the OCI storage implements must:

- **List referrers in a stable, defender-safe order:** oldest first, by the time the referrer was pushed, with ties
  broken by digest. A signature CI pushed right after the image is then reached before junk pushed later, and
  two checks of the same image examine the same candidates.
- **Never cut the referrers list short silently.** Return every referrer up to `max_entries` (the verifier asks for
  one more than it examines, to detect a longer list). If the storage cannot list them all, for example because a
  page fails, return `SourceError` rather than a partial list. A short list is undetectable, and `Rejected` means
  "every signature was examined".
- **Return `None` only for an object that does not exist.** A storage error is `SourceError`, which is retryable.
- **Fill in every descriptor `size`** from the stored manifest, and honour `max_bytes` (it may stop reading at
  `max_bytes + 1`).

### Remaining risk: a flood keeps an image held

The bounds stop a pusher from making a verification expensive, but not from making it inconclusive. Ways to do
that include:

- filling a signature manifest with 64 well-formed signatures from an untrusted key ahead of the real one;
- pushing enough referrers to use up the per-image budgets;
- listing a blob that never arrives.

The result is `Inconclusive`: the image stays held, which is retryable and visible, and is never released. This is
an availability problem, not a false accept. It can only be closed by who may push, which is the staging push
restriction: staging repositories writable only by the CI publish identity, never by humans. A legacy `.sig` tag
is also mutable, so a pusher can replace it; prefer the referrer layout in the release lane.

## Test fixtures

`backend/src/services/ci_signature/testdata/` holds what cosign v3.1.3 wrote for one image. It contains only
public keys, manifests, payloads and signatures. No private key is committed. To make them again:

```bash
docker run -d --rm --name reg -p 127.0.0.1:5055:5000 registry:2
crane copy docker.io/library/busybox:1.36 localhost:5055/acme/app:v1 --insecure
D=$(crane digest localhost:5055/acme/app:v1 --insecure)
COSIGN_PASSWORD= cosign generate-key-pair
flags="--key cosign.key --tlog-upload=false --use-signing-config=false --allow-insecure-registry --allow-http-registry -y"
COSIGN_PASSWORD= cosign sign $flags localhost:5055/acme/app@$D                                 # bundle referrer
COSIGN_PASSWORD= cosign sign $flags --new-bundle-format=false localhost:5055/acme/app@$D       # .sig tag
COSIGN_PASSWORD= COSIGN_EXPERIMENTAL=1 cosign sign $flags --new-bundle-format=false \
  --registry-referrers-mode=oci-1-1 localhost:5055/acme/app@$D                                 # simple-signing referrer
# Save the manifests and blobs with `crane manifest` / `crane blob`, then delete the private key:
rm cosign.key
```

Tests that need signatures the CLI cannot be made to produce, such as another type, another digest, a key
rotation or a flood, sign with a P-256 key generated during the test run. Run them with
`scripts/dev/t backend/src/services/ci_signature/tests.rs` (shard `services-1`).

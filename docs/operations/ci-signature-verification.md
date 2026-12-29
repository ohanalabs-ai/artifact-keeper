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

  A key that is not P-256 (P-384, RSA, Ed25519) makes the trust root fail to build, so a bad configuration
  shows up at start-up.
- `CosignVerifier` reads the signature artifacts of the image in the same repository through a
  `SignatureSource`, which the OCI storage implements. It checks every blob and by-digest manifest against its
  digest. A verified signature gives a `Verdict`: the layout, the signature manifest, the index and
  fingerprint (`sha256:` of the DER public key) of the key that matched, and the checked claims.

## Supported cosign layouts

Checked against cosign v3.1.3, run against a local `registry:2`:

| Layout | Written by | What is checked |
|---|---|---|
| `legacy_tag`: tag `sha256-<hex>.sig`, an image manifest with `application/vnd.dev.cosign.simplesigning.v1+json` layers | cosign v1/v2 by default; v3 with `--new-bundle-format=false` | Base64 DER ECDSA signature in the layer annotation `dev.cosignproject.cosign/signature`, over the exact layer bytes. The payload must have `critical.type == "cosign container image signature"` and `critical.image.docker-manifest-digest == <digest>`. |
| `referrer_simple_signing`: OCI 1.1 referrer, artifact type `application/vnd.dev.cosign.artifact.sig.v1+json` | `COSIGN_EXPERIMENTAL=1 cosign sign --new-bundle-format=false --registry-referrers-mode=oci-1-1` | The same checks, and the manifest's `subject` must be the image. |
| `referrer_sigstore_bundle`: OCI 1.1 referrer, artifact type `application/vnd.dev.sigstore.bundle.v0.3+json` | cosign v3 by default | The bundle's DSSE envelope: an ECDSA signature over `PAE(payloadType, payload)`, with `payloadType == application/vnd.in-toto+json`. The in-toto statement has `predicateType == https://sigstore.dev/cosign/sign/v1` and exactly one subject with `digest.sha256 == <hex>`. The manifest's `subject` must be the image. |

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
| `Rejected { failures }` | signatures exist, but none verifies. Each failure says why: `NoMatchingKey` (a wrong key or a modified payload), `DigestMismatch`, `WrongType`, `MalformedSignature`, `MalformedPayload`, `UnsupportedBundle`, `PayloadTooLarge` | no |
| `NoTrustedKeys` | the trust root has no keys for the organisation | no |
| `Trust(UnknownOrg / InvalidKey)` | the organisation is not configured | no |
| `Trust(Unavailable)`, `Source` | the key source or the storage could not be read | yes |

One valid signature is enough. Invalid signatures next to it do not hide it.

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

Tests that need signatures the CLI cannot be made to produce, such as another type, another digest or a key
rotation, sign with a P-256 key generated during the test run. Run them with
`scripts/dev/t backend/src/services/ci_signature/tests.rs` (shard `services-1`).

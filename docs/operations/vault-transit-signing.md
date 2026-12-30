# Signing keys held in HashiCorp Vault Transit

A signing key can live in Postgres (`provider = local`, the default) or in Vault Transit (`provider = vault_transit`).
With Transit, Keeper never holds the private key. It sends a SHA-256 or SHA-512 digest to `transit/sign`, which signs it with
`prehashed`, `pkcs1v15` and the pinned key version. Every signature is then in Vault's audit log.

The signature is RSA PKCS#1 v1.5, the same bytes a local key with the same key material would produce, so verification is
unchanged. Verification always uses the public key Keeper stores; it never calls Vault.

## What is covered

- Every raw-RSA signing path: artifact signatures (`POST /api/v1/signing/artifacts/{id}/sign`, which the promotion
  `require_signature` rule trusts), APK and Hex registry metadata, and the other RSA metadata signatures.
- Not OpenPGP (APT and RPM). `gpg` keys stay `local`.

## Configuration

Set these as environment variables only. There are no secrets: Keeper logs in with the pod's projected ServiceAccount token.

| Variable | Default |
|---|---|
| `SIGNING_VAULT_ADDR` | unset: Vault signing is off, and signing with a `vault_transit` key returns 503 |
| `SIGNING_VAULT_K8S_ROLE` | required when `SIGNING_VAULT_ADDR` is set |
| `SIGNING_VAULT_TRANSIT_MOUNT` | `transit` |
| `SIGNING_VAULT_K8S_AUTH_MOUNT` | `kubernetes` |
| `SIGNING_VAULT_K8S_TOKEN_PATH` | `/var/run/secrets/kubernetes.io/serviceaccount/token` |

The Vault policy needs only:

```hcl
path "transit/sign/<key>"   { capabilities = ["update"] }
path "transit/sign/<key>/*" { capabilities = ["update"] }
path "transit/keys/<key>"   { capabilities = ["read"] }
```

The key must be an RSA Transit key; `rsa-4096` is the size the tests cover. Keep it `exportable: false`.

## Registering a key

Admin only:

```http
POST /api/v1/signing/keys
{ "name": "content-v1", "provider": "vault_transit",
  "kms_uri": "hashivault://<key>", "kms_key_version": 1,
  "repository_id": "<optional>" }
```

Keeper reads the public key for that version from `transit/keys/<key>` and stores it. Each Transit key version gets its own
row:

- Registering a **newer** version rotates to it: `rotated_from` is set and signing configs are repointed.
- Registering the same or an older version returns 409.
- `POST /api/v1/signing/keys/{id}/rotate` returns 409 for a `vault_transit` key. Rotate in Vault
  (`vault write -f transit/keys/<key>/rotate`), then register the new version.

## Failure

Signing fails closed. If Vault is unset, unreachable or refuses, the request returns 503, never a fallback to a local key.
The Vault token is renewed in-process at two thirds of its lease. Keeper logs in again once if Vault answers 403.

## Database

Migration 509 adds `provider`, `kms_uri` and `kms_key_version`, and makes `private_key_enc` nullable. A check constraint
requires key material for each provider. The migration only adds columns and constraints.

To roll back:

1. Delete the `vault_transit` rows.
2. Drop the constraint and the three columns.
3. Restore `NOT NULL` on `private_key_enc`.

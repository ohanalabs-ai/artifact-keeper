-- Migration 509: signing keys whose private half lives in a KMS.
--
-- A `signing_keys` row can now name where its private key is held:
--
--   provider        -- 'local' (the private key is `private_key_enc`, encrypted
--       with the app secret, exactly as before) or 'vault_transit' (the private
--       key never leaves HashiCorp Vault's Transit engine; Keeper sends Transit
--       a digest and stores only the public half).
--   kms_uri         -- 'hashivault://<transit key name>' for a vault_transit row.
--   kms_key_version -- the Transit key version this row signs with. One row per
--       Transit key version: every sign call pins it, so a Transit rotation
--       (done in Vault's configuration, never by Keeper) cannot silently change
--       which public key a signature verifies against.
--
-- `private_key_enc` becomes nullable: a vault_transit row has no private
-- material in this database. The table CHECK keeps every local row holding one,
-- and every vault_transit row naming its Transit key and version.
--
-- Expand-only and backwards compatible. Every existing row gets
-- provider = 'local' from the non-volatile default (catalog-only since PG 11),
-- and the previous release's INSERTs, which name neither new column and always
-- write private_key_enc, satisfy the CHECK. signing_keys holds a handful of rows
-- per repository and is not in the migration-safety HOT_TABLES set, so the
-- validating ADD CONSTRAINT is cheap. A replica on the previous release reads
-- these rows with `SELECT *` into a struct whose private_key_enc is NOT NULL: it
-- fails on a vault_transit row only, and only once one is registered, which
-- needs this release. Down path: delete the vault_transit rows, then drop the
-- constraint and the three columns and restore NOT NULL.

ALTER TABLE signing_keys
    ADD COLUMN IF NOT EXISTS provider VARCHAR(20) NOT NULL DEFAULT 'local'
        CHECK (provider IN ('local', 'vault_transit')),
    ADD COLUMN IF NOT EXISTS kms_uri TEXT,
    ADD COLUMN IF NOT EXISTS kms_key_version INT,
    ALTER COLUMN private_key_enc DROP NOT NULL;

ALTER TABLE signing_keys
    ADD CONSTRAINT signing_keys_provider_material_check CHECK (
        (provider <> 'local' OR private_key_enc IS NOT NULL)
        AND (
            provider <> 'vault_transit'
            OR (kms_uri IS NOT NULL AND kms_key_version IS NOT NULL AND kms_key_version > 0)
        )
    );

COMMENT ON COLUMN signing_keys.provider IS
    'Where the private key is held: local (private_key_enc) or vault_transit (Vault Transit, never exported)';
COMMENT ON COLUMN signing_keys.kms_uri IS
    'hashivault://<transit key> for a vault_transit key; NULL for local';
COMMENT ON COLUMN signing_keys.kms_key_version IS
    'Transit key version pinned on every sign call; one row per version';

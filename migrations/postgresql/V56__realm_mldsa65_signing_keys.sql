-- Opt-in FIPS 204 ML-DSA-65 post-quantum signing keys per realm.
-- Existing realms continue using RS256 and EdDSA seamlessly; columns are nullable.

ALTER TABLE realm_signing_keys
    ADD COLUMN IF NOT EXISTS ml_dsa_65_private_pem TEXT,
    ADD COLUMN IF NOT EXISTS ml_dsa_65_kid TEXT,
    ADD COLUMN IF NOT EXISTS ml_dsa_65_public_key TEXT;

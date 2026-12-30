ALTER TABLE applications ADD COLUMN oidc_es256 BOOLEAN NOT NULL DEFAULT 0
    CHECK (oidc_es256 = 0 OR (app_type = 'oidc' AND oidc_es256 = 1));

-- Concurrent startup must publish the same P-256 signing key.
CREATE UNIQUE INDEX keys_oidc_es256 ON keys(name) WHERE name = 'oidc-es256';

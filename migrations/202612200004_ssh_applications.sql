-- Each SSH host authenticates as one application. Rotation replaces the only
-- accepted digest. Revocation leaves the account mappings intact.
ALTER TABLE applications ADD COLUMN ssh_token_hash TEXT;
CREATE UNIQUE INDEX applications_ssh_token ON applications(ssh_token_hash)
    WHERE ssh_token_hash IS NOT NULL;

CREATE TABLE ssh_account_mappings (
    id BLOB PRIMARY KEY NOT NULL,
    application_id BLOB NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
    user_id BLOB NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    account TEXT NOT NULL,
    UNIQUE (application_id, account, user_id)
);
CREATE INDEX ssh_account_mappings_user ON ssh_account_mappings(user_id);

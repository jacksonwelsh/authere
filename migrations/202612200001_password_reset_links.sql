CREATE TABLE password_reset_links (
    user_id BLOB PRIMARY KEY NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash TEXT UNIQUE NOT NULL,
    expires_at INTEGER NOT NULL
);

-- A password change through any path invalidates outstanding links.
CREATE TRIGGER invalidate_password_reset_link
AFTER UPDATE OF value ON authenticators WHEN OLD.type = 'password'
BEGIN
    DELETE FROM password_reset_links WHERE user_id = OLD.owner_id;
END;

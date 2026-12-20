-- Usernames are ASCII. Keep their original spelling and reject case collisions,
-- including any already present when upgrading.
CREATE UNIQUE INDEX idx_users_username_nocase ON users(username COLLATE NOCASE);

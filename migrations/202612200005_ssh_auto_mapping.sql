ALTER TABLE applications ADD COLUMN ssh_auto_mapping TEXT NOT NULL DEFAULT 'off'
    CHECK (ssh_auto_mapping IN ('off', 'ssh', 'sftp'));
ALTER TABLE ssh_account_mappings ADD COLUMN source TEXT NOT NULL DEFAULT 'manual'
    CHECK (source IN ('manual', 'ssh', 'sftp'));

-- Only the first owner of an unchanged name can receive a new automatic grant.
-- Never cascade reservations away when an identity is deleted or renamed.
CREATE TABLE ssh_login_names (
    name TEXT PRIMARY KEY COLLATE NOCASE NOT NULL,
    owner BLOB REFERENCES users(id) ON DELETE SET NULL
);

-- Prior profile edits do not always record the old username. Be conservative
-- about modified identities and reserve historic names present in the audit log.
INSERT INTO ssh_login_names(name)
SELECT DISTINCT json_extract(details, '$.username') COLLATE NOCASE
FROM audit_log
WHERE event_type IN ('admin_create_user','user_created','user_updated','admin_update_user')
  AND json_valid(details) AND json_type(details,'$.username')='text'
  AND NOT EXISTS (
    SELECT 1 FROM users WHERE users.id=audit_log.user_id
      AND users.username=json_extract(details,'$.username')
      AND event_type IN ('admin_create_user','user_created')
  );
INSERT OR IGNORE INTO ssh_login_names(name,owner)
SELECT username, CASE WHEN created_at=updated_at THEN id END FROM users;

CREATE TRIGGER ssh_register_name AFTER INSERT ON users BEGIN
    INSERT INTO ssh_login_names(name,owner) VALUES(NEW.username,NEW.id)
    ON CONFLICT(name) DO NOTHING;
END;
CREATE TRIGGER ssh_retire_names AFTER UPDATE OF username ON users
WHEN OLD.username != NEW.username BEGIN
    UPDATE ssh_login_names SET owner=NULL WHERE name=OLD.username;
    INSERT INTO ssh_login_names(name) VALUES(NEW.username)
    ON CONFLICT(name) DO UPDATE SET owner=NULL;
END;

-- Reserve both sides of every grant, including past manual removals. Neither
-- re-adding a key nor reusing an old login can undo an admin's revocation.
CREATE TABLE ssh_mapping_history (
    application_id BLOB NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
    account TEXT COLLATE NOCASE NOT NULL,
    user_id BLOB REFERENCES users(id) ON DELETE SET NULL
);
CREATE INDEX ssh_mapping_history_account ON ssh_mapping_history(application_id,account);
CREATE INDEX ssh_mapping_history_user ON ssh_mapping_history(application_id,user_id);
INSERT INTO ssh_mapping_history
SELECT application_id,account,user_id FROM ssh_account_mappings
UNION
SELECT a.id,json_extract(l.details,'$.account'),l.user_id
FROM audit_log l JOIN applications a
  ON a.app_type='ssh' AND lower(hex(a.id))=replace(json_extract(l.details,'$.application_id'),'-','')
WHERE l.event_type IN ('ssh_mapping_added','ssh_mapping_removed')
  AND json_valid(l.details) AND json_type(l.details,'$.account')='text';

CREATE TRIGGER ssh_record_mapping AFTER INSERT ON ssh_account_mappings BEGIN
    INSERT INTO ssh_mapping_history VALUES(NEW.application_id,NEW.account,NEW.user_id);
END;

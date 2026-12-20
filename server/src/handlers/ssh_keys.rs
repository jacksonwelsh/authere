use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::{Extension, Json};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use ssh_key::{HashAlg, PublicKey, public::KeyData};
use subtle::ConstantTimeEq;
use utoipa::ToSchema;
use uuid::Uuid;

use super::ssh_apps::AutoMapping;
use crate::AppState;
use crate::application::hash_secret;
use crate::audit::{AuditContext, AuditEventType, audit};
use crate::auth_middleware::AuthUser;
use crate::errors::AppError;
use crate::role::UserRole;

const MAX_KEYS: i64 = 20;

#[derive(Deserialize, ToSchema)]
pub struct AddSshKey {
    pub name: String,
    pub public_key: String,
}

#[derive(Debug, Serialize, ToSchema, sqlx::FromRow)]
pub struct SshKey {
    pub id: Uuid,
    pub name: String,
    pub public_key: String,
    pub fingerprint: String,
    pub created_at: i64,
}

fn parse_key(input: &str) -> Result<(String, String), AppError> {
    let invalid = || {
        AppError::InputError(vec![
            "Paste one OpenSSH public key from a .pub file, without authorized_keys options."
                .into(),
        ])
    };
    let line = input.trim();
    if input.len() > 8192 || line.chars().any(|c| c.is_control() && c != '\t') {
        return Err(invalid());
    }

    // Discard comments before parsing. Only the library's re-encoded key may reach sshd.
    let mut fields = line.split_ascii_whitespace();
    let algorithm = fields.next().ok_or_else(invalid)?;
    let data = fields.next().ok_or_else(invalid)?;
    let key = PublicKey::from_openssh(&format!("{algorithm} {data}")).map_err(|_| invalid())?;
    match key.key_data() {
        KeyData::Ed25519(_)
        | KeyData::Ecdsa(_)
        | KeyData::SkEd25519(_)
        | KeyData::SkEcdsaSha2NistP256(_) => {}
        // key_size() rounds up to whole bytes. Count the high byte's unused bits.
        KeyData::Rsa(rsa) if rsa.key_size() - rsa.n().as_bytes()[0].leading_zeros() >= 2048 => {}
        _ => {
            return Err(AppError::InputError(vec![
                "Use Ed25519, ECDSA, a FIDO security key, or RSA with at least 2048 bits.".into(),
            ]));
        }
    }
    Ok((
        key.to_openssh().map_err(|_| invalid())?,
        key.fingerprint(HashAlg::Sha256).to_string(),
    ))
}

#[utoipa::path(
    get, path = "/api/me/ssh-keys", tag = "ssh_keys",
    responses((status = 200, body = [SshKey]), (status = 401, description = "Authentication required"))
)]
pub async fn list_ssh_keys(
    State(state): State<AppState>,
    auth: AuthUser,
) -> Result<Json<Vec<SshKey>>, AppError> {
    let keys = sqlx::query_as(
        "SELECT id, name, public_key, fingerprint, created_at FROM ssh_keys
         WHERE user_id = ? ORDER BY created_at DESC, id DESC",
    )
    .bind(auth.user_id)
    .fetch_all(&state.db_pool)
    .await?;
    Ok(Json(keys))
}

#[utoipa::path(
    post, path = "/api/me/ssh-keys", tag = "ssh_keys", request_body = AddSshKey,
    responses(
        (status = 201, body = SshKey),
        (status = 400, description = "Invalid name or public key"),
        (status = 401, description = "Authentication required"),
        (status = 409, description = "Duplicate key or account limit reached")
    )
)]
pub async fn add_ssh_key(
    State(state): State<AppState>,
    ctx: AuditContext,
    auth: AuthUser,
    Json(input): Json<AddSshKey>,
) -> Result<(StatusCode, Json<SshKey>), AppError> {
    let name = input.name.trim();
    if name.is_empty() || name.chars().count() > 100 || name.chars().any(char::is_control) {
        return Err(AppError::InputError(vec![
            "Enter a key name between 1 and 100 characters.".into(),
        ]));
    }
    let (public_key, fingerprint) = parse_key(&input.public_key)?;
    let mut tx = state.db_pool.begin().await?;
    // Check the per-user limit in the same write to serialize concurrent additions.
    let key: SshKey = sqlx::query_as(
        "INSERT INTO ssh_keys (id, user_id, name, public_key, fingerprint)
         SELECT ?, ?, ?, ?, ? WHERE (SELECT count(*) FROM ssh_keys WHERE user_id = ?) < ?
         RETURNING id, name, public_key, fingerprint, created_at",
    )
    .bind(Uuid::now_v7())
    .bind(auth.user_id)
    .bind(name)
    .bind(public_key)
    .bind(fingerprint)
    .bind(auth.user_id)
    .bind(MAX_KEYS)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|err| {
        if err
            .as_database_error()
            .is_some_and(|e| e.is_unique_violation())
        {
            AppError::UniqueError("This SSH key is already registered.".into())
        } else {
            err.into()
        }
    })?
    .ok_or_else(|| AppError::UniqueError(format!("You can register up to {MAX_KEYS} SSH keys.")))?;

    audit(AuditEventType::SshKeyCreated)
        .user(auth.user_id)
        .ctx(&ctx)
        .details(json!({ "ssh_key_id": key.id, "fingerprint": key.fingerprint }))
        .save(&mut tx)
        .await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(key)))
}

#[utoipa::path(
    delete, path = "/api/me/ssh-keys/{id}", tag = "ssh_keys",
    params(("id" = Uuid, Path, description = "SSH key ID")),
    responses(
        (status = 204, description = "Removed"),
        (status = 401, description = "Authentication required"),
        (status = 404, description = "Key not found")
    )
)]
pub async fn delete_ssh_key(
    State(state): State<AppState>,
    ctx: AuditContext,
    auth: AuthUser,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, AppError> {
    let mut tx = state.db_pool.begin().await?;
    let fingerprint: String = sqlx::query_scalar(
        "DELETE FROM ssh_keys WHERE id = ? AND user_id = ? RETURNING fingerprint",
    )
    .bind(id)
    .bind(auth.user_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(AppError::NotFound)?;
    audit(AuditEventType::SshKeyDeleted)
        .user(auth.user_id)
        .ctx(&ctx)
        .details(json!({ "ssh_key_id": id, "fingerprint": fingerprint }))
        .save(&mut tx)
        .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Clone)]
pub struct LookupToken(Option<[u8; 32]>);

impl LookupToken {
    pub fn new(token: Option<&str>) -> Self {
        let Some(token) = token else {
            return Self(None);
        };
        if token.len() < 32 || !token.bytes().all(|b| b.is_ascii_graphic()) {
            tracing::warn!(
                "SSH lookup disabled: AUTHERE_SSH_LOOKUP_TOKEN needs at least 32 visible ASCII characters without spaces"
            );
            return Self(None);
        }
        Self(Some(Sha256::digest(token).into()))
    }

    fn authorize(&self, headers: &HeaderMap) -> Result<(), AppError> {
        let expected = self.0.as_ref().ok_or(AppError::NotFound)?;
        let token = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .ok_or(AppError::AuthenticationRequired)?;
        if !bool::from(expected.ct_eq(&Sha256::digest(token))) {
            return Err(AppError::AuthenticationRequired);
        }
        Ok(())
    }
}

pub fn service_routes(lookup: LookupToken) -> utoipa_axum::router::OpenApiRouter<AppState> {
    use utoipa_axum::{router::OpenApiRouter, routes};
    OpenApiRouter::new()
        .routes(routes!(authorized_keys))
        .routes(routes!(authorize_key))
        .layer(axum::extract::DefaultBodyLimit::max(16 * 1024))
        .layer(Extension(lookup))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct KeyOffer {
    /// Host assertion, omitted for manual mappings. Never accept this from the SSH client.
    pub auto_mapping: Option<HostCheck>,
    /// The exact target account on the SSH host, independent of Authere usernames.
    pub username: String,
    pub public_key: String,
}

#[derive(Clone, Copy, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum HostCheck {
    SshAllowlisted,
    SftpVacant,
    SftpExisting,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct KeyOwner {
    pub user_id: Uuid,
    pub username: String,
    pub roles: Vec<String>,
}

#[derive(sqlx::FromRow)]
struct HostPolicy {
    id: Uuid,
    slug: String,
    enabled: bool,
    ssh_auto_mapping: AutoMapping,
    // Malformed role policy must never deserialize as unrestricted access.
    required_roles: sqlx::types::Json<Vec<String>>,
}

enum Decision {
    Allow(KeyOwner),
    Deny(&'static str),
}

impl HostPolicy {
    async fn decide(
        &self,
        account: &str,
        key: &str,
        check: Option<HostCheck>,
        ctx: &AuditContext,
        conn: &mut sqlx::SqliteConnection,
    ) -> Result<Decision, AppError> {
        // Automatic grants always require cooperation from the host, including
        // on subsequent logins. An old helper can only use manual mappings.
        let source = match (self.ssh_auto_mapping, check) {
            (AutoMapping::Ssh, Some(HostCheck::SshAllowlisted)) => Some("ssh"),
            (AutoMapping::Sftp, Some(HostCheck::SftpVacant | HostCheck::SftpExisting)) => {
                Some("sftp")
            }
            _ => None,
        };
        // Two accounts can register the same public key. Never guess which
        // identity is connecting when both are mapped to this local account.
        let users: Vec<(Uuid, String)> = sqlx::query_as(
            "SELECT u.id, u.username FROM ssh_account_mappings m
             JOIN users u ON u.id = m.user_id
             JOIN ssh_keys k ON k.user_id = u.id
             WHERE m.application_id = ? AND m.account = ? AND u.active = 1
               AND k.public_key = ? AND (m.source = 'manual' OR m.source = ?) LIMIT 2",
        )
        .bind(self.id)
        .bind(account)
        .bind(key)
        .bind(source)
        .fetch_all(&mut *conn)
        .await?;
        let (id, username, create) = match users.as_slice() {
            [(id, username)] => (*id, username.clone(), None),
            [] => {
                let Some(source) = source else {
                    return Ok(Decision::Deny("no_active_mapping_for_key"));
                };
                if matches!(check, Some(HostCheck::SftpExisting))
                    || !account.as_bytes()[0].is_ascii_alphabetic()
                    || matches!(
                        account.to_ascii_lowercase().as_str(),
                        "root"
                            | "admin"
                            | "administrator"
                            | "nobody"
                            | "daemon"
                            | "bin"
                            | "sys"
                            | "www-data"
                            | "sshd"
                            | "authere"
                            | "filedrop"
                            | "filedrop-sftp"
                    )
                {
                    return Ok(Decision::Deny("protected_account"));
                }
                // Require exact spelling, the original owner's ID and a matching
                // active key. Historical collisions are checked case-insensitively.
                let candidate: Option<Uuid> = sqlx::query_scalar(
                    "SELECT u.id FROM users u
                     JOIN ssh_login_names n ON n.owner = u.id AND n.name = u.username
                     JOIN ssh_keys k ON k.user_id = u.id
                     WHERE u.active = 1 AND u.username = ? COLLATE BINARY AND k.public_key = ?
                       AND NOT EXISTS (SELECT 1 FROM ssh_mapping_history h
                         WHERE h.application_id = ? AND (h.account = u.username OR h.user_id = u.id))"
                )
                .bind(account)
                .bind(key)
                .bind(self.id)
                .fetch_optional(&mut *conn).await?;
                let Some(id) = candidate else {
                    return Ok(Decision::Deny("automatic_mapping_ineligible"));
                };
                (id, account.to_owned(), Some(source))
            }
            _ => return Ok(Decision::Deny("ambiguous_key")),
        };
        let roles = UserRole::get_for_user(id, conn).await?;
        let permitted = self.required_roles.is_empty()
            || self
                .required_roles
                .iter()
                .any(|required| match Uuid::parse_str(required) {
                    Ok(id) => roles.iter().any(|role| role.role_id == id),
                    Err(_) => roles.iter().any(|role| role.role_name == *required),
                });
        if !permitted {
            return Ok(Decision::Deny("missing_role"));
        }
        if let Some(source) = create {
            sqlx::query(
                "INSERT INTO ssh_account_mappings(id, application_id, account, user_id, source)
                         VALUES(?, ?, ?, ?, ?)",
            )
            .bind(Uuid::now_v7())
            .bind(self.id)
            .bind(account)
            .bind(id)
            .bind(source)
            .execute(&mut *conn)
            .await?;
            audit(AuditEventType::SshMappingAdded)
                .user(id)
                .ctx(ctx)
                .details(json!({"application_id": self.id, "account": account, "source": source}))
                .save(conn)
                .await?;
        }
        let mut roles: Vec<_> = roles.into_iter().map(|r| r.role_name).collect();
        roles.sort();
        Ok(Decision::Allow(KeyOwner {
            user_id: id,
            username,
            roles,
        }))
    }
}

/// Check the offered key for the local account on the server identified by the
/// bearer token. The SSH server must still verify the signature.
#[utoipa::path(
    post, path = "/api/ssh/authorize", tag = "ssh_keys", request_body = KeyOffer,
    responses(
        (status = 200, description = "Authorized owner and current roles", body = KeyOwner),
        (status = 400, description = "Malformed or oversized key offer"),
        (status = 401, description = "SSH application token required"),
        (status = 403, description = "Key not authorized")
    )
)]
pub async fn authorize_key(
    State(state): State<AppState>,
    ctx: AuditContext,
    headers: HeaderMap,
    offer: Result<Json<KeyOffer>, axum::extract::rejection::JsonRejection>,
) -> Result<Json<KeyOwner>, AppError> {
    let secret = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .filter(|v| v.len() == 64 && v.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or(AppError::AuthenticationRequired)?;

    let digest = hash_secret(secret);
    // Serialize first-use checks with mapping removals and concurrent key offers.
    // Verify before requesting SQLite's write lock, then recheck in the snapshot.
    let mut tx = if matches!(
        offer.as_ref().ok().and_then(|o| o.auto_mapping),
        Some(HostCheck::SftpVacant | HostCheck::SshAllowlisted)
    ) {
        sqlx::query_scalar::<_, i64>(
            "SELECT 1 FROM applications WHERE app_type='ssh' AND ssh_token_hash=?",
        )
        .bind(&digest)
        .fetch_optional(&state.db_pool)
        .await?
        .ok_or(AppError::AuthenticationRequired)?;
        state.db_pool.begin_with("BEGIN IMMEDIATE").await?
    } else {
        state.db_pool.begin().await?
    };
    let host: HostPolicy = sqlx::query_as(
        "SELECT id, slug, enabled, required_roles, ssh_auto_mapping FROM applications
         WHERE app_type = 'ssh' AND ssh_token_hash = ?",
    )
    .bind(digest)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(AppError::AuthenticationRequired)?;
    let Json(offer) =
        offer.map_err(|_| AppError::InputError(vec!["Invalid SSH key offer".into()]))?;
    let account = super::ssh_apps::valid_account(&offer.username).then_some(offer.username);
    let parsed = parse_key(&offer.public_key).ok();
    let decision = match (&account, &parsed) {
        _ if !host.enabled => Decision::Deny("disabled_application"),
        (None, _) => Decision::Deny("invalid_account"),
        (_, None) => Decision::Deny("invalid_key"),
        (Some(account), Some((key, _))) => {
            host.decide(account, key, offer.auto_mapping, &ctx, &mut tx)
                .await?
        }
    };
    tx.commit().await?;

    // A key offer can precede proof of possession. Record the policy decision,
    // never a successful login, the bearer token, or the submitted key text.
    let mut details = json!({
        "application_id": host.id, "slug": host.slug, "account": account,
        "fingerprint": parsed.map(|(_, fingerprint)| fingerprint),
    });
    let (event, response) = match decision {
        Decision::Allow(owner) => (
            audit(AuditEventType::SshAuthorizationSuccess).user(owner.user_id),
            Ok(Json(owner)),
        ),
        Decision::Deny(reason) => {
            details["reason"] = json!(reason);
            (
                audit(AuditEventType::SshAuthorizationDenied),
                Err(AppError::Forbidden),
            )
        }
    };
    let mut conn = state.db_pool.acquire().await?;
    event.ctx(&ctx).details(details).save(&mut conn).await?;
    response
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LookupQuery {
    // Users can rename themselves. SSH hosts can pin a username to a known account.
    pub user_id: Option<Uuid>,
}

/// Requires the dedicated SSH lookup bearer token. Returns one key per line.
#[utoipa::path(
    get, path = "/api/ssh/authorized-keys/{username}", tag = "ssh_keys",
    params(
        ("username" = String, Path, description = "Case-insensitive Authere username"),
        ("user_id" = Option<Uuid>, Query, description = "Require this account ID for the username")
    ),
    responses(
        (status = 200, body = String, content_type = "text/plain"),
        (status = 401, description = "SSH lookup token required"),
        (status = 404, description = "SSH lookup disabled")
    )
)]
pub async fn authorized_keys(
    State(state): State<AppState>,
    Extension(token): Extension<LookupToken>,
    headers: HeaderMap,
    Path(username): Path<String>,
    Query(query): Query<LookupQuery>,
) -> Result<String, AppError> {
    token.authorize(&headers)?;
    let keys: Vec<String> = sqlx::query_scalar(
        "SELECT k.public_key FROM ssh_keys k JOIN users u ON u.id = k.user_id
         WHERE u.active = 1 AND u.username = ? COLLATE NOCASE AND (? IS NULL OR u.id = ?)
         ORDER BY k.created_at DESC, k.id DESC",
    )
    .bind(username)
    .bind(query.user_id)
    .bind(query.user_id)
    .fetch_all(&state.db_pool)
    .await?;
    let mut output = String::new();
    for key in keys {
        output.push_str(&key);
        output.push('\n');
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIL08DqMihGzb4vG20AMRwZbmLSmZfsM5NlYuG7aPM2VK";

    #[test]
    fn normalizes_openssh_input_and_matches_ssh_keygen() {
        let (key, fingerprint) = parse_key(&format!("  {KEY} user@host\r\n")).unwrap();
        assert_eq!(key, KEY);
        assert_eq!(
            fingerprint,
            "SHA256:erPCcQ8bLSiy8HdZOi7uh32j+RZ5Ny7YPD7dXpMNVaE"
        );
    }

    #[test]
    fn rsa_minimum_accepts_2048_bits_and_above() {
        // Public keys from ssh-keygen -t rsa -b <bits>.
        let small = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQDjNRyn+u0AuvgiNDES/kp5S0EpDRALMixis4cIzLA3lelHNhW77gWwt5ljPKkGPN/CpfudhEtlfr0oZUrI3rUs2nIuJ+TCpjisX/2mU0k+dsI/HvMcCeH9aoEHyCcMTZ+tMFNa34IIOXrFqBsDk1PZgKPTj+Z5On9MwGEKU9RhMw==";
        let minimum = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQDkQqUuGf4GzE9GqXfe/5JRh4Q1KPLtMlKI0+ky+hEs+HeD54VrQAizRP7QoMjPL6q2yh08yJCA/RYbeD2ihzDsxwl4frBlLeJYiIulTOQ9ir6gB14OhBibo5t/cMcYPg/dLBxb/9K5jFCLDUzRmP4tKEIXBk1yOR8wM5vAJRIbPFdLxqDekz6xoYo9GmygTw6Hyjn246WZ+zfs315hkUEkbIvTwuUuYIQ0W7LLmPgfwAom7+TiLAX/lNw3VVOfxXqG9Lsdied2AxBqS7sYaNSUlxXOfmdsVVqZBcM4haz6RoqSHSy2w2i928FlsNAMJ+l1xhV2hwOZ4TOOhqJraLwh";
        let larger = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQC+ZOyGqmLyRAx/S2CD3Xl1KReU1+7IDr8XHVzAH7jQR+NmO3gNgQIxhN0Ppvv6/h88brHv2a08qzT70i00yy0ukbGM/z+2V2j2zufeP8X4tbMO1pQoOLuL8XFeR6E0FGIEXBnaoIGMCdq/+MJMiO8bzaH75fGdQSdGmEgXSzabPVjkVGoZtpyd9+4Vb8eeG7gcJfiaNd/RhenMBQTsjr32S9T1QmoiIHKfkoVzgagpQtRHBGgPXCVCmRumf5MzWgUVhQzQR5Bx14OOx8STSczWsef1Axtcv20yLCSEBShJD4JKYfyKrK3/9gMyD77JIfZJWmbgP2BrZvjEH8KQZBCqZUHxdAhYkmJbM5GmuWQcZvMWvsCTms8Rbn//nZWwvNoFVLi+vtPAYMXJ6u8zGjHn5L6S33BNh+VmPsXuwJoC6OJhSVLX3syZlKVH1+ctbATwwpBq2LnaGRaSbiT/B3It+e1yj+1PL9d1JmMgqxBxZrjy2Ui5NglgrExHiTG/GkE=";
        assert!(matches!(parse_key(small), Err(AppError::InputError(_))));
        assert_eq!(parse_key(minimum).unwrap().0, minimum);
        assert_eq!(parse_key(larger).unwrap().0, larger);
    }

    #[test]
    fn rejects_malformed_keys_options_and_multiple_lines() {
        for input in [
            String::new(),
            "-----BEGIN OPENSSH PRIVATE KEY-----".into(),
            "ssh-ed25519 AAAA".into(),
            KEY.replace("ssh-ed25519", "ssh-rsa"),
            format!("restrict {KEY}"),
            format!("command=\"foo\" {KEY}"),
            format!("{KEY}\n{KEY}"),
            format!("{KEY} comment\r{KEY}"),
            format!("{KEY} {}", "x".repeat(8192)),
        ] {
            assert!(matches!(parse_key(&input), Err(AppError::InputError(_))));
        }
    }

    #[test]
    fn lookup_requires_a_valid_configured_secret() {
        let token = "0123456789abcdef0123456789abcdef";
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            format!("Bearer {token}").parse().unwrap(),
        );
        for value in [
            None,
            Some(""),
            Some(&token[..31]),
            Some("0123456789abcdef 0123456789abcdef"),
        ] {
            assert!(matches!(
                LookupToken::new(value).authorize(&headers),
                Err(AppError::NotFound)
            ));
        }
        let configured = LookupToken::new(Some(token));
        assert!(configured.authorize(&headers).is_ok());
        headers.insert(header::AUTHORIZATION, "Bearer wrong".parse().unwrap());
        assert!(matches!(
            configured.authorize(&headers),
            Err(AppError::AuthenticationRequired)
        ));
    }
}

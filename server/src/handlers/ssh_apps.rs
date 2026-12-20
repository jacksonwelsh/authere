//! Administrator-managed host credentials and explicit local account grants.
use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::SqliteConnection;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::{
    AppState,
    application::generate_client_secret,
    audit::{AuditContext, AuditEventType, audit},
    auth_middleware::AdminUser,
    errors::AppError,
};

#[derive(Serialize, ToSchema, sqlx::FromRow)]
pub struct Mapping {
    pub source: String,
    pub id: Uuid,
    pub account: String,
    pub user_id: Uuid,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewMapping {
    pub account: String,
    pub user_id: Uuid,
}

#[derive(Serialize, ToSchema)]
pub struct SshSettings {
    pub auto_mapping: AutoMapping,
    pub token_active: bool,
    pub mappings: Vec<Mapping>,
}

#[derive(Serialize, ToSchema)]
pub struct IssuedToken {
    pub ssh_token: String,
}

#[utoipa::path(
    get, path = "/api/applications/{id}/ssh", tag = "admin",
    params(("id" = Uuid, Path)),
    responses((status = 200, body = SshSettings), (status = 404, description = "SSH application not found"))
)]
pub async fn settings(
    State(state): State<AppState>,
    _admin: AdminUser,
    Path(id): Path<Uuid>,
) -> Result<Json<SshSettings>, AppError> {
    let mut tx = state.db_pool.begin().await?;
    let (token_active, auto_mapping) = sqlx::query_as(
        "SELECT ssh_token_hash IS NOT NULL, ssh_auto_mapping FROM applications WHERE id = ? AND app_type = 'ssh'",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(AppError::NotFound)?;
    let mappings = sqlx::query_as(
        "SELECT id, account, user_id, source FROM ssh_account_mappings WHERE application_id = ? ORDER BY account, id"
    ).bind(id).fetch_all(&mut *tx).await?;
    tx.commit().await?;
    Ok(Json(SshSettings {
        token_active,
        auto_mapping,
        mappings,
    }))
}

#[derive(Clone, Copy, Deserialize, Serialize, ToSchema, sqlx::Type, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "TEXT", rename_all = "snake_case")]
pub enum AutoMapping {
    Off,
    Ssh,
    Sftp,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct MappingPolicy {
    pub auto_mapping: AutoMapping,
}

#[utoipa::path(
    put, path = "/api/applications/{id}/ssh", tag = "admin",
    params(("id" = Uuid, Path)), request_body = MappingPolicy,
    responses((status = 204, description = "Mapping policy updated"), (status = 404, description = "SSH application not found"))
)]
pub async fn set_policy(
    State(state): State<AppState>,
    ctx: AuditContext,
    admin: AdminUser,
    Path(id): Path<Uuid>,
    Json(policy): Json<MappingPolicy>,
) -> Result<StatusCode, AppError> {
    let mut tx = state.db_pool.begin().await?;
    let result = sqlx::query(
        "UPDATE applications SET ssh_auto_mapping = ?, updated_at = unixepoch()
         WHERE id = ? AND app_type = 'ssh'",
    )
    .bind(policy.auto_mapping)
    .bind(id)
    .execute(&mut *tx)
    .await?;
    if result.rows_affected() == 0 {
        return Err(AppError::NotFound);
    }
    audit(AuditEventType::ApplicationUpdated)
        .actor(admin.0.user_id)
        .ctx(&ctx)
        .details(json!({"application_id": id, "ssh_auto_mapping": policy.auto_mapping}))
        .save(&mut tx)
        .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn set_token(
    id: Uuid,
    hash: Option<String>,
    conn: &mut SqliteConnection,
) -> Result<(), AppError> {
    let changed = sqlx::query(
        "UPDATE applications SET ssh_token_hash = ?, updated_at = unixepoch()
         WHERE id = ? AND app_type = 'ssh'",
    )
    .bind(hash)
    .bind(id)
    .execute(conn)
    .await?;
    if changed.rows_affected() == 0 {
        return Err(AppError::NotFound);
    }
    Ok(())
}

pub(super) async fn issue_token(id: Uuid, conn: &mut SqliteConnection) -> Result<String, AppError> {
    let (token, hash) = generate_client_secret();
    set_token(id, Some(hash), conn).await?;
    Ok(token)
}

/// Replace the credential immediately. The response is the only copy of the new token.
#[utoipa::path(
    post, path = "/api/applications/{id}/ssh/token", tag = "admin",
    params(("id" = Uuid, Path)),
    responses((status = 200, body = IssuedToken), (status = 404, description = "SSH application not found"))
)]
pub async fn rotate_token(
    State(state): State<AppState>,
    ctx: AuditContext,
    admin: AdminUser,
    Path(id): Path<Uuid>,
) -> Result<Json<IssuedToken>, AppError> {
    let mut tx = state.db_pool.begin().await?;
    let ssh_token = issue_token(id, &mut tx).await?;
    audit(AuditEventType::SshTokenRotated)
        .actor(admin.0.user_id)
        .ctx(&ctx)
        .details(json!({"application_id": id}))
        .save(&mut tx)
        .await?;
    tx.commit().await?;
    Ok(Json(IssuedToken { ssh_token }))
}

#[utoipa::path(
    delete, path = "/api/applications/{id}/ssh/token", tag = "admin",
    params(("id" = Uuid, Path)),
    responses((status = 204, description = "Token revoked"), (status = 404, description = "SSH application not found"))
)]
pub async fn revoke_token(
    State(state): State<AppState>,
    ctx: AuditContext,
    admin: AdminUser,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, AppError> {
    let mut tx = state.db_pool.begin().await?;
    set_token(id, None, &mut tx).await?;
    audit(AuditEventType::SshTokenRevoked)
        .actor(admin.0.user_id)
        .ctx(&ctx)
        .details(json!({"application_id": id}))
        .save(&mut tx)
        .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

// Local account names are case-sensitive and independent of Authere usernames.
pub(super) fn valid_account(account: &str) -> bool {
    (1..=64).contains(&account.len())
        && !account.starts_with('-')
        && account != "."
        && account != ".."
        && account
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

#[utoipa::path(
    post, path = "/api/applications/{id}/ssh/mappings", tag = "admin",
    params(("id" = Uuid, Path)), request_body = NewMapping,
    responses((status = 201, body = Mapping), (status = 400, description = "Invalid account"),
        (status = 404, description = "SSH application or user not found"), (status = 409, description = "Already mapped"))
)]
pub async fn add_mapping(
    State(state): State<AppState>,
    ctx: AuditContext,
    admin: AdminUser,
    Path(id): Path<Uuid>,
    Json(input): Json<NewMapping>,
) -> Result<(StatusCode, Json<Mapping>), AppError> {
    if !valid_account(&input.account) {
        return Err(AppError::InputError(vec![
            "Enter a local account name of up to 64 letters, digits, dots, underscores or hyphens."
                .into(),
        ]));
    }
    let mut tx = state.db_pool.begin().await?;
    let mapping: Mapping = sqlx::query_as(
        "INSERT INTO ssh_account_mappings(id, application_id, account, user_id)
         SELECT ?, a.id, ?, u.id FROM applications a JOIN users u ON u.id = ?
         WHERE a.id = ? AND a.app_type = 'ssh' RETURNING id, account, user_id, source",
    )
    .bind(Uuid::now_v7())
    .bind(input.account)
    .bind(input.user_id)
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(AppError::NotFound)?;
    audit(AuditEventType::SshMappingAdded)
        .actor(admin.0.user_id)
        .user(mapping.user_id)
        .ctx(&ctx)
        .details(json!({"application_id": id, "account": mapping.account}))
        .save(&mut tx)
        .await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(mapping)))
}

#[utoipa::path(
    delete, path = "/api/applications/{id}/ssh/mappings/{mapping_id}", tag = "admin",
    params(("id" = Uuid, Path), ("mapping_id" = Uuid, Path)),
    responses((status = 204, description = "Mapping removed"), (status = 404, description = "Mapping not found"))
)]
pub async fn remove_mapping(
    State(state): State<AppState>,
    ctx: AuditContext,
    admin: AdminUser,
    Path((id, mapping_id)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, AppError> {
    let mut tx = state.db_pool.begin().await?;
    let mapping: Mapping = sqlx::query_as(
        "DELETE FROM ssh_account_mappings WHERE application_id = ? AND id = ?
         RETURNING id, account, user_id, source",
    )
    .bind(id)
    .bind(mapping_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(AppError::NotFound)?;
    audit(AuditEventType::SshMappingRemoved)
        .actor(admin.0.user_id)
        .user(mapping.user_id)
        .ctx(&ctx)
        .details(json!({"application_id": id, "account": mapping.account}))
        .save(&mut tx)
        .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

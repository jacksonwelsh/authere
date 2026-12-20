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
    let token_active = sqlx::query_scalar(
        "SELECT ssh_token_hash IS NOT NULL FROM applications WHERE id = ? AND app_type = 'ssh'",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(AppError::NotFound)?;
    let mappings = sqlx::query_as(
        "SELECT id, account, user_id FROM ssh_account_mappings WHERE application_id = ? ORDER BY account, id"
    ).bind(id).fetch_all(&mut *tx).await?;
    tx.commit().await?;
    Ok(Json(SshSettings {
        token_active,
        mappings,
    }))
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
         WHERE a.id = ? AND a.app_type = 'ssh' RETURNING id, account, user_id",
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
         RETURNING id, account, user_id",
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

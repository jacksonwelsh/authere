use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::{
    AppState,
    audit::{AuditContext, AuditEventType, audit},
    auth_middleware::AdminUser,
    errors::AppError,
    handlers::LoginError,
    rate_limit::RateLimitExceeded,
    user::auth::{
        Authenticator,
        token::{hash_token, revoke_all_user_tokens},
    },
};

const LINK_TTL_SECONDS: i64 = 30 * 60;

#[derive(Serialize, ToSchema)]
pub struct PasswordResetLink {
    pub url: String,
    pub expires_at: i64,
}

#[derive(Deserialize, ToSchema)]
pub struct ResetPasswordInput {
    pub token: String,
    pub new_password: String,
}

#[utoipa::path(
    post,
    path = "/api/user/{id}/password-reset-link",
    params(("id" = Uuid, Path, description = "User ID")),
    responses(
        (status = 201, description = "Single-use link replacing any previous link", body = PasswordResetLink),
        (status = 401, description = "Authentication required"),
        (status = 403, description = "Admin access required"),
        (status = 404, description = "No active user with a password"),
    ),
    tag = "admin"
)]
pub async fn create_link(
    State(state): State<AppState>,
    ctx: AuditContext,
    admin: AdminUser,
    Path(id): Path<Uuid>,
) -> Result<(StatusCode, Json<PasswordResetLink>), AppError> {
    let mut bytes = [0; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    let token = hex::encode(bytes);
    let mut tx = state.db_pool.begin().await?;
    let expires_at = sqlx::query_scalar(
        "INSERT INTO password_reset_links (user_id, token_hash, expires_at)
         SELECT id, ?, unixepoch() + ? FROM users
         WHERE id = ? AND active = 1
           AND EXISTS (SELECT 1 FROM authenticators WHERE owner_id = users.id AND type = 'password')
         ON CONFLICT(user_id) DO UPDATE SET
             token_hash = excluded.token_hash, expires_at = excluded.expires_at
         RETURNING expires_at",
    )
    .bind(hash_token(&token))
    .bind(LINK_TTL_SECONDS)
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(AppError::NotFound)?;

    audit(AuditEventType::AdminPasswordResetLinkCreated)
        .actor(admin.0.user_id)
        .user(id)
        .ctx(&ctx)
        .save(&mut tx)
        .await?;
    tx.commit().await?;

    // The fragment stays out of HTTP request URLs and proxy logs.
    let url = format!("{}/reset-password#{}", state.origin, token);
    Ok((
        StatusCode::CREATED,
        Json(PasswordResetLink { url, expires_at }),
    ))
}

#[utoipa::path(
    post,
    path = "/api/auth/reset-password",
    request_body(content = ResetPasswordInput),
    responses(
        (status = 204, description = "Password reset and sessions revoked"),
        (status = 400, description = "Invalid or expired link, or invalid password"),
        (status = 429, description = "Too many attempts"),
    ),
    tag = "auth"
)]
pub async fn reset_password(
    State(state): State<AppState>,
    ctx: AuditContext,
    Json(input): Json<ResetPasswordInput>,
) -> Result<StatusCode, LoginError> {
    if let Err(retry_after) = state.login_rate_limiter.check(ctx.ip).await {
        return Err(LoginError::RateLimit(RateLimitExceeded { retry_after }));
    }
    Authenticator::validate_password(&input.new_password)
        .map_err(|e| AppError::InputError(vec![e]))?;

    // Claim the link with the first write. A concurrent submission cannot also
    // claim it, and a failed password update or revocation rolls the claim back.
    let mut tx = state.db_pool.begin().await?;
    let user_id = sqlx::query_scalar::<_, Uuid>(
        "DELETE FROM password_reset_links
         WHERE token_hash = ? AND expires_at > unixepoch()
           AND EXISTS (SELECT 1 FROM users WHERE id = password_reset_links.user_id AND active = 1)
         RETURNING user_id",
    )
    .bind(hash_token(&input.token))
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| {
        AppError::InputError(vec![
            "This link is invalid or expired. Ask your administrator for a new link.".into(),
        ])
    })?;

    Authenticator::update_password(user_id, input.new_password, &mut tx).await?;
    revoke_all_user_tokens(user_id, &mut tx).await?;
    audit(AuditEventType::PasswordResetLinkUsed)
        .user(user_id)
        .ctx(&ctx)
        .save(&mut tx)
        .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

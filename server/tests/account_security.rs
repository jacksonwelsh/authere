use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Json, Path, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use ed25519_dalek::SigningKey;
use sqlx::sqlite::SqlitePoolOptions;

use authere_server::AppState;
use authere_server::audit::AuditContext;
use authere_server::auth_middleware::{AdminUser, AuthUser};
use authere_server::db::DbEntity;
use authere_server::handlers::{admin, password_reset, registration, user};
use authere_server::rate_limit::{RateLimitConfig, RateLimiter};
use authere_server::settings::{KEY_OPEN_REGISTRATION, open_registration_enabled, set_setting};
use authere_server::user::User;
use authere_server::user::auth::Authenticator;
use authere_server::user::auth::token::{generate_token_pair, verify_access_token};

async fn state() -> AppState {
    let pool = SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await.unwrap();
    sqlx::migrate!("../migrations").run(&pool).await.unwrap();
    AppState {
        db_pool: pool,
        login_rate_limiter: RateLimiter::new(RateLimitConfig::default()),
        register_rate_limiter: RateLimiter::new(RateLimitConfig::default()),
        ldap_bind_rate_limiter: RateLimiter::new(RateLimitConfig::default()),
        oidc_token_rate_limiter: RateLimiter::new(RateLimitConfig::default()),
        signing_key: Arc::new(SigningKey::generate(&mut rand::rngs::OsRng)),
        signing_kid: "test".into(),
        origin: "https://auth.example.com".into(),
        shutdown: Arc::new(tokio::sync::Notify::new()),
    }
}

fn audit_context() -> AuditContext {
    AuditContext { ip: "127.0.0.1".parse().unwrap(), ip_address: None, user_agent: None }
}

async fn seed_user(state: &AppState) -> User {
    let user = User::new("alice".into(), "Alice Example".into(), Some("alice@example.com".into()));
    let mut conn = state.db_pool.acquire().await.unwrap();
    user.save(&mut conn).await.unwrap();
    Authenticator::new_password("original-password-123".into(), user.id).unwrap().save(&mut conn).await.unwrap();
    user
}

#[tokio::test]
async fn invalid_settings_cannot_partially_enable_registration() {
    let state = state().await;
    let user = seed_user(&state).await;
    let input = serde_json::from_value(serde_json::json!({
        "open_registration": true,
        "ldap": {"enabled": true, "base_dn": "invalid"},
    })).unwrap();
    let result = admin::update_settings(State(state.clone()), audit_context(),
        AdminUser(AuthUser { user_id: user.id, roles: vec!["admin".into()] }), Json(input)).await;
    assert!(result.is_err());
    let mut conn = state.db_pool.acquire().await.unwrap();
    assert!(!open_registration_enabled(&mut conn).await.unwrap());
}

#[tokio::test]
async fn password_change_rolls_back_if_session_revocation_fails() {
    let state = state().await;
    let user = seed_user(&state).await;
    let mut conn = state.db_pool.acquire().await.unwrap();
    generate_token_pair(user.id, vec![], &state.signing_key, &mut conn).await.unwrap();
    sqlx::query("CREATE TRIGGER reject_revocation BEFORE INSERT ON user_access_revocations BEGIN SELECT RAISE(ABORT, 'test failure'); END")
        .execute(&mut *conn).await.unwrap();
    drop(conn);

    let result = user::change_my_password(State(state.clone()), audit_context(),
        AuthUser { user_id: user.id, roles: vec![] },
        Json(user::ChangePasswordInput { current_password: "original-password-123".into(), new_password: "replacement-password-456".into() })).await;
    assert!(result.is_err());

    let mut conn = state.db_pool.acquire().await.unwrap();
    Authenticator::try_password_login(&user, "original-password-123".into(), &mut conn).await.unwrap();
    let revoked: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM refresh_tokens WHERE revoked_at IS NOT NULL")
        .fetch_one(&mut *conn).await.unwrap();
    assert_eq!(revoked, 0, "the failed change must not leave a partially revoked session");
}

#[tokio::test]
async fn clearing_profile_email_persists_null() {
    let state = state().await;
    let user = seed_user(&state).await;
    let input = serde_json::from_value(serde_json::json!({"email": null})).unwrap();
    let _ = user::update_me(State(state.clone()), audit_context(), AuthUser { user_id: user.id, roles: vec![] }, Json(input)).await.unwrap();
    let mut conn = state.db_pool.acquire().await.unwrap();
    assert_eq!(User::get(user.id, &mut conn).await.unwrap().unwrap().email, None);
}

#[tokio::test]
async fn registration_does_not_need_two_pool_connections() {
    let state = state().await;
    let mut conn = state.db_pool.acquire().await.unwrap();
    set_setting(KEY_OPEN_REGISTRATION, "true", &mut conn).await.unwrap();
    drop(conn);
    let result = tokio::time::timeout(Duration::from_secs(2), registration::register(
        State(state), audit_context(), Json(registration::RegisterInput {
            username: "new-user".into(), name: "New User".into(), email: None,
            password: "a-long-test-password".into(), confirm_password: "a-long-test-password".into(), invite_code: None,
        }),
    )).await.expect("registration must release its initial read connection");
    assert!(result.is_ok());
}

async fn issue_reset_token(state: &AppState, user: &User) -> String {
    let (_, Json(link)) = password_reset::create_link(
        State(state.clone()),
        audit_context(),
        AdminUser(AuthUser { user_id: user.id, roles: vec!["admin".into()] }),
        Path(user.id),
    ).await.unwrap();
    link.url.strip_prefix("https://auth.example.com/reset-password#").unwrap().to_owned()
}

async fn redeem(state: &AppState, token: &str, password: &str) -> StatusCode {
    password_reset::reset_password(
        State(state.clone()),
        audit_context(),
        Json(password_reset::ResetPasswordInput {
            token: token.into(),
            new_password: password.into(),
        }),
    ).await.into_response().status()
}

#[tokio::test]
async fn reset_links_are_replaced_expire_and_follow_password_changes() {
    let state = state().await;
    let mut user = seed_user(&state).await;
    let password = "replacement-password-456";
    let first = issue_reset_token(&state, &user).await;
    let second = issue_reset_token(&state, &user).await;
    assert_ne!(first, second);
    assert_eq!(redeem(&state, &first, password).await, StatusCode::BAD_REQUEST);

    sqlx::query("UPDATE password_reset_links SET expires_at = unixepoch()")
        .execute(&state.db_pool).await.unwrap();
    assert_eq!(redeem(&state, &second, password).await, StatusCode::BAD_REQUEST);

    let third = issue_reset_token(&state, &user).await;
    let mut conn = state.db_pool.acquire().await.unwrap();
    Authenticator::update_password(user.id, "manually-changed".into(), &mut conn).await.unwrap();
    drop(conn);
    assert_eq!(redeem(&state, &third, password).await, StatusCode::BAD_REQUEST);

    let fourth = issue_reset_token(&state, &user).await;
    let mut conn = state.db_pool.acquire().await.unwrap();
    user.set_active(false, &mut conn).await.unwrap();
    drop(conn);
    assert_eq!(redeem(&state, &fourth, password).await, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn reset_only_consumes_the_link_if_password_and_sessions_change_together() {
    let state = state().await;
    let user = seed_user(&state).await;
    let mut conn = state.db_pool.acquire().await.unwrap();
    let pair = generate_token_pair(user.id, vec![], &state.signing_key, &mut conn).await.unwrap();
    drop(conn);

    let token = issue_reset_token(&state, &user).await;
    let password = "replacement-password-456";
    assert_eq!(redeem(&state, &token, "too-short").await, StatusCode::BAD_REQUEST);
    sqlx::query("CREATE TRIGGER reject_reset BEFORE INSERT ON user_access_revocations
                 BEGIN SELECT RAISE(ABORT, 'test failure'); END")
        .execute(&state.db_pool).await.unwrap();
    assert_eq!(redeem(&state, &token, password).await, StatusCode::INTERNAL_SERVER_ERROR);

    let mut conn = state.db_pool.acquire().await.unwrap();
    Authenticator::try_password_login(&user, "original-password-123".into(), &mut conn).await.unwrap();
    verify_access_token(&pair.access_token, &state.signing_key, &mut conn).await.unwrap();
    sqlx::query("DROP TRIGGER reject_reset").execute(&mut *conn).await.unwrap();
    drop(conn);

    assert_eq!(redeem(&state, &token, password).await, StatusCode::NO_CONTENT);
    assert_eq!(redeem(&state, &token, "another-password").await, StatusCode::BAD_REQUEST);
    let mut conn = state.db_pool.acquire().await.unwrap();
    Authenticator::try_password_login(&user, password.into(), &mut conn).await.unwrap();
    assert!(Authenticator::try_password_login(&user, "original-password-123".into(), &mut conn).await.is_err());
    assert!(verify_access_token(&pair.access_token, &state.signing_key, &mut conn).await.is_err());
    let revoked: bool = sqlx::query_scalar("SELECT revoked_at IS NOT NULL FROM refresh_tokens")
        .fetch_one(&mut *conn).await.unwrap();
    assert!(revoked);
    let resets: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_log WHERE event_type = 'password_reset_link_used'")
        .fetch_one(&mut *conn).await.unwrap();
    assert_eq!(resets, 1);
}

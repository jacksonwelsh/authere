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

#[tokio::test]
async fn ssh_keys_are_owned_by_user_id_and_lookup_requires_an_active_account() {
    use authere_server::handlers::ssh_keys::*;
    use axum::{Extension, extract::Query, http::HeaderMap};

    let state = state().await;
    let mut alice = seed_user(&state).await;
    let bob = User::new("bob".into(), "Bob".into(), None);
    bob.save(&mut state.db_pool.acquire().await.unwrap()).await.unwrap();
    let owner = AuthUser { user_id: alice.id, roles: vec![] };
    let other = AuthUser { user_id: bob.id, roles: vec![] };
    let key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIL08DqMihGzb4vG20AMRwZbmLSmZfsM5NlYuG7aPM2VK";
    let add = |auth, comment: &str| add_ssh_key(
        State(state.clone()), audit_context(), auth,
        Json(AddSshKey { name: " Laptop ".into(), public_key: format!("{key} {comment}") }),
    );
    let (_, Json(created)) = add(owner.clone(), "comment").await.unwrap();
    assert_eq!(created.name, "Laptop");
    let duplicate = add(owner.clone(), "other-comment").await.into_response();
    assert_eq!(duplicate.status(), StatusCode::CONFLICT);
    assert!(list_ssh_keys(State(state.clone()), other.clone()).await.unwrap().0.is_empty());
    let remove = |auth| delete_ssh_key(State(state.clone()), audit_context(), auth, Path(created.id));
    assert_eq!(remove(other).await.into_response().status(), StatusCode::NOT_FOUND);

    let lookup = |user_id| {
        let token = "ssh-lookup-test-token-for-isolated-workers";
        let mut headers = HeaderMap::new();
        headers.insert("authorization", format!("Bearer {token}").parse().unwrap());
        authorized_keys(State(state.clone()), Extension(LookupToken::new(Some(token))),
            headers, Path("ALIce".into()), Query(LookupQuery { user_id }))
    };
    assert_eq!(lookup(None).await.unwrap(), format!("{key}\n"));
    assert_eq!(lookup(Some(alice.id)).await.unwrap(), format!("{key}\n"));
    assert_eq!(lookup(Some(bob.id)).await.unwrap(), "");
    alice.set_active(false, &mut state.db_pool.acquire().await.unwrap()).await.unwrap();
    assert_eq!(lookup(None).await.unwrap(), "");
    alice.set_active(true, &mut state.db_pool.acquire().await.unwrap()).await.unwrap();
    assert_eq!(remove(owner).await.unwrap(), StatusCode::NO_CONTENT);
    assert_eq!(lookup(None).await.unwrap(), "");

    let events: Vec<String> = sqlx::query_scalar(
        "SELECT event_type FROM audit_log WHERE user_id = ? AND event_type LIKE 'ssh_key_%' ORDER BY id"
    ).bind(alice.id).fetch_all(&state.db_pool).await.unwrap();
    assert_eq!(events, ["ssh_key_created", "ssh_key_deleted"]);
}

#[tokio::test]
async fn ssh_key_limit_is_per_account() {
    use authere_server::handlers::ssh_keys::{AddSshKey, add_ssh_key};
    use ssh_key::{PublicKey, public::Ed25519PublicKey};

    let state = state().await;
    let alice = seed_user(&state).await;
    let bob = User::new("bob".into(), "Bob".into(), None);
    bob.save(&mut state.db_pool.acquire().await.unwrap()).await.unwrap();
    let add = |user_id, index| {
        let signing_key = SigningKey::from_bytes(&[index; 32]);
        let key = PublicKey::from(Ed25519PublicKey(signing_key.verifying_key().to_bytes()));
        add_ssh_key(State(state.clone()), audit_context(), AuthUser { user_id, roles: vec![] },
            Json(AddSshKey { name: format!("Key {index}"), public_key: key.to_openssh().unwrap() }))
    };
    for index in 1..=20 {
        assert_eq!(add(alice.id, index).await.unwrap().0, StatusCode::CREATED);
    }
    assert_eq!(add(alice.id, 21).await.into_response().status(), StatusCode::CONFLICT);
    assert_eq!(add(bob.id, 1).await.unwrap().0, StatusCode::CREATED);
}

#[tokio::test]
async fn ssh_authorization_matches_the_offered_key_and_reads_current_roles() {
    use authere_server::browser_security::{BrowserSecurity, protect_browser_requests};
    use authere_server::handlers::{application, ssh_apps, ssh_keys::*};
    use authere_server::role::Role;
    use axum::{
        body::{Body, to_bytes},
        http::Request,
    };
    use serde_json::{Value, json};
    use tower::ServiceExt;

    let state = state().await;
    let mut alice = seed_user(&state).await;
    let bob = User::new("bob".into(), "Bob".into(), None);
    bob.save(&mut state.db_pool.acquire().await.unwrap())
        .await
        .unwrap();
    let owner = AuthUser {
        user_id: alice.id,
        roles: vec![],
    };
    let key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIL08DqMihGzb4vG20AMRwZbmLSmZfsM5NlYuG7aPM2VK";
    let (_, Json(created)) = add_ssh_key(
        State(state.clone()),
        audit_context(),
        owner.clone(),
        Json(AddSshKey {
            name: "Test".into(),
            public_key: format!("{key} laptop"),
        }),
    )
    .await
    .unwrap();
    let admin = || {
        AdminUser(AuthUser {
            user_id: bob.id,
            roles: vec!["admin".into()],
        })
    };
    let create = |slug: &str| {
        application::create_application(
            State(state.clone()),
            audit_context(),
            admin(),
            Json(
                serde_json::from_value(json!({"name":slug,"slug":slug,"app_type":"ssh"})).unwrap(),
            ),
        )
    };
    let (_, Json(host)) = create("build").await.unwrap();
    let (_, Json(other)) = create("storage").await.unwrap();
    let id = host.application.id;
    let token = host.ssh_token.as_deref().unwrap();
    let other_token = other.ssh_token.as_deref().unwrap();
    assert_ne!(token, other_token);
    assert!(
        !serde_json::to_string(&host.application)
            .unwrap()
            .contains(token)
    );
    let stored: String = sqlx::query_scalar("SELECT ssh_token_hash FROM applications WHERE id = ?")
        .bind(id)
        .fetch_one(&state.db_pool)
        .await
        .unwrap();
    assert_eq!(stored, authere_server::application::hash_secret(token));
    let map = |user_id| {
        ssh_apps::add_mapping(
            State(state.clone()),
            audit_context(),
            admin(),
            Path(id),
            Json(ssh_apps::NewMapping {
                user_id,
                account: "deploy".into(),
            }),
        )
    };
    let update = |data| {
        application::update_application(
            State(state.clone()),
            audit_context(),
            admin(),
            Path(id),
            Json(serde_json::from_value(data).unwrap()),
        )
    };
    let lookup_token = "ssh-lookup-test-only-credential-12345";
    let router = service_routes(LookupToken::new(Some(lookup_token)))
        .split_for_parts()
        .0
        .with_state(state.clone())
        .layer(axum::middleware::from_fn_with_state(
            BrowserSecurity {
                allowed_origins: vec![],
            },
            protect_browser_requests,
        ));
    let post = |bearer: &str, body: String| {
        let request = Request::post("/api/ssh/authorize")
            .header("authorization", format!("Bearer {bearer}"))
            .header("content-type", "application/json")
            .body(Body::from(body))
            .unwrap();
        router.clone().oneshot(request)
    };
    let check = |username: &str, public_key: &str| {
        let body = json!({"username": username, "public_key": public_key}).to_string();
        let response = post(token, body);
        async move {
            let response = response.await.unwrap();
            let status = response.status();
            if status != StatusCode::OK {
                return Err(status);
            }
            let data = to_bytes(response.into_body(), 16384).await.unwrap();
            Ok(serde_json::from_slice::<Value>(&data).unwrap())
        }
    };
    let lookup = || check("deploy", key);
    let body = || json!({"username":"deploy", "public_key":key}).to_string();
    assert_eq!(
        post(&"a".repeat(64), body()).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        post(lookup_token, body()).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(check("alice", key).await, Err(StatusCode::FORBIDDEN));
    assert_eq!(lookup().await, Err(StatusCode::FORBIDDEN));
    let (_, Json(grant)) = map(alice.id).await.unwrap();
    assert_eq!(
        map(alice.id).await.into_response().status(),
        StatusCode::CONFLICT
    );
    assert_eq!(
        post(other_token, body()).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(check("Deploy", key).await, Err(StatusCode::FORBIDDEN));
    assert_eq!(
        ssh_apps::remove_mapping(
            State(state.clone()),
            audit_context(),
            admin(),
            Path((other.application.id, grant.id))
        )
        .await
        .into_response()
        .status(),
        StatusCode::NOT_FOUND
    );
    let get = Request::get("/api/ssh/authorized-keys/alice")
        .header("authorization", format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        router.clone().oneshot(get).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
    let oversized =
        json!({"username":"alice","public_key":key}).to_string() + " ".repeat(16384).as_str();
    assert_eq!(
        post(token, oversized).await.unwrap().status(),
        StatusCode::BAD_REQUEST
    );
    let different = ssh_key::PublicKey::from(ssh_key::public::Ed25519PublicKey([5; 32]))
        .to_openssh()
        .unwrap();
    assert_eq!(check("bob", key).await, Err(StatusCode::FORBIDDEN));
    assert_eq!(check("deploy", "invalid").await, Err(StatusCode::FORBIDDEN));
    assert_eq!(
        check("deploy", &different).await,
        Err(StatusCode::FORBIDDEN)
    );
    let result = lookup().await.unwrap();
    assert_eq!(
        result,
        json!({"user_id":alice.id,"username":"alice","roles":[]})
    );
    alice
        .update(
            None,
            None,
            Some("root".into()),
            &mut state.db_pool.acquire().await.unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(check("root", key).await, Err(StatusCode::FORBIDDEN));
    assert_eq!(lookup().await.unwrap()["username"], "root");
    let _ = update(json!({"enabled":false})).await.unwrap();
    assert_eq!(lookup().await, Err(StatusCode::FORBIDDEN));
    let _ = update(json!({"enabled":true, "required_roles":["admin"]}))
        .await
        .unwrap();
    assert_eq!(lookup().await, Err(StatusCode::FORBIDDEN));
    sqlx::query(
        "INSERT INTO user_roles (user_id, role_id) SELECT ?, id FROM roles WHERE name = 'admin'",
    )
    .bind(alice.id)
    .execute(&state.db_pool)
    .await
    .unwrap();
    assert_eq!(lookup().await.unwrap()["roles"], json!(["admin"]));
    let role = Role::get_by_name("admin", &mut state.db_pool.acquire().await.unwrap())
        .await
        .unwrap()
        .unwrap();
    let _ = update(json!({"required_roles":["unknown",role.id]}))
        .await
        .unwrap();
    assert_eq!(lookup().await.unwrap()["roles"], json!(["admin"]));
    sqlx::query("DELETE FROM user_roles WHERE user_id = ?")
        .bind(alice.id)
        .execute(&state.db_pool)
        .await
        .unwrap();
    assert_eq!(lookup().await, Err(StatusCode::FORBIDDEN));
    let _ = update(json!({"required_roles":[]})).await.unwrap();
    assert_eq!(lookup().await.unwrap()["roles"], json!([]));
    let (_, Json(shared)) = map(bob.id).await.unwrap();
    let _ = add_ssh_key(
        State(state.clone()),
        audit_context(),
        AuthUser {
            user_id: bob.id,
            roles: vec![],
        },
        Json(AddSshKey {
            name: "Bob".into(),
            public_key: key.into(),
        }),
    )
    .await
    .unwrap();
    assert_eq!(lookup().await, Err(StatusCode::FORBIDDEN));
    ssh_apps::remove_mapping(
        State(state.clone()),
        audit_context(),
        admin(),
        Path((id, shared.id)),
    )
    .await
    .unwrap();
    assert!(lookup().await.is_ok());
    alice
        .set_active(false, &mut state.db_pool.acquire().await.unwrap())
        .await
        .unwrap();
    assert_eq!(lookup().await, Err(StatusCode::FORBIDDEN));
    alice
        .set_active(true, &mut state.db_pool.acquire().await.unwrap())
        .await
        .unwrap();
    delete_ssh_key(
        State(state.clone()),
        audit_context(),
        owner,
        Path(created.id),
    )
    .await
    .unwrap();
    assert_eq!(lookup().await, Err(StatusCode::FORBIDDEN));

    let audit: Vec<(String, String)> = sqlx::query_as(
        "SELECT event_type,details FROM audit_log WHERE event_type LIKE 'ssh_authorization_%'",
    )
    .fetch_all(&state.db_pool)
    .await
    .unwrap();
    for event in ["ssh_authorization_success", "ssh_authorization_denied"] {
        assert!(
            audit
                .iter()
                .any(|(kind, details)| kind == event && details.contains(&id.to_string()))
        );
    }
    for reason in [
        "disabled_application",
        "missing_role",
        "ambiguous_key",
        "no_active_mapping_for_key",
    ] {
        assert!(audit.iter().any(|(_, details)| details.contains(reason)));
    }
    assert!(
        audit
            .iter()
            .all(|(_, details)| !details.contains(token) && !details.contains(key))
    );
}

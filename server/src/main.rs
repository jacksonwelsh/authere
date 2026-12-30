use std::env;
use std::net::SocketAddr;
use std::process::ExitCode;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use axum::http;
use clap::Parser;
use sqlx::SqlitePool;
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;
use utoipa::OpenApi;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;
use utoipa_swagger_ui::SwaggerUi;

use authere_server::AppState;
use authere_server::cli::{self, Cli, Commands};
use authere_server::errors::AppError;
use authere_server::rate_limit::{RateLimitConfig, RateLimiter};
use authere_server::static_files;
use authere_server::user::auth::token;

const ADMIN_TAG: &str = "admin";
const AUTH_TAG: &str = "auth";

#[derive(OpenApi)]
#[openapi(
    tags(
        (name = ADMIN_TAG, description = "Admin API endpoints"),
        (name = AUTH_TAG, description = "Authentication API endpoints")
    )
)]
struct ApiDoc;

const EXIT_RESTART: u8 = 75;

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(restart) => {
            if restart {
                ExitCode::from(EXIT_RESTART)
            } else {
                ExitCode::SUCCESS
            }
        }
        Err(e) => {
            eprintln!("fatal: {e:?}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<bool, AppError> {
    dotenvy::dotenv().ok();

    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();

    let database_url = env::var("DATABASE_URL").unwrap_or_else(|_| {
        warn!("DATABASE_URL not set, using default: sqlite:./data.db");
        String::from("sqlite:./data.db")
    });
    let connect_opts = sqlx::sqlite::SqliteConnectOptions::from_str(&database_url)
        .expect("Invalid DATABASE_URL")
        .create_if_missing(true);
    let db_pool = SqlitePool::connect_with(connect_opts)
        .await
        .expect("Could not connect to sqlite!");

    sqlx::migrate!("../migrations")
        .run(&db_pool)
        .await
        .expect("Failed to run database migrations");
    info!("database migrations applied");

    let mut conn = db_pool.acquire().await?;
    token::try_initialize(&mut conn).await?;

    let signing_key = Arc::new(token::load_signing_key(&mut conn).await?);
    info!("signing key loaded and cached");
    let signing_kid = authere_server::oidc::jwks::load_signing_kid(&mut conn).await?;
    info!(kid = %signing_kid, "oidc signing kid loaded");
    let oidc_es256_key =
        Arc::new(authere_server::oidc::es256::Es256Key::load_or_create(&mut conn).await?);
    drop(conn);

    // Handle CLI commands
    match cli.command {
        Some(Commands::InitAdmin {
            username,
            password,
            name,
            email,
        }) => {
            let password = match password {
                Some(p) => p,
                None => cli::prompt_password().map_err(|e| {
                    AppError::InternalError(format!("Failed to read password: {e}"))
                })?,
            };
            cli::init_admin(&db_pool, username, password, name, email).await?;
            return Ok(false);
        }
        Some(Commands::Serve) | None => {}
    }

    fn env_override(name: &str, default: u32) -> u32 {
        env::var(name)
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(default)
    }

    let login_rate_limiter = RateLimiter::new(RateLimitConfig {
        max_requests: env_override("AUTHERE_LOGIN_MAX_REQUESTS", 5),
        window: Duration::from_secs(env_override("AUTHERE_LOGIN_WINDOW_SECS", 60).into()),
    });

    let register_rate_limiter = RateLimiter::new(RateLimitConfig {
        max_requests: env_override("AUTHERE_REGISTER_MAX_REQUESTS", 3),
        window: Duration::from_secs(env_override("AUTHERE_REGISTER_WINDOW_SECS", 3600).into()),
    });

    let ldap_bind_rate_limiter = RateLimiter::new(RateLimitConfig {
        max_requests: env_override("AUTHERE_LDAP_MAX_REQUESTS", 30),
        window: Duration::from_secs(env_override("AUTHERE_LDAP_WINDOW_SECS", 60).into()),
    });

    let oidc_token_rate_limiter = RateLimiter::new(RateLimitConfig {
        max_requests: env_override("AUTHERE_OIDC_TOKEN_MAX_REQUESTS", 60),
        window: Duration::from_secs(env_override("AUTHERE_OIDC_TOKEN_WINDOW_SECS", 60).into()),
    });

    // Spawn background cleanup for rate limiters
    {
        let login_rl = login_rate_limiter.clone();
        let register_rl = register_rate_limiter.clone();
        let ldap_rl = ldap_bind_rate_limiter.clone();
        let oidc_rl = oidc_token_rate_limiter.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(300));
            loop {
                interval.tick().await;
                login_rl.cleanup().await;
                register_rl.cleanup().await;
                ldap_rl.cleanup().await;
                oidc_rl.cleanup().await;
                tracing::debug!("rate limiter cleanup completed");
            }
        });
    }

    // Sweep expired OIDC authorization codes periodically. Codes are single-use and short-
    // lived, but consumed rows accumulate until we prune them.
    {
        let pool = db_pool.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(300));
            loop {
                interval.tick().await;
                if let Ok(mut conn) = pool.acquire().await {
                    if let Err(e) = authere_server::oidc::codes::sweep_expired(&mut conn).await {
                        tracing::warn!(error = ?e, "oidc code sweep failed");
                    }
                    if let Err(e) = token::sweep_expired_sessions(&mut conn).await {
                        tracing::warn!(error = ?e, "session sweep failed");
                    }
                }
            }
        });
    }

    let origin = env::var("AUTHERE_ORIGIN").unwrap_or_else(|_| {
        warn!("AUTHERE_ORIGIN not set — forward auth redirects will use http://localhost:3000");
        String::from("http://localhost:3000")
    });
    let origin = origin.trim_end_matches('/').to_string();
    let mut allowed_browser_origins = vec![origin.clone()];
    allowed_browser_origins.extend(
        env::var("AUTHERE_ALLOWED_ORIGINS")
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|origin| !origin.is_empty())
            .map(str::to_string),
    );
    let browser_security = authere_server::browser_security::BrowserSecurity {
        allowed_origins: allowed_browser_origins,
    };

    let shutdown = Arc::new(tokio::sync::Notify::new());

    let state = AppState {
        db_pool,
        login_rate_limiter,
        register_rate_limiter,
        ldap_bind_rate_limiter,
        oidc_token_rate_limiter,
        signing_key,
        signing_kid,
        oidc_es256_key,
        origin,
        shutdown,
    };

    // Start the LDAP listener if enabled. Settings changes take effect on the next
    // restart — rebinding to a different port at runtime is out of scope for the MVP.
    {
        let mut conn = state.db_pool.acquire().await?;
        let ldap_cfg = authere_server::settings::load_ldap_config(&mut conn).await?;
        drop(conn);
        if ldap_cfg.enabled {
            if ldap_cfg.service_password_hash.is_none() {
                warn!(
                    addr = %ldap_cfg.bind_address,
                    "ldap enabled but service bind password is not set — users can still bind"
                );
            }
            let ldap_state = state.clone();
            tokio::spawn(async move {
                if let Err(e) = authere_server::ldap::run(ldap_state).await {
                    tracing::error!(error = %e, "ldap listener terminated");
                }
            });
        } else {
            info!("ldap disabled");
        }
    }

    use authere_server::handlers::{
        admin, app_passwords, application, auth, oauth, passkeys, password_reset, registration, role,
        ssh_apps, ssh_keys, totp, user,
    };

    let shutdown_handle = state.shutdown.clone();
    let lookup_token =
        ssh_keys::LookupToken::new(env::var("AUTHERE_SSH_LOOKUP_TOKEN").ok().as_deref());

    let (router, api) = OpenApiRouter::with_openapi(ApiDoc::openapi())
        .routes(routes!(user::create_user, user::get_users))
        .routes(routes!(user::get_user, user::update_user))
        .routes(routes!(auth::login))
        .routes(routes!(auth::refresh_token))
        .routes(routes!(auth::logout))
        // Registration
        .routes(routes!(registration::register))
        .routes(routes!(registration::validate_invite))
        // Role management
        .routes(routes!(role::list_roles))
        .routes(routes!(role::create_role))
        .routes(routes!(role::delete_role))
        // User role management
        .routes(routes!(role::get_user_roles))
        .routes(routes!(role::assign_role))
        .routes(routes!(role::remove_role))
        // Application management
        .routes(routes!(application::list_applications))
        .routes(routes!(application::create_application))
        .routes(routes!(application::get_application))
        .routes(routes!(application::update_application))
        .routes(routes!(application::delete_application))
        .routes(routes!(ssh_apps::settings, ssh_apps::set_policy))
        .routes(routes!(ssh_apps::rotate_token, ssh_apps::revoke_token))
        .routes(routes!(ssh_apps::add_mapping))
        .routes(routes!(ssh_apps::remove_mapping))
        // Forward auth
        .routes(routes!(auth::verify_auth))
        .routes(routes!(auth::forward_redirect))
        .routes(routes!(auth::forward_auth_callback))
        .routes(routes!(auth::forward_auth_start))
        // Browser-friendly auth
        .routes(routes!(auth::lookup_forward_app))
        .routes(routes!(auth::lookup_oidc_app))
        .routes(routes!(auth::browser_login))
        .routes(routes!(passkeys::list))
        .routes(routes!(passkeys::register_start))
        .routes(routes!(passkeys::register_finish))
        .routes(routes!(passkeys::login_start))
        .routes(routes!(passkeys::login_finish))
        .routes(routes!(passkeys::delete))
        .routes(routes!(auth::browser_logout))
        .routes(routes!(auth::browser_refresh))
        // User self-service
        .routes(routes!(user::get_me, user::update_me))
        .routes(routes!(user::change_my_password))
        .routes(routes!(ssh_keys::list_ssh_keys, ssh_keys::add_ssh_key))
        .routes(routes!(ssh_keys::delete_ssh_key))
        .merge(ssh_keys::service_routes(lookup_token))
        .routes(routes!(user::admin_change_user_password))
        .routes(routes!(password_reset::create_link))
        .routes(routes!(password_reset::reset_password))
        .routes(routes!(admin::get_audit_log))
        .routes(routes!(admin::get_audit_event_types))
        .routes(routes!(admin::export_audit_log))
        // Admin settings
        .routes(routes!(admin::get_settings, admin::update_settings))
        .routes(routes!(admin::regenerate_ldap_bind_password))
        .routes(routes!(admin::restart_service))
        // Admin invitations
        .routes(routes!(admin::list_invitations, admin::create_invitation))
        .routes(routes!(admin::delete_invitation))
        // TOTP (user self-service + admin force-disable)
        .routes(routes!(totp::get_my_totp_status, totp::disable_my_totp))
        .routes(routes!(totp::enroll_my_totp))
        .routes(routes!(totp::activate_my_totp))
        .routes(routes!(totp::admin_disable_user_totp))
        // App passwords (user self-service)
        .routes(routes!(
            app_passwords::list_my_app_passwords,
            app_passwords::create_my_app_password
        ))
        .routes(routes!(app_passwords::delete_my_app_password))
        // App passwords (admin)
        .routes(routes!(app_passwords::admin_list_app_passwords))
        .routes(routes!(app_passwords::admin_delete_app_password))
        // OIDC provider
        .routes(routes!(oauth::discovery))
        .routes(routes!(oauth::jwks))
        .routes(routes!(oauth::authorize))
        .routes(routes!(oauth::token))
        .routes(routes!(oauth::userinfo))
        .routes(routes!(oauth::end_session))
        .routes(routes!(oauth::end_session_post))
        .with_state(state)
        .split_for_parts();

    let mut router = router;
    if cfg!(debug_assertions) || env::var("AUTHERE_SWAGGER_ENABLED").is_ok() {
        router = router.merge(SwaggerUi::new("/docs").url("/apidoc/openapi.json", api));
    }

    let router = router
        .route(
            "/assets/{*path}",
            axum::routing::get(static_files::serve_asset),
        )
        .route("/", axum::routing::get(static_files::serve_spa))
        .route("/login", axum::routing::get(static_files::serve_spa))
        .route("/reset-password", axum::routing::get(static_files::serve_spa))
        .route("/admin", axum::routing::get(static_files::serve_spa))
        .route(
            "/admin/{*path}",
            axum::routing::get(static_files::serve_spa),
        )
        .route("/account", axum::routing::get(static_files::serve_spa))
        .route("/credentials", axum::routing::get(static_files::serve_spa))
        .route("/register", axum::routing::get(static_files::serve_spa));

    // CORS
    let cors = if let Ok(origins) = env::var("AUTHERE_ALLOWED_ORIGINS") {
        let allowed: Vec<http::HeaderValue> = origins
            .split(',')
            .filter_map(|o| o.trim().parse().ok())
            .collect();
        tower_http::cors::CorsLayer::new()
            .allow_origin(allowed)
            .allow_methods([
                http::Method::GET,
                http::Method::POST,
                http::Method::PUT,
                http::Method::PATCH,
                http::Method::DELETE,
            ])
            .allow_headers([http::header::CONTENT_TYPE, http::header::AUTHORIZATION])
            .allow_credentials(true)
    } else {
        tower_http::cors::CorsLayer::new()
    };

    // Request tracing
    let trace_layer = tower_http::trace::TraceLayer::new_for_http()
        // Query strings can contain one-time handoffs, OIDC codes, and ID hints.
        .make_span_with(|request: &axum::http::Request<axum::body::Body>| {
            tracing::info_span!("http_request", method = %request.method(), path = request.uri().path())
        })
        .on_response(tower_http::trace::DefaultOnResponse::new().level(tracing::Level::INFO));

    let router = router
        .layer(axum::middleware::from_fn_with_state(
            browser_security,
            authere_server::browser_security::protect_browser_requests,
        ))
        .layer(cors)
        .layer(trace_layer);

    let bind_addr = env::var("AUTHERE_BIND_ADDR").unwrap_or_else(|_| "0.0.0.0:3000".to_string());
    info!("starting server on {bind_addr}");

    let listener = tokio::net::TcpListener::bind(&bind_addr).await?;
    axum::serve(
        listener,
        router.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move { shutdown_handle.notified().await })
    .await?;

    info!("server stopped, exiting with restart code {EXIT_RESTART}");
    Ok(true)
}

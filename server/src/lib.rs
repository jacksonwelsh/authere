//! Library crate for authere_server. Splits out the modules and `AppState` so integration
//! tests (which can't link against a `bin`-only crate) can build on them. `main.rs` remains
//! the binary entry point.

use std::sync::Arc;

use axum::extract::FromRef;
use ed25519_dalek::SigningKey;
use sqlx::SqlitePool;
use tokio::sync::Notify;

use crate::rate_limit::RateLimiter;

pub mod app_passwords;
pub mod application;
pub mod audit;
pub mod auth_middleware;
pub mod browser_security;
pub mod cli;
pub mod db;
pub mod errors;
pub mod handlers;
pub mod invitation;
pub mod ldap;
pub mod oidc;
pub mod rate_limit;
pub mod role;
pub mod settings;
pub mod static_files;
pub mod user;

#[derive(Clone)]
pub struct AppState {
    pub db_pool: SqlitePool,
    pub login_rate_limiter: RateLimiter,
    pub register_rate_limiter: RateLimiter,
    pub ldap_bind_rate_limiter: RateLimiter,
    pub oidc_token_rate_limiter: RateLimiter,
    pub signing_key: Arc<SigningKey>,
    /// UUID of the `default` signing key — used as JWT `kid` and JWKS `kid`.
    pub signing_kid: String,
    /// Dedicated ES256 ID-token key for clients that opt in.
    pub oidc_es256_key: Arc<oidc::es256::Es256Key>,
    pub origin: String,
    pub shutdown: Arc<Notify>,
}

impl FromRef<AppState> for SqlitePool {
    fn from_ref(state: &AppState) -> Self {
        state.db_pool.clone()
    }
}

impl FromRef<AppState> for Arc<SigningKey> {
    fn from_ref(state: &AppState) -> Self {
        state.signing_key.clone()
    }
}

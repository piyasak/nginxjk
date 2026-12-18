//! PostgreSQL connection, embedded migrations and disposable test databases.

use std::time::Duration;

use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{ConnectOptions, PgPool};

pub static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");

pub async fn connect(url: &str, max_connections: u32) -> anyhow::Result<PgPool> {
    let opts: PgConnectOptions = url.parse::<PgConnectOptions>()?.log_statements(tracing::log::LevelFilter::Trace);
    let pool = PgPoolOptions::new()
        .max_connections(max_connections)
        .acquire_timeout(Duration::from_secs(5))
        .connect_with(opts)
        .await?;
    Ok(pool)
}

pub async fn migrate(pool: &PgPool) -> anyhow::Result<()> {
    MIGRATOR.run(pool).await?;
    Ok(())
}

/// Disposable databases for integration tests. Requires `RUSTGATE_TEST_DATABASE_URL`
/// pointing at a server where the user may `CREATE DATABASE` (see scripts/pg-local.sh).
pub mod testing {
    use super::*;

    pub fn admin_url() -> Option<String> {
        std::env::var("RUSTGATE_TEST_DATABASE_URL").ok().filter(|s| !s.is_empty())
    }

    /// Create a fresh migrated database. Returns None (and prints SKIPPED) when no test
    /// database server is configured.
    pub async fn fresh_db() -> Option<(PgPool, String)> {
        let Some(url) = admin_url() else {
            if std::env::var("RUSTGATE_REQUIRE_DB").map(|v| v == "1").unwrap_or(false) {
                panic!("RUSTGATE_REQUIRE_DB=1 but RUSTGATE_TEST_DATABASE_URL is not set");
            }
            eprintln!("SKIPPED: RUSTGATE_TEST_DATABASE_URL not set (run `make test`)");
            return None;
        };
        let admin = connect(&url, 2).await.expect("connect to test database server");
        let name = format!("rg_test_{}", uuid::Uuid::new_v4().simple());
        sqlx::query(&format!("CREATE DATABASE {name}"))
            .execute(&admin)
            .await
            .expect("create test database");
        admin.close().await;
        let base = url.rsplit_once('/').map(|(b, _)| b.to_string()).unwrap_or(url.clone());
        let db_url = format!("{base}/{name}");
        let pool = connect(&db_url, 10).await.expect("connect to fresh test database");
        migrate(&pool).await.expect("migrate test database");
        Some((pool, db_url))
    }
}

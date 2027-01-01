#[cfg(feature = "postgres")]
use sha2::{Digest, Sha256};
#[cfg(feature = "postgres")]
use sqlx::{Executor, PgPool};

#[cfg(feature = "postgres")]
use crate::error::LedgerError;

/// Descriptor for an embedded SQL migration bundled in `warpin-billing-ledger`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MigrationScript {
    pub version: &'static str,
    pub name: &'static str,
    pub sql: &'static str,
}

const MIGRATION_001_SQL: &str = include_str!("../migrations/001_billing_core.sql");
const MIGRATION_002_SQL: &str = include_str!("../migrations/002_billing_indexes.sql");
const MIGRATION_003_SQL: &str =
    include_str!("../migrations/003_billing_triggers_and_constraints.sql");

const MIGRATIONS: [MigrationScript; 3] = [
    MigrationScript {
        version: "001",
        name: "001_billing_core",
        sql: MIGRATION_001_SQL,
    },
    MigrationScript {
        version: "002",
        name: "002_billing_indexes",
        sql: MIGRATION_002_SQL,
    },
    MigrationScript {
        version: "003",
        name: "003_billing_triggers_and_constraints",
        sql: MIGRATION_003_SQL,
    },
];

/// Returns all embedded SQL migrations in execution order.
pub fn migration_sqls() -> &'static [MigrationScript] {
    &MIGRATIONS
}

/// Applies all embedded billing schema migrations idempotently, tracking applied versions
/// in `billing_schema_migrations`.
///
/// Uses a PostgreSQL transaction-scoped advisory lock to make concurrent migrator startups safe.
#[cfg(feature = "postgres")]
pub async fn run_migrations(pool: &PgPool) -> Result<(), LedgerError> {
    const MIGRATION_ADVISORY_LOCK_KEY: i64 = 0x5750_4249_4C4C_0001_i64;

    let mut tx = pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(MIGRATION_ADVISORY_LOCK_KEY)
        .execute(&mut *tx)
        .await?;

    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS billing_schema_migrations (
            version     TEXT PRIMARY KEY,
            name        TEXT NOT NULL,
            checksum    TEXT NOT NULL,
            applied_at  TIMESTAMPTZ NOT NULL DEFAULT now()
        )
        "#,
    )
    .execute(&mut *tx)
    .await?;

    for migration in migration_sqls() {
        let checksum = hex::encode(Sha256::digest(migration.sql.as_bytes()));
        let existing: Option<(String,)> = sqlx::query_as(
            "SELECT checksum FROM billing_schema_migrations WHERE version = $1",
        )
        .bind(migration.version)
        .fetch_optional(&mut *tx)
        .await?;

        if let Some((existing_checksum,)) = existing {
            if existing_checksum != checksum {
                return Err(LedgerError::Internal(format!(
                    "billing migration {} checksum mismatch: applied={}, embedded={}",
                    migration.version, existing_checksum, checksum
                )));
            }
            continue;
        }

        tx.execute(sqlx::raw_sql(migration.sql)).await?;

        sqlx::query(
            r#"
            INSERT INTO billing_schema_migrations (version, name, checksum)
            VALUES ($1, $2, $3)
            "#,
        )
        .bind(migration.version)
        .bind(migration.name)
        .bind(checksum)
        .execute(&mut *tx)
        .await?;
    }

    tx.commit().await?;
    Ok(())
}

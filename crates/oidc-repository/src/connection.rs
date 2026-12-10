//! Database connection abstraction.

use tracing::debug;
use wasi_pg_client::ToSql;
use wasi_pg_client::{PgError, QueryResult, Row, TransactionStatus};

/// A database connection wrapper.
/// Uses `wasi-pg-client` on both native (via tokio-transport) and WASM.
pub struct Connection {
    inner: wasi_pg_client::Connection,
}

impl Connection {
    /// Create a new connection from a `pg_client` connection.
    pub fn from_pg_client(conn: wasi_pg_client::Connection) -> Self {
        debug!("created pg_client connection");
        Self { inner: conn }
    }

    /// Access the underlying connection.
    #[allow(dead_code)]
    pub(crate) fn inner(&self) -> &wasi_pg_client::Connection {
        &self.inner
    }

    /// Access the underlying connection mutably.
    #[allow(dead_code)]
    pub(crate) fn inner_mut(&mut self) -> &mut wasi_pg_client::Connection {
        &mut self.inner
    }

    /// Return the current PostgreSQL wire-protocol transaction status.
    pub fn transaction_status(&self) -> TransactionStatus {
        self.inner.transaction_status()
    }

    /// Execute a simple query and return all rows.
    pub async fn query(&mut self, sql: &str) -> Result<QueryResult, PgError> {
        self.inner.query(sql).await
    }

    /// Execute a parameterized query and return all rows.
    pub async fn query_params(
        &mut self,
        sql: &str,
        params: &[&dyn ToSql],
    ) -> Result<QueryResult, PgError> {
        self.inner.query_params(sql, params).await
    }

    /// Execute a query returning at most one row.
    pub async fn query_one(&mut self, sql: &str) -> Result<Option<Row>, PgError> {
        self.inner.query_one(sql).await
    }

    /// Execute a parameterized query returning at most one row.
    pub async fn query_one_params(
        &mut self,
        sql: &str,
        params: &[&dyn ToSql],
    ) -> Result<Option<Row>, PgError> {
        let result = self.inner.query_params(sql, params).await?;
        Ok(result.into_rows().into_iter().next())
    }

    /// Execute a statement (INSERT/UPDATE/DELETE) and return the command tag.
    pub async fn execute(&mut self, sql: &str) -> Result<wasi_pg_client::ExecuteResult, PgError> {
        self.inner.execute(sql).await
    }

    /// Execute a batch of SQL statements (multi-statement simple query).
    ///
    /// Unlike `query`, this method properly handles multi-statement batches
    /// and reports errors from any statement in the batch. Use this for
    /// migration files that contain multiple DDL statements.
    pub async fn batch_execute(
        &mut self,
        sql: &str,
    ) -> Result<Vec<wasi_pg_client::QueryResult>, PgError> {
        self.inner.batch_execute(sql).await
    }

    /// Begin a database transaction.
    pub async fn begin(&mut self) -> Result<(), PgError> {
        self.inner.execute("BEGIN").await?;
        Ok(())
    }

    /// Commit the current transaction.
    ///
    /// Detects aborted transactions where PostgreSQL replies with a `ROLLBACK`
    /// command tag instead of `COMMIT` (matching `wasi-pg-client` 0.4 semantics).
    pub async fn commit(&mut self) -> Result<(), PgError> {
        let res = self.inner.execute("COMMIT").await?;
        if res.command_tag().as_str().eq_ignore_ascii_case("ROLLBACK") {
            return Err(PgError::InvalidState(
                "transaction was in an aborted state and was rolled back instead of committed"
                    .into(),
            ));
        }
        Ok(())
    }

    /// Rollback the current transaction.
    pub async fn rollback(&mut self) -> Result<(), PgError> {
        self.inner.execute("ROLLBACK").await?;
        Ok(())
    }

    /// Execute a parameterized statement and return rows affected.
    pub async fn execute_params(
        &mut self,
        sql: &str,
        params: &[&dyn ToSql],
    ) -> Result<u64, PgError> {
        let result = self.inner.query_params(sql, params).await?;
        Ok(result.rows_affected().unwrap_or(0))
    }

    /// Gracefully close the connection.
    ///
    /// Sends a `Terminate` message to the PostgreSQL server and shuts down
    /// the transport. After calling this, the connection cannot be used for
    /// further operations.
    ///
    /// If you simply drop the connection, the underlying `wasi_pg_client`
    /// `Drop` impl will close the TCP socket synchronously (without sending
    /// `Terminate`). Calling `close()` explicitly is preferred because it
    /// lets the server release the backend process immediately rather than
    /// waiting for the TCP keep-alive timeout.
    pub async fn close(&mut self) -> Result<(), PgError> {
        debug!("closing pg_client connection");
        self.inner.close().await
    }
}

/// Execute an async block inside a database transaction.
///
/// - Begins a transaction on `$conn`
/// - Runs the block (which can use `$conn` via `&mut`)
/// - Commits on `Ok`, rolls back on `Err`
///
/// `$map_err` is an expression `impl Fn(PgError) -> E` that converts
/// transaction-level errors (begin/commit failures) into the caller's
/// error type.
///
/// # Example
///
/// ```ignore
/// with_transaction!(conn, pg_err, {
///     let user = UserRepo.find_by_email(conn, realm_id, email).await?;
///     Ok(user)
/// })
/// ```
#[macro_export]
macro_rules! with_transaction {
    ($conn:expr, $map_err:expr, $body:block) => {{
        async {
            $conn.begin().await.map_err(&$map_err)?;
            let result = async $body.await;
            match result {
                Ok(value) => {
                    $conn.commit().await.map_err($map_err)?;
                    Ok(value)
                }
                Err(user_err) => {
                    let _ = $conn.rollback().await;
                    Err(user_err)
                }
            }
        }
        .await
    }};
}

#[cfg(test)]
mod tests {
    #[derive(Default)]
    struct FakeConnection {
        began: u8,
        committed: u8,
        rolled_back: u8,
        fail_begin: bool,
        fail_commit: bool,
        fail_rollback: bool,
    }

    impl FakeConnection {
        async fn begin(&mut self) -> Result<(), &'static str> {
            self.began += 1;
            if self.fail_begin {
                Err("begin failed")
            } else {
                Ok(())
            }
        }

        async fn commit(&mut self) -> Result<(), &'static str> {
            self.committed += 1;
            if self.fail_commit {
                Err("commit failed")
            } else {
                Ok(())
            }
        }

        async fn rollback(&mut self) -> Result<(), &'static str> {
            self.rolled_back += 1;
            if self.fail_rollback {
                Err("rollback failed")
            } else {
                Ok(())
            }
        }
    }

    #[tokio::test]
    async fn with_transaction_commits_on_success() {
        let mut conn = FakeConnection::default();

        let result: Result<i32, &'static str> =
            crate::with_transaction!(conn, |e| e, { Ok::<_, &'static str>(42) });

        assert_eq!(result, Ok(42));
        assert_eq!(conn.began, 1);
        assert_eq!(conn.committed, 1);
        assert_eq!(conn.rolled_back, 0);
    }

    #[tokio::test]
    async fn with_transaction_rolls_back_on_user_error() {
        let mut conn = FakeConnection::default();

        let result: Result<(), &'static str> =
            crate::with_transaction!(conn, |e| e, { Err::<(), &'static str>("user error") });

        assert_eq!(result, Err("user error"));
        assert_eq!(conn.began, 1);
        assert_eq!(conn.committed, 0);
        assert_eq!(conn.rolled_back, 1);
    }

    #[tokio::test]
    async fn with_transaction_maps_begin_failures() {
        let mut conn = FakeConnection {
            fail_begin: true,
            ..Default::default()
        };

        let result: Result<(), String> =
            crate::with_transaction!(conn, |e| format!("mapped: {e}"), { Ok::<(), String>(()) });

        assert_eq!(result, Err("mapped: begin failed".to_string()));
        assert_eq!(conn.began, 1);
        assert_eq!(conn.committed, 0);
        assert_eq!(conn.rolled_back, 0);
    }

    #[tokio::test]
    async fn with_transaction_maps_commit_failures() {
        let mut conn = FakeConnection {
            fail_commit: true,
            ..Default::default()
        };

        let result: Result<(), String> =
            crate::with_transaction!(conn, |e| format!("mapped: {e}"), { Ok::<(), String>(()) });

        assert_eq!(result, Err("mapped: commit failed".to_string()));
        assert_eq!(conn.began, 1);
        assert_eq!(conn.committed, 1);
        assert_eq!(conn.rolled_back, 0);
    }
}

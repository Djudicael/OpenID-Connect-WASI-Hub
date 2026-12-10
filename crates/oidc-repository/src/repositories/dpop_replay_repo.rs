use crate::connection::Connection;
use crate::mapper;
use jiff::Timestamp;
use oidc_core::OidcError;

/// PostgreSQL repository for tracking seen DPoP proof `jti` values to prevent replay
/// within the proof's validity window (RFC 9449 §11.1).
pub struct DpopReplayRepo;

impl DpopReplayRepo {
    /// Atomically record a DPoP `jti` hash if it has not been seen before (or if any
    /// previous record with the same hash has already expired).
    ///
    /// Returns `Ok(true)` if the `jti` is fresh and was recorded, or `Ok(false)` if it
    /// is a replay of an active (unexpired) DPoP proof.
    pub async fn record_once(
        &self,
        conn: &mut Connection,
        jti_hash: &str,
        expires_at: Timestamp,
    ) -> Result<bool, OidcError> {
        let sql = r#"
            INSERT INTO dpop_jti_replays (jti_hash, expires_at, created_at)
            VALUES ($1, $2, NOW())
            ON CONFLICT (jti_hash) DO UPDATE
                SET expires_at = EXCLUDED.expires_at,
                    created_at = NOW()
                WHERE dpop_jti_replays.expires_at <= NOW()
            RETURNING jti_hash
        "#;
        let row = conn
            .query_one_params(sql, &[&jti_hash, &mapper::ts(expires_at)])
            .await
            .map_err(mapper::pg_err)?;
        Ok(row.is_some())
    }

    /// Delete expired DPoP replay entries.
    pub async fn cleanup_expired(&self, conn: &mut Connection) -> Result<u64, OidcError> {
        let sql = "DELETE FROM dpop_jti_replays WHERE expires_at <= NOW()";
        conn.execute_params(sql, &[]).await.map_err(mapper::pg_err)
    }
}

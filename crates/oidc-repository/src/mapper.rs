//! Helper functions for mapping between `pg_client` types and domain models.

use oidc_core::OidcError;
use uuid::Uuid;
use wasi_pg_client::PgError;
use wasi_pg_client::Row;
use wasi_pg_client::sqlstate;

/// Convert a `PgError` into an `OidcError`.
/// Detects unique constraint violations via structured SQLSTATE (`23505`) and maps
/// them to `OidcError::Conflict`.
pub fn pg_err(e: PgError) -> OidcError {
    if let PgError::Server(ref server_err) = e
        && server_err.code == sqlstate::UNIQUE_VIOLATION
    {
        return OidcError::Conflict(e.to_string());
    }
    let msg = e.to_string();
    // Fallback for non-Server error variants carrying PostgreSQL error text
    if msg.contains(sqlstate::UNIQUE_VIOLATION)
        || msg.to_lowercase().contains("unique constraint")
        || msg.to_lowercase().contains("duplicate key")
    {
        OidcError::Conflict(msg)
    } else {
        OidcError::Internal(msg)
    }
}

/// Extract a `Vec<String>` from a JSONB column.
pub fn json_string_vec(row: &Row, idx: usize) -> Result<Vec<String>, OidcError> {
    let val: serde_json::Value = row.get(idx).map_err(pg_err)?;
    match val {
        serde_json::Value::Array(arr) => arr
            .into_iter()
            .map(|v| match v {
                serde_json::Value::String(s) => Ok(s),
                _ => Ok(v.to_string()),
            })
            .collect::<Result<Vec<_>, _>>(),
        serde_json::Value::String(s) if s.is_empty() => Ok(Vec::new()),
        _ => Ok(Vec::new()),
    }
}

/// Serialize a `Vec<String>` into a JSONB value for parameter binding.
pub fn to_json_value_vec(v: &[String]) -> serde_json::Value {
    serde_json::Value::Array(
        v.iter()
            .map(|s| serde_json::Value::String(s.clone()))
            .collect(),
    )
}

/// Extract a required `Uuid` from a row column.
pub fn uuid(row: &Row, idx: usize) -> Result<Uuid, OidcError> {
    row.get::<uuid::Uuid>(idx).map_err(pg_err)
}

/// Extract an optional `Uuid` from a row column.
pub fn opt_uuid(row: &Row, idx: usize) -> Result<Option<Uuid>, OidcError> {
    row.get::<Option<uuid::Uuid>>(idx).map_err(pg_err)
}

/// Extract a required `String` from a row column.
pub fn string(row: &Row, idx: usize) -> Result<String, OidcError> {
    row.get::<String>(idx).map_err(pg_err)
}

/// Extract an optional `String` from a row column.
pub fn opt_string(row: &Row, idx: usize) -> Result<Option<String>, OidcError> {
    row.get::<Option<String>>(idx).map_err(pg_err)
}

/// Extract a required `bool` from a row column.
pub fn bool_(row: &Row, idx: usize) -> Result<bool, OidcError> {
    row.get::<bool>(idx).map_err(pg_err)
}

/// Extract an optional `bool` from a row column.
pub fn opt_bool(row: &Row, idx: usize) -> Result<Option<bool>, OidcError> {
    row.get::<Option<bool>>(idx).map_err(pg_err)
}

/// Extract a required `i64` from a row column.
pub fn i64_(row: &Row, idx: usize) -> Result<i64, OidcError> {
    row.get::<i64>(idx).map_err(pg_err)
}

/// Extract a required PostgreSQL INTEGER value.
pub fn i32_(row: &Row, idx: usize) -> Result<i32, OidcError> {
    row.get::<i32>(idx).map_err(pg_err)
}

/// Extract an optional `i64` from a row column.
pub fn opt_i64(row: &Row, idx: usize) -> Result<Option<i64>, OidcError> {
    row.get::<Option<i64>>(idx).map_err(pg_err)
}

/// Pass a `jiff::Timestamp` through for `wasi-pg-client` parameters.
pub fn pg_timestamp(ts: jiff::Timestamp) -> jiff::Timestamp {
    ts
}

/// Pass an optional `jiff::Timestamp` through for `wasi-pg-client` parameters.
pub fn opt_pg_timestamp(ts: Option<jiff::Timestamp>) -> Option<jiff::Timestamp> {
    ts
}

/// Conversion trait for binding `jiff::Timestamp` or `Option<jiff::Timestamp>`
/// values as `wasi-pg-client` 0.4 parameters.
pub trait IntoPgTimestamp {
    type Output: wasi_pg_client::ToSql;

    fn into_pg_timestamp(self) -> Self::Output;
}

impl IntoPgTimestamp for jiff::Timestamp {
    type Output = jiff::Timestamp;

    fn into_pg_timestamp(self) -> jiff::Timestamp {
        self
    }
}

impl IntoPgTimestamp for Option<jiff::Timestamp> {
    type Output = Option<jiff::Timestamp>;

    fn into_pg_timestamp(self) -> Option<jiff::Timestamp> {
        self
    }
}

/// Pass a `jiff::Timestamp` or `Option<jiff::Timestamp>` as a `ToSql` parameter.
pub fn ts<T: IntoPgTimestamp>(value: T) -> T::Output {
    value.into_pg_timestamp()
}

/// Extract a required `jiff::Timestamp` from a row column.
pub fn datetime(row: &Row, idx: usize) -> Result<jiff::Timestamp, OidcError> {
    row.get::<jiff::Timestamp>(idx).map_err(pg_err)
}

/// Extract an optional `jiff::Timestamp` from a row column.
pub fn opt_datetime(row: &Row, idx: usize) -> Result<Option<jiff::Timestamp>, OidcError> {
    row.get::<Option<jiff::Timestamp>>(idx).map_err(pg_err)
}

/// Extract a required `Vec<u8>` from a row column.
pub fn bytes(row: &Row, idx: usize) -> Result<Vec<u8>, OidcError> {
    row.get::<Vec<u8>>(idx).map_err(pg_err)
}

/// Extract an optional `Vec<u8>` from a row column.
pub fn opt_bytes(row: &Row, idx: usize) -> Result<Option<Vec<u8>>, OidcError> {
    row.get::<Option<Vec<u8>>>(idx).map_err(pg_err)
}

/// Extract a required JSON value from a JSONB column.
pub fn json_value(row: &Row, idx: usize) -> Result<serde_json::Value, OidcError> {
    row.get::<serde_json::Value>(idx).map_err(pg_err)
}

/// Extract an optional JSON value from a JSONB column.
pub fn opt_json_value(row: &Row, idx: usize) -> Result<Option<serde_json::Value>, OidcError> {
    row.get::<Option<serde_json::Value>>(idx).map_err(pg_err)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn to_json_value_vec_preserves_string_order() {
        let values = vec![
            "openid".to_string(),
            "profile".to_string(),
            "email".to_string(),
        ];

        let json = to_json_value_vec(&values);

        assert_eq!(json, serde_json::json!(["openid", "profile", "email"]),);
    }

    #[test]
    fn to_json_value_vec_handles_empty_input() {
        let values: Vec<String> = Vec::new();

        let json = to_json_value_vec(&values);

        assert_eq!(json, serde_json::json!([]));
    }

    #[test]
    fn timestamp_roundtrip_preserves_nanoseconds() {
        let dt = jiff::Timestamp::new(1_700_000_000, 123_456_789).unwrap();
        assert_eq!(ts(dt), dt);
        assert_eq!(ts(Some(dt)), Some(dt));

        let pre_epoch = jiff::Timestamp::new(-86_400, 987_654_321).unwrap();
        assert_eq!(pg_timestamp(pre_epoch), pre_epoch);
    }
}

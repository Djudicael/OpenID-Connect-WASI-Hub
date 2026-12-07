//! Helper functions for mapping between `pg_client` types and domain models.

use oidc_core::OidcError;
use uuid::Uuid;
use wasi_pg_client::PgError;
use wasi_pg_client::Row;

/// Convert a `PgError` into an `OidcError`.
/// Detects unique constraint violations and maps them to `OidcError::Conflict`.
pub fn pg_err(e: PgError) -> OidcError {
    let msg = e.to_string();
    // PostgreSQL unique constraint violation error code is 23505
    if msg.contains("23505")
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

/// Convert a `jiff::Timestamp` into `chrono::DateTime<chrono::Utc>`.
pub fn jiff_to_chrono(ts: jiff::Timestamp) -> Result<chrono::DateTime<chrono::Utc>, OidcError> {
    let total_nanos = ts.as_nanosecond();
    let secs = i64::try_from(total_nanos.div_euclid(1_000_000_000))
        .map_err(|_| OidcError::Internal(format!("timestamp out of range: {ts}")))?;
    let nanos = total_nanos.rem_euclid(1_000_000_000) as u32;
    chrono::DateTime::from_timestamp(secs, nanos)
        .ok_or_else(|| OidcError::Internal(format!("timestamp out of range: {ts}")))
}

/// Convert a `chrono::DateTime<chrono::Utc>` into a `jiff::Timestamp` for `wasi-pg-client` parameters.
pub fn pg_timestamp(dt: chrono::DateTime<chrono::Utc>) -> jiff::Timestamp {
    let nanos =
        i128::from(dt.timestamp()) * 1_000_000_000 + i128::from(dt.timestamp_subsec_nanos());
    jiff::Timestamp::from_nanosecond(nanos).expect("DateTime<Utc> fits in jiff::Timestamp")
}

/// Convert an optional `chrono::DateTime<chrono::Utc>` into an optional `jiff::Timestamp`.
pub fn opt_pg_timestamp(dt: Option<chrono::DateTime<chrono::Utc>>) -> Option<jiff::Timestamp> {
    dt.map(pg_timestamp)
}

/// Conversion trait for binding `chrono::DateTime<Utc>` or `Option<DateTime<Utc>>`
/// values as `jiff::Timestamp` parameters for `wasi-pg-client` 0.3+.
pub trait IntoPgTimestamp {
    type Output: wasi_pg_client::ToSql;

    fn into_pg_timestamp(self) -> Self::Output;
}

impl IntoPgTimestamp for chrono::DateTime<chrono::Utc> {
    type Output = jiff::Timestamp;

    fn into_pg_timestamp(self) -> jiff::Timestamp {
        pg_timestamp(self)
    }
}

impl IntoPgTimestamp for Option<chrono::DateTime<chrono::Utc>> {
    type Output = Option<jiff::Timestamp>;

    fn into_pg_timestamp(self) -> Option<jiff::Timestamp> {
        opt_pg_timestamp(self)
    }
}

/// Convert a `DateTime<Utc>` or `Option<DateTime<Utc>>` into a `ToSql`-compatible `jiff::Timestamp`.
pub fn ts<T: IntoPgTimestamp>(value: T) -> T::Output {
    value.into_pg_timestamp()
}

/// Extract a required `DateTime<Utc>` from a row column.
pub fn datetime(row: &Row, idx: usize) -> Result<chrono::DateTime<chrono::Utc>, OidcError> {
    let ts = row.get::<jiff::Timestamp>(idx).map_err(pg_err)?;
    jiff_to_chrono(ts)
}

/// Extract an optional `DateTime<Utc>` from a row column.
pub fn opt_datetime(
    row: &Row,
    idx: usize,
) -> Result<Option<chrono::DateTime<chrono::Utc>>, OidcError> {
    row.get::<Option<jiff::Timestamp>>(idx)
        .map_err(pg_err)?
        .map(jiff_to_chrono)
        .transpose()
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
        let dt = chrono::DateTime::from_timestamp(1_700_000_000, 123_456_789).unwrap();
        let pg = pg_timestamp(dt);
        assert_eq!(jiff_to_chrono(pg).unwrap(), dt);

        let pre_epoch = chrono::DateTime::from_timestamp(-86_400, 987_654_321).unwrap();
        let pre_pg = pg_timestamp(pre_epoch);
        assert_eq!(jiff_to_chrono(pre_pg).unwrap(), pre_epoch);
    }
}

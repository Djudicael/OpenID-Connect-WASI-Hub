//! API key Axum extractor and middleware.

use axum::extract::FromRequestParts;
use axum::http::StatusCode;
use axum::http::request::Parts;
use oidc_core::models::ApiKey;
use oidc_repository::Connection;

use crate::service::ApiKeyService;

/// Extracted API key authentication.
#[derive(Debug, Clone)]
pub struct ApiKeyAuth {
    /// The authenticated API key.
    pub api_key: ApiKey,
}

/// Custom rejection type for API key authentication.
#[derive(Debug, Clone)]
pub enum ApiKeyError {
    /// Missing API key header.
    Missing,
    /// Invalid key format or signature.
    Invalid,
    /// Key expired or revoked.
    Inactive,
    /// Insufficient scope for the requested operation.
    InsufficientScope,
}

impl axum::response::IntoResponse for ApiKeyError {
    fn into_response(self) -> axum::response::Response {
        let (status, message) = match self {
            ApiKeyError::Missing => (StatusCode::UNAUTHORIZED, "Missing API key".to_string()),
            ApiKeyError::Invalid => (StatusCode::UNAUTHORIZED, "Invalid API key".to_string()),
            ApiKeyError::Inactive => (
                StatusCode::UNAUTHORIZED,
                "API key expired or revoked".to_string(),
            ),
            ApiKeyError::InsufficientScope => {
                (StatusCode::FORBIDDEN, "insufficient_scope".to_string())
            }
        };

        let body = axum::Json(serde_json::json!({
            "error": message,
            "status": status.as_u16(),
        }));

        let mut response = (status, body).into_response();
        if matches!(
            self,
            ApiKeyError::Missing | ApiKeyError::Invalid | ApiKeyError::Inactive
        ) {
            response.headers_mut().insert(
                axum::http::header::WWW_AUTHENTICATE,
                axum::http::HeaderValue::from_static("Bearer"),
            );
        }
        response
    }
}

/// State trait required for the API key extractor.
///
/// The concrete `AppState` must implement this.
pub trait ApiKeyVerifierState: Clone + Send + Sync + 'static {
    /// Obtain a database configuration so we can open a per-request connection.
    fn db_config(&self) -> &wasi_pg_client::Config;
}

impl ApiKeyAuth {
    /// Verify a syntactically valid raw API key using an existing database connection,
    /// recording throttled usage telemetry on success.
    pub async fn verify_on_connection(
        conn: &mut Connection,
        raw_key: &str,
    ) -> Result<Self, ApiKeyError> {
        if !ApiKeyService::is_valid_key_format(raw_key) {
            return Err(ApiKeyError::Invalid);
        }

        let api_key = ApiKeyService::verify_key(conn, raw_key)
            .await
            .map_err(|e| match e {
                oidc_core::OidcError::AuthenticationFailed(msg) => {
                    if msg.contains("expired")
                        || msg.contains("revoked")
                        || msg.contains("rotation")
                    {
                        ApiKeyError::Inactive
                    } else {
                        ApiKeyError::Invalid
                    }
                }
                _ => ApiKeyError::Invalid,
            })?;

        // Best-effort throttled usage tracking (avoids writing on every hot request)
        let _ = ApiKeyService::record_usage_throttled(conn, &api_key).await;

        Ok(ApiKeyAuth { api_key })
    }
}

impl<S: ApiKeyVerifierState> FromRequestParts<S> for ApiKeyAuth {
    type Rejection = ApiKeyError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let raw_key = extract_raw_key(parts).ok_or(ApiKeyError::Missing)?;
        // Validate key format before opening a PostgreSQL connection so JWT Bearer
        // requests and malformed values never incur a TCP + TLS + SCRAM handshake.
        if !ApiKeyService::is_valid_key_format(&raw_key) {
            return Err(ApiKeyError::Invalid);
        }

        let conn = wasi_pg_client::Connection::connect(state.db_config())
            .await
            .map_err(|_| ApiKeyError::Invalid)?;
        let mut conn = Connection::from_pg_client(conn);

        let result = Self::verify_on_connection(&mut conn, &raw_key).await;
        let _ = conn.close().await;
        result
    }
}

/// Extract the raw API key string from request parts.
///
/// Supports:
/// - `X-API-Key: <key>`
/// - `Authorization: Bearer <key>`
pub fn extract_raw_key(parts: &Parts) -> Option<String> {
    // Check X-API-Key first
    if let Some(header) = parts.headers.get("X-API-Key")
        && let Ok(val) = header.to_str()
    {
        return Some(val.trim().to_string());
    }

    // Fall back to Authorization: Bearer <key>
    if let Some(header) = parts.headers.get(axum::http::header::AUTHORIZATION)
        && let Ok(auth_str) = header.to_str()
    {
        if let Some(token) = auth_str.strip_prefix("Bearer ") {
            return Some(token.trim().to_string());
        }
        if let Some(token) = auth_str.strip_prefix("bearer ") {
            return Some(token.trim().to_string());
        }
    }

    None
}

/// Extract the raw API key string from a `HeaderMap`.
///
/// Supports:
/// - `X-API-Key: <key>`
/// - `Authorization: Bearer <key>` (only if the token matches the API key format, so JWTs stay on the JWT path)
pub fn extract_raw_key_from_headers(headers: &axum::http::HeaderMap) -> Option<String> {
    // Check X-API-Key first
    if let Some(header) = headers.get("X-API-Key")
        && let Ok(val) = header.to_str()
    {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }

    // Check Authorization: Bearer <key>
    // Only treat as API key if it matches the API key format (JWTs do not).
    if let Some(header) = headers.get(axum::http::header::AUTHORIZATION)
        && let Ok(auth_str) = header.to_str()
    {
        if let Some(token) = auth_str.strip_prefix("Bearer ") {
            let trimmed = token.trim();
            if ApiKeyService::is_valid_key_format(trimmed) {
                return Some(trimmed.to_string());
            }
        }
        if let Some(token) = auth_str.strip_prefix("bearer ") {
            let trimmed = token.trim();
            if ApiKeyService::is_valid_key_format(trimmed) {
                return Some(trimmed.to_string());
            }
        }
    }

    None
}

/// Verify a request's authentication — either via API key or JWT Bearer token.
///
/// This is the shared logic used by the router to authenticate API key routes.
/// Returns the authenticated identity as an `ApiRouteAuth` enum.
///
/// # Arguments
/// * `headers` - The request headers
/// * `db_config` - Database configuration for opening a connection
/// * `token_service` - The JWT token service for verifying Bearer tokens
pub async fn verify_request_auth<S: oidc_core::traits::TokenService + Sync>(
    headers: &axum::http::HeaderMap,
    db_config: &wasi_pg_client::Config,
    token_service: &S,
) -> Result<ApiRouteAuth, StatusCode> {
    // Try API key first (check key format before connecting to Postgres)
    if let Some(raw_key) = extract_raw_key_from_headers(headers) {
        if !ApiKeyService::is_valid_key_format(&raw_key) {
            return Err(StatusCode::UNAUTHORIZED);
        }
        let conn = wasi_pg_client::Connection::connect(db_config)
            .await
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        let mut conn = Connection::from_pg_client(conn);

        let auth = ApiKeyAuth::verify_on_connection(&mut conn, &raw_key)
            .await
            .map_err(|_| StatusCode::UNAUTHORIZED)?;

        // Gracefully close the connection.
        let _ = conn.close().await;

        return Ok(ApiRouteAuth::ApiKey(auth));
    }

    // Try JWT Bearer token
    if let Some(auth_header) = headers.get(axum::http::header::AUTHORIZATION)
        && let Ok(auth_str) = auth_header.to_str()
        && let Some(token) = auth_str.strip_prefix("Bearer ")
    {
        match token_service.verify_access_token_with_claims(token).await {
            Ok(claims) => {
                return Ok(ApiRouteAuth::JwtBearer {
                    subject: claims.sub,
                    scope: claims.scope,
                });
            }
            Err(e) => {
                tracing::debug!("JWT verification failed for API route: {}", e);
            }
        }
    }

    Err(StatusCode::UNAUTHORIZED)
}

/// Authentication result for API key routes.
///
/// Represents either an API key or a JWT Bearer token authentication.
#[derive(Debug)]
pub enum ApiRouteAuth {
    /// Authenticated via API key.
    ApiKey(ApiKeyAuth),
    /// Authenticated via JWT Bearer token.
    JwtBearer {
        /// Subject from the verified access token.
        subject: String,
        /// Space-separated OAuth scopes from the verified access token.
        scope: String,
    },
}

/// Check if an API key has the required scope.
///
/// Supports wildcard `*` scope.
pub fn has_scope(api_key: &ApiKey, required: &str) -> bool {
    api_key.scopes.contains(&"*".to_string()) || api_key.scopes.contains(&required.to_string())
}

/// Scope guard that returns an error if the API key lacks the required scope.
pub fn require_scope(api_key: &ApiKey, scope: &str) -> Result<(), ApiKeyError> {
    if has_scope(api_key, scope) {
        Ok(())
    } else {
        Err(ApiKeyError::InsufficientScope)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{HeaderValue, Request};
    use axum::response::IntoResponse;
    use jiff::Timestamp;
    use uuid::Uuid;

    fn sample_api_key(scopes: Vec<&str>) -> ApiKey {
        ApiKey {
            id: Uuid::new_v4(),
            realm_id: Uuid::new_v4(),
            name: "test-key".to_string(),
            prefix: "abcd1234".to_string(),
            hashed_secret: "hash".to_string(),
            scopes: scopes.into_iter().map(|scope| scope.to_string()).collect(),
            revoked: false,
            request_count: 0,
            expires_at: None,
            last_used_at: None,
            created_at: Timestamp::now(),
            created_by: None,
            rotated_at: None,
        }
    }

    #[test]
    fn extract_raw_key_from_headers_prefers_x_api_key() {
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            "X-API-Key",
            HeaderValue::from_static("oidc_prod.prefix.secret"),
        );
        headers.insert(
            axum::http::header::AUTHORIZATION,
            HeaderValue::from_static("Bearer ignored-token"),
        );

        let key = extract_raw_key_from_headers(&headers);

        assert_eq!(key.as_deref(), Some("oidc_prod.prefix.secret"));
    }

    #[test]
    fn extract_raw_key_from_headers_ignores_jwt_like_bearer_tokens() {
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            HeaderValue::from_static("Bearer header.payload.signature"),
        );

        let key = extract_raw_key_from_headers(&headers);

        assert_eq!(
            key, None,
            "JWT-like bearer tokens should stay on the JWT path"
        );
    }

    #[test]
    fn extract_raw_key_from_headers_accepts_formatted_bearer_api_keys() {
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            HeaderValue::from_static("Bearer oidc_prod.abcd1234.secretvalue"),
        );

        let key = extract_raw_key_from_headers(&headers);

        assert_eq!(key.as_deref(), Some("oidc_prod.abcd1234.secretvalue"));
    }

    #[test]
    fn extract_raw_key_accepts_bearer_tokens_without_jwt_dots() {
        let (parts, _) = Request::builder()
            .header(
                axum::http::header::AUTHORIZATION,
                "Bearer oidc_prod.abcd1234.secretvalue",
            )
            .body(Body::empty())
            .expect("request should build")
            .into_parts();

        let key = extract_raw_key(&parts);

        assert_eq!(key.as_deref(), Some("oidc_prod.abcd1234.secretvalue"));
    }

    #[test]
    fn wildcard_scope_satisfies_scope_checks() {
        let api_key = sample_api_key(vec!["*"]);

        assert!(has_scope(&api_key, "admin"));
        assert!(require_scope(&api_key, "users:write").is_ok());
    }

    #[test]
    fn missing_scope_returns_insufficient_scope() {
        let api_key = sample_api_key(vec!["users:read"]);

        assert!(matches!(
            require_scope(&api_key, "users:write"),
            Err(ApiKeyError::InsufficientScope)
        ));
    }

    #[test]
    fn missing_api_key_response_sets_bearer_challenge() {
        let response = ApiKeyError::Missing.into_response();

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            response.headers().get(axum::http::header::WWW_AUTHENTICATE),
            Some(&HeaderValue::from_static("Bearer")),
        );
    }

    #[test]
    fn insufficient_scope_response_omits_bearer_challenge() {
        let response = ApiKeyError::InsufficientScope.into_response();

        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert!(
            response
                .headers()
                .get(axum::http::header::WWW_AUTHENTICATE)
                .is_none(),
            "forbidden scope responses should not include a bearer challenge"
        );
    }
}

use oidc_core::OidcError;
use oidc_core::traits::{EmailMessage, EmailSender};
use serde_json::json;

#[cfg(not(target_arch = "wasm32"))]
fn native_http_client() -> &'static reqwest::Client {
    static CLIENT: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();
    CLIENT.get_or_init(|| {
        reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .connect_timeout(std::time::Duration::from_secs(5))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new())
    })
}

/// Transactional email sender backed by the Resend HTTP API.
pub struct ResendEmailSender {
    api_key: String,
    from: String,
    endpoint: String,
}

impl ResendEmailSender {
    pub fn new(api_key: String, from: String, endpoint: Option<String>) -> Self {
        Self {
            api_key,
            from,
            endpoint: endpoint.unwrap_or_else(|| "https://api.resend.com/emails".into()),
        }
    }

    async fn send(&self, to: &str, message: &EmailMessage) -> Result<(), OidcError> {
        let body = json!({
            "from": self.from,
            "to": [to],
            "subject": message.subject,
            "text": message.text,
            "html": message.html,
        })
        .to_string();

        #[cfg(not(target_arch = "wasm32"))]
        {
            let response = native_http_client()
                .post(&self.endpoint)
                .bearer_auth(&self.api_key)
                .header("Content-Type", "application/json")
                .body(body)
                .send()
                .await
                .map_err(|error| OidcError::Internal(format!("email request failed: {error}")))?;
            if !response.status().is_success() {
                return Err(OidcError::Internal(format!(
                    "email provider returned HTTP {}",
                    response.status().as_u16()
                )));
            }
        }

        #[cfg(target_arch = "wasm32")]
        {
            let request = oidc_wasi_http::Request::post(&self.endpoint)
                .header("Authorization", format!("Bearer {}", self.api_key))
                .header("Content-Type", "application/json")
                .body(oidc_wasi_http::Body::from(body.into_bytes()))
                .map_err(|error| {
                    OidcError::Internal(format!("email request build failed: {error}"))
                })?;
            let response = oidc_wasi_http::send(request)
                .await
                .map_err(|error| OidcError::Internal(format!("email request failed: {error}")))?;
            if !response.status().is_success() {
                return Err(OidcError::Internal(format!(
                    "email provider returned HTTP {}",
                    response.status().as_u16()
                )));
            }
        }

        Ok(())
    }
}

#[async_trait::async_trait]
impl EmailSender for ResendEmailSender {
    async fn send_email(&self, to: &str, message: &EmailMessage) -> Result<(), OidcError> {
        self.send(to, message).await
    }
}

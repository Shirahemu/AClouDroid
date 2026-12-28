//! Compile-time separated HTTP execution trait for `icloud-session`.
//!
//! Production callers pass [`icloud_transport::Transport`]. Unit and integration tests inject
//! a scripted transport without exposing test hooks on the production connector.

use std::future::Future;
use std::pin::Pin;

use bytes::Bytes;
use icloud_policy::RequestScope;
use icloud_transport::{Request, SecretValue, Transport, TransportError};

/// Bounded HTTP response consumed by the session state machine.
///
/// Carries only narrow, typed metadata (`content_type`, `retry_after_secs`) extracted from
/// [`icloud_transport::Response`] — never raw headers or generic `HeaderMap`.
pub struct SessionHttpResponse {
    pub status: u16,
    pub final_scope: RequestScope,
    pub content_type: Option<String>,
    pub retry_after_secs: Option<u64>,
    pub set_cookies: Vec<SecretValue>,
    pub body: Bytes,
}

pub type SessionHttpFuture<'a> =
    Pin<Box<dyn Future<Output = Result<SessionHttpResponse, TransportError>> + Send + 'a>>;

/// Minimal async HTTP execution interface for session lifecycle requests.
pub trait SessionHttpClient: Send + Sync {
    fn send<'a>(&'a self, request: Request) -> SessionHttpFuture<'a>;
}

impl SessionHttpClient for Transport {
    fn send<'a>(&'a self, request: Request) -> SessionHttpFuture<'a> {
        Box::pin(async move {
            let response = Transport::send(self, request).await?;
            let status = response.status();
            let final_scope = response.final_scope();
            let content_type = response.content_type().map(str::to_owned);
            let retry_after_secs = response.retry_after().map(|d| d.as_secs());
            let mut set_cookies = Vec::with_capacity(response.set_cookies().len());
            for cookie in response.set_cookies() {
                set_cookies.push(SecretValue::new(cookie.expose_secret())?);
            }
            let body = response.read_bounded_bytes().await?;
            Ok(SessionHttpResponse {
                status,
                final_scope,
                content_type,
                retry_after_secs,
                set_cookies,
                body,
            })
        })
    }
}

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
pub struct SessionHttpResponse {
    pub status: u16,
    pub final_scope: RequestScope,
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
            let mut set_cookies = Vec::with_capacity(response.set_cookies().len());
            for cookie in response.set_cookies() {
                set_cookies.push(SecretValue::new(cookie.expose_secret())?);
            }
            let body = response.read_bounded_bytes().await?;
            Ok(SessionHttpResponse {
                status,
                final_scope,
                set_cookies,
                body,
            })
        })
    }
}

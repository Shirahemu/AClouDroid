//! Compile-time separated HTTP execution trait for `icloud-auth`.
//!
//! Enforces separation between `RequestScope::Auth` (`AuthRequest`) for `idmsa.apple.com`
//! and `RequestScope::Session(region)` (`Request`) for `/setup/ws/1/accountLogin`.

use std::fmt;
use std::future::Future;
use std::pin::Pin;

use bytes::Bytes;
use icloud_policy::RequestScope;
use icloud_session::{SessionHttpClient, SessionHttpFuture};
use icloud_transport::{
    AuthRequest, AuthResponseHeaders, Request, SecretValue, Transport, TransportError,
};

/// Extracted redacted IDMS response headers for the authentication state machine.
#[derive(Default)]
pub struct AuthHeaderSnapshot {
    pub scnt: Option<SecretValue>,
    pub apple_id_session_id: Option<SecretValue>,
    pub apple_session_token: Option<SecretValue>,
    pub apple_twosv_trust_token: Option<SecretValue>,
    pub has_hashcash_challenge: bool,
}

impl AuthHeaderSnapshot {
    pub fn from_transport(headers: &AuthResponseHeaders) -> Result<Self, TransportError> {
        let clone_opt = |opt: Option<&SecretValue>| -> Result<Option<SecretValue>, TransportError> {
            match opt {
                Some(v) => Ok(Some(SecretValue::new(v.expose_secret())?)),
                None => Ok(None),
            }
        };
        Ok(Self {
            scnt: clone_opt(headers.scnt())?,
            apple_id_session_id: clone_opt(headers.apple_id_session_id())?,
            apple_session_token: clone_opt(headers.apple_session_token())?,
            apple_twosv_trust_token: clone_opt(headers.apple_twosv_trust_token())?,
            has_hashcash_challenge: headers.has_hashcash_challenge(),
        })
    }
}

impl fmt::Debug for AuthHeaderSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthHeaderSnapshot")
            .field("has_scnt", &self.scnt.is_some())
            .field(
                "has_apple_id_session_id",
                &self.apple_id_session_id.is_some(),
            )
            .field(
                "has_apple_session_token",
                &self.apple_session_token.is_some(),
            )
            .field(
                "has_apple_twosv_trust_token",
                &self.apple_twosv_trust_token.is_some(),
            )
            .field("has_hashcash_challenge", &self.has_hashcash_challenge)
            .finish()
    }
}

/// Bounded HTTP response returned by an `idmsa.apple.com` authentication request.
pub struct AuthHttpResponse {
    pub status: u16,
    pub final_scope: RequestScope,
    pub auth_headers: AuthHeaderSnapshot,
    pub body: Bytes,
}

pub type AuthHttpFuture<'a> =
    Pin<Box<dyn Future<Output = Result<AuthHttpResponse, TransportError>> + Send + 'a>>;

/// Minimal async HTTP execution interface for the authentication state machine.
pub trait AuthHttpClient: Send + Sync {
    fn send_auth<'a>(&'a self, request: AuthRequest) -> AuthHttpFuture<'a>;
    fn send_session<'a>(&'a self, request: Request) -> SessionHttpFuture<'a>;
}

impl AuthHttpClient for Transport {
    fn send_auth<'a>(&'a self, request: AuthRequest) -> AuthHttpFuture<'a> {
        Box::pin(async move {
            let response = Transport::send_auth(self, request).await?;
            let status = response.status();
            let final_scope = response.final_scope();
            let auth_headers = match response.auth_headers() {
                Some(h) => AuthHeaderSnapshot::from_transport(h)?,
                None => AuthHeaderSnapshot::default(),
            };
            let body = response.read_bounded_bytes().await?;
            Ok(AuthHttpResponse {
                status,
                final_scope,
                auth_headers,
                body,
            })
        })
    }

    fn send_session<'a>(&'a self, request: Request) -> SessionHttpFuture<'a> {
        <Transport as SessionHttpClient>::send(self, request)
    }
}

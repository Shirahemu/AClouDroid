//! Hardened HTTPS transport executing policy-validated requests and redirect chains.

use std::fmt;
use std::sync::Arc;

use bytes::Bytes;
use http::header::{HeaderName, HeaderValue};
use http::{HeaderMap, StatusCode};
use icloud_policy::{RequestScope, ValidatedUrl};
use tokio::time::Instant;

use crate::auth::AuthRequest;
use crate::body::{
    ContentEncoding, Response, ResponseHead, StreamConfig, parse_content_length,
    parse_content_range,
};
use crate::config::TransportConfig;
use crate::connector::{HttpExecutor, ValidatedConnector, WireRequest};
use crate::error::TransportError;
use crate::headers::{SafeHeaders, SessionCredentials, region_origin_referer};
use crate::request::{Method, Request, RequestBody, ResponseEncodingPolicy};

/// Fail-closed HTTPS transport for Apple/iCloud endpoints.
///
/// - Requires [`ValidatedUrl`] with explicit [`RequestScope`] on every request.
/// - Performs no automatic retries, no cookie-jar storage, no ambient proxy use,
///   and no automatic `Referer` synthesis.
/// - Enforces [`ValidatedUrl::redirect`] on every redirect hop, permanently dropping
///   session scope and credentials on cross-origin transitions.
pub struct Transport {
    config: TransportConfig,
    executor: Arc<dyn HttpExecutor>,
}

impl Transport {
    /// Creates a production transport with explicit TLS verification (`webpki-roots`),
    /// pinned public-IP DNS resolution, and the provided finite bounds.
    pub fn new(config: TransportConfig) -> Result<Self, TransportError> {
        config.validate()?;
        let connector = ValidatedConnector::new_production()?;
        Ok(Self {
            config,
            executor: Arc::new(connector),
        })
    }

    #[cfg(test)]
    pub(crate) fn with_executor(
        config: TransportConfig,
        executor: Arc<dyn HttpExecutor>,
    ) -> Result<Self, TransportError> {
        config.validate()?;
        Ok(Self { config, executor })
    }

    /// Returns the immutable transport configuration.
    pub const fn config(&self) -> &TransportConfig {
        &self.config
    }

    /// Executes a validated request, following up to `config.max_redirects` validated
    /// redirect hops with no automatic retries.
    pub async fn send(&self, request: Request) -> Result<Response, TransportError> {
        let Request {
            mut method,
            mut url,
            mut headers,
            mut credentials,
            mut body,
            max_response_bytes,
            encoding_policy,
            cancel,
        } = request;

        // Re-check scope/credential and body limits defensively before any network I/O.
        crate::request::enforce_service_credentials(&url, credentials.as_ref())?;
        if !method.matches_read_operation(&url) {
            return Err(TransportError::InvalidRequest);
        }
        if matches!(url.scope(), RequestScope::Auth) {
            return Err(TransportError::AuthScopeRequiresAuthRequest);
        }
        if matches!(url.scope(), RequestScope::CookieFree) && credentials.is_some() {
            return Err(TransportError::CredentialsNotAllowedInScope);
        }
        if !method.allows_body() && !body.is_empty() {
            return Err(TransportError::InvalidRequest);
        }
        if body.len() > self.config.limits.max_request_bytes {
            return Err(TransportError::RequestBodyTooLarge);
        }

        let effective_encoding_policy = if headers.has_range() {
            ResponseEncodingPolicy::IdentityOnly
        } else {
            encoding_policy
        };

        let total_deadline = Instant::now()
            .checked_add(self.config.timeouts.total)
            .ok_or(TransportError::InvalidRequest)?;
        let mut followed: usize = 0;

        loop {
            if cancel.is_cancelled() {
                return Err(TransportError::Cancelled);
            }

            let wire_req = build_wire_request(
                method,
                &url,
                &headers,
                credentials.as_ref(),
                &body,
                effective_encoding_policy,
            )?;

            let wire_resp = self
                .executor
                .execute(
                    wire_req,
                    self.config.timeouts,
                    total_deadline,
                    cancel.clone(),
                )
                .await?;

            if is_redirect_status(wire_resp.status) {
                // Drop redirect response body immediately without buffering it.
                drop(wire_resp.body);

                if followed >= self.config.max_redirects {
                    return Err(TransportError::Policy(
                        icloud_policy::Violation::RedirectLimit,
                    ));
                }

                let location = extract_redirect_location(&wire_resp.headers)?;
                let next_url = url.redirect(location, followed)?;
                let same_origin = url.url().origin() == next_url.url().origin();

                let (next_method, next_body) =
                    apply_redirect_method_and_body(wire_resp.status, method, body, same_origin)?;

                if !same_origin || !next_url.allows_session_headers() {
                    // Permanently drop credentials and restrict headers to cross-origin allowlist.
                    credentials = None;
                    headers = headers.retain_cross_origin();
                }

                url = next_url;
                method = next_method;
                body = next_body;
                followed += 1;
                continue;
            }

            // Final hop: drop credentials immediately so they do not outlive the request.
            drop(credentials);

            let encoding = ContentEncoding::from_headers(&wire_resp.headers)?;
            if effective_encoding_policy == ResponseEncodingPolicy::IdentityOnly
                && encoding != ContentEncoding::Identity
            {
                drop(wire_resp.body);
                return Err(TransportError::UnsupportedEncoding);
            }

            let content_length = parse_content_length(&wire_resp.headers)?;
            let status_code = wire_resp.status.as_u16();
            // Parse satisfied Content-Range strictly for 206 Partial Content; preserve status
            // (with content_range = None) for compliant 416 `bytes */N` and other statuses.
            let content_range = if status_code == 206 {
                match parse_content_range(&wire_resp.headers) {
                    Ok(cr) => cr,
                    Err(err) => {
                        drop(wire_resp.body);
                        return Err(err);
                    }
                }
            } else {
                None
            };
            let is_non_2xx = !(200..=299).contains(&status_code);
            let is_bodiless = method == Method::Head || status_code == 204 || status_code == 304;

            // Always cap per-request override against the applicable success/error ceiling.
            let ceiling = if is_non_2xx {
                self.config
                    .limits
                    .max_error_response_bytes
                    .min(self.config.limits.max_response_bytes)
            } else {
                self.config.limits.max_response_bytes
            };
            let effective_max_bytes = match max_response_bytes {
                Some(override_max) => override_max.min(ceiling),
                None => ceiling,
            };

            let head = ResponseHead::from_http(
                status_code,
                &wire_resp.headers,
                url.scope(),
                followed,
                content_length,
                content_range,
            );

            return Response::new(
                head,
                wire_resp.body,
                StreamConfig {
                    encoding,
                    max_bytes: effective_max_bytes,
                    is_bodiless,
                    body_idle_timeout: self.config.timeouts.body_idle,
                    total_deadline,
                    cancel,
                },
            );
        }
    }

    /// Executes a narrowly scoped Apple IDMS authentication request.
    ///
    /// - Only accepts [`AuthRequest`] targeting allowlisted `idmsa.apple.com` endpoints.
    /// - Never attaches session cookies or arbitrary headers.
    /// - Rejects all redirects fail-closed (`AuthRedirectBlocked`) so authentication
    ///   secrets and bodies can never be replayed or downgraded across hops.
    pub async fn send_auth(&self, request: AuthRequest) -> Result<Response, TransportError> {
        if !request.url.allows_auth_headers() {
            return Err(TransportError::AuthScopeRequiresAuthRequest);
        }
        if !request.method().allows_body() && !request.body.is_empty() {
            return Err(TransportError::InvalidRequest);
        }
        if request.body.len() > self.config.limits.max_request_bytes {
            return Err(TransportError::RequestBodyTooLarge);
        }

        let total_deadline = Instant::now()
            .checked_add(self.config.timeouts.total)
            .ok_or(TransportError::InvalidRequest)?;

        if request.cancel.is_cancelled() {
            return Err(TransportError::Cancelled);
        }

        let encoding_policy = request.encoding_policy;
        let max_response_bytes = request.max_response_bytes;
        let cancel = request.cancel.clone();
        let url_scope = request.url.scope();
        let wire_req = build_auth_wire_request(&request)?;

        // Drop auth request secrets immediately before awaiting network I/O.
        drop(request);

        let wire_resp = self
            .executor
            .execute(
                wire_req,
                self.config.timeouts,
                total_deadline,
                cancel.clone(),
            )
            .await?;

        if is_redirect_status(wire_resp.status) {
            drop(wire_resp.body);
            return Err(TransportError::AuthRedirectBlocked);
        }

        let encoding = ContentEncoding::from_headers(&wire_resp.headers)?;
        if encoding_policy == ResponseEncodingPolicy::IdentityOnly
            && encoding != ContentEncoding::Identity
        {
            drop(wire_resp.body);
            return Err(TransportError::UnsupportedEncoding);
        }

        let content_length = parse_content_length(&wire_resp.headers)?;
        let status_code = wire_resp.status.as_u16();
        let is_non_2xx = !(200..=299).contains(&status_code);
        let is_bodiless = status_code == 204 || status_code == 304;

        let ceiling = if is_non_2xx {
            self.config
                .limits
                .max_error_response_bytes
                .min(self.config.limits.max_response_bytes)
        } else {
            self.config.limits.max_response_bytes
        };
        let effective_max_bytes = match max_response_bytes {
            Some(override_max) => override_max.min(ceiling),
            None => ceiling,
        };

        let head = ResponseHead::from_http(
            status_code,
            &wire_resp.headers,
            url_scope,
            0,
            content_length,
            None,
        );

        Response::new(
            head,
            wire_resp.body,
            StreamConfig {
                encoding,
                max_bytes: effective_max_bytes,
                is_bodiless,
                body_idle_timeout: self.config.timeouts.body_idle,
                total_deadline,
                cancel,
            },
        )
    }
}

impl fmt::Debug for Transport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Transport")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

fn build_wire_request(
    method: Method,
    url: &ValidatedUrl,
    safe_headers: &SafeHeaders,
    credentials: Option<&SessionCredentials>,
    body: &RequestBody,
    encoding_policy: ResponseEncodingPolicy,
) -> Result<WireRequest, TransportError> {
    let parsed = url.url();
    let host = parsed
        .host_str()
        .ok_or(TransportError::Policy(icloud_policy::Violation::Malformed))?
        .to_owned();
    let port = parsed
        .port_or_known_default()
        .ok_or(TransportError::Policy(icloud_policy::Violation::Port))?;

    let mut path_and_query = parsed.path().to_owned();
    if path_and_query.is_empty() {
        path_and_query.push('/');
    }
    if let Some(query) = parsed.query() {
        path_and_query.push('?');
        path_and_query.push_str(query);
    }

    let mut headers = HeaderMap::new();
    let accept_encoding = match encoding_policy {
        ResponseEncodingPolicy::AllowGzip => HeaderValue::from_static("gzip, identity"),
        ResponseEncodingPolicy::IdentityOnly => HeaderValue::from_static("identity"),
    };
    headers.insert(HeaderName::from_static("accept-encoding"), accept_encoding);

    for (name, val) in safe_headers.iter() {
        let hv = HeaderValue::from_str(val).map_err(|_| TransportError::InvalidHeader)?;
        headers.insert(name.to_header_name(), hv);
    }

    if let Some(content_type) = body.content_type() {
        headers.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static(content_type),
        );
    }

    // Attach credentials ONLY when the active scope explicitly permits session headers.
    // Every credential header value (including Apple headers) is marked sensitive.
    if let (RequestScope::Session(region), Some(creds)) = (url.scope(), credentials) {
        if let Some(cookie) = creds.cookie() {
            headers.insert(http::header::COOKIE, cookie.to_sensitive_header_value()?);
        }
        if let Some(auth) = creds.authorization() {
            headers.insert(
                http::header::AUTHORIZATION,
                auth.to_sensitive_header_value()?,
            );
        }
        for (name, val) in creds.apple_headers() {
            headers.insert(name.to_header_name()?, val.to_sensitive_header_value()?);
        }
        if creds.attach_region_origin() {
            let (origin, referer) = region_origin_referer(region);
            headers.insert(http::header::ORIGIN, HeaderValue::from_static(origin));
            headers.insert(http::header::REFERER, HeaderValue::from_static(referer));
        }
    }

    let body_bytes: Bytes = body.as_bytes();

    Ok(WireRequest {
        method: method.to_http(),
        host,
        port,
        path_and_query,
        headers,
        body: body_bytes,
    })
}

fn build_auth_wire_request(request: &AuthRequest) -> Result<WireRequest, TransportError> {
    let parsed = request.url.url();
    let host = parsed
        .host_str()
        .ok_or(TransportError::Policy(icloud_policy::Violation::Malformed))?
        .to_owned();
    let port = parsed
        .port_or_known_default()
        .ok_or(TransportError::Policy(icloud_policy::Violation::Port))?;

    let mut path_and_query = parsed.path().to_owned();
    if path_and_query.is_empty() {
        path_and_query.push('/');
    }
    if let Some(query) = parsed.query() {
        path_and_query.push('?');
        path_and_query.push_str(query);
    }

    let mut headers = HeaderMap::new();
    let accept_encoding = match request.encoding_policy {
        ResponseEncodingPolicy::AllowGzip => HeaderValue::from_static("gzip, identity"),
        ResponseEncodingPolicy::IdentityOnly => HeaderValue::from_static("identity"),
    };
    headers.insert(HeaderName::from_static("accept-encoding"), accept_encoding);

    if let Some(content_type) = request.body.content_type() {
        headers.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static(content_type),
        );
    }

    request.write_allowlisted_headers(&mut headers)?;

    Ok(WireRequest {
        method: request.method().to_http(),
        host,
        port,
        path_and_query,
        headers,
        body: request.body.as_bytes(),
    })
}

const fn is_redirect_status(status: StatusCode) -> bool {
    matches!(status.as_u16(), 301 | 302 | 303 | 307 | 308)
}

fn extract_redirect_location(headers: &HeaderMap) -> Result<&str, TransportError> {
    let mut locations = headers.get_all(http::header::LOCATION).iter();
    let Some(first) = locations.next() else {
        return Err(TransportError::RedirectMissingLocation);
    };
    if locations.next().is_some() {
        // Reject ambiguous multiple Location headers.
        return Err(TransportError::RedirectInvalidLocation);
    }
    first
        .to_str()
        .map_err(|_| TransportError::RedirectInvalidLocation)
}

fn apply_redirect_method_and_body(
    status: StatusCode,
    method: Method,
    body: RequestBody,
    same_origin: bool,
) -> Result<(Method, RequestBody), TransportError> {
    match status.as_u16() {
        301 | 302 => match method {
            Method::Get | Method::Head => Ok((method, RequestBody::Empty)),
            // Reject ambiguous POST redirects on 301/302 rather than silently rewriting.
            Method::Post => Err(TransportError::RedirectMethodNotAllowed),
        },
        303 => match method {
            Method::Get | Method::Head => Ok((method, RequestBody::Empty)),
            // RFC 9110 §15.4.4: 303 See Other converts POST to GET and drops the body.
            Method::Post => Ok((Method::Get, RequestBody::Empty)),
        },
        307 | 308 => match method {
            Method::Get | Method::Head => Ok((method, RequestBody::Empty)),
            Method::Post => {
                if same_origin {
                    Ok((Method::Post, body))
                } else {
                    Err(TransportError::CrossOriginBodyReplayBlocked)
                }
            }
        },
        _ => Err(TransportError::ProtocolError),
    }
}

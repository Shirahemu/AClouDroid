//! Typed, owned Apple IDMS Web SRP-6a and 2FA authentication state machine.
//!
//! Design invariants:
//! - No global mutable pending auth flow; callers own [`WebAuthFlow`].
//! - Only the supported web SRP-6a (`s2k` / `s2k_fo`) + 2FA + `/setup/ws/1/accountLogin`
//!   path is implemented. No native anisette, no third-party auth helper, no silent region
//!   switching.
//! - Unsupported interactive challenges (hashcash `X-Apple-HC-*`, HTTP 403/412, CAPTCHA,
//!   Passkey, unknown SRP protocol, incomplete challenge) fail closed with
//!   [`AuthError::WebAuthRequired`] (`ErrorCode::WebAuthRequired`) and transition to
//!   [`AuthState::RecoveryRequired`].
//! - SMS phone selection requires an explicit `phone_id` present in `trusted_phones` and
//!   never automatically sends to the first phone.
//! - Rate-limit and cooldown flags are enforced even when Apple returns HTTP 200.
//! - All in-memory challenge tokens (`scnt`, `session_id`, `session_token`, `trust_token`)
//!   are wrapped in [`SecretValue`], redacted in `Debug`, and cleared on completion,
//!   cancellation, terminal failure, or drop.

use std::fmt;
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use bytes::Bytes;
use icloud_policy::{RequestScope, validate};
use icloud_session::{
    COOKIE_WEBAUTH_HSA_TRUST, CookieSet, SessionSeed, generate_client_id,
    parse_and_validate_setup_response,
};
use icloud_transport::{
    AuthEndpoint, AuthRequest, AuthSessionHeaders, CancellationToken, Request, RequestBody,
    SafeHeaderName, SecretValue, SessionCredentials,
};
use icloud_types::{ErrorCode, Region};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::client::{AuthHeaderSnapshot, AuthHttpClient};
use crate::error::{AuthError, RecoveryReason};
use crate::srp::{SecretPassword, SrpClient, SrpProtocol};

const CLIENT_BUILD_NUMBER: &str = "2422Hotfix23";
const CLIENT_MASTERING_NUMBER: &str = "2422Hotfix23";
const DEFAULT_USER_AGENT: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36";
const MAX_TRUSTED_PHONES: usize = 16;

/// Obfuscated trusted SMS phone number returned by Apple 2FA options.
///
/// Server-supplied phone strings are always normalized to a masked display form so full
/// unmasked phone numbers are never retained or exposed in UI DTOs, and `Debug` redacts
/// the masked label altogether.
#[derive(Clone, Eq, PartialEq)]
pub struct TrustedPhone {
    pub id: u32,
    pub masked_number: String,
    pub push_mode: Option<String>,
}

impl fmt::Debug for TrustedPhone {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TrustedPhone")
            .field("id", &self.id)
            .field("masked_number", &"[REDACTED]")
            .field("push_mode", &self.push_mode)
            .finish()
    }
}

/// Public, non-secret 2FA challenge metadata for UI presentation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SecondFactorChallenge {
    pub sms_only: bool,
    pub trusted_phones: Vec<TrustedPhone>,
}

/// Caller-selected 2FA verification method.
///
/// SMS verification always requires an explicit `phone_id` matching one of the
/// [`SecondFactorChallenge::trusted_phones`] entries.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VerificationMethod {
    TrustedDevice,
    Sms { phone_id: u32 },
}

/// Typed state of [`WebAuthFlow`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AuthState {
    Idle,
    AwaitingSecondFactor(SecondFactorChallenge),
    Completed,
    RecoveryRequired(RecoveryReason),
    Cancelled,
    Failed(ErrorCode),
}

/// Result returned from authentication transitions.
pub enum AuthOutcome {
    NeedSecondFactor(SecondFactorChallenge),
    Authenticated(Box<SessionSeed>),
    RecoveryRequired(RecoveryReason),
}

impl fmt::Debug for AuthOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NeedSecondFactor(c) => f.debug_tuple("NeedSecondFactor").field(c).finish(),
            Self::Authenticated(seed) => f.debug_tuple("Authenticated").field(seed).finish(),
            Self::RecoveryRequired(r) => f.debug_tuple("RecoveryRequired").field(r).finish(),
        }
    }
}

struct PendingChallenge {
    region: Region,
    frame_id: String,
    scnt: Option<SecretValue>,
    session_id: Option<SecretValue>,
    session_token: Option<SecretValue>,
    trust_token: Option<SecretValue>,
    challenge: SecondFactorChallenge,
}

impl PendingChallenge {
    fn clear(&mut self) {
        self.scnt = None;
        self.session_id = None;
        self.session_token = None;
        self.trust_token = None;
        self.frame_id.zeroize();
        self.challenge.trusted_phones.clear();
    }

    fn capture_headers(&mut self, hdrs: AuthHeaderSnapshot) {
        if let Some(v) = hdrs.scnt {
            self.scnt = Some(v);
        }
        if let Some(v) = hdrs.apple_id_session_id {
            self.session_id = Some(v);
        }
        if let Some(v) = hdrs.apple_session_token {
            self.session_token = Some(v);
        }
        if let Some(v) = hdrs.apple_twosv_trust_token {
            self.trust_token = Some(v);
        }
    }

    fn request_session_headers(&self) -> Result<AuthSessionHeaders, AuthError> {
        let mut hdrs = AuthSessionHeaders::new();
        if let Some(scnt) = &self.scnt {
            hdrs = hdrs.with_scnt(SecretValue::new(scnt.expose_secret())?);
        }
        if let Some(sid) = &self.session_id {
            hdrs = hdrs.with_apple_id_session_id(SecretValue::new(sid.expose_secret())?);
        }
        Ok(hdrs)
    }
}

impl Drop for PendingChallenge {
    fn drop(&mut self) {
        self.clear();
    }
}

/// Owned, non-global Apple IDMS Web SRP-6a authentication state machine.
pub struct WebAuthFlow<C> {
    client: Arc<C>,
    state: AuthState,
    pending: Option<PendingChallenge>,
}

impl<C> fmt::Debug for WebAuthFlow<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebAuthFlow")
            .field("state", &self.state)
            .field("has_pending_challenge", &self.pending.is_some())
            .finish()
    }
}

impl<C> WebAuthFlow<C> {
    fn clear_pending(&mut self) {
        if let Some(mut pending) = self.pending.take() {
            pending.clear();
        }
    }
}

impl<C> Drop for WebAuthFlow<C> {
    fn drop(&mut self) {
        self.clear_pending();
    }
}

impl<C: AuthHttpClient> WebAuthFlow<C> {
    /// Creates a new owned [`WebAuthFlow`] using the constant-time `crypto-bigint` SRP-6a
    /// client implementation.
    pub fn new(client: Arc<C>) -> Self {
        Self {
            client,
            state: AuthState::Idle,
            pending: None,
        }
    }

    pub fn state(&self) -> &AuthState {
        &self.state
    }

    /// Cancels any in-progress authentication flow and clears all in-memory challenge and
    /// trust tokens.
    pub fn cancel(&mut self) {
        self.clear_pending();
        self.state = AuthState::Cancelled;
    }

    /// Starts a direct IDMS Web SRP-6a sign-in for an explicit [`Region`].
    ///
    /// - Consumes `password` so it is zeroized promptly after SRP proof derivation.
    /// - Never automatically sends an SMS code to any phone number.
    /// - Never performs silent cross-region switching.
    /// - Fails closed with [`AuthError::WebAuthRequired`] on anti-bot/CAPTCHA/Passkey or
    ///   unsupported protocol challenges.
    pub async fn begin(
        &mut self,
        apple_id: &str,
        password: SecretPassword,
        region: Region,
        cancel: CancellationToken,
    ) -> Result<AuthOutcome, AuthError> {
        self.clear_pending();
        let apple_id = apple_id.trim();
        if apple_id.is_empty() {
            self.state = AuthState::Failed(ErrorCode::InvalidCredentials);
            return Err(AuthError::InvalidCredentials);
        }
        if cancel.is_cancelled() {
            self.state = AuthState::Cancelled;
            return Err(AuthError::Cancelled);
        }

        let frame_id = generate_client_id()?;
        let mut pending = PendingChallenge {
            region,
            frame_id,
            scnt: None,
            session_id: None,
            session_token: None,
            trust_token: None,
            challenge: SecondFactorChallenge {
                sms_only: false,
                trusted_phones: Vec::new(),
            },
        };

        let srp = match SrpClient::new_random() {
            Ok(client) => client,
            Err(err) => {
                drop(password);
                self.record_terminal_error(err);
                return Err(err);
            }
        };

        // Step 1: POST /appleauth/auth/signin/init
        let init_payload = SrpInitRequest {
            a: BASE64.encode(srp.a_pub()),
            account_name: apple_id,
            protocols: ["s2k", "s2k_fo"],
        };
        let init_resp = self
            .send_idmsa_json(
                &mut pending,
                AuthEndpoint::SignInInit,
                Some(&init_payload),
                cancel.clone(),
            )
            .await?;

        if let Some(reason) = detect_challenge_gate(
            init_resp.status,
            init_resp.auth_headers.has_hashcash_challenge,
            &init_resp.body,
        ) {
            self.state = AuthState::RecoveryRequired(reason);
            return Err(AuthError::WebAuthRequired(reason));
        }
        if init_resp.status != 200 {
            let err = classify_idmsa_error(
                init_resp.status,
                init_resp.auth_headers.has_hashcash_challenge,
                &init_resp.body,
            );
            self.record_terminal_error(err);
            return Err(err);
        }

        let init_parsed: SrpInitResponse =
            serde_json::from_slice(&init_resp.body).map_err(|_| {
                self.state = AuthState::Failed(ErrorCode::Parse);
                AuthError::InvalidChallenge
            })?;

        if init_parsed.salt.is_empty()
            || init_parsed.b.is_empty()
            || init_parsed.c.is_empty()
            || init_parsed.iteration == 0
        {
            let reason = RecoveryReason::IncompleteChallenge;
            self.state = AuthState::RecoveryRequired(reason);
            return Err(AuthError::WebAuthRequired(reason));
        }

        let protocol = match SrpProtocol::parse(&init_parsed.protocol) {
            Ok(p) => p,
            Err(err) => {
                self.record_terminal_error(err);
                return Err(err);
            }
        };

        let salt_bytes = BASE64
            .decode(init_parsed.salt.trim())
            .map_err(|_| AuthError::InvalidChallenge)?;
        let b_bytes = BASE64
            .decode(init_parsed.b.trim())
            .map_err(|_| AuthError::InvalidChallenge)?;

        let proof = srp.process(
            apple_id,
            &password,
            protocol,
            &salt_bytes,
            init_parsed.iteration,
            &b_bytes,
        );
        // Drop and zeroize password immediately regardless of proof outcome.
        drop(password);
        let proof = match proof {
            Ok(p) => p,
            Err(err) => {
                self.record_terminal_error(err);
                return Err(err);
            }
        };

        // Step 2: POST /appleauth/auth/signin/complete?isRememberMeEnabled=true
        let complete_payload = SrpCompleteRequest {
            account_name: apple_id,
            remember_me: true,
            trust_tokens: &[],
            m1: BASE64.encode(proof.m1()),
            c: &init_parsed.c,
            m2: BASE64.encode(proof.m2()),
        };
        let complete_resp = self
            .send_idmsa_json(
                &mut pending,
                AuthEndpoint::SignInComplete,
                Some(&complete_payload),
                cancel.clone(),
            )
            .await?;
        drop(proof);

        if complete_resp.status == 409 {
            // 2FA required: fetch auth options (trusted phones & device count).
            // Never automatically send an SMS to any phone number.
            self.fetch_auth_options(&mut pending, cancel.clone())
                .await?;
            if !pending.challenge.sms_only {
                let _ = self.trigger_trusted_device_push(&mut pending, cancel).await;
            }
            let challenge = pending.challenge.clone();
            self.state = AuthState::AwaitingSecondFactor(challenge.clone());
            self.pending = Some(pending);
            return Ok(AuthOutcome::NeedSecondFactor(challenge));
        }

        if complete_resp.status != 200 {
            let err = classify_idmsa_error(
                complete_resp.status,
                complete_resp.auth_headers.has_hashcash_challenge,
                &complete_resp.body,
            );
            self.record_terminal_error(err);
            return Err(err);
        }

        // Direct sign-in without 2FA.
        let seed = self.complete_account_login(&mut pending, cancel).await?;
        pending.clear();
        self.state = AuthState::Completed;
        Ok(AuthOutcome::Authenticated(Box::new(seed)))
    }

    /// Requests an SMS verification code for an explicitly selected trusted `phone_id`.
    ///
    /// Fails closed with [`AuthError::InvalidPhoneSelection`] if `phone_id` is not listed in
    /// the current challenge's `trusted_phones` (never defaults to the first phone).
    /// Enforces Apple's cooldown/rate-limit flags even when HTTP status is 200.
    pub async fn request_sms(
        &mut self,
        phone_id: u32,
        cancel: CancellationToken,
    ) -> Result<SecondFactorChallenge, AuthError> {
        if cancel.is_cancelled() {
            self.cancel();
            return Err(AuthError::Cancelled);
        }
        let Some(mut pending) = self.pending.take() else {
            return Err(AuthError::ChallengeExpired);
        };

        if !pending
            .challenge
            .trusted_phones
            .iter()
            .any(|p| p.id == phone_id)
        {
            self.pending = Some(pending);
            return Err(AuthError::InvalidPhoneSelection);
        }

        let payload = RequestSmsPayload {
            phone_number: PhoneIdPayload { id: phone_id },
            mode: "sms",
        };
        let resp = self
            .send_idmsa_json(
                &mut pending,
                AuthEndpoint::RequestSmsCode,
                Some(&payload),
                cancel,
            )
            .await;

        let resp = match resp {
            Ok(r) => r,
            Err(AuthError::Cancelled) => {
                pending.clear();
                self.state = AuthState::Cancelled;
                return Err(AuthError::Cancelled);
            }
            Err(err) => {
                self.pending = Some(pending);
                return Err(err);
            }
        };

        if !matches!(resp.status, 200 | 202 | 204) {
            let err = classify_idmsa_error(
                resp.status,
                resp.auth_headers.has_hashcash_challenge,
                &resp.body,
            );
            self.restore_or_clear_after_2fa_error(pending, err);
            return Err(err);
        }

        if has_rate_limit_or_cooldown_flags(&resp.body) {
            self.pending = Some(pending);
            return Err(AuthError::RateLimited);
        }

        let challenge = pending.challenge.clone();
        self.pending = Some(pending);
        Ok(challenge)
    }

    /// Requests a new 6-digit push notification to trusted Apple devices.
    pub async fn resend_device_code(
        &mut self,
        cancel: CancellationToken,
    ) -> Result<SecondFactorChallenge, AuthError> {
        if cancel.is_cancelled() {
            self.cancel();
            return Err(AuthError::Cancelled);
        }
        let Some(mut pending) = self.pending.take() else {
            return Err(AuthError::ChallengeExpired);
        };

        let res = self.trigger_trusted_device_push(&mut pending, cancel).await;
        match res {
            Ok(()) => {
                let challenge = pending.challenge.clone();
                self.pending = Some(pending);
                Ok(challenge)
            }
            Err(AuthError::Cancelled) => {
                pending.clear();
                self.state = AuthState::Cancelled;
                Err(AuthError::Cancelled)
            }
            Err(err) => {
                self.restore_or_clear_after_2fa_error(pending, err);
                Err(err)
            }
        }
    }

    /// Verifies a 6-digit 2FA code (trusted device or explicit SMS `phone_id`), exchanges
    /// browser trust (`GET /appleauth/auth/2sv/trust`), and establishes a validated
    /// [`SessionSeed`] via `/setup/ws/1/accountLogin` for the explicit [`Region`].
    pub async fn verify_code(
        &mut self,
        code: &str,
        method: VerificationMethod,
        cancel: CancellationToken,
    ) -> Result<AuthOutcome, AuthError> {
        if cancel.is_cancelled() {
            self.cancel();
            return Err(AuthError::Cancelled);
        }
        let Some(mut pending) = self.pending.take() else {
            return Err(AuthError::ChallengeExpired);
        };

        let clean = code.trim();
        if clean.len() != 6 || !clean.bytes().all(|b| b.is_ascii_digit()) {
            self.pending = Some(pending);
            return Err(AuthError::InvalidCode);
        }

        let verify_resp = match method {
            VerificationMethod::TrustedDevice => {
                let payload = VerifyTrustedDevicePayload {
                    security_code: SecurityCodeValue { code: clean },
                };
                self.send_idmsa_json(
                    &mut pending,
                    AuthEndpoint::VerifyTrustedDeviceCode,
                    Some(&payload),
                    cancel.clone(),
                )
                .await
            }
            VerificationMethod::Sms { phone_id } => {
                if !pending
                    .challenge
                    .trusted_phones
                    .iter()
                    .any(|p| p.id == phone_id)
                {
                    self.pending = Some(pending);
                    return Err(AuthError::InvalidPhoneSelection);
                }
                let payload = VerifySmsPayload {
                    security_code: SecurityCodeValue { code: clean },
                    phone_number: PhoneIdPayload { id: phone_id },
                    mode: "sms",
                };
                self.send_idmsa_json(
                    &mut pending,
                    AuthEndpoint::VerifySmsCode,
                    Some(&payload),
                    cancel.clone(),
                )
                .await
            }
        };

        let verify_resp = match verify_resp {
            Ok(r) => r,
            Err(AuthError::Cancelled) => {
                pending.clear();
                self.state = AuthState::Cancelled;
                return Err(AuthError::Cancelled);
            }
            Err(err) => {
                self.pending = Some(pending);
                return Err(err);
            }
        };

        if !matches!(verify_resp.status, 200 | 204) {
            let mut err = classify_idmsa_error(
                verify_resp.status,
                verify_resp.auth_headers.has_hashcash_challenge,
                &verify_resp.body,
            );
            if verify_resp.status == 400 && matches!(err, AuthError::HttpStatus(400)) {
                err = AuthError::InvalidCode;
            }
            self.restore_or_clear_after_2fa_error(pending, err);
            return Err(err);
        }

        if has_rate_limit_or_cooldown_flags(&verify_resp.body) {
            self.pending = Some(pending);
            return Err(AuthError::RateLimited);
        }

        // Step 4: GET /appleauth/auth/2sv/trust
        let trust_resp = match self
            .send_idmsa_json::<()>(
                &mut pending,
                AuthEndpoint::TrustBrowser,
                None,
                cancel.clone(),
            )
            .await
        {
            Ok(r) => r,
            Err(AuthError::Cancelled) => {
                pending.clear();
                self.state = AuthState::Cancelled;
                return Err(AuthError::Cancelled);
            }
            Err(err) => {
                pending.clear();
                self.record_terminal_error(err);
                return Err(err);
            }
        };

        if !matches!(trust_resp.status, 200 | 204) {
            let err = classify_idmsa_error(
                trust_resp.status,
                trust_resp.auth_headers.has_hashcash_challenge,
                &trust_resp.body,
            );
            pending.clear();
            self.record_terminal_error(err);
            return Err(err);
        }

        // Step 5: Exchange sessionToken + trustToken at /setup/ws/1/accountLogin.
        match self.complete_account_login(&mut pending, cancel).await {
            Ok(seed) => {
                pending.clear();
                self.state = AuthState::Completed;
                Ok(AuthOutcome::Authenticated(Box::new(seed)))
            }
            Err(err) => {
                pending.clear();
                self.record_terminal_error(err);
                Err(err)
            }
        }
    }

    async fn fetch_auth_options(
        &self,
        pending: &mut PendingChallenge,
        cancel: CancellationToken,
    ) -> Result<(), AuthError> {
        let resp = self
            .send_idmsa_json::<()>(pending, AuthEndpoint::AuthOptions, None, cancel)
            .await?;
        if resp.status == 200 {
            parse_auth_options_into(&resp.body, &mut pending.challenge);
        }
        Ok(())
    }

    async fn trigger_trusted_device_push(
        &self,
        pending: &mut PendingChallenge,
        cancel: CancellationToken,
    ) -> Result<(), AuthError> {
        let empty = EmptyJsonObject {};
        let resp = self
            .send_idmsa_json(
                pending,
                AuthEndpoint::TriggerTrustedDevicePush,
                Some(&empty),
                cancel.clone(),
            )
            .await?;

        if matches!(resp.status, 200 | 202 | 204) {
            parse_auth_options_into(&resp.body, &mut pending.challenge);
            if has_rate_limit_or_cooldown_flags(&resp.body) {
                return Err(AuthError::RateLimited);
            }
            return Ok(());
        }

        if matches!(resp.status, 400 | 404 | 405) {
            let fallback = self
                .send_idmsa_json::<()>(
                    pending,
                    AuthEndpoint::TriggerTrustedDevicePushFallback,
                    None,
                    cancel,
                )
                .await?;
            if matches!(fallback.status, 200 | 202 | 204) {
                parse_auth_options_into(&fallback.body, &mut pending.challenge);
                if has_rate_limit_or_cooldown_flags(&fallback.body) {
                    return Err(AuthError::RateLimited);
                }
                return Ok(());
            }
            return Err(classify_idmsa_error(
                fallback.status,
                fallback.auth_headers.has_hashcash_challenge,
                &fallback.body,
            ));
        }

        Err(classify_idmsa_error(
            resp.status,
            resp.auth_headers.has_hashcash_challenge,
            &resp.body,
        ))
    }

    async fn complete_account_login(
        &self,
        pending: &mut PendingChallenge,
        cancel: CancellationToken,
    ) -> Result<SessionSeed, AuthError> {
        let Some(session_token) = pending.session_token.as_ref() else {
            return Err(AuthError::ChallengeExpired);
        };
        let client_id = generate_client_id()?;
        let login_url_str = format!(
            "{}/setup/ws/1/accountLogin?clientBuildNumber={CLIENT_BUILD_NUMBER}&clientMasteringNumber={CLIENT_MASTERING_NUMBER}&clientId={client_id}",
            pending.region.setup_url()
        );
        let validated_url = validate(&login_url_str, RequestScope::Session(pending.region))?;

        let payload = AccountLoginPayload {
            account_country_code: "",
            ds_web_auth_token: session_token.expose_secret(),
            extended_login: true,
            trust_token: pending.trust_token.as_ref().map(SecretValue::expose_secret),
        };
        let body_bytes = serde_json::to_vec(&payload).map_err(|_| AuthError::InvalidChallenge)?;

        let creds = SessionCredentials::new().with_region_origin(true);
        let req = Request::post(validated_url.clone())
            .header(SafeHeaderName::UserAgent, DEFAULT_USER_AGENT)?
            .header(SafeHeaderName::Accept, "*/*")?
            .credentials(creds)
            .body(RequestBody::json(Bytes::from(body_bytes)))
            .cancellation(cancel)
            .build()?;

        let resp = self.client.send_session(req).await?;

        // Explicit region only: never silently switch Global <-> MainlandChina on 421.
        match resp.status {
            200 => {}
            421 => return Err(AuthError::RegionMismatch),
            401 => return Err(AuthError::ChallengeExpired),
            429 => return Err(AuthError::RateLimited),
            status => return Err(AuthError::HttpStatus(status)),
        }

        if resp.final_scope != RequestScope::Session(pending.region) {
            return Err(AuthError::RegionMismatch);
        }

        let mut cookies = CookieSet::new();
        cookies.apply_set_cookies_for_origin(&resp.set_cookies, &validated_url)?;
        if let Some(trust_tok) = pending.trust_token.as_ref()
            && !cookies.has_hsa_trust()
        {
            cookies.set(COOKIE_WEBAUTH_HSA_TRUST, trust_tok.expose_secret())?;
        }
        if !cookies.has_auth_token() {
            return Err(AuthError::ChallengeExpired);
        }

        let validated = parse_and_validate_setup_response(&resp.body, pending.region)?;

        Ok(SessionSeed {
            region: pending.region,
            dsid: validated.dsid,
            endpoints: validated.endpoints,
            cookies,
            client_id,
        })
    }

    async fn send_idmsa_json<T: Serialize>(
        &self,
        pending: &mut PendingChallenge,
        endpoint: AuthEndpoint,
        payload: Option<&T>,
        cancel: CancellationToken,
    ) -> Result<crate::client::AuthHttpResponse, AuthError> {
        let mut builder = AuthRequest::builder(endpoint, pending.region, &pending.frame_id)
            .user_agent(DEFAULT_USER_AGENT)?
            .session_headers(pending.request_session_headers()?)
            .cancellation(cancel);

        if let Some(body_obj) = payload {
            let bytes = serde_json::to_vec(body_obj).map_err(|_| AuthError::InvalidChallenge)?;
            builder = builder.body(RequestBody::json(Bytes::from(bytes)));
        }

        let req = builder.build()?;
        let resp = self.client.send_auth(req).await?;
        pending.capture_headers(AuthHeaderSnapshot {
            scnt: clone_secret_opt(resp.auth_headers.scnt.as_ref())?,
            apple_id_session_id: clone_secret_opt(resp.auth_headers.apple_id_session_id.as_ref())?,
            apple_session_token: clone_secret_opt(resp.auth_headers.apple_session_token.as_ref())?,
            apple_twosv_trust_token: clone_secret_opt(
                resp.auth_headers.apple_twosv_trust_token.as_ref(),
            )?,
            has_hashcash_challenge: resp.auth_headers.has_hashcash_challenge,
        });
        Ok(resp)
    }

    fn record_terminal_error(&mut self, err: AuthError) {
        match err {
            AuthError::WebAuthRequired(reason) => {
                self.state = AuthState::RecoveryRequired(reason);
            }
            AuthError::Cancelled => {
                self.state = AuthState::Cancelled;
            }
            other => {
                self.state = AuthState::Failed(other.code());
            }
        }
    }

    fn restore_or_clear_after_2fa_error(&mut self, mut pending: PendingChallenge, err: AuthError) {
        match err {
            AuthError::ChallengeExpired
            | AuthError::WebAuthRequired(_)
            | AuthError::AccountLocked
            | AuthError::Cancelled => {
                pending.clear();
                self.record_terminal_error(err);
            }
            _ => {
                // Keep challenge alive for recoverable 2FA errors (invalid code, rate limit, etc.).
                self.state = AuthState::AwaitingSecondFactor(pending.challenge.clone());
                self.pending = Some(pending);
            }
        }
    }
}

fn clone_secret_opt(opt: Option<&SecretValue>) -> Result<Option<SecretValue>, AuthError> {
    match opt {
        Some(v) => Ok(Some(SecretValue::new(v.expose_secret())?)),
        None => Ok(None),
    }
}

fn detect_challenge_gate(
    status: u16,
    has_hashcash_challenge: bool,
    body: &[u8],
) -> Option<RecoveryReason> {
    if has_hashcash_challenge {
        return Some(RecoveryReason::HashcashChallenge);
    }
    if status == 403 || status == 412 {
        return Some(RecoveryReason::InteractiveChallengeGate);
    }
    if let Ok(text) = std::str::from_utf8(body) {
        let lower = text.to_ascii_lowercase();
        if lower.contains("captcha") || lower.contains("hashcash") || lower.contains("passkey") {
            return Some(RecoveryReason::InteractiveChallengeGate);
        }
    }
    None
}

fn classify_idmsa_error(status: u16, has_hashcash_challenge: bool, body: &[u8]) -> AuthError {
    if let Some(reason) = detect_challenge_gate(status, has_hashcash_challenge, body) {
        return AuthError::WebAuthRequired(reason);
    }

    if let Ok(parsed) = serde_json::from_slice::<IdmsaErrorBody>(body)
        && let Some(first) = parsed.service_errors.first()
    {
        match first.code.trim() {
            "-20101" | "-22406" => return AuthError::InvalidCredentials,
            "-21669" | "-21667" => return AuthError::InvalidCode,
            "-20209" | "-20751" => return AuthError::AccountLocked,
            "-28248" | "-22938" => {
                return AuthError::WebAuthRequired(RecoveryReason::ServerRequestedWebAuth);
            }
            _ => {}
        }
    }

    match status {
        401 => AuthError::InvalidCredentials,
        429 => AuthError::RateLimited,
        403 | 412 => AuthError::WebAuthRequired(RecoveryReason::InteractiveChallengeGate),
        other => AuthError::HttpStatus(other),
    }
}

fn has_rate_limit_or_cooldown_flags(body: &[u8]) -> bool {
    let Ok(parsed) = serde_json::from_slice::<SecurityCodeStatusBody>(body) else {
        return false;
    };
    let Some(sc) = parsed.security_code else {
        return false;
    };
    sc.security_code_cooldown
        || sc.too_many_codes_sent
        || sc.too_many_codes_validated
        || sc.security_code_locked
}

fn parse_auth_options_into(body: &[u8], challenge: &mut SecondFactorChallenge) {
    if body.is_empty() {
        return;
    }
    let Ok(opts) = serde_json::from_slice::<RawAuthOptions>(body) else {
        return;
    };

    let raw_list = if !opts.trusted_phone_numbers.is_empty() {
        opts.trusted_phone_numbers
    } else if let Some(pnv) = opts.phone_number_verification
        && !pnv.trusted_phone_numbers.is_empty()
    {
        pnv.trusted_phone_numbers
    } else if let Some(direct) = opts.direct.as_ref() {
        direct.trusted_phone_numbers.clone()
    } else {
        Vec::new()
    };

    if !raw_list.is_empty() {
        let mut phones = Vec::with_capacity(raw_list.len().min(MAX_TRUSTED_PHONES));
        for p in raw_list.into_iter().take(MAX_TRUSTED_PHONES) {
            if p.id == 0 {
                continue;
            }
            let raw_label = p
                .obfuscated_number
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(p.number_with_dial_code.trim());
            let masked_number = mask_server_phone_label(raw_label);
            phones.push(TrustedPhone {
                id: p.id,
                masked_number,
                push_mode: p.push_mode.filter(|s| !s.is_empty()),
            });
        }
        if !phones.is_empty() {
            challenge.trusted_phones = phones;
        }
    }

    if opts.no_trusted_devices
        || opts.direct.as_ref().is_some_and(|d| d.no_trusted_devices)
        || opts.trusted_device_count == Some(0)
    {
        challenge.sms_only = true;
    }
}

/// Ensures server-supplied phone labels never retain a full unmasked phone number.
///
/// Retains at most the last 2 trailing digits (or last 4 digits when at least 6 digits or
/// mask symbols precede them) and replaces all earlier subscriber digits with `•`.
fn mask_server_phone_label(raw: &str) -> String {
    let cleaned: String = raw.chars().filter(|c| !c.is_control()).take(64).collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return "••••".to_owned();
    }

    let trailing_digits: String = trimmed
        .chars()
        .rev()
        .take_while(|c| c.is_ascii_digit())
        .collect::<String>()
        .chars()
        .rev()
        .collect();

    let total_digits = trimmed.chars().filter(|c| c.is_ascii_digit()).count();
    let has_existing_mask = trimmed.chars().any(|c| matches!(c, '•' | '*' | 'x' | 'X'));

    let keep_suffix_len = if total_digits >= 7 || (has_existing_mask && trailing_digits.len() <= 4)
    {
        trailing_digits.len().min(4)
    } else if total_digits >= 4 {
        trailing_digits.len().min(2)
    } else {
        0
    };

    if keep_suffix_len == 0 {
        return "••••".to_owned();
    }
    let suffix = &trailing_digits[trailing_digits.len() - keep_suffix_len..];
    format!("••••{suffix}")
}

#[derive(Serialize)]
struct SrpInitRequest<'a> {
    a: String,
    #[serde(rename = "accountName")]
    account_name: &'a str,
    protocols: [&'static str; 2],
}

#[derive(Deserialize)]
struct SrpInitResponse {
    #[serde(default)]
    iteration: u32,
    #[serde(default)]
    salt: String,
    #[serde(default)]
    protocol: String,
    #[serde(default)]
    b: String,
    #[serde(default)]
    c: String,
}

#[derive(Serialize)]
struct SrpCompleteRequest<'a> {
    #[serde(rename = "accountName")]
    account_name: &'a str,
    #[serde(rename = "rememberMe")]
    remember_me: bool,
    #[serde(rename = "trustTokens")]
    trust_tokens: &'a [&'a str],
    m1: String,
    c: &'a str,
    m2: String,
}

#[derive(Serialize)]
struct EmptyJsonObject {}

#[derive(Serialize)]
struct PhoneIdPayload {
    id: u32,
}

#[derive(Serialize)]
struct RequestSmsPayload {
    #[serde(rename = "phoneNumber")]
    phone_number: PhoneIdPayload,
    mode: &'static str,
}

#[derive(Serialize)]
struct SecurityCodeValue<'a> {
    code: &'a str,
}

#[derive(Serialize)]
struct VerifyTrustedDevicePayload<'a> {
    #[serde(rename = "securityCode")]
    security_code: SecurityCodeValue<'a>,
}

#[derive(Serialize)]
struct VerifySmsPayload<'a> {
    #[serde(rename = "securityCode")]
    security_code: SecurityCodeValue<'a>,
    #[serde(rename = "phoneNumber")]
    phone_number: PhoneIdPayload,
    mode: &'static str,
}

#[derive(Serialize)]
struct AccountLoginPayload<'a> {
    #[serde(rename = "accountCountryCode")]
    account_country_code: &'a str,
    #[serde(rename = "dsWebAuthToken")]
    ds_web_auth_token: &'a str,
    extended_login: bool,
    #[serde(rename = "trustToken", skip_serializing_if = "Option::is_none")]
    trust_token: Option<&'a str>,
}

#[derive(Deserialize)]
struct IdmsaServiceError {
    #[serde(default)]
    code: String,
}

#[derive(Deserialize)]
struct IdmsaErrorBody {
    #[serde(rename = "serviceErrors", default)]
    service_errors: Vec<IdmsaServiceError>,
}

#[derive(Deserialize)]
struct SecurityCodeFlags {
    #[serde(rename = "tooManyCodesSent", default)]
    too_many_codes_sent: bool,
    #[serde(rename = "tooManyCodesValidated", default)]
    too_many_codes_validated: bool,
    #[serde(rename = "securityCodeLocked", default)]
    security_code_locked: bool,
    #[serde(rename = "securityCodeCooldown", default)]
    security_code_cooldown: bool,
}

#[derive(Deserialize)]
struct SecurityCodeStatusBody {
    #[serde(rename = "securityCode")]
    security_code: Option<SecurityCodeFlags>,
}

#[derive(Clone, Deserialize)]
struct RawTrustedPhone {
    #[serde(default)]
    id: u32,
    #[serde(rename = "numberWithDialCode", default)]
    number_with_dial_code: String,
    #[serde(rename = "obfuscatedNumber")]
    obfuscated_number: Option<String>,
    #[serde(rename = "pushMode")]
    push_mode: Option<String>,
}

#[derive(Deserialize)]
struct RawPhoneNumberVerification {
    #[serde(rename = "trustedPhoneNumbers", default)]
    trusted_phone_numbers: Vec<RawTrustedPhone>,
}

#[derive(Deserialize)]
struct RawDirectAuthOptions {
    #[serde(rename = "trustedPhoneNumbers", default)]
    trusted_phone_numbers: Vec<RawTrustedPhone>,
    #[serde(rename = "noTrustedDevices", default)]
    no_trusted_devices: bool,
}

#[derive(Deserialize)]
struct RawAuthOptions {
    #[serde(rename = "trustedPhoneNumbers", default)]
    trusted_phone_numbers: Vec<RawTrustedPhone>,
    #[serde(rename = "noTrustedDevices", default)]
    no_trusted_devices: bool,
    #[serde(rename = "trustedDeviceCount")]
    trusted_device_count: Option<u32>,
    #[serde(rename = "phoneNumberVerification")]
    phone_number_verification: Option<RawPhoneNumberVerification>,
    direct: Option<RawDirectAuthOptions>,
}

//! Apple IDMS Web SRP-6a and typed 2FA authentication state machine.
//!
//! Only the supported web account-login path is implemented. Unsupported interactive
//! challenges fail closed with `WEB_AUTH_REQUIRED`. No native anisette, no third-party
//! auth infrastructure, no global mutable auth state, and no silent region switching.
#![forbid(unsafe_code)]

mod client;
mod error;
mod flow;
mod srp;

pub use crate::client::{AuthHeaderSnapshot, AuthHttpClient, AuthHttpFuture, AuthHttpResponse};
pub use crate::error::{AuthError, RecoveryReason};
pub use crate::flow::{
    AuthOutcome, AuthState, SecondFactorChallenge, TrustedPhone, VerificationMethod, WebAuthFlow,
};
pub use crate::srp::{SecretPassword, SrpClient, SrpProof, SrpProtocol, derive_password_key};

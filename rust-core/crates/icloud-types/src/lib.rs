//! Shared protocol types. Error messages are stable English text, never server payloads.
#![forbid(unsafe_code)]

/// Apple account routing is explicit; neither device locale nor IP selects it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Region {
    Global,
    MainlandChina,
}

impl Region {
    pub const fn setup_url(self) -> &'static str {
        match self {
            Self::Global => "https://setup.icloud.com",
            Self::MainlandChina => "https://setup.icloud.com.cn",
        }
    }
}

/// Stable protocol codes corresponding to the legacy Go bridge, plus policy violations.
macro_rules! error_codes {
    ($($variant:ident => ($code:literal, $message:literal)),+ $(,)?) => {
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        pub enum ErrorCode { $($variant),+ }
        impl ErrorCode {
            pub const fn as_str(self) -> &'static str {
                match self { $(Self::$variant => $code),+ }
            }
            pub const fn message(self) -> &'static str {
                match self { $(Self::$variant => $message),+ }
            }
            pub fn parse(code: &str) -> Option<Self> {
                match code { $($code => Some(Self::$variant)),+, _ => None }
            }
        }
    };
}

error_codes! {
    AuthExpired => ("AUTH_EXPIRED", "Your session has expired."),
    NotFound => ("NOT_FOUND", "The requested item was not found."),
    RateLimited => ("RATE_LIMITED", "Too many requests. Please try again later."),
    Timeout => ("TIMEOUT", "The request timed out."),
    Network => ("NETWORK", "A network connection could not be established."),
    Parse => ("PARSE", "The service returned an unsupported response."),
    ZoneMissing => ("ZONE_MISSING", "The requested cloud zone is unavailable."),
    Unknown => ("UNKNOWN", "The operation could not be completed."),
    Cancelled => ("CANCELLED", "The operation was cancelled."),
    Conflict => ("CONFLICT", "The item changed on the server."),
    QuotaExceeded => ("QUOTA_EXCEEDED", "Your iCloud storage is full."),
    RegionUploadLimit => ("REGION_UPLOAD_LIMIT", "This upload exceeds the regional web upload limit."),
    NativeAuthExpired => ("NATIVE_AUTH_EXPIRED", "The native session has expired."),
    NativeUnavailable => ("NATIVE_UNAVAILABLE", "Native upload is unavailable."),
    NativeUploadFailed => ("NATIVE_UPLOAD_FAILED", "Native upload failed."),
    NativeAccountMismatch => ("NATIVE_ACCOUNT_MISMATCH", "The native session belongs to a different account."),
    InvalidCredentials => ("INVALID_CREDENTIALS", "The account credentials were rejected."),
    InvalidCode => ("INVALID_CODE", "The verification code was rejected or has expired."),
    WebAuthRequired => ("WEB_AUTH_REQUIRED", "Additional authentication is required."),
    AccountLocked => ("ACCOUNT_LOCKED", "The account is locked or disabled."),
    PolicyViolation => ("POLICY_VIOLATION", "The request was blocked by the privacy policy."),
}

impl std::fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::error::Error for ErrorCode {}

/// Classifies only failure statuses, never a token or an arbitrary server message.
pub const fn classify_http_status(status: u16) -> Option<ErrorCode> {
    match status {
        200..=299 => None,
        401 | 421 => Some(ErrorCode::AuthExpired),
        404 => Some(ErrorCode::NotFound),
        408 | 504 => Some(ErrorCode::Timeout),
        429 => Some(ErrorCode::RateLimited),
        507 => Some(ErrorCode::QuotaExceeded),
        _ => Some(ErrorCode::Unknown),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_codes_are_structured() {
        for (status, code) in [
            (401, ErrorCode::AuthExpired),
            (421, ErrorCode::AuthExpired),
            (404, ErrorCode::NotFound),
            (408, ErrorCode::Timeout),
            (504, ErrorCode::Timeout),
            (429, ErrorCode::RateLimited),
            (507, ErrorCode::QuotaExceeded),
            (500, ErrorCode::Unknown),
        ] {
            assert_eq!(classify_http_status(status), Some(code));
        }
        assert_eq!(classify_http_status(200), None);
        assert_eq!(classify_http_status(204), None);
    }

    #[test]
    fn error_code_is_not_inferred_from_raw_server_text() {
        assert_eq!(
            ErrorCode::parse("AUTH_EXPIRED"),
            Some(ErrorCode::AuthExpired)
        );
        assert_eq!(ErrorCode::parse("record-401-421"), None);
        assert_eq!(ErrorCode::parse("未经授权"), None);
        assert!(ErrorCode::AuthExpired.message().is_ascii());
    }

    #[test]
    fn region_is_explicit() {
        assert_eq!(Region::Global.setup_url(), "https://setup.icloud.com");
        assert_eq!(
            Region::MainlandChina.setup_url(),
            "https://setup.icloud.com.cn"
        );
    }
}

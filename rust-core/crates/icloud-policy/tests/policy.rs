use icloud_policy::{RequestScope, Violation, validate};
use icloud_types::{ErrorCode, Region};

const GLOBAL: RequestScope = RequestScope::Session(Region::Global);
const CHINA: RequestScope = RequestScope::Session(Region::MainlandChina);
const PUBLIC: RequestScope = RequestScope::CookieFree;

#[test]
fn accepts_apple_hosts_with_correct_scope() -> Result<(), Violation> {
    for value in [
        "https://icloud.com",
        "https://p68-drivews.icloud.com/drive",
        "HTTPS://SETUP.ICLOUD.COM:443/",
    ] {
        assert!(validate(value, GLOBAL)?.allows_session_headers());
    }
    assert!(validate("https://setup.icloud.com.cn", CHINA)?.allows_session_headers());
    assert!(
        !validate("https://cvws.icloud-content.com/blob?token=secret", PUBLIC)?
            .allows_session_headers()
    );
    assert!(!validate("https://is1-ssl.mzstatic.com/icon", PUBLIC)?.allows_session_headers());
    assert!(!validate("https://idmsa.apple.com/appleauth/auth", PUBLIC)?.allows_session_headers());
    Ok(())
}

#[test]
fn rejects_spoofs_and_ambiguous_urls() {
    for (value, error) in [
        ("http://icloud.com", Violation::InsecureScheme),
        ("https://evil-icloud.com", Violation::UntrustedHost),
        (
            "https://icloud.com.attacker.invalid",
            Violation::UntrustedHost,
        ),
        ("https://icloud.com./", Violation::UntrustedHost),
        ("https://a..icloud.com", Violation::UntrustedHost),
        ("https://192.168.1.1", Violation::UntrustedHost),
        ("https://[::1]", Violation::UntrustedHost),
        ("https://user@icloud.com", Violation::UserInfo),
        ("https://@icloud.com", Violation::UserInfo),
        ("https://icloud.com:444", Violation::Port),
        ("https://icloud.com#secret", Violation::Fragment),
        ("https://%69cloud.com/", Violation::Malformed),
        (
            "https://icloud.com\\@attacker.invalid",
            Violation::Malformed,
        ),
        ("https:///icloud.com", Violation::Malformed),
        ("https:icloud.com", Violation::Malformed),
        (" https://icloud.com", Violation::Malformed),
        ("https://icloud.com/\nsecret", Violation::Malformed),
    ] {
        assert_eq!(validate(value, GLOBAL).err(), Some(error), "{value}");
    }
}

#[test]
fn never_attaches_web_session_to_other_region_or_cdn() {
    assert_eq!(
        validate("https://icloud.com.cn", GLOBAL).err(),
        Some(Violation::WrongRegion)
    );
    assert_eq!(
        validate("https://icloud.com", CHINA).err(),
        Some(Violation::WrongRegion)
    );
    assert_eq!(
        validate("https://icloud-content.com", GLOBAL).err(),
        Some(Violation::WrongRegion)
    );
    assert_eq!(
        validate("https://idmsa.apple.com", GLOBAL).err(),
        Some(Violation::WrongRegion)
    );
}

#[test]
fn redirects_never_recover_session_scope_after_crossing_origin() -> Result<(), Violation> {
    let origin = validate("https://p68-drivews.icloud.com/a", GLOBAL)?;
    let same = origin.redirect("/b", 0)?;
    assert!(same.allows_session_headers());
    let cdn = same.redirect("https://cvws.icloud-content.com/c?signature=secret", 1)?;
    assert!(!cdn.allows_session_headers());
    let return_to_account = cdn.redirect("https://p68-drivews.icloud.com/d", 2)?;
    assert!(!return_to_account.allows_session_headers());
    let other_server = same.redirect("//p99-drivews.icloud.com/e", 1)?;
    assert!(!other_server.allows_session_headers());
    assert_eq!(
        same.redirect("/next", 5).err(),
        Some(Violation::RedirectLimit)
    );
    Ok(())
}

#[test]
fn blocks_untrusted_redirects_and_downgrades() -> Result<(), Violation> {
    let source = validate("https://icloud.com/start", GLOBAL)?;
    for (target, expected) in [
        ("https://evil-icloud.com/a", Violation::UntrustedHost),
        ("//attacker.invalid/a", Violation::UntrustedHost),
        ("http://icloud.com/a", Violation::InsecureScheme),
        ("https://user@icloud.com/a", Violation::UserInfo),
        ("https://icloud.com:444/a", Violation::Port),
        ("#secret", Violation::Fragment),
    ] {
        assert_eq!(source.redirect(target, 0).err(), Some(expected), "{target}");
    }
    Ok(())
}

#[test]
fn debug_and_errors_do_not_contain_secrets() -> Result<(), Violation> {
    let signed = validate(
        "https://cvws.icloud-content.com/private-file?signature=TOPSECRET",
        PUBLIC,
    )?;
    let diagnostic = format!("{signed:?}");
    assert!(!diagnostic.contains("TOPSECRET"));
    assert!(!diagnostic.contains("private-file"));
    let error = validate("https://user:TOPSECRET@icloud.com", GLOBAL).err();
    assert_eq!(error, Some(Violation::UserInfo));
    assert!(!format!("{error:?}").contains("TOPSECRET"));
    assert_eq!(Violation::UserInfo.code(), ErrorCode::PolicyViolation);
    Ok(())
}

#[test]
fn auth_scope_allows_only_exact_idmsa_endpoints() -> Result<(), Violation> {
    let allowed = [
        "https://idmsa.apple.com/appleauth/auth/signin/init",
        "https://idmsa.apple.com/appleauth/auth/signin/complete?isRememberMeEnabled=true",
        "https://idmsa.apple.com/appleauth/auth",
        "https://idmsa.apple.com/appleauth/auth/verify/trusteddevice/securitycode",
        "https://idmsa.apple.com/appleauth/auth/verify/trusteddevice",
        "https://idmsa.apple.com/appleauth/auth/verify/phone",
        "https://idmsa.apple.com/appleauth/auth/verify/phone/securitycode",
        "https://idmsa.apple.com/appleauth/auth/2sv/trust",
    ];
    for raw in allowed {
        let validated = validate(raw, RequestScope::Auth)?;
        assert!(validated.allows_auth_headers(), "{raw}");
        assert!(!validated.allows_session_headers(), "{raw}");
    }
    Ok(())
}

#[test]
fn auth_scope_rejects_other_hosts_paths_and_queries() {
    for (raw, expected) in [
        (
            "https://apple.com/appleauth/auth/signin/init",
            Violation::DisallowedAuthTarget,
        ),
        (
            "https://sub.idmsa.apple.com/appleauth/auth/signin/init",
            Violation::DisallowedAuthTarget,
        ),
        (
            "https://setup.icloud.com/setup/ws/1/accountLogin",
            Violation::DisallowedAuthTarget,
        ),
        (
            "https://setup.icloud.com.cn/setup/ws/1/accountLogin",
            Violation::DisallowedAuthTarget,
        ),
        ("https://idmsa.apple.com/", Violation::DisallowedAuthTarget),
        (
            "https://idmsa.apple.com/appleauth/auth/signin/init/",
            Violation::DisallowedAuthTarget,
        ),
        (
            "https://idmsa.apple.com/appleauth/auth/signin/init?extra=1",
            Violation::DisallowedAuthTarget,
        ),
        (
            "https://idmsa.apple.com/appleauth/auth/signin/complete",
            Violation::DisallowedAuthTarget,
        ),
        (
            "https://idmsa.apple.com/appleauth/auth/signin/complete?isRememberMeEnabled=false",
            Violation::DisallowedAuthTarget,
        ),
        (
            "https://idmsa.apple.com/appleauth/auth/other",
            Violation::DisallowedAuthTarget,
        ),
        (
            "https://evil-idmsa.apple.com.attacker.invalid/appleauth/auth/signin/init",
            Violation::UntrustedHost,
        ),
        (
            "http://idmsa.apple.com/appleauth/auth/signin/init",
            Violation::InsecureScheme,
        ),
        (
            "https://idmsa.apple.com:8443/appleauth/auth/signin/init",
            Violation::Port,
        ),
        (
            "https://user@idmsa.apple.com/appleauth/auth/signin/init",
            Violation::UserInfo,
        ),
    ] {
        assert_eq!(
            validate(raw, RequestScope::Auth).err(),
            Some(expected),
            "{raw}"
        );
    }
}

#[test]
fn auth_scope_never_survives_any_redirect_including_same_origin() -> Result<(), Violation> {
    let start = validate(
        "https://idmsa.apple.com/appleauth/auth/signin/init",
        RequestScope::Auth,
    )?;
    assert!(start.allows_auth_headers());

    let same_origin = start.redirect("/appleauth/auth", 0)?;
    assert_eq!(same_origin.scope(), RequestScope::CookieFree);
    assert!(!same_origin.allows_auth_headers());
    assert!(!same_origin.allows_session_headers());

    let cross_origin = start.redirect("https://setup.icloud.com/setup/ws/1/validate", 0)?;
    assert_eq!(cross_origin.scope(), RequestScope::CookieFree);
    assert!(!cross_origin.allows_auth_headers());
    assert!(!cross_origin.allows_session_headers());
    Ok(())
}

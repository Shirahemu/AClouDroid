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

use icloud_policy::{
    ReadMethod, ReadOperation, RequestScope, ServiceId, service_read_url, validate,
};
use icloud_types::Region;

#[test]
fn scoped_and_redirect_locked() {
    let region = Region::Global;
    let root = validate(
        "https://p12-drivews.icloud.com/",
        RequestScope::Session(region),
    );
    let Ok(root) = root else { panic!("root") };
    let result = service_read_url(
        ServiceId::Drive,
        ReadOperation::DriveFolder,
        region,
        &root,
        &[],
    );
    let Ok(url) = result else { panic!("read") };
    assert_eq!(url.url().path(), "/retrieveItemDetailsInFolders");
    assert_eq!(
        url.read_operation().map(ReadOperation::method),
        Some(ReadMethod::Post)
    );
    for next in [
        "/retrieveItemDetails",
        "https://p12-drivews.icloud.com/retrieveItemDetails",
        "https://p99-drivews.icloud.com/",
        "http://p12-drivews.icloud.com/",
    ] {
        assert!(url.redirect(next, 0).is_err());
    }
    assert!(
        service_read_url(
            ServiceId::Notes,
            ReadOperation::DriveFolder,
            region,
            &root,
            &[]
        )
        .is_err()
    );
    assert!(
        service_read_url(
            ServiceId::Drive,
            ReadOperation::DriveFolder,
            Region::MainlandChina,
            &root,
            &[]
        )
        .is_err()
    );
    assert!(
        service_read_url(
            ServiceId::Drive,
            ReadOperation::DriveFolder,
            region,
            &root,
            &[("path", "/write")]
        )
        .is_err()
    );
}
#[test]
fn invalid_roots() {
    for host in [
        "https://p12-drivews.icloud.com.bad.invalid/",
        "https://p12-drivews.icloud.com.cn/",
        "https://p12-drivews.icloud.com/%2f",
        "https://p12-drivews.icloud.com/./",
        "https://p12-drivews.icloud.com/%2e/",
        "https://p12-drivews.icloud.com/a/../",
        "https://p12-drivews.icloud.com/?test=1",
        "https://p12-drivews.icloud.com@evil.invalid/",
        "https://p12-drivews.a.icloud.com/",
        "https://p12-contactsws.icloud.com/",
    ] {
        if let Ok(root) = validate(host, RequestScope::Session(Region::Global)) {
            assert!(
                service_read_url(
                    ServiceId::Drive,
                    ReadOperation::DriveItem,
                    Region::Global,
                    &root,
                    &[]
                )
                .is_err()
            );
        }
    }
}

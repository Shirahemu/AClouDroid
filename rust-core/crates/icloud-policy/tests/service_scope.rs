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

#[test]
fn all_operations_are_service_bound_in_both_regions() {
    use ReadOperation::*;
    let ops = [
        PhotosZones,
        PhotosQuery,
        PhotosChanges,
        PhotosLookup,
        DriveFolder,
        DriveItem,
        NotesZones,
        NotesChanges,
        NotesLookup,
        CalendarCollections,
        CalendarEvents,
        ContactsStartup,
        RemindersZones,
        RemindersChanges,
        RemindersLookup,
    ];
    for region in [Region::Global, Region::MainlandChina] {
        let suffix = if region == Region::Global {
            "icloud.com"
        } else {
            "icloud.com.cn"
        };
        for op in ops {
            let service = op.service();
            let kind = match service {
                ServiceId::Drive => "drivews",
                ServiceId::Calendar => "calendarws",
                ServiceId::Contacts => "contactsws",
                _ => "ckdatabasews",
            };
            let build = if matches!(service, ServiceId::Notes | ServiceId::Reminders) {
                "2508Project51"
            } else {
                "2422Hotfix23"
            };
            let ck = [
                ("clientBuildNumber", build),
                ("clientMasteringNumber", build),
                ("clientId", "id"),
                ("dsid", "123"),
                ("remapEnums", "true"),
                ("getCurrentSyncToken", "true"),
            ];
            let cal = [
                ("dsid", "123"),
                ("usertz", "Asia/Yerevan"),
                ("lang", "en-us"),
                ("startDate", "2026-12-29"),
                ("endDate", "2026-12-29"),
            ];
            let contacts = [
                ("clientBuildNumber", "2422Hotfix23"),
                ("clientMasteringNumber", "2422Hotfix23"),
                ("clientId", "id"),
                ("dsid", "123"),
                ("clientVersion", "2.1"),
                ("locale", "en_US"),
                ("order", "last,first"),
            ];
            let q: &[(&str, &str)] = match service {
                ServiceId::Drive => &[],
                ServiceId::Calendar => &cal,
                ServiceId::Contacts => &contacts,
                _ => &ck,
            };
            let raw = format!("https://p123-{kind}.{suffix}/");
            let Ok(root) = validate(&raw, RequestScope::Session(region)) else {
                panic!("root")
            };
            let Ok(url) = service_read_url(service, op, region, &root, q) else {
                panic!("scope")
            };
            assert_eq!(url.url().path(), op.path());
            assert_eq!(url.read_operation(), Some(op));
            assert!(url.redirect(op.path(), 0).is_err());
            for other in [
                ServiceId::Photos,
                ServiceId::Drive,
                ServiceId::Notes,
                ServiceId::Calendar,
                ServiceId::Contacts,
                ServiceId::Reminders,
            ] {
                if service != other {
                    assert!(service_read_url(other, op, region, &root, q).is_err());
                }
            }
            let mut duplicate = q.to_vec();
            duplicate.push(q.first().copied().unwrap_or(("arbitrary", "value")));
            assert!(service_read_url(service, op, region, &root, &duplicate).is_err());
        }
    }
}

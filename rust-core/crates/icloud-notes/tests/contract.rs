use icloud_notes::{ContentState, NotesError, decode_page, fetch_snapshot};
use icloud_policy::{ReadOperation, RequestScope, validate};
use icloud_types::Region;
#[test]
fn actual_request_and_locked() {
    let Ok(root) = validate(
        "https://p12-ckdatabasews.icloud.com/",
        RequestScope::Session(Region::Global),
    ) else {
        panic!("root")
    };
    let mut calls = 0;
    let result = fetch_snapshot(
        Region::Global,
        &root,
        "test-client",
        "123",
        || true,
        |req| {
            calls += 1;
            let (op, body, data) = if calls == 1 {
                (
                    ReadOperation::NotesZones,
                    b"{}".as_slice(),
                    include_bytes!("fixtures/zones.json").as_slice(),
                )
            } else {
                (
                    ReadOperation::NotesChanges,
                    br#"{"zoneID":{"zoneName":"Notes"},"resultsLimit":100}"#.as_slice(),
                    include_bytes!("fixtures/page.json").as_slice(),
                )
            };
            assert_eq!(req.url.read_operation(), Some(op));
            assert_eq!(req.url.url().path(), op.path());
            assert_eq!(req.body.as_slice(), body);
            Ok((200, data.to_vec()))
        },
    );
    let Ok(snapshot) = result else {
        panic!("snapshot")
    };
    assert_eq!(calls, 2);
    assert_eq!(snapshot.folders[0].title, "Workshop");
    assert_eq!(snapshot.notes[0].body.as_deref(), Some("Fold!!"));
    assert_eq!(snapshot.notes[1].state, ContentState::Locked);
    assert!(snapshot.notes[1].body.is_none());
}
#[test]
fn malformed_and_revoked() {
    for data in [b"{\"records\":[],\"moreComing\":true}".as_slice(),b"{\"records\":null}", b"{\"records\":[{\"recordName\":\"x\",\"recordType\":\"Folder\"},{\"recordName\":\"x\",\"recordType\":\"Note\"}]}"] {
        assert!(decode_page(data).is_err());
    }
    assert!(matches!(
        decode_page(&vec![0; 256 * 1024 + 1]),
        Err(NotesError::Limit)
    ));
    let Ok(root) = validate(
        "https://p12-ckdatabasews.icloud.com/",
        RequestScope::Session(Region::Global),
    ) else {
        panic!("root")
    };
    let result = fetch_snapshot(
        Region::Global,
        &root,
        "test-client",
        "123",
        || false,
        |_| panic!("no I/O"),
    );
    assert!(matches!(result, Err(NotesError::Revoked)));
}

#[test]
fn duplicate_field_and_parent_cycle() {
    let d=br#"{"records":[{"recordName":"a","recordType":"Folder","fields":{"Deleted":{"value":true},"Deleted":{"value":false}}}]}"#;
    assert!(decode_page(d).is_err());
    let c=br#"{"records":[{"recordName":"a","recordType":"Folder","fields":{"Parent":{"value":{"recordName":"a"}}}}]}"#;
    assert!(decode_page(c).is_err());
}

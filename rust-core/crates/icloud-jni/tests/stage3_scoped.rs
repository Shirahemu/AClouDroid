//! Actual common registry -> shared auth / store -> in-process transport -> six domain decoders.
//! Default builds never compile this fixture test (or the fixture response data).
#![cfg(feature = "stage3-fixture")]
use icloud_jni::{BridgeRegistry, SessionStoreBackendAdapter};
use icloud_session::InMemorySessionStore;
use serde_json::{Value, json};
fn encode(v: Value) -> Result<Vec<u8>, serde_json::Error> {
    serde_json::to_vec(&v)
}
fn reply(raw: Vec<u8>) -> Result<Value, serde_json::Error> {
    serde_json::from_slice(&raw)
}

#[test]
fn each_service_uses_its_own_attempt_and_authenticated_read_capability()
-> Result<(), Box<dyn std::error::Error>> {
    let registry = BridgeRegistry::new();
    for (name, operation, field) in [
        ("photos", json!({"kind":"PHOTOS_LIBRARY_PAGE"}), "photos"),
        (
            "drive",
            json!({"kind":"DRIVE_LIST_FOLDER","folderId":"FOLDER::com.apple.CloudDocs::root"}),
            "items",
        ),
        ("notes", json!({"kind":"NOTES_SNAPSHOT"}), "notes"),
        (
            "calendar",
            json!({"kind":"CALENDAR_LIST","day":"2027-03-14","zone":"UTC"}),
            "events",
        ),
        ("contacts", json!({"kind":"CONTACTS_STARTUP"}), "contacts"),
        ("reminders", json!({"kind":"REMINDERS_SNAPSHOT"}), "tasks"),
    ] {
        let request = encode(
            json!({"schemaVersion":2,"service":name.to_ascii_uppercase(),"applicationId":format!("app.acloudroid.suite.{name}"),"region":"GLOBAL"}),
        )?;
        let create = reply(registry.create_production_bridge(
            &request,
            SessionStoreBackendAdapter::new(InMemorySessionStore::new()),
        ))?;
        assert_eq!(create["ok"], true, "{name} create: {create}");
        let owner = create["data"]["ownerId"].as_u64().ok_or("owner")?;
        let begin = reply(registry.begin_fixture(
            owner,
            1,
            &encode(json!({"schemaVersion":1,"storeAttemptId":1}))?,
        ))?;
        assert_eq!(begin["ok"], true, "{name} begin: {begin}");
        let attempt = begin["data"]["attempt"].clone();
        let verify = reply(registry.verify_fixture(
            owner,
            2,
            &encode(json!({"schemaVersion":1,"attempt":attempt,"method":"TRUSTED_DEVICE"}))?,
        ))?;
        assert_eq!(verify["ok"], true, "{name} verify: {verify}");
        let status = reply(registry.get_status(owner))?;
        let generation = status["data"]["summary"]["generation"]
            .as_u64()
            .ok_or("generation")?;
        let req = encode(json!({"schemaVersion":2,"generation":generation,"operation":operation}))?;
        let read = reply(registry.scoped_read(owner, 3, &req))?;
        assert_eq!(read["ok"], true, "{name} read: {read}");
        assert!(
            read["data"][field].is_array(),
            "{name} missing typed projection"
        );
        assert!(
            !read["data"][field]
                .as_array()
                .ok_or("projection")?
                .is_empty(),
            "{name} empty fixture"
        );
        if name == "photos" {
            let token = read["data"]["continuationMarker"]
                .as_str()
                .ok_or("opaque photo cursor")?;
            assert_ne!(token, "SYNTH-CURSOR-PAGE-2");
            assert!(read["data"].get("syncToken").is_none());
            let next = encode(
                json!({"schemaVersion":2,"generation":generation,"operation":{"kind":"PHOTOS_LIBRARY_PAGE","cursor":token}}),
            )?;
            let wrong_context=reply(registry.scoped_read(owner,20,&encode(json!({"schemaVersion":2,"generation":generation,"operation":{"kind":"PHOTOS_ALBUM_ASSETS","albumId":"SYNTH-ALBUM-1","cursor":token}}))?))?;
            assert_eq!(wrong_context["ok"], false);
            let page = reply(registry.scoped_read(owner, 21, &next))?;
            assert_eq!(page["ok"], true, "next page: {page}");
            assert_eq!(page["data"]["hasMore"], false);
            assert_eq!(reply(registry.scoped_read(owner, 22, &next))?["ok"], false);
        }
        let wrong = if name == "contacts" {
            "NOTES_SNAPSHOT"
        } else {
            "CONTACTS_STARTUP"
        };
        let cross = reply(registry.scoped_read(
            owner,
            4,
            &encode(json!({"schemaVersion":2,"generation":generation,"operation":{"kind":wrong}}))?,
        ))?;
        assert_eq!(cross["ok"], false);
        if name != "photos" {
            let legacy = reply(registry.check_primary_zone(owner, 5))?;
            assert_eq!(legacy["error"]["code"], "POLICY_VIOLATION");
        }
        let stale = reply(registry.scoped_read(
            owner,
            6,
            &encode(json!({"schemaVersion":2,"generation":generation+1,"operation":operation}))?,
        ))?;
        assert_eq!(stale["ok"], false);
        let logout = reply(registry.logout(owner, 7))?;
        assert_eq!(logout["ok"], true, "{name} logout: {logout}");
        assert_eq!(reply(registry.scoped_read(owner, 8, &req))?["ok"], false);
        assert_eq!(reply(registry.close_bridge(owner))?["ok"], true);
    }
    Ok(())
}

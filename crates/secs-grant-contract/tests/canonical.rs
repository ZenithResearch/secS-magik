use secs_grant_contract::{Validity, canonical};
use serde_json::{Value, json};

#[test]
fn nested_safe_integers_and_custom_validity_keep_the_same_wire_bytes() {
    let value: Value = serde_json::from_str(
        r#"{"z":{"value":1795900933},"a":[-9007199254740991,0,9007199254740991]}"#,
    )
    .unwrap();
    assert_eq!(
        canonical(&value).unwrap(),
        br#"{"a":[-9007199254740991,0,9007199254740991],"z":{"value":1795900933}}"#,
    );
    assert_eq!(
        canonical(&Validity::Dated {
            not_before: 1,
            not_after: 2,
        })
        .unwrap(),
        br#"{"mode":"dated","not_after":2,"not_before":1,"schema":"castalia.grant-validity.v1"}"#,
    );
}

#[test]
fn legacy_non_ascii_field_bytes_are_preserved() {
    assert_eq!(
        canonical(&json!({"\u{e000}": true, "\u{1f600}": false})).unwrap(),
        "{\"\u{e000}\":true,\"😀\":false}".as_bytes(),
    );
}

#[test]
fn unsafe_numbers_and_private_number_objects_still_fail_closed() {
    for raw in ["9007199254740992", "-9007199254740992", "1.0", "1e0"] {
        let value: Value = serde_json::from_str(raw).unwrap();
        assert!(canonical(&value).is_err(), "{raw}");
    }
    assert!(canonical(&json!({"$serde_json::private::Number": "1"})).is_err());
}

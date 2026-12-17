use super::*;

#[test]
fn status_targets_the_reconciled_incarnation_without_pinning_replica_versions() {
    for status in [
        json!({"phase": "Failed", "message": "old error"}),
        json!({"hosts": {"a": {"phase": "Ready", "from": null}}}),
    ] {
        let patch = status_patch("old", status.clone());
        assert_eq!(patch["metadata"], json!({"uid": "old"}));
        assert_eq!(patch["status"], status);
    }
}

#[test]
fn compares_only_patched_fields() {
    let v = json!({"phase": "Ready", "hosts": {"a": {"phase": "Ready", "from": null}, "b": {}}});
    assert!(applied(
        &json!({"hosts": {"a": {"phase": "Ready", "from": null}}}),
        &v
    ));
    assert!(applied(&json!({"hosts": {"a": {"base": null}}}), &v));
    assert!(!applied(&json!({"hosts": {"a": {"phase": "Copying"}}}), &v));
    assert!(!applied(&json!({"hosts": {"c": {"phase": "Ready"}}}), &v));
    let mut k = json!({"hosts": {"a": {"keys": [1], "phase": "Ready"}}, "keys": 2});
    unkey(&mut k);
    assert_eq!(k, json!({"hosts": {"a": {"phase": "Ready"}}}));
}

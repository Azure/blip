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
}

#[test]
fn status_patch_keeps_proofs_and_sealed_keys_out_of_logs_only() {
    let mut status = json!({"hosts": {"a": {"keys": [1], "phase": "Ready"}}, "keys": 2,
        "striping": {"phase":"Ready"}, "copies":[{"keys":[3]}]});
    status["striping"]["reuse"] = Value::String("x".repeat(1 << 20));
    let proof = status["striping"]["reuse"].as_str().unwrap().as_ptr();
    let mut patch = status_patch("uid", status);
    let sent = &mut patch["status"];
    assert_eq!(sent["striping"]["reuse"].as_str().unwrap().as_ptr(), proof);
    assert_eq!(sent["hosts"]["a"]["keys"], json!([1]));
    redact(sent);
    assert_eq!(
        *sent,
        json!({"hosts": {"a": {"phase": "Ready"}}, "striping": {"phase":"Ready"}, "copies":[{}]})
    );
}

use super::*;
use serde_json::{Value, json};

#[test]
fn huge_patterns_are_rejected() {
    let s = json!({"type": "string", "pattern": "\\w{200}\\w{200}"});
    assert!(Schema::compile(&s).is_err());
    let s = json!({"type": "string", "pattern": "^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$"});
    assert!(Schema::compile(&s).is_ok());
}

#[test]
fn pattern_budget_is_shared_by_schema_versions() {
    let one = json!({"type":"object","properties":{"p":{"type":"string","pattern":"a"}}});
    let mut budget = PatternBudget::default();
    for _ in 0..MAX_PATTERNS {
        Schema::compile_with_budget(&one, &mut budget).unwrap();
    }
    let e = Schema::compile_with_budget(&one, &mut budget).err().unwrap();
    assert!(e.contains("patterns"), "{e}");

    let mut budget = PatternBudget::default();
    let long = json!({"type":"string","pattern":"a".repeat(MAX_PATTERN_BYTES + 1)});
    let e = Schema::compile_with_budget(&long, &mut budget).err().unwrap();
    assert!(e.contains("bytes"), "{e}");
}

#[test]
fn causes_are_capped_and_values_truncated() {
    let mut props = Map::new();
    let mut obj = Map::new();
    for i in 0..MAX_CAUSES * 4 {
        props.insert(format!("f{i}"), json!({"type": "string"}));
        obj.insert(format!("f{i}"), json!(i));
    }
    let mut value = Value::Object(obj);
    value["extra"] = json!("x");
    let schema = json!({"type": "object", "properties": props});
    let c = sch(&schema.to_string()).validate(&mut value);
    assert_eq!(c.len(), MAX_CAUSES);
    assert!(value.get("extra").is_none(), "pruning continues past the cap");
    assert!(
        c.iter().all(|c| c.message.len() < 256),
        "{:?}",
        c.iter().map(|c| c.message.len()).max()
    );

    let huge = "x".repeat(1 << 20);
    let mut value = json!(huge);
    let c = sch(r#"{"type":"string","pattern":"^a+$"}"#).validate(&mut value);
    assert_eq!(c.len(), 1);
    assert!(c[0].message.len() < 256, "{}", c[0].message.len());
    assert!(c[0].message.contains('…'));

    let schema = json!({"type":"string","enum":[huge, "y"]});
    let c = sch(&schema.to_string()).validate(&mut json!("z"));
    assert_eq!(c.len(), 1);
    assert!(c[0].message.len() < 256, "{}", c[0].message.len());
}

fn sch(s: &str) -> Schema {
    Schema::compile(&serde_json::from_str(s).unwrap()).unwrap()
}
fn run(schema: &str, obj: &str) -> (Vec<Cause>, Value) {
    let mut o: Value = serde_json::from_str(obj).unwrap();
    let c = sch(schema).validate(&mut o);
    (c, o)
}
fn ok(schema: &str, obj: &str) -> Value {
    let (c, o) = run(schema, obj);
    assert!(c.is_empty(), "{c:?}");
    o
}
fn errs(schema: &str, obj: &str) -> Vec<Cause> {
    let (c, _) = run(schema, obj);
    assert!(!c.is_empty(), "expected errors for {obj}");
    c
}
fn fields(c: &[Cause]) -> Vec<&str> {
    c.iter().map(|x| x.field.as_str()).collect()
}

#[test]
fn error_paths_through_nested_arrays() {
    let s = r#"{"type":"object","properties":{"spec":{"type":"object","properties":{"items":{"type":"array","items":{"type":"object","required":["name"],"properties":{"name":{"type":"string"}}}}}}}}"#;
    let c = errs(s, r#"{"spec":{"items":[{"name":1},{"name":"ok"},{}]}}"#);
    assert_eq!(fields(&c), vec!["spec.items[0].name", "spec.items[2].name"]);
}

#[test]
fn one_of_checks_declared_fields_after_defaulting() {
    let s = r#"{"properties":{"a":{"type":"boolean","default":false},"b":{},"c":{}},
        "oneOf":[{"required":["a"]},{"required":["b"]},{"required":["c"]}]}"#;
    assert_eq!(ok(s, "{}"), json!({"a":false}));
    let c = errs(s, r#"{"c":1}"#);
    assert!(c[0].message.contains("exactly one of a, b, c"));

    let a = json!({"required":["a"]});
    for branches in [
        json!([]),
        json!([a]),
        json!([a, a]),
        json!([a, {"required":["missing"]}]),
        json!([a, {"required":["b","c"]}]),
        json!([a, {"required":["b"],"properties":{}}]),
        json!([a, {"type":"object"}]),
    ] {
        let schema = json!({"properties":{"a":{},"b":{},"c":{}}, "oneOf":branches});
        assert!(Schema::compile(&schema).is_err(), "{schema}");
    }
}

#[test]
fn strict_reports_only_pruned_input_through_arrays_and_maps() {
    let schema = sch(r#"{"properties":{
        "items":{"items":{"type":"object","x-kubernetes-embedded-resource":true}},
        "map":{"additionalProperties":{"properties":{"known":{}}}},
        "keys":{"additionalProperties":true},
        "generated":{"type":"object","default":{"ignored":true}}
    }}"#);
    let mut obj = json!({
        "extra":false, "items":[{"kind":"Child", "metadata":{"name":"c"}, "bad":null}],
        "map":{"x":{"known":true,"wrong":1}}, "keys":{"x":[[{"typo":1}]]}
    });
    let mut unknown = Vec::new();
    assert!(schema.validate_fields(&mut obj, Some(&mut unknown)).is_empty());
    assert_eq!(fields(&unknown), ["items[0].bad", "keys.x[0][0].typo", "map.x.wrong", "extra"]);
    assert_eq!(obj["generated"], json!({}));
    assert_eq!(obj["keys"], json!({"x":[[{}]]}));

    let mut obj = json!({});
    obj["!".to_string() + &"é".repeat(4096)] = json!(true);
    for i in 0..MAX_CAUSES * 2 {
        obj[format!("unknown{i}")] = json!(true);
    }
    unknown.clear();
    schema.validate_fields(&mut obj, Some(&mut unknown));
    assert_eq!(unknown.len(), MAX_CAUSES);
    assert!(unknown[0].field.ends_with('…'));
    assert_eq!(obj, json!({"generated":{}}));
}

#[test]
fn compile_accepts_ignored_and_rejects_unsupported() {
    let s = r#"{"type":"object","description":"d","title":"t","example":{},"properties":{"a":{"type":"string","description":"x","example":"y"}}}"#;
    ok(s, r#"{"a":"x"}"#);
    for k in [
        "allOf",
        "anyOf",
        "not",
        "$ref",
        "patternProperties",
        "x-kubernetes-validations",
        "uniqueItems",
    ] {
        let e = Schema::compile(&json!({k: []})).err().unwrap();
        assert!(e.contains("unsupported schema keyword"), "{k}: {e}");
    }
    for bad in [
        json!({"type":"nope"}),
        json!({"type":"object","properties":"x"}),
        json!({"type":"object","required":[1]}),
        json!({"type":"string","pattern":"("}),
        json!({"type":"object","minLength":-1}),
        json!({"type":"array","x-kubernetes-list-type":"bogus"}),
        json!({"x-kubernetes-int-or-string":true,"type":"string"}),
        json!({"type":"string","x-kubernetes-embedded-resource":true}),
        json!({"type":"object","x-kubernetes-preserve-unknown-fields":false}),
        json!({"x-kubernetes-int-or-string":true,"x-kubernetes-preserve-unknown-fields":true}),
        json!({"type":"object","x-kubernetes-embedded-resource":true,"additionalProperties":{"type":"string"}}),
    ] {
        assert!(Schema::compile(&bad).is_err(), "{bad}");
    }
}

#[test]
fn compile_infers_object_and_validates_format_and_list_type() {
    // An object is inferred from its object keywords, including embedded resources.
    for s in [
        json!({"properties":{"a":{"type":"string"}}}),
        json!({"required":["a"]}),
        json!({"additionalProperties":{"type":"string"}}),
        json!({"x-kubernetes-embedded-resource":true}),
    ] {
        assert!(Schema::compile(&s).is_ok(), "{s}");
    }
    // Unknown x-kubernetes-list-type values stay unsupported even when map keys are given.
    let bad =
        json!({"type":"array","x-kubernetes-list-type":"weird","x-kubernetes-map-keys":["a"]});
    assert!(Schema::compile(&bad).is_err());
    // An unknown format is ignored, so no int64 range check is applied.
    let s = sch(r#"{"type":"number","format":"uuid"}"#);
    assert!(s.validate(&mut json!(1e19)).is_empty());
}

#[test]
fn realistic_deployment_schema() {
    let s = r#"{
    "type":"object",
    "properties":{"spec":{
        "type":"object",
        "required":["selector","template"],
        "properties":{
            "replicas":{"type":"integer","minimum":0,"default":1},
            "selector":{"type":"object","additionalProperties":{"type":"string"}},
            "template":{"type":"object","required":["metadata","spec"],"properties":{
                "metadata":{"type":"object","x-kubernetes-preserve-unknown-fields":true},
                "spec":{"type":"object","x-kubernetes-preserve-unknown-fields":true}
            }}
        }
    }}
}"#;
    let v = ok(
        s,
        r#"{"metadata":{"name":"web"},"spec":{"selector":{"app":"web"},"template":{"metadata":{"labels":{"app":"web"}},"spec":{"containers":[{"name":"c","image":"nginx"}]}},"extra":true}}"#,
    );
    assert_eq!(v["spec"]["replicas"], 1);
    assert!(v["spec"].get("extra").is_none());
    assert_eq!(v["spec"]["template"]["metadata"]["labels"]["app"], "web");
    assert_eq!(v["spec"]["template"]["spec"]["containers"][0]["image"], "nginx");
    let c = errs(
        s,
        r#"{"spec":{"selector":{"app":1},"template":{"metadata":{},"spec":{}},"replicas":-1}}"#,
    );
    let f = fields(&c);
    assert!(f.contains(&"spec.replicas"), "{f:?}");
    assert!(f.contains(&"spec.selector.app"), "{f:?}");
    let c = errs(s, r#"{"spec":{}}"#);
    let f = fields(&c);
    assert!(f.contains(&"spec.selector") && f.contains(&"spec.template"), "{f:?}");
}

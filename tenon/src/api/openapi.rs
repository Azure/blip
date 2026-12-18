//! OpenAPI discovery uses the same scoped snapshot and policy as /apis. No TRD reads or grants
//! on the definition objects are needed to explain a resource.
use super::{
    Api, ApiError, MemCharge, Resource, Resp, StatusCode, hold_charge, json_response, respond,
};
use serde_json::{Value, json};

pub(super) fn index(api: &Api) -> Value {
    let (resources, rev) = {
        let cache = api.cache().read().unwrap();
        (cache.resources.clone(), cache.trd_rev)
    };
    let mut paths = json!({});
    for r in resources.iter().filter(|r| api.check_policy(r).is_ok()) {
        let path = format!("apis/{}", r.gv());
        // client-go preserves the kubeconfig's /tenants/UID prefix for URLs under /openapi/v3.
        paths[&path] = json!({"serverRelativeURL": format!("/openapi/v3/{path}?hash={rev:x}")});
    }
    json!({"paths": paths})
}

/// Swagger covers every group/version; OpenAPI v3 has a separate document for each one.
pub(super) fn document(api: &Api, gv: Option<(&str, &str)>, accept: &str) -> Resp {
    let resources = api.cache().read().unwrap().resources.clone();
    let mut charge = MemCharge::default();
    let mut paths = json!({});
    let mut schemas = json!({});
    let v3 = gv.is_some();
    for r in resources.iter().filter(|r| {
        gv.is_none_or(|(g, v)| r.group == g && r.version == v) && api.check_policy(r).is_ok()
    }) {
        // A scope can have many individually large definitions. Reserve before expanding them.
        charge.add(api, r.openapi.as_ref().map_or(0, |s| s.len()))?;
        let group = r.group.rsplit('.').collect::<Vec<_>>().join(".");
        let name = format!("{group}.{}.{}", r.version, r.kind);
        let gvk = json!({"group":r.group, "version":r.version, "kind":r.kind});
        let mut schema = match &r.openapi {
            Some(raw) => {
                serde_json::from_str(raw).map_err(|_| ApiError::internal("invalid TRD schema"))?
            }
            None => json!({"x-kubernetes-preserve-unknown-fields":true}),
        };
        schema["type"] = json!("object");
        schema["x-kubernetes-group-version-kind"] = json!([gvk]);
        let properties = &mut schema["properties"];
        for (field, ty) in [("apiVersion", "string"), ("kind", "string"), ("metadata", "object")] {
            if properties[field].is_null() {
                properties[field] = json!({"type":ty});
            }
        }
        schemas[&name] = schema;
        let section = if v3 { "components/schemas" } else { "definitions" };
        let reference = json!({"$ref": format!("#/{section}/{name}")});
        add_paths(&mut paths, r, &gvk, &reference, v3);
    }
    if let Some((g, v)) = gv
        && paths.as_object().unwrap().is_empty()
    {
        return Err(ApiError::not_found("groupVersion", &format!("{g}/{v}")));
    }
    let mut doc = json!({"info":{"title":"Tenon","version":"v1"}});
    doc["paths"] = paths;
    if v3 {
        doc["openapi"] = json!("3.0.0");
        doc["components"]["schemas"] = schemas;
    } else {
        doc["swagger"] = json!("2.0");
        doc["definitions"] = schemas;
    }
    let response = if !v3 && accept.contains("+protobuf") {
        respond(
            StatusCode::OK,
            "application/com.github.proto-openapi.spec.v2.v1.0+protobuf",
            encode_v2(&doc),
        )
    } else {
        json_response(StatusCode::OK, &doc, false)
    };
    charge.cover(api, &response)?;
    Ok(hold_charge(response, charge))
}

fn add_paths(paths: &mut Value, r: &Resource, gvk: &Value, reference: &Value, v3: bool) {
    let parameter = |name: &str, location: &str| {
        let mut p = json!({"name":name, "in":location, "required":location == "path"});
        let mut ty = json!({"type":"string"});
        if name == "fieldValidation" {
            ty["enum"] = json!(["Ignore", "Warn", "Strict"]);
        }
        if v3 {
            p["schema"] = ty;
        } else {
            p.as_object_mut().unwrap().append(ty.as_object_mut().unwrap());
        }
        p
    };
    let operation = |action: &str| {
        let status = if action == "create" { "201" } else { "200" };
        let mut op = json!({"x-kubernetes-group-version-kind":gvk, "x-kubernetes-action":action,
            "responses":{(status): {"description":"Success"}}});
        if action == "list" {
            return op;
        }
        if v3 {
            op["responses"][status]["content"]["application/json"]["schema"] = reference.clone();
        } else {
            op["responses"][status]["schema"] = reference.clone();
        }
        if action == "get" {
            return op;
        }
        // Even on create, kubectl probes the PATCH operation for the GVK. This describes
        // server capabilities; discovery and authorization still enforce createOnly.
        op["parameters"] = json!([parameter("fieldValidation", "query")]);
        if v3 {
            op["requestBody"]["content"] = if action == "patch" {
                json!({"application/merge-patch+json":{"schema":{}},
                    "application/json-patch+json":{"schema":{"type":"array","items":{"type":"object"}}}})
            } else {
                json!({"application/json":{"schema":reference}})
            };
        } else if action == "patch" {
            op["consumes"] = json!(["application/merge-patch+json", "application/json-patch+json"]);
        }
        op
    };
    let base = format!("/apis/{}", r.gv());
    let mut params = vec![];
    let collection = if r.namespaced {
        paths[format!("{base}/{}", r.plural)]["get"] = operation("list");
        params.push(parameter("namespace", "path"));
        format!("{base}/namespaces/{{namespace}}/{}", r.plural)
    } else {
        format!("{base}/{}", r.plural)
    };
    paths[&collection] =
        json!({"parameters":params, "get":operation("list"), "post":operation("create")});
    params.push(parameter("name", "path"));
    paths[format!("{collection}/{{name}}")] = json!({"parameters":params,
        "get":operation("get"), "put":operation("update"), "patch":operation("patch")});
    if r.group == crate::obj::BUILTIN_GROUP && r.plural == "tenonstreams" {
        let mut query = ["uid", "after", "limit", "maxBytes", "headersOnly", "follow"]
            .map(|k| parameter(k, "query"));
        query[0]["required"] = json!(true);
        paths[format!("{collection}/{{name}}/records")] = json!({"parameters":params,
            "get":{"parameters":query,"responses":{"200":{"description":"Record page"}}},
            "post":{"responses":{"201":{"description":"Append receipt"}}}});
    }
}

// client-go's Swagger client requires a gnostic OpenAPIv2.Document protobuf even for
// unstructured resources. Encode the subset used by explain, apply and parameter discovery.
// Field numbers here follow github.com/google/gnostic-models/openapiv2/OpenAPIv2.proto.

#[derive(Default)]
struct Message(Vec<u8>);

impl Message {
    fn varint(&mut self, mut n: u64) {
        while n >= 128 {
            self.0.push(n as u8 | 128);
            n >>= 7;
        }
        self.0.push(n as u8);
    }

    fn bytes(&mut self, field: u64, bytes: &[u8]) {
        self.varint(field << 3 | 2);
        self.varint(bytes.len() as u64);
        self.0.extend_from_slice(bytes);
    }

    fn message(&mut self, field: u64, write: impl FnOnce(&mut Self)) {
        let mut child = Self::default();
        write(&mut child);
        self.bytes(field, &child.0);
    }

    /// Descend through gnostic's oneof wrappers, from outer field to inner field.
    fn nested(&mut self, fields: &[u64], write: impl FnOnce(&mut Self)) {
        if let Some((&outer, rest)) = fields.split_first() {
            self.message(outer, |child| child.nested(rest, write));
        } else {
            write(self);
        }
    }

    fn named(&mut self, field: u64, name: &str, write: impl FnOnce(&mut Self)) {
        self.message(field, |pair| {
            pair.bytes(1, name.as_bytes());
            pair.message(2, write);
        });
    }

    // gnostic Any.yaml accepts JSON. In particular the GVK is a list on a definition
    // but a single object on an operation.
    fn extensions(&mut self, field: u64, object: &Value) {
        for (k, v) in object.as_object().unwrap().iter().filter(|(k, _)| k.starts_with("x-")) {
            self.named(field, k, |any| any.bytes(2, v.to_string().as_bytes()));
        }
    }

    fn schemas(&mut self, schemas: &Value) {
        for (name, schema) in schemas.as_object().unwrap() {
            self.named(1, name, |s| s.schema(schema));
        }
    }

    fn schema(&mut self, s: &Value) {
        for (field, key) in
            [(1, "$ref"), (2, "format"), (3, "title"), (4, "description"), (13, "pattern")]
        {
            if let Some(v) = s[key].as_str() {
                self.bytes(field, v.as_bytes());
            }
        }
        for name in s["required"].as_array().into_iter().flatten().filter_map(Value::as_str) {
            self.bytes(19, name.as_bytes());
        }
        for v in s["enum"].as_array().into_iter().flatten() {
            self.message(20, |any| any.bytes(2, v.to_string().as_bytes()));
        }
        if let Some(additional) = s.get("additionalProperties") {
            self.message(21, |a| match additional.as_bool() {
                Some(b) => a.0.extend_from_slice(&[2 << 3, b as u8]),
                None => a.message(1, |m| m.schema(additional)),
            });
        }
        if let Some(ty) = s["type"].as_str() {
            self.message(22, |t| t.bytes(1, ty.as_bytes()));
        }
        if let Some(items) = s.get("items") {
            self.nested(&[23, 1], |v| v.schema(items));
        }
        if let Some(props) = s.get("properties") {
            self.message(25, |p| p.schemas(props));
        }
        self.extensions(31, s);
    }

    fn operation(&mut self, op: &Value) {
        for mime in op["consumes"].as_array().into_iter().flatten().filter_map(Value::as_str) {
            self.bytes(7, mime.as_bytes());
        }
        for p in op["parameters"].as_array().into_iter().flatten() {
            // ParametersItem.parameter.non_body_parameter.query_parameter_sub_schema
            self.nested(&[8, 1, 2, 3], |query| {
                query.bytes(2, b"query");
                query.bytes(4, p["name"].as_str().unwrap().as_bytes());
                query.bytes(6, b"string");
            });
        }
        self.message(9, |responses| {
            for (status, v) in op["responses"].as_object().unwrap() {
                responses.named(1, status, |value| {
                    value.message(1, |response| {
                        response.bytes(1, b"Success");
                        if let Some(s) = v.get("schema") {
                            response.nested(&[2, 1], |schema| schema.schema(s));
                        }
                    })
                });
            }
        });
        self.extensions(13, op);
    }
}

fn encode_v2(doc: &Value) -> Vec<u8> {
    let mut out = Message::default();
    out.bytes(1, b"2.0");
    out.message(2, |info| {
        info.bytes(1, b"Tenon");
        info.bytes(2, b"v1");
    });
    out.message(8, |paths| {
        for (path, methods) in doc["paths"].as_object().unwrap() {
            paths.named(2, path, |item| {
                for (field, verb) in [(2, "get"), (3, "put"), (4, "post"), (8, "patch")] {
                    if let Some(op) = methods.get(verb) {
                        item.message(field, |m| m.operation(op));
                    }
                }
            });
        }
    });
    out.message(9, |defs| defs.schemas(&doc["definitions"]));
    out.0
}

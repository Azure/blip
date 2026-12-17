//! Server-side printing for kubectl. Select the columns from the definition once, so an
//! empty list, an object without status and a later watch update all agree on the layout.
use super::{ACCEPT, ApiError, META_GV, Req, Resource, header, obj, partial};
use serde_json::{Value, json};
use std::sync::Arc;

#[derive(Clone, PartialEq, Eq)]
pub(super) enum View {
    Object,
    Metadata,
    Table(Arc<Table>),
}

#[derive(PartialEq, Eq)]
enum Include {
    Metadata,
    Object,
    None,
}

#[derive(PartialEq, Eq)]
pub(super) struct Table {
    version: &'static str,
    include: Include,
    columns: Vec<Column>,
}

#[derive(PartialEq, Eq)]
struct Column {
    title: &'static str,
    parent: &'static str,
    field: &'static str,
    ty: &'static str,
}

/// Match parameters within a single media range. kubectl offers v1, then v1beta1,
/// then plain JSON. A fallback must not override a better or equally ranked choice.
fn table_version(accept: &str) -> Option<&'static str> {
    let mut best = 0.0;
    let mut selected = None;
    for offer in accept.split(',') {
        let mut parts = offer.split(';').map(str::trim);
        if parts.next() != Some("application/json") {
            continue;
        }
        let (mut kind, mut group, mut version, mut q) = ("", "", "", 1.0);
        for (name, value) in parts.filter_map(|p| p.split_once('=')) {
            let value = value.trim().trim_matches('"');
            match name.trim() {
                "as" => kind = value,
                "g" => group = value,
                "v" => version = value,
                "q" => q = value.parse::<f32>().unwrap_or(0.0),
                _ => {}
            }
        }
        if q > best {
            selected = match (kind, group, version) {
                ("Table", "meta.k8s.io", "v1") => Some(META_GV),
                ("Table", "meta.k8s.io", "v1beta1") => Some("meta.k8s.io/v1beta1"),
                ("" | "PartialObjectMetadata" | "PartialObjectMetadataList", _, _) => None,
                _ => continue,
            };
            best = q;
        }
    }
    selected
}

impl View {
    pub(super) fn negotiate(req: &Req, res: &Resource, aggregate: bool) -> Result<Self, ApiError> {
        let accept = header(&req.headers, ACCEPT);
        // Fleet reads use a Tenon-specific envelope with a tenant UID per object.
        if !aggregate
            && accept.contains("Table")
            && let Some(version) = table_version(accept)
        {
            let include = match req.q.get("includeObject").map(String::as_str) {
                None | Some("" | "Metadata") => Include::Metadata,
                Some("Object") => Include::Object,
                Some("None") => Include::None,
                _ => {
                    return Err(ApiError::bad_request(
                        "includeObject must be Metadata, Object or None",
                    ));
                }
            };
            return Ok(Self::Table(Arc::new(Table { version, include, columns: columns(res) })));
        }
        Ok(if accept.contains("as=PartialObjectMetadata") { Self::Metadata } else { Self::Object })
    }
}

fn columns(res: &Resource) -> Vec<Column> {
    if res.group == obj::BUILTIN_GROUP {
        // Builtins aren't backed by a TRD. The core Namespace alias shares this printer.
        let (title, parent, field, ty) = match res.plural.as_str() {
            "tenonnamespaces" => ("Status", "status", "phase", "string"),
            "tenontenants" => ("Cell", "spec", "cell", "integer"),
            "tenonresourcedefinitions" => ("Scope", "spec", "scope", "string"),
            "tenonrolebindings" => ("Role", "roleRef", "name", "string"),
            "tenonstreams" => ("Sealed", "spec", "sealed", "boolean"),
            _ => return vec![],
        };
        return vec![Column { title, parent, field, ty }];
    }
    let Some(schema) = &res.schema else { return vec![] };
    let mut cols: Vec<Column> = Vec::new();
    for (title, parent, field) in [
        ("Phase", "status", "phase"),
        ("Ready", "status", "ready"),
        ("Address", "status", "address"),
        ("Address", "spec", "address"),
        ("IP", "spec", "ip"),
        ("Port", "spec", "port"),
        ("Node", "status", "node"),
        ("Healthy", "status", "healthy"),
        ("Parked", "status", "parked"),
        ("Claimed", "status", "claimed"),
        ("Backlog", "status", "backlog"),
        ("SizeGiB", "status", "sizeGiB"),
        ("FreeMiB", "status", "freeMiB"),
        ("Holder", "spec", "holder"),
        ("Reason", "status", "reason"),
        ("Message", "status", "message"),
    ] {
        if let Some(ty @ ("string" | "integer" | "number" | "boolean")) =
            schema.type_at(&[parent, field])
            && !cols.iter().any(|c| c.title == title)
        {
            cols.push(Column { title, parent, field, ty });
        }
    }
    cols
}

impl Table {
    pub(super) fn one(&self, object: &Value) -> Value {
        let metadata = json!({"resourceVersion":object["metadata"]["resourceVersion"]});
        self.render(metadata, [object])
    }

    pub(super) fn render<'a>(
        &self,
        metadata: Value,
        objects: impl IntoIterator<Item = &'a Value>,
    ) -> Value {
        let mut definitions = vec![json!({"name":"Name", "type":"string", "format":"name"})];
        for c in &self.columns {
            definitions.push(json!({"name":c.title,"type":c.ty}));
        }
        definitions.push(json!({"name":"Age","type":"string"}));
        let now = obj::now_ms() / 1000;
        let mut table = json!({"apiVersion":self.version, "kind":"Table", "metadata":metadata,
            "columnDefinitions":definitions});
        table["rows"] = objects
            .into_iter()
            .map(|o| {
                let md = &o["metadata"];
                let mut cells = vec![md["name"].clone()];
                for c in &self.columns {
                    let v = &o[c.parent][c.field];
                    cells.push(match v {
                        Value::Null if c.title == "Status" => json!("Active"),
                        Value::Array(_) | Value::Object(_) => Value::Null,
                        _ => v.clone(),
                    });
                }
                cells.push(json!(age(now, &md["creationTimestamp"])));
                let mut row = json!({});
                row["cells"] = Value::Array(cells);
                match self.include {
                    Include::Metadata => row["object"] = partial(o),
                    Include::Object => row["object"] = o.clone(),
                    Include::None => {}
                }
                row
            })
            .collect();
        table
    }
}

fn age(now: u64, created: &Value) -> String {
    let Some(t) = created.as_str().and_then(timestamp) else { return "<unknown>".into() };
    let secs = now.saturating_sub(t);
    let (n, unit) = match secs {
        0..120 => (secs, "s"),
        120..3600 => (secs / 60, "m"),
        3600..172800 => (secs / 3600, "h"),
        _ => (secs / 86400, "d"),
    };
    format!("{n}{unit}")
}

/// Inverse of obj::rfc3339 for server-generated creation timestamps (UTC, whole seconds).
fn timestamp(s: &str) -> Option<u64> {
    let part = |range: std::ops::Range<usize>| s.get(range)?.parse::<u64>().ok();
    let (y, m, d) = (part(0..4)?, part(5..7)?, part(8..10)?);
    if y < 1970 || !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    let y = y - u64::from(m <= 2);
    let m = if m > 2 { m - 3 } else { m + 9 };
    let days = 365 * y + y / 4 - y / 100 + y / 400 + (153 * m + 2) / 5 + d - 719469;
    Some(days * 86400 + part(11..13)? * 3600 + part(14..16)? * 60 + part(17..19)?)
}

#[cfg(test)]
#[path = "../../tests/unit/api_table.rs"]
mod tests;

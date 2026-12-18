//! Object <-> KV mapping and pure operation evaluation.
//!
//! Keyspace (group 0 for the single node slice):
//! ```text
//! d {type}/{ns}/{name}       -> Record
//! r {type}/{rev BE}          -> ['D' (tombstone)] shard data key (shard: `SHARD_LABEL`, else 0xFF)
//! s {type}/{shard}{rev BE}   -> as `r`, for objects of defined types: one shard's rows
//! g {apiGroup}/{index}/{v1}\0{v2}...\x01                     -> `value_row`
//! g {apiGroup}/{index}/{v1}\0{v2}...\x01{plural}/{ns}/{name}/ -> (a member)
//! m rev                    -> "{rev}:{horizon}"
//! ```
//! `type` is `{apiGroup}/{plural}` on the platform, suffixed `!{uid}` for tenants.
//! Group indexes scope the group itself. A key is placed by the hash of its `route_tail`.

use crate::api::Identity;
use crate::authz::{self, Rbac};
use crate::error::ApiError;
use crate::schema::{PatternBudget, Schema};
use crate::store::Mutation;
use json_patch::PatchOperation;
use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;
use serde_json::{Map, Value, json};
use std::borrow::Cow;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

pub const MAX_OBJECT_SIZE: usize = 16 << 20;
/// serde_json stops decoding at 127 nested containers. Objects are wrapped in list/transaction
/// replies and forwarded ops, so keep headroom for those envelopes.
pub(crate) const MAX_DEPTH: usize = 120;
/// kube-apiserver's `maxJSONPatchOperations`.
pub const MAX_PATCH_OPS: usize = 10_000;
/// Array element moves one JSON patch may cause (insert/remove/move/copy).
const MAX_PATCH_WORK: usize = 1 << 20;
/// apimachinery `TotalAnnotationSizeLimitB`: sum of annotation key and value bytes.
pub const MAX_ANNOTATION_SIZE: usize = 256 << 10;
pub const BUILTIN_GROUP: &str = "tenon.io";
pub const TENANT_TYPE: &str = "tenon.io/tenontenants";
pub const TENANT_FINALIZER: &str = "tenon.io/tenant";
pub const ALL_TENANTS: &str = "*";

fn scope_suffix(tenant: &str) -> (&str, &str) {
    match tenant {
        "" => ("", ""),
        ALL_TENANTS => ("!", ""),
        uid => ("!", uid),
    }
}

pub fn scoped(base: &str, tenant: &str) -> String {
    let (sep, uid) = scope_suffix(tenant);
    [base, sep, uid].concat()
}
pub const NAMESPACE_TYPE: &str = "tenon.io/tenonnamespaces";
pub const TRD_TYPE: &str = "tenon.io/tenonresourcedefinitions";
pub const ROLE_TYPE: &str = "tenon.io/tenonroles";
pub const BINDING_TYPE: &str = "tenon.io/tenonrolebindings";
pub const STREAM_TYPE: &str = "tenon.io/tenonstreams";
/// Added to a namespace on delete; the namespace controller removes it once the namespace is empty.
pub const NAMESPACE_FINALIZER: &str = "tenon.io/namespace";
/// Keep a tenant definition (including its index declarations) until its instances are gone.
pub const TRD_FINALIZER: &str = "tenon.io/trd";
pub const TRD_CONTROLLER: &str = "system:tenon-trd-controller";
/// Every object of a defined type carries this label: which of `SHARDS` slices it belongs to, so
/// controllers can split a type with an indexed selector. Set at create, by the creator or as a
/// hash of namespace/name, and never changed: an object never leaves its shard's watches.
pub const SHARD_LABEL: &str = "tenon.io/shard";
pub const SHARDS: u64 = 64;

/// Management and the ceiling on tenant-local grants, shared by all served versions.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum TenantAccess {
    #[default]
    Local,
    Managed,
    CreateOnly,
    PlatformOnly,
}

impl TenantAccess {
    fn from_spec(spec: &Value) -> Result<Self, ApiError> {
        let flag = |name: &str| match spec.get(name) {
            None => Ok(false),
            Some(Value::Bool(b)) => Ok(*b),
            _ => Err(ApiError::invalid(format!("spec.{name} must be a boolean"))),
        };
        match (flag("managed")?, flag("platformOnly")?, flag("createOnly")?) {
            (false, false, false) => Ok(Self::Local),
            (true, false, false) => Ok(Self::Managed),
            (true, true, false) => Ok(Self::PlatformOnly),
            (true, false, true) => Ok(Self::CreateOnly),
            (_, true, true) => Err(ApiError::invalid(
                "spec.platformOnly and spec.createOnly are mutually exclusive",
            )),
            (false, ..) => {
                Err(ApiError::invalid("spec.platformOnly and spec.createOnly require spec.managed"))
            }
        }
    }

    pub fn managed(self) -> bool {
        self != Self::Local
    }

    /// The platform's own objects are not subject to tenant restrictions.
    pub fn for_scope(self, tenant: &str) -> Self {
        if tenant.is_empty() && self.managed() { Self::Managed } else { self }
    }

    pub fn restricted(self) -> bool {
        matches!(self, Self::CreateOnly | Self::PlatformOnly)
    }

    /// Local and unrestricted managed types grant the same tenant reads.
    pub fn same_limits(self, other: Self) -> bool {
        self == other || !self.restricted() && !other.restricted()
    }
}

pub const CREATE_ONLY_VERBS: &[&str] = &["create", "delete", "get", "list", "watch"];

#[derive(Clone)]
pub struct Resource {
    pub terminating: bool,
    pub access: TenantAccess,
    pub tenant: String,
    pub group: String,
    pub version: String,
    pub plural: String,
    pub kind: String,
    pub singular: String,
    pub list_kind: String,
    pub namespaced: bool,
    pub schema: Option<Arc<Schema>>,
    /// The served TRD schema, including descriptions and examples omitted by the validator.
    pub(crate) openapi: Option<Arc<str>>,
    pub indexes: Arc<[Index]>,
    pub immutable_fields: Arc<[Vec<String>]>,
    /// Creation revision of the serving definition in its own cell (zero for builtins).
    pub definition_rev: u64,
}

/// A declared index (TRD `spec.indexes[]`): its name (shared by the types of its API group that
/// declare it), its fields' paths, and whether a value has at most one member.
#[derive(Clone, Debug, PartialEq)]
pub struct Index {
    pub name: String,
    pub fields: Vec<Vec<String>>,
    pub unique: bool,
    /// Reserve the value across scopes in addition to the ordinary, local index.
    pub fleet_unique: bool,
}

impl Index {
    /// Local index names are normally shared across a group. A tenant can declare its
    /// own index of the same name, so keep private values (even their revisions and
    /// uniqueness checks) in a domain no tenant definition can name.
    pub fn key(
        &self,
        group: &str,
        tenant: &str,
        access: TenantAccess,
        vals: &[String],
    ) -> Result<Vec<u8>, ApiError> {
        let group = scoped(group, tenant);
        if access == TenantAccess::PlatformOnly && !matches!(tenant, "" | ALL_TENANTS) {
            value_key(&group, &format!("!{}", self.name), vals)
        } else {
            value_key(&group, &self.name, vals)
        }
    }
}

impl Resource {
    /// Requests (especially watches) can outlive a definition and its replacement.
    /// Never serve a protected incarnation as an ordinary one, or vice versa.
    pub fn accepts(&self, r: &Record) -> bool {
        match self.tenant.as_str() {
            "" => true,
            ALL_TENANTS => {
                r.access.managed() && (!self.access.restricted() || self.access == r.access)
            }
            _ => self.access.same_limits(r.access),
        }
    }

    pub fn gv(&self) -> String {
        format!("{}/{}", self.group, self.version)
    }
    pub fn type_(&self) -> String {
        scoped(&format!("{}/{}", self.group, self.plural), &self.tenant)
    }
    pub fn key(&self, ns: &str, name: &str) -> Key {
        Key {
            tenant: self.tenant.clone(),
            group: self.group.clone(),
            plural: self.plural.clone(),
            ns: ns.into(),
            name: name.into(),
        }
    }
}

pub fn builtin_resources() -> Vec<Resource> {
    [
        ("tenonnamespaces", "TenonNamespace"),
        ("tenonresourcedefinitions", "TenonResourceDefinition"),
        ("tenonroles", "TenonRole"),
        ("tenonrolebindings", "TenonRoleBinding"),
        ("tenontenants", "TenonTenant"),
        ("tenonstreams", "TenonStream"),
    ]
    .map(|(plural, kind)| Resource {
        terminating: false,
        access: TenantAccess::Local,
        tenant: String::new(),
        group: BUILTIN_GROUP.into(),
        version: "v1".into(),
        plural: plural.into(),
        kind: kind.into(),
        singular: kind.to_ascii_lowercase(),
        list_kind: format!("{kind}List"),
        namespaced: plural == "tenonstreams",
        schema: None,
        openapi: None,
        indexes: Arc::new([]),
        immutable_fields: Arc::new([]),
        definition_rev: 0,
    })
    .into()
}

/// A positive whole number of seconds, minutes, hours or days, in milliseconds.
pub(crate) fn stream_age(s: &str) -> Option<u64> {
    let scale = match s.as_bytes().last()? {
        b's' => 1_000,
        b'm' => 60_000,
        b'h' => 3_600_000,
        b'd' => 86_400_000,
        _ => return None,
    };
    let n = &s[..s.len() - 1];
    if !n.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    n.parse::<u64>().ok()?.checked_mul(scale).filter(|&ms| ms > 0)
}

fn validate_stream(spec: &Value, old: Option<&Value>) -> Result<(), ApiError> {
    let retention = &spec["retention"];
    if !retention.is_object() {
        return Err(ApiError::invalid("spec.retention is required"));
    }
    if retention["maxBytes"].as_i64().is_none_or(|n| n <= 0) {
        return Err(ApiError::invalid(
            "spec.retention.maxBytes must be a positive signed 64-bit integer",
        ));
    }
    if let Some(age) = retention.get("maxAge")
        && age.as_str().and_then(stream_age).is_none()
    {
        return Err(ApiError::invalid(
            "spec.retention.maxAge must be a positive duration (s/m/h/d)",
        ));
    }
    if !matches!(retention["whenFull"].as_str(), Some("Reject" | "ExpireOldest")) {
        return Err(ApiError::invalid("spec.retention.whenFull must be Reject or ExpireOldest"));
    }
    if spec.get("sealed").is_some_and(|v| !v.is_boolean()) {
        return Err(ApiError::invalid("spec.sealed must be a boolean"));
    }
    if spec.get("managed").is_some_and(|v| !v.is_boolean()) {
        return Err(ApiError::invalid("spec.managed must be a boolean"));
    }
    if let Some(old) = old {
        if old["spec"]["managed"] != spec["managed"] {
            return Err(ApiError::invalid("spec.managed is immutable"));
        }
        if old["spec"]["retention"] != *retention {
            return Err(ApiError::invalid("spec.retention is immutable"));
        }
        if old["spec"]["sealed"] == true && spec["sealed"] != true {
            return Err(ApiError::invalid("a sealed stream cannot be reopened"));
        }
    }
    Ok(())
}

/// Types declared by one TenonResourceDefinition object.
pub fn resources_from_trd(obj: &Value) -> Result<Vec<Resource>, ApiError> {
    let req = |path: &str, ok: fn(&str) -> bool| {
        obj.pointer(path).and_then(Value::as_str).filter(|s| !s.is_empty() && ok(s)).ok_or_else(
            || ApiError::invalid(format!("{} is required", &path[1..].replace('/', "."))),
        )
    };
    let opt = |path: &str| obj.pointer(path).and_then(Value::as_str).filter(|s| !s.is_empty());
    if !obj["spec"].is_object() {
        return Err(ApiError::invalid("spec is required"));
    }
    let access = TenantAccess::from_spec(&obj["spec"])?;
    let segment = |s: &str| !s.contains(['/', '!', ',', '\0', '\x01']);
    let group = req("/spec/group", segment)?;
    if !obj["spec"]["names"].is_object() {
        return Err(ApiError::invalid("spec.names is required"));
    }
    let plural = req("/spec/names/plural", segment)?;
    let kind = req("/spec/names/kind", |_| true)?;
    let namespaced = match obj["spec"]["scope"].as_str() {
        Some(s @ ("Namespaced" | "Cluster")) => s == "Namespaced",
        _ => {
            return Err(ApiError::invalid("spec.scope must be Namespaced or Cluster"));
        }
    };
    let versions = obj["spec"]["versions"]
        .as_array()
        .ok_or_else(|| ApiError::invalid("spec.versions is required"))?;
    let indexes: Arc<[Index]> = indexes(&obj["spec"])?.into();
    let immutable_fields = immutable_fields(&obj["spec"])?;
    let mut patterns = PatternBudget::default();
    let mut out = Vec::new();
    for v in versions {
        let name =
            v["name"].as_str().ok_or_else(|| ApiError::invalid("version name is required"))?;
        let openapi = v.pointer("/schema/openAPIV3Schema");
        let schema = openapi.map(|s| {
            Schema::compile_with_budget(s, &mut patterns)
                .map_err(|e| ApiError::invalid(format!("version {name}: schema: {e}")))
        });
        let schema = schema.transpose()?.map(Arc::new);
        if v["served"] == true {
            out.push(Resource {
                terminating: !obj["metadata"]["deletionTimestamp"].is_null(),
                access,
                tenant: String::new(),
                group: group.into(),
                version: name.into(),
                plural: plural.into(),
                kind: kind.into(),
                singular: opt("/spec/names/singular").map_or(kind.to_ascii_lowercase(), Into::into),
                list_kind: opt("/spec/names/listKind").map_or(format!("{kind}List"), Into::into),
                namespaced,
                schema,
                openapi: openapi.map(|s| s.to_string().into()),
                indexes: indexes.clone(),
                immutable_fields: immutable_fields.clone(),
                definition_rev: 0,
            });
        }
    }
    if out.is_empty() {
        return Err(ApiError::invalid("at least one served version is required"));
    }
    Ok(out)
}

/// Shared by all served versions, using the same path syntax as indexes.
fn immutable_fields(spec: &Value) -> Result<Arc<[Vec<String>]>, ApiError> {
    let Some(fields) = spec.get("immutableFields") else { return Ok(Arc::new([])) };
    let fields = fields.as_array().filter(|a| a.len() <= 16).ok_or_else(|| {
        ApiError::invalid("spec.immutableFields must be a list of at most 16 paths")
    })?;
    let mut paths = Vec::new();
    for field in fields {
        let path = field.as_str().filter(|s| s.len() <= 512).and_then(parse_path);
        let path = path.filter(|p| match &p[..] {
            [m, l, _] if m == "metadata" && l == "labels" => true,
            [s, _, ..] => s == "spec",
            _ => false,
        });
        paths.push(path.ok_or_else(|| {
            ApiError::invalid("spec.immutableFields: expected a spec field or metadata label")
        })?);
    }
    Ok(paths.into())
}

const MAX_INDEXES: usize = 16;
const MAX_FIELDS: usize = 8;
/// Longest value row key (`value_key`).
const MAX_VALUE_KEY: usize = 1024;

/// A TRD's `spec.indexes`: at most 16, names `[a-z0-9][a-z0-9.-]*` of at most 63 bytes, at most 8
/// fields each. A field under `metadata` is its name, namespace, or a label or annotation: the
/// others are the server's (a uid, timestamp or resourceVersion is never the same twice).
pub fn indexes(spec: &Value) -> Result<Vec<Index>, ApiError> {
    let bad = |m: String| ApiError::invalid(format!("spec.indexes: {m}"));
    let list = match &spec["indexes"] {
        Value::Null => return Ok(vec![]),
        Value::Array(a) if a.len() <= MAX_INDEXES => a,
        _ => return Err(bad(format!("must be a list of at most {MAX_INDEXES}"))),
    };
    let mut out: Vec<Index> = vec![];
    for x in list {
        let name = x["name"].as_str().filter(|n| {
            n.len() <= 63
                && n.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
                && n.bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b".-".contains(&c))
        });
        let name = name.ok_or_else(|| bad(format!("invalid name {}", x["name"])))?;
        if out.iter().any(|i| i.name == name) {
            return Err(bad(format!("duplicate name {name:?}")));
        }
        let fields = x["fields"].as_array().filter(|f| f.len() <= MAX_FIELDS);
        let fields = fields.ok_or_else(|| bad(format!("{name}: at most {MAX_FIELDS} fields")))?;
        let path = |f: &Value| {
            let p = parse_path(f.as_str()?)?;
            let meta = match &p[..] {
                [m, ..] if m != "metadata" => true,
                [_, f] => f == "name" || f == "namespace",
                [_, f, _] => f == "labels" || f == "annotations",
                _ => false,
            };
            meta.then_some(p)
        };
        let fields = fields.iter().map(path).collect::<Option<_>>();
        let fields = fields.ok_or_else(|| bad(format!("{name}: invalid field path")))?;
        let unique = match &x["unique"] {
            Value::Null => false,
            Value::Bool(b) => *b,
            _ => return Err(bad(format!("{name}: unique must be a bool"))),
        };
        let fleet_unique = match &x["fleetUnique"] {
            Value::Null | Value::Bool(false) => false,
            Value::Bool(true) if unique => true,
            _ => {
                return Err(bad(format!("{name}: fleetUnique must be a bool and requires unique")));
            }
        };
        out.push(Index { name: name.into(), fields, unique, fleet_unique });
    }
    Ok(out)
}

/// Segments of a field path: dotted names, `['...']` for one with dots or slashes
/// (`metadata.labels['example.io/owner']`).
pub fn parse_path(s: &str) -> Option<Vec<String>> {
    let (mut out, mut rest) = (Vec::<String>::new(), s);
    while !rest.is_empty() {
        let seg = match rest.strip_prefix("['") {
            Some(r) => {
                let (seg, r) = r.split_once("']")?;
                rest = r;
                seg
            }
            None => {
                let r = if out.is_empty() { rest } else { rest.strip_prefix('.')? };
                let n = r.find(['.', '[']).unwrap_or(r.len());
                rest = &r[n..];
                (!r[..n].contains(']')).then_some(&r[..n])?
            }
        };
        if seg.is_empty() || seg.contains('\'') {
            return None;
        }
        out.push(seg.into());
    }
    (!out.is_empty()).then_some(out)
}

/// The value at `path` in `v`, if any.
pub fn at<'a>(v: &'a Value, path: &[String]) -> Option<&'a Value> {
    path.iter().try_fold(v, |v, s| v.get(s))
}

/// The indexed text of a scalar: a string as is, a bool as JSON text, a number in canonical
/// form (an integral float as its integer, so 1, 1.0 and 1e0 share a text).
pub fn index_text(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Number(n) => Some(number_text(n)),
        _ => None,
    }
}

/// `n` in canonical form: an integer as its exact decimal text, an integral float as the
/// integer it denotes (within u64/i64), any other float as its shortest round-trip text.
fn number_text(n: &serde_json::Number) -> String {
    if n.as_u64().is_some() || n.as_i64().is_some() {
        return n.to_string();
    }
    let Some(f) = n.as_f64() else {
        return n.to_string();
    };
    if f == 0.0 {
        return "0".into(); // -0.0 = 0
    }
    if f.fract() == 0.0 {
        const I64_MIN: f64 = -9_223_372_036_854_775_808.0;
        const U64_END: f64 = 18_446_744_073_709_551_616.0; // 2^64
        if (0.0..U64_END).contains(&f) {
            return (f as u64).to_string();
        }
        if (I64_MIN..0.0).contains(&f) {
            return (f as i64).to_string();
        }
    }
    n.to_string()
}

/// The index text of a number field's selector value: a JSON number in canonical form, any
/// other string as is (a selector has no types).
pub fn index_query_text(s: &str) -> String {
    if s.trim() == s
        && let Ok(Value::Number(n)) = serde_json::from_str(s)
    {
        return number_text(&n);
    }
    s.into()
}

/// `obj`'s values of index `ix`: None if a field is missing or null; 422 for an object or array.
pub fn index_values(ix: &Index, obj: &Value) -> Result<Option<Vec<String>>, ApiError> {
    let mut out = vec![];
    for f in &ix.fields {
        match at(obj, f) {
            None | Some(Value::Null) => return Ok(None),
            Some(v) => out.push(index_text(v).ok_or_else(|| {
                let f = f.join(".");
                ApiError::invalid(format!("index {}: {f} must be a scalar", ix.name))
            })?),
        }
    }
    Ok(Some(out))
}

/// Value row key of `vals` of index `name` of API group `group`; 422 if a value holds a 0x00 or
/// 0x01 byte or the key is longer than 1 KiB.
pub fn value_key(group: &str, name: &str, vals: &[String]) -> Result<Vec<u8>, ApiError> {
    let mut k = tagged_key(b'g', &[group, name]);
    for (i, v) in vals.iter().enumerate() {
        if v.contains(['\0', '\x01']) {
            let msg = format!("index {name}: a value holds a 0x00 or 0x01 byte");
            return Err(ApiError::invalid(msg));
        }
        if i > 0 {
            k.push(0);
        }
        k.extend_from_slice(v.as_bytes());
    }
    k.push(1);
    if k.len() > MAX_VALUE_KEY {
        let msg = format!("index {name}: values longer than {MAX_VALUE_KEY} bytes");
        return Err(ApiError::invalid(msg));
    }
    Ok(k)
}

/// The value row key a member row key (or a value row key) starts with.
pub fn value_of_member(k: &[u8]) -> &[u8] {
    k.iter().position(|&b| b == 1).map_or(k, |i| &k[..=i])
}

/// Member rows of value row `vk` of type `plural` (in namespace `ns`, if any).
pub fn member_prefix(vk: &[u8], plural: &str, ns: &str) -> Vec<u8> {
    let mut k = [vk, plural.as_bytes(), b"/"].concat();
    if !ns.is_empty() {
        k.extend_from_slice(ns.as_bytes());
        k.push(b'/');
    }
    k
}

/// The data key of a member row.
pub fn member_data(k: &[u8]) -> Option<Vec<u8>> {
    let group = k.get(5..)?.split(|&b| b == b'/').next()?;
    let s = std::str::from_utf8(k.get(value_of_member(k).len()..)?).ok()?;
    let (plural, rest) = s.strip_suffix('/')?.split_once('/')?;
    let (ns, name) = rest.split_once('/')?;
    let group = std::str::from_utf8(group).ok()?;
    let (group, tenant) = group.split_once('!').unwrap_or((group, ""));
    Some(scoped_data_key(group, plural, tenant, ns, name))
}

/// A value row: `[rev u64 BE][members u64 BE][1 if its one member joined a unique index]`.
pub fn value_row(rev: u64, n: u64, uniq: bool) -> Vec<u8> {
    [&rev.to_be_bytes()[..], &n.to_be_bytes(), &[uniq as u8]].concat()
}

/// (rev, members, unique member) of a value row.
pub fn value_of(v: &[u8]) -> (u64, u64, bool) {
    let n = |i: usize| v.get(i..i + 8).map_or(0, |b| u64::from_be_bytes(b.try_into().unwrap()));
    (n(0), n(8), v.get(16) == Some(&1))
}

/// An index membership change: member row key, join (else leave), unique index.
pub type Chg = (ByteBuf, bool, bool);

/// Validate the leader's actual images while deriving the unique memberships, before
/// comparing the caller's expectations or preparing a lock. Stamping a prepared write
/// only sets its revision and must not parse the registration again.
fn tenant_changes(
    ctx: &Ctx,
    key: &Key,
    old: Option<&Value>,
    p: &Plan,
    out: &mut Vec<Chg>,
) -> Result<(), ApiError> {
    let empty = crate::authn::Reserved::default();
    let reserved = ctx.reserved.get().unwrap_or(&empty);
    let validate = |o| crate::authn::Tenant::validate(o, reserved).map_err(ApiError::invalid);
    let before = old.map(validate).transpose()?.unwrap_or_default();
    // Setting deletionTimestamp and other metadata-only edits keep the same registration.
    let unchanged = |o: &Value| {
        old.is_some_and(|v| {
            v.get("spec") == o.get("spec") && v["metadata"]["labels"] == o["metadata"]["labels"]
        })
    };
    let after = match p {
        Plan::Put(o, ..) if !unchanged(o) => validate(o)?,
        Plan::Delete(o) => {
            // Finalizer removal still validates the submitted image, but releases
            // every stored key, even if that image also changed the CA bundle.
            if let Some(o) = o
                && !unchanged(o)
            {
                validate(o)?;
            }
            Default::default()
        }
        _ => return Ok(()),
    };
    for (ids, join) in [(before.difference(&after), false), (after.difference(&before), true)] {
        for id in ids {
            let mut k = value_key(BUILTIN_GROUP, "frontProxyCA", std::slice::from_ref(id))?;
            k.extend_from_slice(format!("tenontenants//{}/", key.name).as_bytes());
            out.push((k.into(), join, true));
        }
    }
    Ok(())
}

/// The membership changes of key's write `p` on the current record: it leaves the values it no
/// longer has and joins its new ones (only live objects are members). A new value that cannot be
/// indexed fails 422 (never silently unindexed: that would bypass uniqueness).
pub fn changes(ctx: &Ctx, key: &Key, cur: Option<&Record>, p: &Plan) -> Result<Vec<Chg>, ApiError> {
    let old = cur.and_then(Record::object);
    let new = match p {
        Plan::Put(o, ..) => Some(o),
        Plan::Delete(_) => None,
        _ => old,
    };
    let mut out = vec![];
    if key.typ() == TENANT_TYPE {
        tenant_changes(ctx, key, old, p, &mut out)?;
    }
    for ix in ctx.indexes.iter() {
        let before = old.and_then(|o| index_values(ix, o).ok().flatten());
        let after = new.map(|n| index_values(ix, n)).transpose()?.flatten();
        if before == after {
            continue;
        }
        let member = format!("{}/{}/{}/", key.plural, key.ns, key.name);
        for (vals, join) in [(before, false), (after, true)] {
            let Some(vals) = vals else { continue };
            let mut change = |scope: &str, suffix: &str| -> Result<(), ApiError> {
                let mut k = match ix.key(&key.group, scope, ctx.access, &vals) {
                    Ok(k) => k,
                    Err(_) if !join => return Ok(()),
                    Err(e) => return Err(e),
                };
                k.extend_from_slice(member.as_bytes());
                k.extend_from_slice(suffix.as_bytes());
                out.push((k.into(), join, ix.unique));
                Ok(())
            };
            change(&key.tenant, "")?;
            if ix.fleet_unique {
                // No Resource exposes this index: even its member list is private.
                change(ALL_TENANTS, &key.tenant)?;
            }
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Keys

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Key {
    pub tenant: String,
    pub group: String,
    pub plural: String,
    pub ns: String,
    pub name: String,
}

impl Key {
    /// A cascade owns exactly one finalizer. Only its controller can release it.
    pub(crate) fn cleanup(&self) -> Option<(&'static str, &'static str)> {
        if self.group != BUILTIN_GROUP {
            return None;
        }
        match self.plural.as_str() {
            "tenonnamespaces" => Some((NAMESPACE_FINALIZER, "system:tenon-namespace-controller")),
            "tenontenants" => Some((TENANT_FINALIZER, "system:tenon-tenant-controller")),
            "tenonresourcedefinitions" if !self.tenant.is_empty() => {
                Some((TRD_FINALIZER, TRD_CONTROLLER))
            }
            _ => None,
        }
    }

    pub fn typ(&self) -> String {
        [self.group.as_str(), "/", &self.plural].concat()
    }
    pub fn data(&self) -> Vec<u8> {
        scoped_data_key(&self.group, &self.plural, &self.tenant, &self.ns, &self.name)
    }
    pub fn storage_type(&self) -> String {
        scoped(&self.typ(), &self.tenant)
    }
}

/// `0000 {tag}`, each part plus a trailing '/', then `tail` (empty for a plain prefix).
fn tagged_key_tail(tag: u8, parts: &[&str], tail: &str) -> Vec<u8> {
    let len = 5 + parts.iter().map(|p| p.len() + 1).sum::<usize>() + tail.len();
    let mut k = Vec::with_capacity(len);
    k.extend_from_slice(&[0, 0, 0, 0, tag]);
    for p in parts {
        k.extend_from_slice(p.as_bytes());
        k.push(b'/');
    }
    k.extend_from_slice(tail.as_bytes());
    k
}

/// `0000 {tag}` followed by each part plus a trailing '/'.
fn tagged_key(tag: u8, parts: &[&str]) -> Vec<u8> {
    tagged_key_tail(tag, parts, "")
}

pub fn with_rev(mut prefix: Vec<u8>, rev: u64) -> Vec<u8> {
    prefix.extend_from_slice(&rev.to_be_bytes());
    prefix
}

pub fn data_key(typ: &str, ns: &str, name: &str) -> Vec<u8> {
    tagged_key_tail(b'd', &[typ, ns], name)
}

/// As `data_key`, without building an owned Key or intermediate type strings.
pub(crate) fn scoped_data_key(
    group: &str,
    plural: &str,
    tenant: &str,
    ns: &str,
    name: &str,
) -> Vec<u8> {
    let (sep, uid) = scope_suffix(tenant);
    ["\0\0\0\0d", group, "/", plural, sep, uid, "/", ns, "/", name].concat().into_bytes()
}

pub fn parse_data_key(k: &[u8]) -> Option<Key> {
    let [tenant, group, plural, ns, name] = data_key_parts(k)?;
    Some(Key {
        tenant: tenant.into(),
        group: group.into(),
        plural: plural.into(),
        ns: ns.into(),
        name: name.into(),
    })
}

/// As `parse_data_key`, without allocating strings to validate a log effect.
pub(crate) fn data_key_parts(k: &[u8]) -> Option<[&str; 5]> {
    let s = std::str::from_utf8(k.strip_prefix(&[0, 0, 0, 0, b'd'])?).ok()?;
    let mut it = s.rsplitn(3, '/');
    let (name, ns, typ) = (it.next()?, it.next()?, it.next()?);
    let (group, plural) = typ.split_once('/')?;
    let (plural, tenant) = plural.split_once('!').unwrap_or((plural, ""));
    Some([tenant, group, plural, ns, name])
}

/// (namespace, name) of a data key, without allocating.
pub fn key_scope(k: &[u8]) -> Option<(&str, &str)> {
    let s = std::str::from_utf8(k.strip_prefix(&[0, 0, 0, 0, b'd'])?).ok()?;
    let mut it = s.rsplitn(3, '/');
    let name = it.next()?;
    Some((it.next()?, name))
}

pub fn type_prefix(typ: &str) -> Vec<u8> {
    tagged_key(b'r', &[typ])
}

/// Prefix of all data keys of `typ`, every namespace.
pub fn type_data_prefix(typ: &str) -> Vec<u8> {
    if typ.ends_with('!') { tagged_key_tail(b'd', &[], typ) } else { tagged_key(b'd', &[typ]) }
}

pub fn type_index_key(typ: &str, rev: u64) -> Vec<u8> {
    with_rev(type_prefix(typ), rev)
}

/// Prefix of the type index rows of `typ`'s objects in shard byte `shard`.
pub fn shard_prefix(typ: &str, shard: u8) -> Vec<u8> {
    let mut k = tagged_key(b's', &[typ]);
    k.push(shard);
    k
}

/// The bytes of `t` (a key without its group prefix) hashed for placement: an index value row's
/// prefix through its 0x01, a lock's or commit record's target's, else all of `t`.
pub fn route_tail(t: &[u8]) -> &[u8] {
    match t.first() {
        // Stream indexes, inline blocks and receipts move with the parent. Remote
        // block and inventory rows hash the full (stream, random block id) pair.
        Some(b'Q' | b'D' | b'F' | b'A' | b'R' | b'P') => t[1..].split(|&b| b == 0).next().unwrap(),
        Some(b'B' | b'I') => &t[1..],
        Some(b'g') => t.iter().position(|&b| b == 1).map_or(t, |i| &t[..=i]),
        Some(b'x') => route_tail(&t[1..]),
        Some(b't') if t.len() > 9 => route_tail(&t[1..t.len() - 8]),
        _ => t,
    }
}

pub fn index_rev(key: &[u8]) -> Option<u64> {
    Some(u64::from_be_bytes(key.last_chunk::<8>()?.to_owned()))
}

/// Exclusive end of all keys beginning with `prefix` (which normally ends in `/`).
pub fn prefix_end(prefix: &[u8]) -> Vec<u8> {
    let mut k = prefix.to_vec();
    let last = k.last_mut().expect("non-empty prefix");
    *last = last.wrapping_add(1);
    k
}

/// Type-index value prefix of a tombstone. The marker lets compaction drop stale index entries
/// below the horizon without dropping the index of live objects that are simply old.
pub const DELETED: u8 = b'D';
/// Shard byte of an object without a valid `SHARD_LABEL`.
pub const NO_SHARD: u8 = 0xFF;

/// Type-index value of record `r` stored under data key `dk`: `[DELETED] shard dk`.
pub fn index_entry(r: &Record, dk: &[u8]) -> Vec<u8> {
    let d = r.is_tombstone().then_some(DELETED);
    let v = d.into_iter().chain([record_shard(r)]);
    v.chain(dk.iter().copied()).collect()
}

/// The shard byte of record `r`.
pub fn record_shard(r: &Record) -> u8 {
    let shard = r.pairs.iter().find_map(|p| p.strip_prefix(SHARD_LABEL)?.strip_prefix('='));
    shard_byte(shard)
}

/// (tombstone, shard byte, data key) of a type-index value.
pub fn index_value(v: &[u8]) -> (bool, u8, &[u8]) {
    let (d, v) = match v.split_first() {
        Some((&DELETED, rest)) => (true, rest),
        _ => (false, v),
    };
    v.split_first().map_or((d, NO_SHARD, v), |(&s, dk)| (d, s, dk))
}

/// The shard byte of a `SHARD_LABEL` value: the shard, else `NO_SHARD`.
pub fn shard_byte(v: Option<&str>) -> u8 {
    let n = v.filter(|s| valid_shard(s)).and_then(|s| s.parse().ok());
    n.unwrap_or(NO_SHARD)
}

/// Core LSM metadata: the durable compaction horizon, outside every
/// group's rows (a snapshot install or replica drop must not delete it).
pub fn meta_key() -> Vec<u8> {
    crate::repl::host::key(b'v', u32::MAX, b"h")
}

pub fn meta_mutation(horizon: u64) -> Mutation {
    Mutation::Put(meta_key(), crate::repl::encode(&horizon).into())
}

// ---------------------------------------------------------------------------
// Records

/// A full object, a merge operand relative to `base_rev`, or a deleted marker.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Data {
    Full(Obj),
    Patch { base_rev: u64, ops: json_patch::Patch },
    Tombstone,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Record {
    /// Attested by the serving definition, never by object metadata. Survives deletion.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub access: TenantAccess,
    pub rev: u64,
    pub create_rev: u64,
    /// Sorted label pairs `k=v` (string labels only).
    #[serde(default)]
    pub pairs: Vec<String>,
    pub data: Data,
    /// Merge operands folded since the last full write (`data_mutation` caps it).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub chain: u32,
    /// Since this revision the key has had no labels but `pairs`, and none before the object was
    /// created (it did not exist, as far back as the compaction horizon), so a watch resuming
    /// from there knows whether the object matched. 0: unknown, as in previous watch images.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub since: u64,
}

fn is_zero<T: Default + PartialEq>(n: &T) -> bool {
    *n == T::default()
}

/// A stored object: its JSON text (served as is), parsed into a `Value` only on first use.
/// Shared: a clone is a reference count. The text is trusted (we wrote it with serde_json), so
/// decoding a record does not re-validate it; unparseable text reads as null.
#[derive(Clone, Debug)]
pub struct Obj(Arc<(String, OnceLock<Value>)>);

impl Obj {
    pub fn new(v: Value) -> Obj {
        // Serialize directly into a byte buffer instead of going through Value's Display.
        Obj(Arc::new((serde_json::to_string(&v).expect("JSON serialization"), v.into())))
    }
    /// Previous object carried in a non-delete watch effect. Borrow its fields: the leader
    /// needs just the JSON text to log, not a second tree of metadata and labels.
    pub(crate) fn watch_metadata(o: &Value) -> Obj {
        #[derive(Serialize)]
        struct Slim<'a> {
            metadata: Metadata<'a>,
        }
        #[derive(Serialize)]
        struct Metadata<'a> {
            // Same field order and nulls for missing fields as the JSON map.
            labels: &'a Value,
            name: &'a Value,
            namespace: &'a Value,
        }
        let m = &o["metadata"];
        let metadata =
            Metadata { labels: &m["labels"], name: &m["name"], namespace: &m["namespace"] };
        let text = serde_json::to_string(&Slim { metadata }).expect("JSON serialization");
        Obj(Arc::new((text, OnceLock::new())))
    }
    /// The JSON text.
    pub fn raw(&self) -> &str {
        &self.0.0
    }
    pub fn into_string(self) -> String {
        Arc::try_unwrap(self.0).map_or_else(|a| a.0.clone(), |(s, _)| s)
    }
    pub fn get(&self) -> &Value {
        self.0.1.get_or_init(|| serde_json::from_str(&self.0.0).unwrap_or_default())
    }
    /// An unparseable record (e.g. stored before the depth fix) reads as null, not a panic.
    pub fn into_value(self) -> Value {
        match Arc::try_unwrap(self.0) {
            Ok((s, v)) => {
                v.into_inner().unwrap_or_else(|| serde_json::from_str(&s).unwrap_or_default())
            }
            Err(a) => Obj(a).get().clone(),
        }
    }
}

impl Serialize for Obj {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.raw())
    }
}

impl<'de> Deserialize<'de> for Obj {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Obj, D::Error> {
        Ok(Obj(Arc::new((String::deserialize(d)?, OnceLock::new()))))
    }
}

impl Record {
    pub fn object(&self) -> Option<&Value> {
        self.raw().map(Obj::get)
    }
    pub fn raw(&self) -> Option<&Obj> {
        match &self.data {
            Data::Full(v) => Some(v),
            _ => None,
        }
    }
    pub fn is_tombstone(&self) -> bool {
        matches!(self.data, Data::Tombstone)
    }
    /// Pairs the record is currently selectable under (none once deleted).
    pub fn live_pairs(&self) -> &[String] {
        if self.is_tombstone() { &[] } else { &self.pairs }
    }
}

/// Stored record: `[tombstone u8][rev u64 BE]` header (all `filter` reads) ++ CBOR `Record`.
pub fn encode_record(r: &Record) -> Vec<u8> {
    let mut out = Vec::with_capacity(r.raw().map_or(0, |o| o.raw().len()) + 256);
    out.push(r.is_tombstone() as u8);
    out.extend_from_slice(&r.rev.to_be_bytes());
    ciborium::ser::into_writer(r, &mut out).expect("CBOR serialization");
    out
}

fn decode_record_serde(b: &[u8]) -> Option<Record> {
    ciborium::de::from_reader(b.get(9..)?).ok()
}

pub fn decode_record(b: &[u8]) -> Option<Record> {
    let Some(FullRecord { access, rev, create_rev, pairs, json, chain, since }) =
        decode_full(b, true)
    else {
        return decode_record_serde(b);
    };
    let data = Data::Full(Obj(Arc::new((json.to_owned(), OnceLock::new()))));
    Some(Record { access, rev, create_rev, pairs, data, chain, since })
}

/// A log effect must carry a readable full record or tombstone, even on the leader
/// (which already has the evaluated record). Borrow large JSON bodies as for GET.
pub(crate) fn valid_effect_record(row: &[u8], expected: Option<u64>) -> bool {
    let Some((header, mut data)) = row.split_first_chunk::<9>() else { return false };
    let rev = u64::from_be_bytes(header[1..].try_into().unwrap());
    if expected.is_some_and(|r| r != rev) {
        return false;
    }
    if let Some(r) = decode_full(row, false) {
        return r.rev == rev;
    }
    let Ok(r) = ciborium::de::from_reader::<Record, _>(&mut data) else { return false };
    data.is_empty()
        && r.rev == rev
        && header[0] == r.is_tombstone() as u8
        && !matches!(r.data, Data::Patch { .. })
}

/// A point read needs the stored object and revision, not the label index. Label
/// grants are checked against the object itself, after checking its access policy.
pub(crate) fn decode_get(
    b: &[u8],
    access: TenantAccess,
    managed: bool,
) -> Option<(u64, Cow<'_, str>)> {
    let accepts = |a: TenantAccess| a.same_limits(access) && (!managed || a.managed());
    if let Some(r) = decode_full(b, false) {
        return accepts(r.access).then_some((r.rev, Cow::Borrowed(r.json)));
    }
    let r = decode_record_serde(b)?;
    match r.data {
        Data::Full(o) if accepts(r.access) => Some((r.rev, Cow::Owned(o.into_string()))),
        _ => None,
    }
}

/// Borrow the JSON so a point read can return a slice of the original row.
struct FullRecord<'a> {
    access: TenantAccess,
    rev: u64,
    create_rev: u64,
    pairs: Vec<String>,
    json: &'a str,
    chain: u32,
    since: u64,
}

/// Match full records in declaration order, including optional access, chain and since.
/// GET validates each label but skips copying it. Other layouts go through serde.
fn decode_full(row: &[u8], keep_pairs: bool) -> Option<FullRecord<'_>> {
    use ciborium_ll::{Decoder, Header};

    fn uint(b: &mut &[u8]) -> Option<u64> {
        let Header::Positive(n) = Decoder::from(b).pull().ok()? else { return None };
        Some(n)
    }

    fn text<'a>(b: &mut &'a [u8]) -> Option<&'a str> {
        let Header::Text(Some(n)) = Decoder::from(&mut *b).pull().ok()? else { return None };
        std::str::from_utf8(b.split_off(..n)?).ok()
    }

    let mut b = row.strip_prefix(&[0])?.get(8..)?; // non-tombstone flag, then revision
    let map @ 0xa4..=0xa7 = *b.split_off_first()? else { return None };
    let mut expected = 0xa4; // definite map of four required fields in this layout
    let access = if let Some(rest) = b.strip_prefix(b"\x66access") {
        expected += 1;
        b = rest;
        ciborium::de::from_reader(&mut b).ok()?
    } else {
        TenantAccess::Local
    };
    b = b.strip_prefix(b"\x63rev")?;
    let rev = uint(&mut b)?;
    b = b.strip_prefix(b"\x6acreate_rev")?;
    let create_rev = uint(&mut b)?;
    b = b.strip_prefix(b"\x65pairs")?;
    let Header::Array(Some(n)) = Decoder::from(&mut b).pull().ok()? else { return None };
    let mut pairs = Vec::with_capacity(if keep_pairs { n.min(32) } else { 0 });
    for _ in 0..n {
        let pair = text(&mut b)?;
        if keep_pairs {
            pairs.push(pair.to_owned());
        }
    }
    b = b.strip_prefix(b"\x64data\xa1\x64Full")?;
    let json = text(&mut b)?;
    let chain = if let Some(rest) = b.strip_prefix(b"\x65chain") {
        expected += 1;
        b = rest;
        u32::try_from(uint(&mut b)?).ok()?
    } else {
        0
    };
    let since = match map.checked_sub(expected)? {
        0 => 0, // previous objects in watch effects
        1 => {
            b = b.strip_prefix(b"\x65since")?;
            uint(&mut b)?
        }
        _ => return None,
    };
    if !b.is_empty() {
        return None;
    }
    Some(FullRecord { access, rev, create_rev, pairs, json, chain, since })
}

/// Store merge hook: fold stored RFC 6902 patch operands onto the base record.
/// A patch that cannot be folded is corruption: never fall back to the old value (that would hide
/// a lost update). The leader verifies every patch it stores (`data_mutation`); anything that fails
/// here means the log/SST chain is damaged.
pub fn merge(key: &[u8], base: Option<&[u8]>, operands: &[&[u8]]) -> Vec<u8> {
    let corrupt = |why: String| -> ! {
        panic!("corrupt object store: {why} for key {}", String::from_utf8_lossy(key))
    };
    let mut cur =
        base.map(|b| decode_record(b).unwrap_or_else(|| corrupt("invalid base record".into())));
    // The object being patched: serialized once after the last operand, not after each one.
    let mut obj: Option<Value> = None;
    for raw in operands {
        // Operands are patches. Probing for Full would copy their labels twice.
        let op = decode_record_serde(raw)
            .unwrap_or_else(|| corrupt("invalid merge operand record".into()));
        // A patch operand older than the base (stored before a newer write, e.g. a patch stored
        // before a delete) is stale: keep the base as-is, do not fold it.
        if matches!(op.data, Data::Patch { .. }) && cur.as_ref().is_some_and(|c| c.rev >= op.rev) {
            continue;
        }
        let data = match op.data {
            Data::Patch { base_rev, ops } => {
                let o = obj.get_or_insert_with(|| {
                    // `cur` is replaced below: take its object instead of copying it.
                    let full =
                        cur.as_mut().map(|c| std::mem::replace(&mut c.data, Data::Tombstone));
                    let o = match full {
                        Some(Data::Full(o)) => Some(o.into_value()),
                        _ => None,
                    };
                    o.unwrap_or_else(|| corrupt("merge patch has no full base object".into()))
                });
                // The diff was computed against `base_rev`; folding it onto any other record would
                // silently apply it to the wrong object (the stale-skip above handles old operands).
                if let Some(c) = cur.as_ref()
                    && c.rev != base_rev
                {
                    corrupt(format!(
                        "merge patch base rev {base_rev} does not match record rev {}",
                        c.rev
                    ));
                }
                json_patch::patch(o, &ops)
                    .unwrap_or_else(|e| corrupt(format!("folding patch failed: {e}")));
                Data::Tombstone // stands in for `obj` until it is serialized below
            }
            data => {
                obj = None;
                data
            }
        };
        let create_rev = cur.map_or(op.create_rev, |c| c.create_rev);
        cur = Some(Record { create_rev, data, ..op });
    }
    if let (Some(c), Some(o)) = (&mut cur, obj) {
        c.data = Data::Full(Obj::new(o));
    }
    cur.map(|r| encode_record(&r)).unwrap_or_default()
}

/// Store compaction hook: drop old tombstones and tombstone index entries. Live objects keep
/// their (possibly old) index entries so watches still find them.
pub fn filter(key: &[u8], value: &[u8], horizon: u64) -> bool {
    // Object keys start with a 4-byte group id < 2^24; replication keys (`repl::host`) don't.
    if key.first() != Some(&0) {
        return true;
    }
    let old = index_rev(key).is_some_and(|r| r < horizon);
    match key.get(4) {
        Some(b'd') => match value {
            [1, r @ ..] if r.len() >= 8 => {
                u64::from_be_bytes(r[..8].try_into().unwrap()) >= horizon
            }
            _ => true,
        },
        Some(b'r' | b's') => !(old && index_value(value).0),
        // A transaction's abort record (`node::machine`), like a tombstone.
        Some(b't') => match value {
            [b'A', r @ ..] if r.len() >= 8 => {
                u64::from_be_bytes(r[..8].try_into().unwrap()) >= horizon
            }
            _ => true,
        },
        _ => true,
    }
}

// ---------------------------------------------------------------------------
// Evaluation

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Op {
    Create { key: Key, object: Value },
    Update { key: Key, object: Value, rv: Option<String> },
    PatchJson { key: Key, patch: Value },
    PatchMerge { key: Key, patch: Value },
    Delete { key: Key, uid: Option<String>, rv: Option<String> },
    Register { key: Key, object: Value, uid: String, cell: u32 },
}

impl Op {
    pub fn key(&self) -> &Key {
        match self {
            Op::Create { key, .. }
            | Op::Register { key, .. }
            | Op::Update { key, .. }
            | Op::PatchJson { key, .. }
            | Op::PatchMerge { key, .. }
            | Op::Delete { key, .. } => key,
        }
    }

    pub(crate) fn is_create(&self) -> bool {
        matches!(self, Self::Create { .. } | Self::Register { .. })
    }

    /// A planning hint only. The leader checks actual memberships after validation
    /// and defaulting and requests a replan if they differ from our expectations.
    pub(crate) fn may_reindex(&self, indexes: &[Index]) -> bool {
        if indexes.is_empty() {
            return self.key().typ() == TENANT_TYPE;
        }
        let Self::PatchMerge { patch, .. } = self else { return true };
        // Removing the last finalizer can delete the object. A null or scalar
        // replacing an ancestor also touches every indexed field below it.
        if patch.get("metadata").is_some_and(|m| !m.is_object() || m.get("finalizers").is_some()) {
            return true;
        }
        indexes.iter().flat_map(|ix| &ix.fields).any(|path| {
            let mut v = patch;
            for part in path {
                let Some(fields) = v.as_object() else { return true };
                let Some(next) = fields.get(part) else { return false };
                v = next;
            }
            true
        })
    }
}

/// The new record, the object returned to the client, and the KV writes that commit it.
#[derive(Debug)]
pub struct Outcome {
    pub record: Record,
    /// The object returned when it is not the record's own (a delete's tombstone has none).
    pub object: Option<Value>,
    pub mutations: Vec<Mutation>,
}

impl Outcome {
    pub fn object(&self) -> &Value {
        static NULL: Value = Value::Null;
        self.object.as_ref().or_else(|| self.record.object()).unwrap_or(&NULL)
    }

    pub fn into_object(self) -> Value {
        match (self.object, self.record.data) {
            (Some(o), _) => o,
            (None, Data::Full(o)) => o.into_value(),
            _ => Value::Null,
        }
    }
}

pub const NS_MISMATCH: &str =
    "the namespace of the provided object does not match the namespace sent on the request";
const MODIFIED: &str =
    "the object has been modified; please apply your changes to the latest version";

/// Who is writing, the RBAC snapshot to check them against, and the schema of the request's
/// version. Part of the evaluation input so authz is atomic with the write.
#[derive(Clone, Default)]
pub struct Ctx {
    /// [Local, platform] cache positions before looking up the request's parents.
    pub seen: [u64; 2],
    pub terminating: bool,
    pub cell: u32,
    pub cells: u32,
    pub platform_rev: u64,
    pub access: TenantAccess,
    pub quota: crate::node::usage::Quota,
    pub reserved: Arc<std::sync::OnceLock<crate::authn::Reserved>>,
    pub delegated: bool,
    pub binding_roles: Option<Arc<Rbac>>,
    pub ident: Identity,
    pub rbac: Arc<Rbac>,
    pub schema: Option<Arc<Schema>>,
    /// `fieldValidation=Strict`: reject fields the schema would prune.
    pub strict_fields: bool,
    pub indexes: Arc<[Index]>,
    pub immutable_fields: Arc<[Vec<String>]>,
    /// Request API version and the RBAC/TRD cache rev it was authorized at (for forwarding).
    pub version: String,
    /// The request resource's kind (empty for internal writes): apiVersion/kind must match it.
    pub kind: String,
    pub auth_rev: u64,
}

impl Ctx {
    fn tenant_gc(&self) -> bool {
        self.ident.user == "system:tenon-tenant-controller" && self.ident.master()
    }

    /// Tenant RBAC cannot expand the definition's verbs. Check fields on the original
    /// create body: schema pruning or defaulting can obscure what the user supplied.
    pub fn check_access(&self, verb: &str, new: Option<&Value>) -> Result<(), ApiError> {
        if self.delegated || !self.access.restricted() || self.tenant_gc() {
            return Ok(());
        }
        if self.access == TenantAccess::PlatformOnly {
            return Err(ApiError::forbidden("resource requires platform authority"));
        }
        if !CREATE_ONLY_VERBS.contains(&verb) {
            return Err(ApiError::forbidden("tenants can only create or delete this resource"));
        }
        if verb == "create"
            && let Some(o) = new
            && (o.get("status").is_some()
                || o["metadata"].get("finalizers").is_some()
                || o["metadata"].get("ownerReferences").is_some())
        {
            return Err(ApiError::forbidden(
                "tenant creates cannot supply status, finalizers or ownerReferences",
            ));
        }
        Ok(())
    }

    /// Check `verb` on `key` with the object before/after the write (non-write verbs pass both None
    /// or old only). Also used by the API for reads.
    pub fn check(
        &self,
        verb: &str,
        key: &Key,
        old: Option<&Value>,
        new: Option<&Value>,
    ) -> Result<(), ApiError> {
        // Protect both the key and either image, even for a local lookalike,
        // transaction item, collection delete or a write forwarded to a leader.
        if verb != "get"
            && !key.tenant.is_empty()
            && !self.delegated
            && !self.ident.master()
            && !self.ident.runtime()
            && key.group == "coordination.tenon.io"
            && key.plural == "keepalives"
            && [old, new].into_iter().any(|o| authz::reserved_lease(&key.name, o))
        {
            return Err(ApiError::forbidden("Keepalive reserved for Mortise"));
        }
        if verb != "get"
            && let Some((finalizer, controller)) = key.cleanup()
            && old.is_some_and(|v| finalizers(v).contains(&finalizer))
                != new.is_some_and(|v| finalizers(v).contains(&finalizer))
            && !(self.ident.user == controller && self.ident.master())
        {
            return Err(ApiError::forbidden("the cleanup finalizer is reserved"));
        }
        let builtin = key.group == BUILTIN_GROUP;
        if builtin
            && key.plural == "tenonstreams"
            && verb != "get"
            && !key.tenant.is_empty()
            && !self.delegated
            && !self.tenant_gc()
            && !(self.ident.master() && self.ident.user == "system:tenon-namespace-controller")
            && [old, new].into_iter().flatten().any(|o| o["spec"]["managed"] == true)
        {
            return Err(ApiError::forbidden("managed streams require platform authority"));
        }
        if verb != "get" && builtin && key.plural == "tenonresourcedefinitions" && !self.tenant_gc()
        {
            if !key.tenant.is_empty()
                && let (Some(old), Some(new)) = (old, new)
            {
                // The data prefix cannot move, even if two dotted group/plural pairs
                // produce the same metadata.name. Keep cleanup's served versions too.
                if old["spec"]["group"] != new["spec"]["group"]
                    || old["spec"]["names"]["plural"] != new["spec"]["names"]["plural"]
                {
                    return Err(ApiError::invalid(
                        "spec.group and spec.names.plural are immutable",
                    ));
                }
                if !old["metadata"]["deletionTimestamp"].is_null() && old["spec"] != new["spec"] {
                    return Err(ApiError::invalid("cannot change a terminating definition"));
                }
            }
            for o in [old, new].into_iter().flatten() {
                let managed = o["spec"]["managed"] == true;
                let fleet = o["spec"]["indexes"]
                    .as_array()
                    .is_some_and(|a| a.iter().any(|x| x["fleetUnique"] == true));
                if !key.tenant.is_empty() && !self.delegated && (managed || fleet) {
                    return Err(ApiError::forbidden(
                        "managed definitions require platform authority",
                    ));
                }
                if fleet && (self.cell != 0 || !managed && !key.tenant.is_empty()) {
                    return Err(ApiError::invalid(
                        "fleetUnique requires a managed definition in cell 0",
                    ));
                }
            }
        }
        if builtin
            && key.plural == "tenontenants"
            && verb != "get"
            && let (Some(old), Some(new)) = (old, new)
            && old["spec"]["cell"] != new["spec"]["cell"]
        {
            return Err(ApiError::invalid("spec.cell is immutable"));
        }
        self.authorize(&authz::Request {
            verb,
            api_group: &key.group,
            resource: &key.plural,
            namespace: &key.ns,
            name: Some(&key.name),
            selector_eq: &[],
            old,
            new,
        })?;
        if verb == "create" && !key.tenant.is_empty() && self.terminating {
            return Err(ApiError::forbidden("cannot create objects of a terminating definition"));
        }
        Ok(())
    }

    /// The label selector of the granting rule, if any.
    pub fn authorize(&self, req: &authz::Request) -> Result<Vec<(String, String)>, ApiError> {
        // An extension call checks labels against the stored parent. Its body
        // isn't a create of that parent (which can already have status).
        self.check_access(req.verb, req.new.filter(|_| !req.resource.contains('/')))?;
        let denied = |d: authz::Denied| ApiError::forbidden(d.0);
        if self.ident.runtime() {
            if self.delegated || !self.access.managed() || self.version != "v1alpha1" {
                return Err(ApiError::forbidden("Mortise requires a managed tenant resource"));
            }
            return authz::runtime(&self.ident, req).map_err(denied);
        }
        self.rbac
            .check_with_roles(&self.ident, req, self.binding_roles.as_deref().unwrap_or(&self.rbac))
            .map_err(denied)
    }

    /// Validate builtins and apply the version schema for defined resources.
    fn validate(&self, key: &Key, obj: &mut Value, old: Option<&Value>) -> Result<(), ApiError> {
        if key.group == BUILTIN_GROUP && key.plural == "tenonstreams" {
            return validate_stream(&obj["spec"], old);
        }
        let Some(schema) = &self.schema else { return Ok(()) };
        let mut unknown = Vec::new();
        let causes = schema.validate_fields(obj, self.strict_fields.then_some(&mut unknown));
        // As in kube, strict decoding errors precede ordinary schema violations.
        let strict_error = !unknown.is_empty();
        let causes = if strict_error { unknown } else { causes };
        if causes.is_empty() {
            return Ok(());
        }
        let msgs = causes.iter().map(|c| c.message.as_str()).collect::<Vec<_>>().join(", ");
        let error = if strict_error {
            ApiError::bad_request(format!("strict decoding error: {msgs}"))
        } else {
            ApiError::invalid(format!("object is invalid: {msgs}"))
        };
        let causes: Vec<Value> = causes
            .iter()
            .map(|c| json!({"reason": c.reason, "message": c.message, "field": c.field}))
            .collect();
        Err(error.with(json!({ "causes": causes })))
    }
}

/// Evaluate `op` against the current record. Pure: the caller applies `mutations` (and the index
/// changes, which are only checked here).
pub fn evaluate(
    op: &Op,
    ctx: &Ctx,
    cur: Option<&Record>,
    rev: u64,
    now: &str,
) -> Result<Outcome, ApiError> {
    let p = plan(op, ctx, cur, now)?;
    changes(ctx, op.key(), cur, &p)?;
    stamp(op.key(), cur, rev, p)
}

/// What a write does, decided before its revision (`plan`): store an object (with its
/// create_rev; None: the write's own revision), delete (returning the object, if not the old
/// one), or nothing.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Plan {
    Put(Value, Option<u64>, TenantAccess),
    Delete(Option<Value>),
    Keep,
    /// Not a write: a transaction's changes of one index value (`node::machine` locks), and
    /// whether it also reads the value.
    Index(Vec<Chg>, bool),
}

/// `p` at `rev` on the current record `cur`: the new record and its mutations.
pub fn stamp(key: &Key, cur: Option<&Record>, rev: u64, p: Plan) -> Result<Outcome, ApiError> {
    let cur1 = || cur.ok_or_else(|| ApiError::internal("no record"));
    match p {
        Plan::Put(obj, cr, access) => finish(key, cur, rev, cr.unwrap_or(rev), obj, access),
        Plan::Delete(obj) => {
            let mut out = tombstone(key, cur1()?, rev);
            if let Some(mut o) = obj {
                o["metadata"]["resourceVersion"] = json!(rev.to_string());
                out.object = Some(o);
            }
            Ok(out)
        }
        Plan::Keep => Ok(Outcome { record: cur1()?.clone(), object: None, mutations: Vec::new() }),
        Plan::Index(..) => Err(ApiError::internal("not a write")),
    }
}

/// Elements an array insert/remove at `path` shifts in `doc`; 0 for other paths.
fn shifted(doc: &Value, path: &str, add: bool) -> usize {
    let Some((parent, leaf)) = path.rsplit_once('/') else {
        return 0;
    };
    let Some(a) = doc.pointer(parent).and_then(Value::as_array) else {
        return 0;
    };
    let idx = match leaf {
        "-" if add => a.len(),
        _ => match leaf.parse::<usize>() {
            Ok(i) => i,
            Err(_) => return 0,
        },
    };
    if add {
        if idx <= a.len() { a.len() - idx } else { 0 }
    } else if idx < a.len() {
        a.len() - idx - 1
    } else {
        0
    }
}

/// Work an op causes by shifting array elements (a `copy` inserts like `add`).
fn patch_work(doc: &Value, op: &PatchOperation) -> usize {
    match op {
        PatchOperation::Add(o) => shifted(doc, o.path.as_str(), true),
        PatchOperation::Remove(o) => shifted(doc, o.path.as_str(), false),
        PatchOperation::Move(o) => {
            shifted(doc, o.from.as_str(), false) + shifted(doc, o.path.as_str(), true)
        }
        PatchOperation::Copy(o) => shifted(doc, o.path.as_str(), true),
        _ => 0,
    }
}

/// `evaluate` up to the write's revision: checks, authorization, admission, the new object.
pub fn plan(op: &Op, ctx: &Ctx, cur: Option<&Record>, now: &str) -> Result<Plan, ApiError> {
    let key = op.key();
    if let Op::Create { object, .. } | Op::Register { object, .. } = op {
        if !valid_name(&key.name) {
            return Err(ApiError::invalid_cause(
                "metadata.name",
                "FieldValueInvalid",
                "metadata.name must be a lowercase RFC 1123 subdomain",
            ));
        }
        let uid = match op {
            Op::Register { uid, .. } => uid.clone(),
            _ => random_uid(),
        };
        let mut obj = prepare_create(object.clone(), key, now, uid)?;
        if key.typ() == TENANT_TYPE {
            let count = ctx.cells.max(1);
            if obj.get("spec").is_some_and(|s| !s.is_object()) {
                return Err(ApiError::invalid("spec must be an object"));
            }
            if obj["spec"].get("cell").is_none() {
                let cell = match op {
                    Op::Register { cell, .. } => *cell,
                    // Internal creates don't supply placement.
                    _ => default_cell(obj["metadata"]["uid"].as_str().unwrap(), count),
                };
                obj["spec"]["cell"] = json!(cell);
            }
            if obj["spec"]["cell"].as_u64().is_none_or(|n| n >= u64::from(count)) {
                return Err(ApiError::invalid("spec.cell is not a configured cell"));
            }
        }
        check_type(&mut obj, key, None, ctx)?;
        ctx.validate(key, &mut obj, None)?;
        // Authorize what the creator supplied, not the server's additions (the defaulted shard
        // label is not theirs to set; a supplied one is still checked and validated above).
        ctx.check("create", key, None, Some(object))?;
        if cur.is_some_and(|r| r.object().is_some()) {
            let msg = format!("{} \"{}\" already exists", key.plural, key.name);
            let details = json!({"group": key.group, "kind": key.plural, "name": key.name});
            return Err(ApiError::new(409, "AlreadyExists", msg).with(details));
        }
        return Ok(Plan::Put(obj, None, ctx.access));
    }
    let verb = match op {
        Op::Update { .. } => "update",
        Op::Delete { .. } => "delete",
        _ => "patch",
    };
    // Gate on the current object before anything that could reveal its existence or content.
    let old = cur.and_then(Record::object);
    ctx.check(verb, key, old, old)?;
    let (cur, old) = cur.and_then(|r| Some((r, r.object()?))).ok_or_else(|| {
        ApiError::not_found(&key.plural, &key.name)
            .with(json!({"name": &key.name, "group": &key.group, "kind": &key.plural}))
    })?;
    if cur.access != ctx.access && !ctx.tenant_gc() {
        return Err(ApiError::conflict("object belongs to a different definition"));
    }
    let new = match op {
        Op::Update { object, rv, .. } => {
            if rv.as_ref().is_some_and(|rv| rv != resource_version(old)) {
                return Err(ApiError::conflict(MODIFIED));
            }
            object.clone()
        }
        Op::PatchJson { patch, .. } | Op::PatchMerge { patch, .. } => {
            let mut obj = old.clone();
            if let Op::PatchJson { .. } = op {
                let p = json_patch::Patch::deserialize(patch)
                    .map_err(|e| ApiError::invalid(format!("invalid JSON patch: {e}")))?;
                // Bound the work: `copy` doubles a value per op, so track the size as ops apply.
                let mut size = cur.raw().map_or(0, |o| o.raw().len());
                let mut work = 0usize;
                for op in p.iter() {
                    let added = match op {
                        PatchOperation::Add(o) => Some(&o.value),
                        PatchOperation::Replace(o) => Some(&o.value),
                        PatchOperation::Copy(o) => obj.pointer(o.from.as_str()),
                        _ => None,
                    };
                    size += added.map_or(0, |v| v.to_string().len());
                    work = work.saturating_add(patch_work(&obj, op));
                    if size > MAX_OBJECT_SIZE || p.len() > MAX_PATCH_OPS || work > MAX_PATCH_WORK {
                        return Err(ApiError::new(413, "RequestEntityTooLarge", "patch too large"));
                    }
                    json_patch::patch_unsafe(&mut obj, std::slice::from_ref(op))
                        .map_err(|e| ApiError::invalid(format!("patch failed: {e}")))?;
                }
            } else {
                json_patch::merge(&mut obj, patch);
            }
            if !obj.is_object() {
                return Err(ApiError::invalid("patch produced a non-object document"));
            }
            if obj["metadata"]["resourceVersion"]
                .as_str()
                .is_some_and(|rv| rv != resource_version(old))
            {
                return Err(ApiError::conflict(MODIFIED));
            }
            obj
        }
        Op::Delete { uid, rv, .. } => {
            if uid.as_ref().is_some_and(|uid| old["metadata"]["uid"] != *uid) {
                return Err(ApiError::conflict("precondition failed: UID"));
            }
            if rv.as_ref().is_some_and(|rv| rv != resource_version(old)) {
                return Err(ApiError::conflict("precondition failed: ResourceVersion"));
            }
            // The whole-tenant sweep alone can ignore child finalizers. An ordinary tenant
            // TRD delete must keep its schema and indexes available to instance finalizers.
            let finalizer = key.cleanup().map(|(f, _)| f);
            if ctx.tenant_gc() && !key.tenant.is_empty()
                || finalizer.is_none() && finalizers(old).is_empty()
            {
                return Ok(Plan::Delete(None));
            }
            if old["metadata"].get("deletionTimestamp").is_some() {
                return Ok(Plan::Keep);
            }
            let mut obj = old.clone();
            if let Some(f) = finalizer {
                let mut fs = finalizers(old);
                if !fs.contains(&f) {
                    fs.push(f);
                    meta_mut(&mut obj)?.insert("finalizers".into(), json!(fs));
                }
            }
            if finalizer == Some(NAMESPACE_FINALIZER) {
                obj["status"] = json!({"phase": "Terminating"});
            }
            // k8s BeforeDelete: setting deletionTimestamp bumps generation.
            let m = meta_mut(&mut obj)?;
            let generation = m.get("generation").and_then(Value::as_u64).unwrap_or(1);
            m.insert("generation".into(), json!(generation + 1));
            m.insert("deletionTimestamp".into(), json!(now));
            m.insert("deletionGracePeriodSeconds".into(), json!(0));
            return Ok(Plan::Put(obj, Some(cur.create_rev), cur.access));
        }
        Op::Create { .. } | Op::Register { .. } => unreachable!(),
    };
    let mut obj = prepare_update(new, key, old)?;
    check_type(&mut obj, key, Some(old), ctx)?;
    ctx.validate(key, &mut obj, Some(old))?;
    // Defaulting/pruning can make a write a no-op (e.g. deleting a field that has a default), so
    // compare the desired state that will actually be stored.
    let changed = !same_desired_state(old, &obj);
    let generation = old["metadata"]["generation"].as_u64().unwrap_or(1) + u64::from(changed);
    let m = meta_mut(&mut obj)?;
    m.insert("generation".into(), json!(generation));
    // kube drops an empty finalizer list instead of storing it.
    if m.get("finalizers").and_then(Value::as_array).is_some_and(Vec::is_empty) {
        m.remove("finalizers");
    }
    ctx.check(verb, key, Some(old), Some(&obj))?;
    // Compare the effective write after pruning and defaulting, before planning index changes.
    for path in ctx.immutable_fields.iter() {
        if at(old, path) != at(&obj, path) {
            let field = path.join(".");
            return Err(ApiError::invalid_cause(
                &field,
                "FieldValueInvalid",
                format!("{field} is immutable"),
            ));
        }
    }
    if finalizers(&obj).is_empty() && old["metadata"].get("deletionTimestamp").is_some() {
        // Finalizer removal completes the delete, but the response is the object as written.
        return Ok(Plan::Delete(Some(obj)));
    }
    Ok(Plan::Put(obj, Some(cur.create_rev), cur.access))
}

/// Namespace always comes from the request path.
fn set_namespace(m: &mut Map<String, Value>, key: &Key) {
    if key.ns.is_empty() {
        m.remove("namespace");
    } else if m.get("namespace").and_then(Value::as_str) != Some(&key.ns) {
        m.insert("namespace".into(), json!(key.ns));
    }
}

/// The body's type is the resource's: fill in omitted type metadata (as name/namespace are),
/// reject a conflicting value. A patch must not change what an object is. With no request type
/// (internal writes), the stored object's type is the one to keep.
fn check_type(obj: &mut Value, key: &Key, old: Option<&Value>, ctx: &Ctx) -> Result<(), ApiError> {
    let configured = |s: &str| (!s.is_empty()).then(|| s.to_owned());
    let stored = |f: &str| old.and_then(|o| o[f].as_str()).map(str::to_owned);
    let gv = configured(&ctx.version)
        .map(|v| format!("{}/{v}", key.group))
        .or_else(|| stored("apiVersion"));
    if let Some(gv) = gv {
        match obj.get("apiVersion") {
            None | Some(Value::Null) => obj["apiVersion"] = json!(gv),
            Some(v) if v.as_str() == Some(gv.as_str()) => {}
            Some(v) => {
                let got = v.as_str().map_or_else(|| v.to_string(), str::to_owned);
                return Err(ApiError::bad_request(format!(
                    "the API version in the data ({got}) does not match the expected API version ({gv})"
                )));
            }
        }
    }
    let kind = configured(&ctx.kind).or_else(|| stored("kind"));
    if let Some(kind) = kind {
        match obj.get("kind") {
            None | Some(Value::Null) => obj["kind"] = json!(kind),
            Some(v) if v.as_str() == Some(kind.as_str()) => {}
            Some(_) => {
                return Err(ApiError::invalid_cause(
                    "kind",
                    "FieldValueInvalid",
                    format!("kind must be {kind}"),
                ));
            }
        }
    }
    Ok(())
}

pub(crate) fn default_cell(uid: &str, count: u32) -> u32 {
    if count <= 1 {
        return 0;
    }
    let hash = xxhash_rust::xxh3::xxh3_64(uid.as_bytes());
    1 + (hash % u64::from(count - 1)) as u32
}

fn prepare_create(mut obj: Value, key: &Key, now: &str, uid: String) -> Result<Value, ApiError> {
    let m = meta_mut(&mut obj)?;
    if !key.ns.is_empty()
        && m.get("namespace")
            .and_then(Value::as_str)
            .is_some_and(|ns| !ns.is_empty() && ns != key.ns)
    {
        return Err(ApiError::bad_request(NS_MISMATCH));
    }
    m.insert("name".into(), json!(key.name));
    set_namespace(m, key);
    m.insert("uid".into(), Value::String(uid));
    m.insert("creationTimestamp".into(), json!(now));
    m.insert("generation".into(), json!(1));
    m.remove("deletionTimestamp");
    check_meta(m)?;
    if key.group != BUILTIN_GROUP {
        let shard = m.get("labels").and_then(|l| l.get(SHARD_LABEL)).and_then(Value::as_str);
        if shard.is_some_and(|s| !valid_shard(s)) {
            return Err(ApiError::invalid_cause(
                "metadata.labels",
                "FieldValueInvalid",
                format!("{SHARD_LABEL} must be an integer from 0 to {}", SHARDS - 1),
            ));
        }
        if shard.is_none() {
            set_shard(m, shard_of(key));
        }
    }
    Ok(obj)
}

fn valid_shard(s: &str) -> bool {
    s.parse::<u64>().is_ok_and(|n| n < SHARDS && n.to_string() == s)
}

/// The shard an object gets when its creator doesn't pick one.
pub fn shard_of(key: &Key) -> String {
    let h = xxhash_rust::xxh3::xxh3_64(format!("{}/{}", key.ns, key.name).as_bytes());
    (h % SHARDS).to_string()
}

fn set_shard(m: &mut Map<String, Value>, shard: String) {
    let labels = m.entry("labels").or_insert_with(|| json!({}));
    if let Some(labels) = labels.as_object_mut() {
        labels.insert(SHARD_LABEL.into(), Value::String(shard));
    }
}

fn prepare_update(mut obj: Value, key: &Key, old: &Value) -> Result<Value, ApiError> {
    let old_m = &old["metadata"];
    let old_finalizers = finalizers(old);
    let adds_finalizer = finalizers(&obj).iter().any(|f| !old_finalizers.contains(f));
    let m = meta_mut(&mut obj)?;
    match m.get("name").and_then(Value::as_str) {
        Some(name) if name == key.name => {}
        Some(_) => {
            return Err(ApiError::bad_request(format!(
                "the name of the object does not match the name on the URL ({})",
                key.name
            )));
        }
        None => return Err(ApiError::bad_request("name must be provided")),
    }
    if let Some(ns) = m.get("namespace").and_then(Value::as_str)
        && !ns.is_empty()
        && ns != key.ns
    {
        return Err(ApiError::bad_request(NS_MISMATCH));
    }
    for field in ["uid", "creationTimestamp"] {
        if m.get(field).is_some_and(|v| *v != old_m[field]) {
            return Err(ApiError::invalid(format!("metadata.{field} is immutable")));
        }
    }
    // The name already matches. Keep the strings a patch carried over from the old object.
    set_namespace(m, key);
    for field in ["uid", "creationTimestamp", "deletionTimestamp", "deletionGracePeriodSeconds"] {
        let stored = old_m.get(field);
        if m.get(field) == stored {
            continue;
        }
        match stored {
            Some(v) => m.insert(field.into(), v.clone()),
            None => m.remove(field),
        };
    }
    if old_m.get("deletionTimestamp").is_some() && adds_finalizer {
        return Err(ApiError::invalid(
            "no new finalizers can be added if the object is being deleted",
        ));
    }
    check_meta(m)?;
    if key.group != BUILTIN_GROUP {
        let shard = old_m["labels"][SHARD_LABEL]
            .as_str()
            .filter(|s| valid_shard(s))
            .ok_or_else(|| ApiError::internal("invalid stored shard"))?;
        if m.get("labels").and_then(|l| l[SHARD_LABEL].as_str()) != Some(shard) {
            set_shard(m, shard.to_owned());
        }
    }
    Ok(obj)
}

/// Stamp `rev`, validate, and produce the record plus its index and data mutations.
fn finish(
    key: &Key,
    old: Option<&Record>,
    rev: u64,
    create_rev: u64,
    mut obj: Value,
    access: TenantAccess,
) -> Result<Outcome, ApiError> {
    obj["metadata"]["resourceVersion"] = Value::String(rev.to_string());
    // serde_json parses at most 127 nested containers; deeper objects would not decode as records.
    if depth(&obj) > MAX_DEPTH {
        return Err(ApiError::invalid("object is nested too deeply"));
    }
    let typ = key.typ();
    let check = match typ.as_str() {
        ROLE_TYPE => authz::validate_role(&obj),
        BINDING_TYPE => authz::validate_binding(&obj),
        _ => Ok(()),
    };
    check.map_err(ApiError::invalid)?;
    if typ == TRD_TYPE {
        let r = &resources_from_trd(&obj)?[0];
        if r.group == BUILTIN_GROUP || key.name != format!("{}.{}", r.plural, r.group) {
            return Err(ApiError::invalid(
                "metadata.name must be <plural>.<group> and group must not be tenon.io",
            ));
        }
        if let Some(old) = old.and_then(Record::object) {
            let old = &resources_from_trd(old)?[0];
            if old.namespaced != r.namespaced {
                return Err(ApiError::invalid("spec.scope is immutable"));
            }
            if old.indexes != r.indexes || old.access != r.access {
                return Err(ApiError::invalid(
                    "spec.indexes, spec.managed, spec.platformOnly and spec.createOnly are immutable",
                ));
            }
        }
    }
    let pairs = label_pairs(&obj);
    let stored = Obj::new(obj);
    if stored.raw().len() > MAX_OBJECT_SIZE {
        return Err(ApiError::invalid(format!(
            "object exceeds the maximum size of {MAX_OBJECT_SIZE} bytes"
        )));
    }
    // Since when the key has had no labels but these: the old record's since if they are its
    // labels (a deleted one's: then none since its deletion), else its deletion, or this write.
    // A key without a record had none as far back as a watch can resume (any deletion of it is
    // below the compaction horizon): 1.
    let since = match old {
        Some(o) if o.pairs == pairs && o.since > 0 => o.since,
        Some(o) if o.is_tombstone() => o.rev,
        Some(_) => rev,
        None => 1,
    };
    let mut record =
        Record { access, rev, create_rev, pairs, data: Data::Full(stored), chain: 0, since };
    let mutations = mutations(key, old, &mut record);
    Ok(Outcome { record, object: None, mutations })
}

fn tombstone(key: &Key, cur: &Record, rev: u64) -> Outcome {
    let mut record =
        Record { rev, pairs: cur.pairs.clone(), data: Data::Tombstone, chain: 0, ..*cur };
    let mutations = mutations(key, Some(cur), &mut record);
    Outcome { record, object: cur.object().cloned(), mutations }
}

/// Move the type and shard entries from `old.rev` to `new.rev`, then write the data row.
/// Build the scoped type and data key once for all of them, including any fleet entries.
fn mutations(key: &Key, old: Option<&Record>, new: &mut Record) -> Vec<Mutation> {
    let typ = key.storage_type();
    let dk = data_key(&typ, &key.ns, &key.name);
    let mut out = Vec::with_capacity(5); // two deletes, two puts and the data row on update
    let mut index = |typ: String| {
        if let Some(o) = old {
            out.push(Mutation::Delete(type_index_key(&typ, o.rev)));
        }
        let v = index_entry(new, &dk);
        if key.group != BUILTIN_GROUP {
            let at = |r: &Record| with_rev(shard_prefix(&typ, record_shard(r)), r.rev);
            // An object created again in another shard keeps its deletion among the old shard's rows
            // (until compacted): their watches must hear of it.
            let moved = |o: &&Record| o.is_tombstone() && record_shard(o) != record_shard(new);
            out.extend(old.filter(|o| !moved(o)).map(|o| Mutation::Delete(at(o))));
            out.push(Mutation::Put(at(new), v.clone()));
        }
        out.push(Mutation::Put(type_index_key(&typ, new.rev), v));
    };
    index(typ);
    if new.access.managed() && !key.tenant.is_empty() {
        index(scoped(&key.typ(), ALL_TENANTS));
    }
    out.push(data_mutation(dk, old, new));
    out
}

/// Max merge operands before a full write (reads fold every one of them).
const MAX_CHAIN: u32 = 16;
/// Below this, diffing, cloning and verifying an update costs more than writing the full record
/// (measured at 8 KiB; at 64 KiB the merge operand wins): small updates are stored in full.
const MIN_PATCH_SIZE: usize = 16 << 10;

/// Store a small diff as a merge operand when it is much smaller than the object, else a Put.
fn data_mutation(dk: Vec<u8>, old: Option<&Record>, new: &mut Record) -> Mutation {
    // Bounded chains keep reads (which fold every operand) cheap between compactions.
    if let (Some(old), Some(a), Some(b)) = (old, old.and_then(Record::object), new.object())
        && old.chain < MAX_CHAIN
        && new.raw().is_some_and(|o| o.raw().len() >= MIN_PATCH_SIZE)
    {
        let ops = json_patch::diff(a, b);
        let diff_len = serde_json::to_vec(&ops).map_or(usize::MAX, |v| v.len());
        let obj_len = new.raw().map_or(0, |o| o.raw().len());
        // Verify now, while both the base and the evaluated object are in hand. A diff that does
        // not reproduce the result must never be stored (merge would panic later on a read).
        let reproduces = || {
            let mut folded = a.clone();
            json_patch::patch(&mut folded, &ops).is_ok() && &folded == b
        };
        if diff_len < obj_len / 4 && reproduces() {
            // Pending writes use the evaluated record as their base before the LSM folds it.
            new.chain = old.chain + 1;
            let data = Data::Patch { base_rev: old.rev, ops };
            let op = Record { data, pairs: new.pairs.clone(), ..*new };
            return Mutation::Merge(dk, encode_record(&op));
        }
    }
    Mutation::Put(dk, encode_record(new))
}

pub fn label_pairs(obj: &Value) -> Vec<String> {
    let labels = obj["metadata"]["labels"].as_object().into_iter().flatten();
    let mut out: Vec<String> =
        labels.filter_map(|(k, v)| Some([k.as_str(), "=", v.as_str()?].concat())).collect();
    out.sort();
    out
}

pub(crate) fn depth(v: &Value) -> usize {
    match v {
        Value::Array(a) => 1 + a.iter().map(depth).max().unwrap_or(0),
        Value::Object(o) => 1 + o.values().map(depth).max().unwrap_or(0),
        _ => 0,
    }
}

/// Status is observed state even though Tenon writes it through the main resource.
/// Other top-level fields (e.g. a role's rules) need not live under `spec`.
fn same_desired_state(a: &Value, b: &Value) -> bool {
    match (a.as_object(), b.as_object()) {
        (Some(a), Some(b)) => {
            let desired = |k: &str| !matches!(k, "metadata" | "status");
            let n = |m: &Map<String, Value>| m.keys().filter(|k| desired(k)).count();
            n(a) == n(b) && a.iter().all(|(k, v)| !desired(k) || b.get(k) == Some(v))
        }
        _ => a == b,
    }
}

fn resource_version(obj: &Value) -> &str {
    obj["metadata"]["resourceVersion"].as_str().unwrap_or("")
}

fn finalizers(obj: &Value) -> Vec<&str> {
    let list = obj["metadata"]["finalizers"].as_array().into_iter().flatten();
    list.filter_map(Value::as_str).collect()
}

fn check_meta(m: &Map<String, Value>) -> Result<(), ApiError> {
    // resourceVersion is not checked: `finish` always overwrites it.
    for f in ["name", "namespace", "generateName", "uid", "creationTimestamp", "deletionTimestamp"]
    {
        if m.get(f).is_some_and(|v| !(v.is_string() || (f == "deletionTimestamp" && v.is_null()))) {
            return Err(ApiError::invalid(format!("metadata.{f} must be a string")));
        }
    }
    if m.get("generation").is_some_and(|g| !g.is_u64()) {
        return Err(ApiError::invalid("metadata.generation must be an integer"));
    }
    if m.get("deletionGracePeriodSeconds").is_some_and(|g| !g.is_u64()) {
        return Err(ApiError::invalid(
            "metadata.deletionGracePeriodSeconds must be a non-negative integer",
        ));
    }
    if m.get("finalizers")
        .is_some_and(|f| !f.as_array().is_some_and(|a| a.iter().all(Value::is_string)))
    {
        return Err(ApiError::invalid("metadata.finalizers must be an array of strings"));
    }
    if m.get("ownerReferences").is_some_and(|v| {
        !v.as_array().is_some_and(|a| {
            a.iter().all(|r| {
                r.as_object().is_some_and(|r| {
                    ["apiVersion", "kind", "name", "uid"]
                        .iter()
                        .all(|f| r.get(*f).is_some_and(Value::is_string))
                })
            })
        })
    }) {
        return Err(ApiError::invalid(
            "metadata.ownerReferences must be an array of objects with string apiVersion, kind, name and uid",
        ));
    }
    for f in ["labels", "annotations"] {
        if m.get(f)
            .is_some_and(|v| !v.as_object().is_some_and(|m| m.values().all(Value::is_string)))
        {
            return Err(ApiError::invalid(format!("metadata.{f} must be an object of strings")));
        }
    }
    let causes = meta_causes(m);
    if causes.is_empty() {
        return Ok(());
    }
    let msg = |c: &Value| {
        format!("{}: {}", c["field"].as_str().unwrap_or(""), c["message"].as_str().unwrap_or(""))
    };
    let msgs: Vec<String> = causes.iter().map(msg).collect();
    Err(ApiError::invalid(format!("object is invalid: {}", msgs.join(", ")))
        .with(json!({ "causes": causes })))
}

/// k8s `ValidateLabels`/`ValidateAnnotations`: qualified-name keys, label values, and the
/// annotation size cap. Annotation keys are lowercased first, as in apimachinery.
fn meta_causes(m: &Map<String, Value>) -> Vec<Value> {
    let mut out = Vec::new();
    for (k, v) in m.get("labels").and_then(Value::as_object).into_iter().flatten() {
        if !valid_label_key(k) {
            out.push(bad("metadata.labels", k, LABEL_KEY_MSG));
        } else if !v.as_str().is_some_and(valid_label_value) {
            out.push(bad("metadata.labels", v.as_str().unwrap_or(""), LABEL_VALUE_MSG));
        }
    }
    let Some(annotations) = m.get("annotations").and_then(Value::as_object) else {
        return out;
    };
    let mut size = 0;
    for (k, v) in annotations {
        let v = v.as_str().unwrap_or("");
        size += k.len() + v.len();
        if !valid_label_key(&k.to_lowercase()) {
            out.push(bad("metadata.annotations", k, LABEL_KEY_MSG));
        }
    }
    if size > MAX_ANNOTATION_SIZE {
        out.push(json!({
            "reason": "FieldValueTooLong",
            "field": "metadata.annotations",
            "message": format!("Too long: may not be more than {MAX_ANNOTATION_SIZE} bytes"),
        }));
    }
    out
}

/// Build a `FieldValueInvalid` cause for a label/annotation field.
fn bad(field: &str, value: &str, detail: &str) -> Value {
    json!({
        "reason": "FieldValueInvalid",
        "field": field,
        "message": format!("Invalid value: {value:?}: {detail}"),
    })
}

const LABEL_KEY_MSG: &str = "must consist of alphanumeric characters, '-', '_' or '.', and must start and end with an alphanumeric character";
const LABEL_VALUE_MSG: &str = "a valid label must be an empty string or consist of alphanumeric characters, '-', '_' or '.', and must start and end with an alphanumeric character";

/// Lowercase RFC 1123 subdomain (k8s object names); keeps '/' out of keys.
pub fn valid_name(s: &str) -> bool {
    s.len() <= 253
        && s.split('.').all(|p| {
            !p.is_empty()
                && !p.starts_with('-')
                && !p.ends_with('-')
                && p.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        })
}

fn valid_label_value(s: &str) -> bool {
    s.is_empty()
        || (s.len() <= 63
            && s.starts_with(|c: char| c.is_ascii_alphanumeric())
            && s.ends_with(|c: char| c.is_ascii_alphanumeric())
            && s.bytes().all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c)))
}

pub(crate) fn valid_label_key(k: &str) -> bool {
    match k.split_once('/') {
        Some((prefix, name)) => valid_name(prefix) && !name.is_empty() && valid_label_value(name),
        None => !k.is_empty() && valid_label_value(k),
    }
}

fn meta_mut(obj: &mut Value) -> Result<&mut Map<String, Value>, ApiError> {
    let m = obj.as_object_mut().ok_or_else(|| ApiError::invalid("object must be a JSON object"))?;
    let meta = m.entry("metadata").or_insert_with(|| json!({}));
    meta.as_object_mut().ok_or_else(|| ApiError::invalid("metadata must be an object"))
}

/// Resolve metadata.name or metadata.generateName (+5 random chars).
pub fn resolve_name(obj: &Value) -> Result<String, ApiError> {
    let field = |f: &str| obj["metadata"][f].as_str().filter(|s| !s.is_empty());
    match (field("name"), field("generateName")) {
        (Some(name), _) => Ok(name.into()),
        (None, Some(prefix)) => Ok(format!("{prefix}{}", random_suffix())),
        _ => Err(ApiError::invalid_cause(
            "metadata.name",
            "FieldValueRequired",
            "metadata.name or metadata.generateName is required",
        )),
    }
}

/// Unix milliseconds.
pub fn now_ms() -> u64 {
    #[cfg(test)]
    if let Some(ms) = tests::SIM_NOW.get() {
        return ms;
    }
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

pub fn now_rfc3339() -> String {
    rfc3339(now_ms() / 1000)
}

pub(crate) fn rfc3339(secs: u64) -> String {
    let (y, m, d) = civil_from_days((secs / 86400) as i64);
    let rem = secs % 86400;
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", rem / 3600, (rem / 60) % 60, rem % 60)
}

/// Days since 1970-01-01 -> (year, month, day), Howard Hinnant's civil_from_days.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    (y + i64::from(m <= 2), m as u32, d as u32)
}

static COUNTER: AtomicU64 = AtomicU64::new(1);

/// splitmix64 finalizer: spreads a counter into well-distributed bits.
fn mix64(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

pub(crate) fn rand64() -> u64 {
    #[cfg(test)]
    if let Some(z) = tests::next_uid_seed() {
        return mix64(z);
    }
    // Per-process seed: UIDs are generated on whichever node leads the key's group.
    static SEED: OnceLock<u64> = OnceLock::new();
    let seed = SEED.get_or_init(|| {
        let t = std::time::UNIX_EPOCH.elapsed().unwrap_or_default().as_nanos() as u64;
        t ^ (u64::from(std::process::id()) << 32)
    });
    mix64(COUNTER.fetch_add(0x9e37_79b9_7f4a_7c15, Ordering::Relaxed) ^ seed)
}

fn random_suffix() -> String {
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let r = rand64();
    (0..5).map(|i| ALPHABET[((r >> (i * 8)) % ALPHABET.len() as u64) as usize] as char).collect()
}

pub(crate) fn random_uid() -> String {
    let (a, b) = (rand64(), rand64());
    format!(
        "{:08x}-{:04x}-4{:03x}-{:04x}-{:012x}",
        a as u32,
        (a >> 32) as u16,
        (a >> 48) as u16 & 0xfff,
        (b >> 48) as u16,
        b & 0xffff_ffff_ffff
    )
}

#[cfg(test)]
#[path = "../tests/unit/obj.rs"]
mod tests;
#[cfg(test)]
pub use tests::{sim_start, sim_time};

#[path = "."] // Resolve the nested test module relative to this file.
pub mod schema {
    //! Kubernetes structural-schema subset for TenonResourceDefinitions.
    //! Compiled once per TRD version; `validate` is the write hot path. Validation is in
    //! place: unknown fields pruned, defaults applied, all causes collected. Field paths
    //! are only rendered when an error is emitted.

    use regex::{Regex, RegexBuilder};
    use serde_json::{Map, Value, json};
    use std::borrow::Cow;
    use std::collections::{HashMap, HashSet};

    #[derive(Debug, Clone)]
    pub struct Cause {
        pub field: String,
        pub reason: &'static str,
        pub message: String,
    }

    enum Additional {
        Deny,
        Allow,
        Schema(Box<Schema>),
    }

    pub struct Schema {
        /// JSON Schema type name, "any" if unspecified.
        ty: &'static str,
        props: Vec<(String, Schema)>,
        required: Vec<String>,
        one_of: Vec<String>,
        items: Option<Box<Schema>>,
        additional: Additional,
        preserve: bool,
        embedded: bool,
        nullable: bool,
        int_or_string: bool,
        unique: bool,
        map_keys: Vec<String>,
        default: Option<Value>,
        enum_vals: Option<Vec<Value>>,
        pattern: Option<Regex>,
        format: u8,
        min: Option<f64>,
        max: Option<f64>,
        excl: (bool, bool),
        /// Bounds named by COUNTS: string chars, array items, object properties.
        counts: [Option<usize>; 6],
    }

    /// (keyword, verb, unit) of the length bounds; even entries are minimums.
    const COUNTS: [(&str, &str, &str); 6] = [
        ("minLength", "be", "chars long"),
        ("maxLength", "be", "chars long"),
        ("minItems", "have", "items"),
        ("maxItems", "have", "items"),
        ("minProperties", "have", "properties"),
        ("maxProperties", "have", "properties"),
    ];

    /// Kubernetes-style cap on reported causes: further violations are dropped.
    pub(crate) const MAX_CAUSES: usize = 32;
    /// Longest rendering of a value embedded in a cause message.
    const MAX_CAUSE_VALUE: usize = 64;
    /// Per-TRD regex budget: pattern count and total source bytes.
    const MAX_PATTERNS: usize = 64;
    const MAX_PATTERN_BYTES: usize = 64 << 10;

    /// Shared by every schema version of one TRD, so splitting patterns across
    /// versions cannot multiply the compile cost.
    #[derive(Default)]
    pub(crate) struct PatternBudget {
        count: usize,
        bytes: usize,
    }

    impl PatternBudget {
        fn charge(&mut self, pattern: &str) -> Result<(), String> {
            self.count += 1;
            self.bytes += pattern.len();
            if self.count > MAX_PATTERNS {
                return Err(format!("at most {MAX_PATTERNS} patterns per resource definition"));
            }
            if self.bytes > MAX_PATTERN_BYTES {
                return Err(format!(
                    "patterns must total at most {MAX_PATTERN_BYTES} bytes per resource definition"
                ));
            }
            Ok(())
        }
    }

    fn get<'a, T>(
        m: &'a Map<String, Value>,
        k: &str,
        f: impl Fn(&'a Value) -> Option<T>,
        what: &str,
    ) -> Result<Option<T>, String> {
        m.get(k).map(|v| f(v).ok_or(format!("{k} must be {what}"))).transpose()
    }

    fn flag(m: &Map<String, Value>, k: &str) -> Result<bool, String> {
        Ok(get(m, k, Value::as_bool, "a boolean")?.unwrap_or(false))
    }

    fn str_list(m: &Map<String, Value>, k: &str) -> Result<Vec<String>, String> {
        let a = get(m, k, Value::as_array, "an array")?.into_iter().flatten();
        a.map(|x| x.as_str().map(String::from).ok_or(format!("{k} must contain strings"))).collect()
    }

    /// Support only `oneOf: [{required: [a]}, {required: [b]}, ...]`. The parent
    /// defines the fields, so branches never have their own pruning or defaults.
    fn one_of(m: &Map<String, Value>, props: &Map<String, Value>) -> Result<Vec<String>, String> {
        let Some(branches) = get(m, "oneOf", Value::as_array, "an array")? else {
            return Ok(vec![]);
        };
        if branches.len() < 2 {
            return Err("oneOf requires at least two alternatives".into());
        }
        let mut seen = HashSet::new();
        let mut fields = Vec::new();
        for branch in branches {
            let name = branch
                .as_object()
                .filter(|b| b.len() == 1)
                .and_then(|b| b.get("required"))
                .and_then(Value::as_array)
                .filter(|a| a.len() == 1)
                .and_then(|a| a[0].as_str())
                .ok_or("oneOf alternatives must contain only required: [field]")?;
            if !props.contains_key(name) || !seen.insert(name) {
                return Err(format!("oneOf requires distinct declared properties, got {name:?}"));
            }
            fields.push(name.to_owned());
        }
        Ok(fields)
    }

    fn sub(v: &Value, ctx: &str, budget: &mut PatternBudget) -> Result<Schema, String> {
        Schema::compile_with_budget(v, budget).map_err(|e| format!("{ctx}: {e}"))
    }

    impl Schema {
        pub fn compile(v: &Value) -> Result<Schema, String> {
            Self::compile_with_budget(v, &mut PatternBudget::default())
        }

        pub(crate) fn compile_with_budget(
            v: &Value,
            budget: &mut PatternBudget,
        ) -> Result<Schema, String> {
            let m = v.as_object().ok_or("schema must be a JSON object")?;
            const KEYS: &str = "type properties required oneOf items additionalProperties enum nullable default \
            minimum maximum exclusiveMinimum exclusiveMaximum minLength maxLength \
            minItems maxItems minProperties maxProperties pattern format description \
            title example x-kubernetes-preserve-unknown-fields x-kubernetes-int-or-string \
            x-kubernetes-embedded-resource x-kubernetes-list-type x-kubernetes-map-keys \
            x-kubernetes-list-map-keys";
            if let Some(k) = m.keys().find(|k| !KEYS.split(' ').any(|x| x == *k)) {
                return Err(format!("unsupported schema keyword {k:?}"));
            }
            let int_or_string = flag(m, "x-kubernetes-int-or-string")?;
            let embedded = flag(m, "x-kubernetes-embedded-resource")?;
            let preserve = flag(m, "x-kubernetes-preserve-unknown-fields")?;
            if m.get("x-kubernetes-preserve-unknown-fields") == Some(&Value::Bool(false)) {
                return Err("x-kubernetes-preserve-unknown-fields must be true or undefined".into());
            }
            if int_or_string && (preserve || embedded) {
                return Err(
                    "x-kubernetes-int-or-string excludes preserve-unknown-fields/embedded".into()
                );
            }
            if embedded && m.contains_key("additionalProperties") {
                return Err("x-kubernetes-embedded-resource excludes additionalProperties".into());
            }
            const TYPES: &[&str] = &["object", "array", "string", "integer", "number", "boolean"];
            let obj_keys = ["properties", "required", "additionalProperties"];
            let ty = match m.get("type") {
                Some(Value::String(t)) => match TYPES.iter().find(|x| *x == t) {
                    Some(x) => x,
                    None => return Err(format!("unsupported type {t:?}")),
                },
                Some(_) => return Err("type must be a string".into()),
                None if embedded || obj_keys.iter().any(|k| m.contains_key(*k)) => "object",
                None if m.contains_key("items") => "array",
                None => "any",
            };
            if int_or_string && ty != "any" {
                return Err("x-kubernetes-int-or-string must not specify type".into());
            }
            if embedded && ty != "object" {
                return Err("x-kubernetes-embedded-resource requires type object".into());
            }
            let empty = Map::new();
            let props = m
                .get("properties")
                .map_or(Ok(&empty), |p| p.as_object().ok_or("properties must be an object"))?;
            let one_of = one_of(m, props)?;
            let props = (props.iter())
                .map(|(k, v)| Ok((k.clone(), sub(v, &format!("properties.{k}"), budget)?)))
                .collect::<Result<Vec<_>, String>>()?;
            if !props.is_empty() && ty != "object" {
                return Err("properties requires type object".into());
            }
            let required = str_list(m, "required")?;
            let items = m.get("items").map(|v| sub(v, "items", budget)).transpose()?.map(Box::new);
            if items.is_some() && ty != "array" {
                return Err("items requires type array".into());
            }
            let additional = match m.get("additionalProperties") {
                None | Some(Value::Bool(false)) => Additional::Deny,
                Some(Value::Bool(true)) => Additional::Allow,
                Some(v) => Additional::Schema(Box::new(sub(v, "additionalProperties", budget)?)),
            };
            let enum_vals =
                get(m, "enum", |v| v.as_array().filter(|a| !a.is_empty()), "a non-empty array")?;
            // Bounded compiled size: TRDs are user input and every pattern stays resident.
            let pattern = get(m, "pattern", Value::as_str, "a string")?;
            if let Some(p) = &pattern {
                budget.charge(p)?;
            }
            let pattern = (pattern
                .map(|p| RegexBuilder::new(p).size_limit(1 << 18).dfa_size_limit(1 << 20).build()))
            .transpose()
            .map_err(|e| format!("invalid pattern: {e}"))?;
            let (mut unique, mut map_keys) = (false, Vec::new());
            match m.get("x-kubernetes-list-type") {
                None => {}
                Some(Value::String(t)) if t == "set" => unique = true,
                Some(Value::String(t)) if t == "atomic" => {}
                Some(Value::String(t)) if t == "map" => {
                    map_keys = str_list(m, "x-kubernetes-map-keys")?;
                    if map_keys.is_empty() {
                        map_keys = str_list(m, "x-kubernetes-list-map-keys")?;
                    }
                    if map_keys.is_empty() {
                        return Err(
                            "x-kubernetes-list-type map requires x-kubernetes-map-keys".into()
                        );
                    }
                }
                Some(Value::String(t)) => {
                    return Err(format!("unsupported x-kubernetes-list-type {t:?}"));
                }
                Some(_) => return Err("x-kubernetes-list-type must be a string".into()),
            }
            let format = match m.get("format") {
                Some(Value::String(f)) if f == "int32" => 32,
                Some(Value::String(f)) if f == "int64" => 64,
                Some(Value::String(_)) | None => 0,
                Some(_) => return Err("format must be a string".into()),
            };
            let mut counts = [None; 6];
            for (c, (k, ..)) in counts.iter_mut().zip(COUNTS) {
                *c = get(m, k, |v| v.as_u64()?.try_into().ok(), "a non-negative integer")?;
            }
            Ok(Schema {
                ty,
                props,
                required,
                one_of,
                items,
                additional,
                preserve,
                embedded,
                nullable: flag(m, "nullable")?,
                int_or_string,
                unique,
                map_keys,
                default: m.get("default").cloned(),
                enum_vals: enum_vals.cloned(),
                pattern,
                format,
                min: get(m, "minimum", Value::as_f64, "a number")?,
                max: get(m, "maximum", Value::as_f64, "a number")?,
                excl: (flag(m, "exclusiveMinimum")?, flag(m, "exclusiveMaximum")?),
                counts,
            })
        }

        /// The JSON type of the field at `path` through `properties`, if the schema types it.
        pub fn type_at(&self, path: &[impl AsRef<str>]) -> Option<&'static str> {
            let mut s = self;
            for seg in path {
                s = &s.props.iter().find(|(name, _)| name == seg.as_ref())?.1;
            }
            (s.ty != "any").then_some(s.ty)
        }

        pub fn validate(&self, obj: &mut Value) -> Vec<Cause> {
            self.validate_fields(obj, None)
        }

        pub(super) fn validate_fields(
            &self,
            obj: &mut Value,
            unknown: Option<&mut Vec<Cause>>,
        ) -> Vec<Cause> {
            let mut out = Vec::new();
            self.check(obj, &mut Vec::new(), &mut out, unknown);
            out
        }

        fn check<'s>(
            &'s self,
            v: &mut Value,
            p: &mut Vec<Seg<'s>>,
            out: &mut Vec<Cause>,
            mut unknown: Option<&mut Vec<Cause>>,
        ) {
            if v.is_null() {
                if self.nullable {
                    return;
                }
                if let Some(d) = &self.default {
                    *v = d.clone();
                    unknown = None; // Defaults were not supplied by the caller.
                }
            }
            let (ok, ty) = match self.ty {
                _ if self.int_or_string => (v.is_string() || is_int(v), "integer or string"),
                "object" => (v.is_object(), "object"),
                "array" => (v.is_array(), "array"),
                "string" => (v.is_string(), "string"),
                "integer" => (is_int(v), "integer"),
                "number" => (v.is_number(), "number"),
                "boolean" => (v.is_boolean(), "boolean"),
                _ => (true, "any"),
            };
            if !ok {
                // Like kube-openapi, keep checking remaining keywords (enum, lengths,
                // bounds) against the actual JSON value.
                let detail = format!("must be of type {ty}: \"{}\"", kind(v));
                err_reason(p, v, "FieldValueTypeInvalid", detail, out);
            }
            if out.len() < MAX_CAUSES
                && let Some(a) = &self.enum_vals
                && !a.iter().any(|e| e == &*v)
            {
                let mut vals = String::new();
                for e in a {
                    if !vals.is_empty() {
                        vals.push_str(", ");
                    }
                    vals.push_str(&shown(e));
                    if vals.len() >= MAX_CAUSE_VALUE {
                        break;
                    }
                }
                let message = format!(
                    "Unsupported value: {}: supported values: {}",
                    shown(v),
                    ellipsize(vals)
                );
                push_cause(out, Cause { field: at(p), reason: "FieldValueNotSupported", message });
            }
            if let Some(n) = v.as_f64() {
                let (lo, hi) = match self.format {
                    32 => (i32::MIN as f64, i32::MAX as f64),
                    _ => (i64::MIN as f64, i64::MAX as f64),
                };
                if self.format != 0 && !(n >= lo && n <= hi && n.fract() == 0.0) {
                    err(p, v, format!("must be an int{}", self.format), out);
                }
                for (bound, excl, max) in
                    [(self.min, self.excl.0, false), (self.max, self.excl.1, true)]
                {
                    if let Some(x) = bound
                        && ((if max { n > x } else { n < x }) || (excl && n == x))
                    {
                        let (side, eq) = (
                            if max { "less" } else { "greater" },
                            if excl { "" } else { " or equal to" },
                        );
                        err(p, v, format!("should be {side} than{eq} {x}"), out);
                    }
                }
            }
            if let Some(s) = v.as_str() {
                let len = s.chars().count();
                // A failed length bound already reports this string; skip the regex.
                if out.len() < MAX_CAUSES
                    && self.count(0, len, p, v, out)
                    && let Some(re) = &self.pattern
                    && !re.is_match(s)
                {
                    err(p, v, format!("should match '{}'", ellipsize(re.as_str().into())), out);
                }
            }
            if let Some(a) = v.as_array() {
                self.count(1, a.len(), p, v, out);
            }
            if let Value::Array(a) = v
                && let Some(item) = &self.items
            {
                for (i, x) in a.iter_mut().enumerate() {
                    item.child(Seg::Index(i), x, p, out, unknown.as_deref_mut());
                }
            }
            // listtype.ValidateListSetsAndMaps: set elements and map keys must be unique.
            if out.len() < MAX_CAUSES
                && let Value::Array(a) = v
                && (self.unique || !self.map_keys.is_empty())
            {
                // Keyed by compact JSON: objects serialize in sorted key order, so equal values
                // give equal text and the check stays linear in the list length.
                let mut seen: HashMap<String, bool> = HashMap::new();
                for (i, x) in a.iter().enumerate() {
                    let mut push = |reason, message| {
                        push_cause(out, Cause { field: at_with(p, Seg::Index(i)), reason, message })
                    };
                    // A map key is the list of key values; a missing key is `false` (values are wrapped).
                    let key = match x {
                        _ if self.unique => x.to_string(),
                        Value::Object(o) => Value::Array(
                            (self.map_keys.iter())
                                .map(|k| o.get(k).map_or(Value::Bool(false), |v| json!([v])))
                                .collect(),
                        )
                        .to_string(),
                        Value::Null => json!(vec![false; self.map_keys.len()]).to_string(),
                        _ => {
                            let m = "must be an object for an array of list-type map";
                            push("FieldValueInvalid", format!("Invalid value: {}: {m}", shown(x)));
                            continue;
                        }
                    };
                    // Each duplicated value is reported once, at its first repeat.
                    match seen.get_mut(&key) {
                        None => drop(seen.insert(key, false)),
                        Some(reported) if !*reported => {
                            *reported = true;
                            push("FieldValueDuplicate", format!("Duplicate value: {}", shown(x)));
                        }
                        Some(_) => {}
                    }
                }
            }
            if let Value::Object(map) = v {
                let resource = p.is_empty() || self.embedded;
                let keep = |k: &str| resource && special(k);
                let declared = |k: &str| self.props.iter().any(|(n, _)| n == k);
                for (n, sub) in self.props.iter().filter(|(n, _)| !keep(n)) {
                    let seg = Seg::Key(Cow::Borrowed(n));
                    if let Some(val) = map.get_mut(n) {
                        sub.child(seg, val, p, out, unknown.as_deref_mut());
                    } else if let Some(d) = &sub.default {
                        let mut val = d.clone();
                        sub.child(seg, &mut val, p, out, None);
                        map.insert(n.clone(), val);
                    }
                }
                if let Additional::Schema(sub) = &self.additional {
                    for (k, val) in map.iter_mut().filter(|(k, _)| !declared(k) && !keep(k)) {
                        sub.child(
                            Seg::Key(Cow::Owned(k.clone())),
                            val,
                            p,
                            out,
                            unknown.as_deref_mut(),
                        );
                    }
                }
                if out.len() < MAX_CAUSES {
                    for n in self.required.iter().filter(|n| !keep(n) && !map.contains_key(*n)) {
                        push_cause(
                            out,
                            Cause {
                                field: at_with(p, Seg::Key(Cow::Borrowed(n))),
                                reason: "FieldValueRequired",
                                message: "Required value".into(),
                            },
                        );
                    }
                }
                map.retain(|k, val| {
                    if keep(k) || declared(k) {
                        return true;
                    }
                    match self.additional {
                        Additional::Deny if !self.preserve => {
                            if let Some(fields) = unknown.as_deref_mut() {
                                unknown_field(p, k, fields);
                            }
                            false
                        }
                        // With additionalProperties: true, keys survive but unknown
                        // content of object/array values is still pruned.
                        Additional::Allow if val.is_object() || val.is_array() => {
                            if unknown.is_some() {
                                p.push(Seg::Key(Cow::Owned(k.clone())));
                            }
                            prune_unknown(val, p, unknown.as_deref_mut());
                            if unknown.is_some() {
                                p.pop();
                            }
                            true
                        }
                        _ => true,
                    }
                });
                // Check presence on the same defaulted, pruned object we store.
                let invalid_choice = !self.one_of.is_empty()
                    && self.one_of.iter().filter(|k| map.contains_key(*k)).take(2).count() != 1;
                let n = map.len();
                if invalid_choice && out.len() < MAX_CAUSES {
                    let fields = ellipsize(self.one_of.join(", "));
                    err(p, v, format!("must specify exactly one of {fields}"), out);
                }
                self.count(2, n, p, v, out);
            }
        }

        fn child<'s>(
            &'s self,
            seg: Seg<'s>,
            v: &mut Value,
            p: &mut Vec<Seg<'s>>,
            out: &mut Vec<Cause>,
            unknown: Option<&mut Vec<Cause>>,
        ) {
            p.push(seg);
            self.check(v, p, out, unknown);
            p.pop();
        }

        /// Checks the min/max pair `kind` of COUNTS against length `n`; false if violated.
        fn count(
            &self,
            kind: usize,
            n: usize,
            p: &[Seg<'_>],
            v: &Value,
            out: &mut Vec<Cause>,
        ) -> bool {
            let mut ok = true;
            for i in [2 * kind, 2 * kind + 1] {
                let (_, verb, unit) = COUNTS[i];
                let max = i % 2 == 1;
                if let Some(x) = self.counts[i]
                    && (if max { n > x } else { n < x })
                {
                    ok = false;
                    let side = if max { "most" } else { "least" };
                    err(p, v, format!("should {verb} at {side} {x} {unit}"), out);
                }
            }
            ok
        }
    }

    /// kube-openapi's `conv.IsFloat64AJSONInteger`: integral floats in the JSON safe
    /// integer range count as integers, with a small relative epsilon.
    fn is_int(v: &Value) -> bool {
        const MAX: f64 = 9_007_199_254_740_991.0; // 2^53 - 1
        if v.as_i64().is_some() {
            return true;
        }
        let Some(f) = v.as_f64() else { return false };
        if !f.is_finite() || f.abs() > MAX {
            return false;
        }
        let r = f.round();
        f == r || (r != 0.0 && (f - r).abs() < 1e-9 * r.abs())
    }

    fn kind(v: &Value) -> &'static str {
        match v {
            Value::Null => "null",
            Value::Bool(_) => "boolean",
            Value::Number(_) => "number",
            Value::String(_) => "string",
            Value::Array(_) => "array",
            Value::Object(_) => "object",
        }
    }

    fn special(k: &str) -> bool {
        matches!(k, "apiVersion" | "kind" | "metadata")
    }

    fn unknown_field(p: &mut Vec<Seg<'_>>, key: &str, fields: &mut Vec<Cause>) {
        if fields.len() < MAX_CAUSES {
            // Unknown keys (and map prefixes shared by many causes) are arbitrary
            // request data. Bound their size in both the message and Status.details.
            let field = truncate(at_with(p, Seg::Key(Cow::Owned(key.to_owned()))), 512);
            let message = format!("unknown field {field:?}");
            fields.push(Cause { field, reason: "FieldValueInvalid", message });
        }
    }

    fn prune_unknown(v: &mut Value, p: &mut Vec<Seg<'_>>, mut unknown: Option<&mut Vec<Cause>>) {
        match v {
            Value::Object(m) => {
                if let Some(fields) = unknown {
                    for k in m.keys().take(MAX_CAUSES - fields.len()) {
                        unknown_field(p, k, fields);
                    }
                }
                m.clear();
            }
            Value::Array(a) => {
                for (i, val) in a.iter_mut().enumerate() {
                    p.push(Seg::Index(i));
                    prune_unknown(val, p, unknown.as_deref_mut());
                    p.pop();
                }
            }
            _ => {}
        }
    }

    enum Seg<'a> {
        Key(Cow<'a, str>),
        Index(usize),
    }

    fn at(p: &[Seg<'_>]) -> String {
        let mut s = String::new();
        for seg in p {
            match seg {
                Seg::Key(k) => s += &format!("{}{k}", if s.is_empty() { "" } else { "." }),
                Seg::Index(i) => s += &format!("[{i}]"),
            }
        }
        s
    }

    fn at_with<'s>(p: &mut Vec<Seg<'s>>, seg: Seg<'s>) -> String {
        p.push(seg);
        let f = at(p);
        p.pop();
        f
    }

    fn push_cause(out: &mut Vec<Cause>, cause: Cause) {
        if out.len() < MAX_CAUSES {
            out.push(cause);
        }
    }

    fn ellipsize(s: String) -> String {
        truncate(s, MAX_CAUSE_VALUE)
    }

    fn truncate(s: String, mut end: usize) -> String {
        if s.len() > end {
            while !s.is_char_boundary(end) {
                end -= 1;
            }
            return format!("{}…", &s[..end]);
        }
        s
    }

    /// A writer keeping only a short prefix, so rendering a huge value for an error
    /// does not allocate a full copy of it.
    #[derive(Default)]
    struct Prefix {
        buf: Vec<u8>,
        cut: bool,
    }

    impl std::io::Write for Prefix {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            let left = MAX_CAUSE_VALUE.saturating_sub(self.buf.len());
            let n = left.min(buf.len());
            self.buf.extend_from_slice(&buf[..n]);
            self.cut |= n < buf.len();
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn shown(v: &Value) -> String {
        let mut w = Prefix::default();
        let _ = serde_json::to_writer(&mut w, v);
        let mut s = String::from_utf8_lossy(&w.buf).into_owned();
        if w.cut {
            s.push('…');
        }
        s
    }

    fn err(p: &[Seg<'_>], v: &Value, detail: String, out: &mut Vec<Cause>) {
        err_reason(p, v, "FieldValueInvalid", detail, out)
    }

    fn err_reason(
        p: &[Seg<'_>],
        v: &Value,
        reason: &'static str,
        detail: String,
        out: &mut Vec<Cause>,
    ) {
        if out.len() >= MAX_CAUSES {
            return;
        }
        let field = at(p);
        let at = if field.is_empty() { "in body".into() } else { format!("{field} in body") };
        let message = format!("Invalid value: {}: {at} {detail}", shown(v));
        push_cause(out, Cause { field, reason, message });
    }

    #[cfg(test)]
    #[path = "../tests/unit/obj_schema.rs"]
    mod tests;
}

//! Resolve the Controller API once, before selecting tenants or starting workers.
use crate::{Obj, fleet};
use serde::Deserialize;
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use tenon_client::{SHARDS, WatchPartition, runtime::WatchSpec};

#[derive(Debug)]
pub struct Spec {
    pub mode: Mode,
    pub home_shard: Option<u32>,
    pub watches: Vec<WatchSpec>,
    pub script: String,
}

#[derive(Debug)]
pub enum Mode {
    Platform,
    PerTenant(Tenants),
    Fleet(fleet::Plan),
    /// Only listener replicas run a serving Controller.
    Inactive,
}

#[derive(Debug)]
pub struct Tenants {
    labels: BTreeMap<String, String>,
    source: Source,
}

/// Only the fields needed for placement and provisioning outlive discovery.
#[derive(PartialEq)]
pub struct Tenant {
    pub uid: String,
    labels: BTreeMap<String, String>,
    cell: Option<u32>,
}

impl Tenant {
    pub fn live(o: Obj) -> Option<Self> {
        if o.metadata.uid.is_empty() || !o.metadata.deletion_timestamp.is_empty() {
            return None;
        }
        Some(Self {
            uid: o.metadata.uid,
            labels: o.metadata.labels,
            cell: o
                .rest
                .get("spec")
                .and_then(|s| u32::try_from(s["cell"].as_u64()?).ok()),
        })
    }
}

#[derive(Debug)]
enum Source {
    Local,
    PlatformInventory,
    CellReplay,
}

impl Tenants {
    // Pin the replay cell to the UID from the same live TenonTenant, even if
    // its name is reused. Only cell 0 can condition writes on platform reads.
    pub fn select(&self, t: &Tenant) -> Option<(String, Option<u32>)> {
        if !self.labels.iter().all(|(k, v)| t.labels.get(k) == Some(v)) {
            return None;
        }
        let replay = match self.source {
            Source::PlatformInventory if t.cell != Some(0) => return None,
            Source::CellReplay => Some(t.cell?),
            _ => None,
        };
        Some((t.uid.clone(), replay))
    }
}

// These switches belong to the wire format only. Workers see the resolved mode.
#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Fields {
    per_tenant: bool,
    tenant_selector: Option<BTreeMap<String, String>>,
    cell_replay: bool,
    fleet: bool,
    serve: bool,
    settings: Option<Map<String, Value>>,
    home_shard: Option<u32>,
    watches: Vec<WatchSpec>,
    script: String,
}

impl Spec {
    pub fn sharded(&self) -> bool {
        self.watches[0].scope != "all"
    }

    pub fn tenants(&self) -> Option<&Tenants> {
        match &self.mode {
            Mode::PerTenant(t) => Some(t),
            _ => None,
        }
    }

    /// A platform-only installation can use the same ordinary Controllers as a
    /// fleet. A cross-cell script, in contrast, has no platform-only fallback.
    pub fn for_process(mut self, name: &str, enabled: bool, serving: bool) -> Result<Self, String> {
        match &self.mode {
            Mode::Fleet(plan) if plan.placement == fleet::Placement::Serving && !serving => {
                self.mode = Mode::Inactive;
            }
            Mode::Fleet(_) if !enabled => {
                return Err("spec.fleet requires fleet = true in the Mortise client config".into());
            }
            Mode::PerTenant(_) if !enabled => {
                eprintln!(
                    "mortise: {name}: set fleet = true in the client config for tenant instances; running on the platform only"
                );
                self.mode = Mode::Platform;
            }
            _ => (),
        }
        Ok(self)
    }
}

pub fn parse(raw: &Value) -> Result<Spec, String> {
    let fields = Fields::deserialize(raw).map_err(|e| format!("spec: {e}"))?;
    let watches = fields.watches;
    let Some(primary) = watches.first() else {
        return Err("spec.watches is empty".into());
    };
    let singleton = primary.scope == "all";
    let platform = watches.iter().any(|w| w.platform);
    if primary.platform {
        return Err("primary watch cannot be platform inventory".into());
    }
    if fields.serve && !fields.fleet {
        return Err("spec.serve requires spec.fleet".into());
    }
    if fields
        .home_shard
        .is_some_and(|s| s >= SHARDS || !singleton || fields.serve)
    {
        return Err(format!(
            "spec.homeShard requires a singleton (scope: all, no spec.serve) and a shard below {SHARDS}"
        ));
    }
    let feeds = validate_watches(&watches, raw, fields.fleet)?;
    let mode = if fields.fleet {
        if fields.per_tenant || fields.tenant_selector.is_some() || fields.cell_replay || platform {
            return Err(
                "spec.fleet cannot use perTenant, tenantSelector, cellReplay or platform watches"
                    .into(),
            );
        }
        if !singleton {
            return Err("spec.fleet requires scope: all on the first watch".into());
        }
        let placement = if fields.serve {
            fleet::Placement::Serving
        } else {
            fleet::Placement::Elected
        };
        Mode::Fleet(fleet::Plan {
            placement,
            feeds,
            settings: fields.settings.unwrap_or_default(),
        })
    } else {
        if fields.settings.is_some() {
            return Err("spec.settings requires spec.fleet".into());
        }
        let labels = fields.tenant_selector;
        if fields.cell_replay
            && (!fields.per_tenant
                || labels.as_ref().is_none_or(BTreeMap::is_empty)
                || !singleton
                || platform)
        {
            return Err(
                "spec.cellReplay requires perTenant: true, a nonempty tenantSelector, \
                        a scope: all primary and no platform watches"
                    .into(),
            );
        }
        if labels.is_some() && !fields.per_tenant {
            return Err("spec.tenantSelector requires spec.perTenant".into());
        }
        // An omitted or empty selector has always opted in no tenants.
        if let Some(labels) = labels.filter(|l| !l.is_empty()) {
            let source = if fields.cell_replay {
                Source::CellReplay
            } else if platform {
                Source::PlatformInventory
            } else {
                Source::Local
            };
            Mode::PerTenant(Tenants { labels, source })
        } else {
            Mode::Platform
        }
    };
    Ok(Spec {
        mode,
        home_shard: fields.home_shard,
        watches,
        script: fields.script,
    })
}

fn validate_watches(
    watches: &[WatchSpec],
    raw: &Value,
    fleet: bool,
) -> Result<Vec<fleet::Feed>, String> {
    let mut feeds = Vec::new();
    for (i, w) in watches.iter().enumerate() {
        if watches[..i].iter().any(|v| v.name == w.name) {
            return Err(format!("spec.watches: two watches are named {:?}", w.name));
        }
        if !matches!(w.scope.as_str(), "" | "shard" | "all") {
            return Err(format!("spec.watches[{i}].scope must be shard or all"));
        }
        let watch = &raw["watches"][i];
        let metadata_only = watch
            .get("metadataOnly")
            .map(bool::deserialize)
            .transpose()
            .map_err(|e| format!("spec.watches[{i}].metadataOnly: {e}"))?
            .unwrap_or_default();
        let key = watch.get("partition");
        if w.passive {
            if !fleet && i == 0 {
                return Err("the primary watch of an ordinary controller cannot be passive".into());
            }
            if metadata_only || key.is_some() || !w.namespace.is_empty() || !w.selector.is_empty() {
                return Err(format!(
                    "spec.watches[{i}]: passive resources cannot use namespace, selector, metadataOnly or partition"
                ));
            }
        } else if fleet {
            let partition = key
                .map(|key| partition(&raw["settings"], key))
                .transpose()
                .map_err(|e| format!("spec.watches[{i}].partition: {e}"))?;
            feeds.push(fleet::Feed {
                index: i,
                metadata_only,
                partition,
            });
        } else if metadata_only || key.is_some() {
            return Err(format!(
                "spec.watches[{i}]: metadataOnly and partition require spec.fleet"
            ));
        }
    }
    Ok(feeds)
}

fn partition(settings: &Value, key: &Value) -> Result<WatchPartition, String> {
    let key = key
        .as_str()
        .ok_or("expected uid or a qualified label key")?;
    let setting = |name: &str, default| match settings.get(name) {
        Some(v) => u32::deserialize(v).map_err(|_| format!("spec.settings.{name} must be a u32")),
        None => Ok(default),
    };
    let shard = setting("shard", 0)?;
    let count = setting("count", 1)?;
    WatchPartition::new(shard, count, (key != "uid").then_some(key)).map_err(|e| e.message)
}

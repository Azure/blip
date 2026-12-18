//! A record page is separate from the conditioned read of its TenonStream object.
use crate::lua::OPTS;
use mlua::{Error, Lua, LuaSerdeExt, Result, Table, Value};
use serde::Deserialize;
use tenon_client::{
    Api, Key, Object,
    runtime::WatchSpec,
    stream::{Append, Page, Read, Record},
};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Options {
    uid: String,
    #[serde(default)]
    after: u64,
    limit: Option<usize>,
    max_bytes: Option<usize>,
    #[serde(default)]
    headers_only: bool,
}

fn check(watch: &WatchSpec) -> Result<()> {
    if !watch.passive || watch.api_version != "tenon.io/v1" || watch.resource != "tenonstreams" {
        return Err(Error::runtime(
            "stream: expected a passive tenon.io/v1 tenonstreams watch",
        ));
    }
    Ok(())
}

pub fn batch(lua: &Lua, watch: &WatchSpec, opts: Table) -> Result<Append> {
    check(watch)?;
    let rows: Table = opts.raw_get("records")?;
    let mut records = Vec::new();
    for row in rows.sequence_values::<Table>() {
        let row = row?;
        let payload: Option<mlua::LuaString> = row.raw_get("payload")?;
        records.push(Record {
            headers: crate::lua::json(lua, row.raw_get("headers")?)?,
            payload: payload.map(|s| s.as_bytes().to_vec()).unwrap_or_default(),
            ..Record::default()
        });
    }
    Ok(Append {
        uid: opts.raw_get("uid")?,
        expected_tail: opts.raw_get("expectedTail")?,
        producer: opts.raw_get("producer")?,
        sequence: opts.raw_get("sequence")?,
        records,
    })
}

pub fn options(lua: &Lua, watch: &WatchSpec, opts: Table, serving: bool) -> Result<Read> {
    check(watch)?;
    let opts: Options = lua.from_value(Value::Table(opts))?;
    if opts.uid.is_empty() {
        return Err(Error::runtime("stream: uid is required"));
    }
    let limit = opts.limit.unwrap_or(100);
    if !(1..=100).contains(&limit) {
        return Err(Error::runtime("stream: limit must be 1..100"));
    }
    // A serving handler can relay a single large transcript record, including headers.
    let cap = if serving && limit == 1 && !opts.headers_only {
        17 << 20
    } else {
        256 << 10
    };
    let max_bytes = opts.max_bytes.unwrap_or(cap);
    if !(1..=cap).contains(&max_bytes) {
        return Err(Error::runtime(format!("stream: maxBytes must be 1..{cap}")));
    }
    Ok(Read {
        uid: opts.uid,
        after: opts.after,
        limit,
        max_bytes,
        headers_only: opts.headers_only,
        follow: false,
    })
}

pub enum ReadPage {
    Records(Page),
    Gone(Option<u64>),
}

/// Check this slot's parent synchronously so the transaction can retain it before
/// the records request yields. The UID also fences replacement between the reads.
pub fn fetch<'a>(
    api: &'a Api<Object>,
    key: &'a Key,
    read: &'a Read,
    object: Option<&serde_json::Value>,
) -> impl Future<Output = tenon_client::Result<ReadPage>> + use<'a> {
    let live = object.is_some_and(|o| {
        o["metadata"]["uid"] == read.uid && o["metadata"]["deletionTimestamp"].is_null()
    });
    async move {
        if !live {
            return Ok(ReadPage::Gone(None));
        }
        match api.records(key, read).await {
            Ok(page) => Ok(ReadPage::Records(page)),
            Err(e) if matches!(e.code, 404 | 410) => {
                Ok(ReadPage::Gone(e.details["earliest"].as_u64()))
            }
            Err(e) => Err(e),
        }
    }
}

pub fn value(lua: &Lua, page: ReadPage) -> Result<Value> {
    let out = lua.create_table()?;
    let page = match page {
        ReadPage::Records(p) => p,
        ReadPage::Gone(earliest) => {
            out.raw_set("code", 410)?;
            out.raw_set("earliest", earliest)?;
            return Ok(Value::Table(out));
        }
    };
    let records = lua.create_table_with_capacity(page.records.len(), 0)?;
    records.set_metatable(Some(lua.array_metatable()))?;
    for (i, record) in page.records.into_iter().enumerate() {
        let item = lua.create_table_with_capacity(0, 4)?;
        item.raw_set("position", record.position)?;
        item.raw_set("timestamp", record.timestamp)?;
        item.raw_set("headers", lua.to_value_with(&record.headers, OPTS)?)?;
        item.raw_set("payload", lua.create_string(&record.payload)?)?;
        records.raw_set(i + 1, item)?;
    }
    out.raw_set("records", records)?;
    out.raw_set("next", page.next)?;
    out.raw_set("earliest", page.earliest)?;
    out.raw_set("latest", page.latest)?;
    out.raw_set("sealed", page.sealed)?;
    Ok(Value::Table(out))
}

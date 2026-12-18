//! Explicit, single-scope transactions for fleet scripts.
use crate::lua::{OPTS, json};
use crate::stream;
use mlua::{
    Error, IntoLuaMulti, Lua, LuaSerdeExt, MultiValue, Result, Table, UserData, UserDataMethods,
    Value as Lv, Variadic,
};
use std::collections::HashMap;
use std::sync::Arc;
use tenon_client::{Api, Client, Key, Object, Read, Transaction, runtime::WatchSpec};

struct Scoped {
    client: Client,
    tx: Transaction,
    resources: Arc<HashMap<String, WatchSpec>>,
    serving: bool,
}

pub fn install(lua: &Lua, client: Client, watches: &[WatchSpec], serving: bool) -> Result<()> {
    let resources = Arc::new(HashMap::from_iter(
        watches.iter().map(|w| (w.name.clone(), w.clone())),
    ));
    let scope = move |uid: String| {
        let client = if uid.is_empty() {
            client.platform()
        } else {
            client.tenant(&uid)
        };
        Scoped {
            tx: client.begin(),
            client,
            resources: resources.clone(),
            serving,
        }
    };
    let open = scope.clone();
    let begin = lua.create_function(move |_, uid: String| Ok(open(uid)))?;
    // A failed read still raises, so scripts cannot mistake it for an absent
    // object. Only errors originating in the client carry a request status.
    let status = lua.create_function(|_, value: Lv| {
        let error = value
            .as_error()
            .and_then(|e| e.downcast_ref::<tenon_client::Error>());
        Ok((error.map(|e| e.code), error.map(|e| e.reason.clone())))
    })?;
    lua.globals().set("request_status", status)?;
    crate::fleet::register(lua, || {
        begin.call::<()>("")?;
        // Appends are independent writes, never part of an object transaction.
        let append = lua.create_async_function(
            move |lua, (uid, name, k, opts): (String, String, String, Table)| {
                let scope = scope(uid);
                async move {
                    let batch = stream::batch(&lua, scope.resource(&name)?, opts)?;
                    let api = scope.api(&name)?;
                    let _permit = permit(&lua).await?;
                    match api.append(&key(&k)?, &batch).await {
                        Ok(r) => lua.to_value_with(&r, OPTS)?.into_lua_multi(&lua),
                        Err(e) => (Lv::Nil, if e.code == 0 { 503 } else { e.code }, e.message)
                            .into_lua_multi(&lua),
                    }
                }
            },
        )?;
        lua.globals().set("append", append)
    })?;
    lua.globals().set("begin", begin)
}

async fn permit(lua: &Lua) -> Result<Option<tokio::sync::OwnedSemaphorePermit>> {
    let lease = lua
        .app_data_ref::<Option<tenon_client::runtime::Lease>>()
        .and_then(|l| l.clone());
    match lease {
        Some(lease) => Ok(Some(
            lease
                .write()
                .await
                .ok_or_else(|| Error::runtime("lost lease"))?,
        )),
        None => Ok(None),
    }
}

/// Fleet watch keys include a tenant prefix. Only begin chooses the tenant.
fn key(s: &str) -> Result<Key> {
    let (ns, name) = s.split_once('/').unwrap_or(("", s));
    if name.is_empty() || name.contains('/') || s.starts_with('/') || s.contains(':') {
        return Err(Error::runtime(format!(
            "expected name or namespace/name, got {s:?}"
        )));
    }
    Ok((ns.into(), name.into()))
}

impl Scoped {
    fn resource(&self, name: &str) -> Result<&WatchSpec> {
        self.resources
            .get(name)
            .ok_or_else(|| Error::runtime(format!("no resource named {name:?}")))
    }

    fn api(&self, name: &str) -> Result<Api<Object>> {
        let w = self.resource(name)?;
        Ok(Api::new(&self.client, &w.api_version, &w.resource))
    }

    async fn reads(
        &mut self,
        lua: &Lua,
        gets: &[(Api<Object>, Key)],
        stream: Option<(usize, tenon_client::stream::Read)>,
    ) -> Result<MultiValue> {
        fn get((api, key): &(Api<Object>, Key)) -> Read<'_> {
            Read::get(api, key)
        }
        let (mut values, page) = self
            .tx
            .reads_with(gets.iter().map(get), |rows| -> Result<_> {
                let mut page = None;
                let mut values = MultiValue::with_capacity(rows.len());
                for (i, row) in rows.iter().enumerate() {
                    if let Some((at, read)) = &stream
                        && i == *at
                    {
                        let (api, key) = &gets[i];
                        page = Some((i, stream::fetch(api, key, read, row.as_ref())));
                        values.push_back(Lv::Nil);
                    } else {
                        values.push_back(lua.to_value_with(row, OPTS)?);
                    }
                }
                Ok((values, page))
            })
            .await
            .map_err(Error::external)??;
        if let Some((at, fetch)) = page {
            values[at] = stream::value(lua, fetch.await.map_err(Error::runtime)?)?;
        }
        Ok(values)
    }
}

impl UserData for Scoped {
    fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
        methods.add_async_method_mut(
            "get",
            |lua, mut this, (name, k): (String, String)| async move {
                let get = (this.api(&name)?, key(&k)?);
                this.reads(&lua, &[get], None).await
            },
        );
        methods.add_async_method_mut(
            "reads",
            |lua, mut this, items: Variadic<Table>| async move {
                let mut gets = Vec::with_capacity(items.len());
                let mut stream = None;
                for item in items {
                    let first = item.raw_get::<String>(1)?;
                    let (name, k) = match item.raw_len() {
                        2 => (first, item.raw_get::<String>(2)?),
                        4 if first == "stream" => {
                            if stream.is_some() {
                                return Err(Error::runtime("reads: at most one stream per call"));
                            }
                            let name = item.raw_get::<String>(2)?;
                            let read = stream::options(
                                &lua,
                                this.resource(&name)?,
                                item.raw_get(4)?,
                                this.serving,
                            )?;
                            stream = Some((gets.len(), read));
                            (name, item.raw_get(3)?)
                        }
                        _ => {
                            return Err(Error::runtime(
                                "reads: expected {watch, key} or {'stream', watch, key, options}",
                            ));
                        }
                    };
                    gets.push((this.api(&name)?, key(&k)?));
                }
                this.reads(&lua, &gets, stream).await
            },
        );
        methods.add_async_method_mut(
            "list",
            |lua, mut this, (name, index, values): (String, String, Variadic<Lv>)| async move {
                let api = this.api(&name)?;
                let values = values
                    .into_iter()
                    .map(|v| json(&lua, v))
                    .collect::<Result<Vec<_>>>()?;
                let items = this
                    .tx
                    .list(&api, &index, values)
                    .await
                    .map_err(Error::external)?;
                lua.to_value_with(&items, OPTS)
            },
        );
        methods.add_method_mut("create", |lua, this, (name, obj): (String, Lv)| {
            let api = this.api(&name)?;
            let obj = serde_json::from_value(json(lua, obj)?).map_err(Error::runtime)?;
            this.tx.create(&api, &obj).map_err(Error::runtime)
        });
        methods.add_method_mut(
            "expect",
            |_, this, (name, k, rv): (String, String, String)| {
                this.tx
                    .expect(&this.api(&name)?, &key(&k)?, &rv)
                    .map_err(Error::runtime)
            },
        );
        methods.add_method_mut(
            "patch",
            |lua, this, (name, k, patch): (String, String, Lv)| {
                this.tx
                    .patch(&this.api(&name)?, &key(&k)?, json(lua, patch)?)
                    .map_err(Error::runtime)
            },
        );
        methods.add_method_mut("delete", |_, this, (name, k): (String, String)| {
            this.tx
                .delete(&this.api(&name)?, &key(&k)?)
                .map_err(Error::runtime)
        });
        methods.add_async_method_once("commit", |lua, this, ()| async move {
            let _permit = permit(&lua).await?;
            match this.tx.commit().await {
                Ok(()) => true.into_lua_multi(&lua),
                Err(e) => (false, e.code).into_lua_multi(&lua),
            }
        });
    }
}

#[cfg(test)]
#[path = "../tests/unit/scoped.rs"]
mod tests;

//! An independent, idempotent instruction, never a buffered Sandbox patch.
use mlua::{Error, Lua, LuaSerdeExt, Result, Value as Lv};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tenon_client::{Bytes, Client, Method, runtime::WatchSpec};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Answer {
    request: String,
    option: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Intent {
    uid: String,
    revision: i64,
    id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    prompt: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cancel: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    answer: Option<Answer>,
}

pub struct Request {
    client: Client,
    path: String,
    body: Bytes,
    receipt: Value,
}

impl Request {
    pub fn new(lua: &Lua, watches: &[(WatchSpec, Client)], args: &[Lv]) -> Result<Self> {
        let [Lv::String(w), Lv::String(k), Lv::Table(input)] = args else {
            return Err(Error::runtime("steer: expected watch, key and instruction"));
        };
        let w = w.to_str()?;
        let Some((watch, client)) = watches.iter().find(|(spec, _)| spec.name == *w) else {
            return Err(Error::runtime("steer: expected a local Sandbox watch"));
        };
        let k = k.to_str()?;
        let (ns, name) = crate::lua::url_key(&k)?;
        if !watch.namespace.is_empty() && watch.namespace != ns {
            return Err(Error::runtime("steer: wrong watch namespace"));
        }
        let intent: Intent = lua.from_value(Lv::Table(input.clone()))?;
        let valid = match (&intent.prompt, intent.cancel, &intent.answer) {
            (Some(s), None, None) => !s.trim().is_empty() && s.len() <= 32768,
            (None, Some(n), None) => n >= 0,
            // All pending requests and options together fit in 64 KiB on the server.
            (None, None, Some(a)) => a.request.len() + a.option.len() <= 64 << 10,
            _ => false,
        };
        if !valid
            // Don't silently drop explicit null fields when serializing the intent.
            || input.pairs::<Lv, Lv>().take(5).count() != 4
            || intent.uid.trim().is_empty()
            || intent.uid.len() > 253
            || intent.id.trim().is_empty()
            || intent.id.len() > 128
            || !(0..i64::MAX).contains(&intent.revision)
        {
            return Err(Error::runtime(
                "steer: expected uid, revision, id and one prompt, cancel or answer",
            ));
        }
        // Snapshot before yielding; never fill in a newer revision on retry.
        let body = serde_json::to_vec(&intent).map_err(Error::runtime)?;
        Ok(Self {
            client: client.clone(),
            path: format!("/apis/compute.tenon.io/v1alpha1/namespaces/{ns}/sandboxes/{name}/steer"),
            body: body.into(),
            receipt: json!({"id":intent.id, "revision":intent.revision + 1}),
        })
    }

    pub fn bytes(&self) -> usize {
        self.path.len() + self.body.len()
    }

    pub async fn send(self) -> Vec<Option<Value>> {
        let (code, message) = match self
            .client
            .call::<Value>(Method::POST, &self.path, "application/json", self.body)
            .await
        {
            Ok(r) if r["id"] == self.receipt["id"] && r["revision"] == self.receipt["revision"] => {
                return vec![Some(self.receipt)];
            }
            Ok(_) => (502, "invalid steering receipt".into()),
            Err(e) => (if e.code == 0 { 503 } else { e.code }, e.message),
        };
        vec![None, Some(code.into()), Some(message.into())]
    }
}

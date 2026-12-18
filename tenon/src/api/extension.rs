//! Subresources are installed by the operator, never by tenant definitions.
use super::*;
use std::net::SocketAddr;
use tenon_client::proxy::{Tls, forward};

#[derive(serde::Deserialize)]
struct Route {
    address: SocketAddr,
    verbs: Vec<String>,
}

pub struct Extensions {
    tls: tokio_rustls::TlsConnector,
    routes: BTreeMap<String, Route>,
}

impl Extensions {
    pub fn load(path: &str) -> Result<Self, String> {
        #[derive(serde::Deserialize)]
        struct Config {
            tls: Tls,
            routes: BTreeMap<String, Route>,
        }
        let data = std::fs::read(path).map_err(|e| e.to_string())?;
        let Config { tls, routes } = serde_json::from_slice(&data).map_err(|e| e.to_string())?;
        for (key, route) in &routes {
            if key == "tenon.io/v1/tenonstreams/records"
                || key.split('/').count() != 4
                || key.split('/').any(|s| !obj::valid_name(s))
                || route.verbs.is_empty()
                || route.verbs.iter().any(|v| !matches!(v.as_str(), "get" | "create"))
            {
                return Err(format!("invalid extension route {key}"));
            }
        }
        Ok(Self { tls: tls.client().map_err(|e| e.to_string())?, routes })
    }

    pub(super) fn discover(&self, gv: &str, resources: &mut Vec<Value>) {
        for (path, route) in &self.routes {
            let (parent, sub) = path.rsplit_once('/').unwrap();
            let (version, plural) = parent.rsplit_once('/').unwrap();
            if version == gv
                && let Some(p) = resources.iter().find(|p| p["name"] == plural)
            {
                resources.push(json!({"name":format!("{plural}/{sub}"), "singularName":"",
                    "kind":p["kind"], "namespaced":p["namespaced"], "verbs":route.verbs}));
            }
        }
    }
}

pub(super) async fn serve(api: &Api, r: &mut Req, target: Target<'_>, sub: &str) -> Resp {
    let (g, v, ns, p, name, namespaced) = target;
    let name = name.unwrap();
    let missing = || ApiError::not_found("subresource", sub);
    let ext = api.server.extensions.as_ref().ok_or_else(missing)?;
    if [g, v, p, name, sub].into_iter().any(|s| !obj::valid_name(s))
        || namespaced && !obj::valid_name(ns)
        || r.q.contains_key("dryRun")
        || r.watch
        || api.aggregate
    {
        return Err(ApiError::bad_request("invalid extension request"));
    }
    let resource = format!("{p}/{sub}");
    let route = ext.routes.get(&format!("{g}/{v}/{resource}")).ok_or_else(missing)?;
    let verb = match r.method {
        Method::GET => "get",
        Method::POST => "create",
        _ => return Err(missing()),
    };
    let res = api.resolve(g, v, p)?;
    if namespaced != res.namespaced || !route.verbs.iter().any(|s| s == verb) {
        return Err(missing());
    }
    let ctx = api.ctx(std::mem::take(&mut r.ident), &res, v);
    if !ctx.rbac.may(&ctx.ident, verb, g, &resource, ns) {
        return Err(ApiError::forbidden("subresource access denied"));
    }
    let record = api.store.get(&res.key(ns, name).data()).await?;
    let o = record
        .as_ref()
        .filter(|r| res.accepts(r))
        .and_then(obj::Record::raw)
        .ok_or_else(|| ApiError::not_found(p, name))?
        .get();
    ctx.authorize(&crate::authz::Request {
        verb,
        api_group: g,
        resource: &resource,
        namespace: ns,
        name: Some(name),
        selector_eq: &[],
        old: Some(o),
        new: Some(o),
    })?;
    if !o["metadata"]["deletionTimestamp"].is_null() {
        return Err(ApiError::conflict("parent is deleting"));
    }
    // Only the authenticated scope and stored object supply routing authority.
    let uid = o["metadata"]["uid"].as_str().ok_or_else(missing)?;
    let scope = if namespaced { format!("namespaces/{ns}/") } else { String::new() };
    let mut path =
        format!("/tenants/{}/objects/{uid}/apis/{g}/{v}/{scope}{p}/{name}/{sub}", res.tenant);
    if let Some(q) = &r.query {
        path.push('?');
        path.push_str(q);
    }
    let body = r.read(api).await?;
    let mut req = Request::builder()
        .method(&r.method)
        .uri(path)
        .body(body)
        .map_err(|_| ApiError::bad_request("invalid extension URI"))?;
    *req.headers_mut() = std::mem::take(&mut r.headers);
    // The backend may already have executed a POST. Do not advertise a safe retry.
    forward(&ext.tls, route.address, req)
        .await
        .map_err(|_| ApiError::new(504, "Timeout", "extension outcome unknown"))
}

//! Pin the BlipNodeNetwork and host identities. Publish each validated local
//! projection and its matching grants together, including across activations.

use std::collections::BTreeMap;
use std::error::Error;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tenon_client::{Api, Client, Event, Meta, Resource};
use tokio::sync::{Notify, watch};
use tokio::time::{sleep, timeout};

use crate::net::Mesh;

#[derive(Debug, Deserialize, Serialize)]
pub struct Network {
    metadata: Meta,
    pub spec: Policy,
    status: Status,
}

impl Resource for Network {
    fn meta(&self) -> &Meta {
        &self.metadata
    }
}

#[derive(Debug, Deserialize, Serialize, PartialEq)]
pub struct Policy {
    pub generation: String,
    pub host: Host,
    pub peers: Vec<Remote>,
    pub tenants: Vec<Tenant>,
    pub managed: Vec<(u32, u32)>,
    pub hosts: Vec<(u32, u32)>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
pub struct Host {
    pub name: String,
    pub uid: String,
    pub address: Ipv4Addr,
}

#[derive(Debug, Deserialize, Serialize, PartialEq)]
pub struct Remote {
    pub name: String,
    pub address: Ipv4Addr,
    pub endpoint: SocketAddrV4,
}

#[derive(Debug, Deserialize, Serialize, PartialEq)]
pub struct Tenant {
    pub networks: BTreeMap<String, String>,
    pub egress: Egress,
    pub peer: Option<Peer>,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub enum Egress {
    MeshOnly,
    Internet,
    Peer,
    Isolated,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Peer {
    pub public_key: String,
    pub endpoint: SocketAddrV4,
}

#[derive(Debug, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Status {
    pub public_key: String,
    pub keys: Vec<String>,
}

pub struct Projection {
    pub mesh: Arc<Mesh>,
    pub status: Option<Arc<Status>>,
}

pub type Grants = watch::Receiver<Projection>;

pub fn covers(ranges: &[(u32, u32)], first: u32, last: u32) -> bool {
    let i = ranges.partition_point(|&(_, end)| end < first);
    ranges.get(i).is_some_and(|&(a, b)| a <= first && last <= b)
}

impl Policy {
    // Enrollment is additive. A new root can add pools or change the probe
    // graph, but cannot reassign a live tap, gateway or reserved destination.
    fn extends(&self, old: &Self) -> bool {
        let tenants: BTreeMap<_, _> = self
            .tenants
            .iter()
            .filter_map(|t| Some((t.networks.get(&self.host.name)?, t)))
            .collect();
        let retained = |t: &Tenant| {
            let Some(next) = tenants.get(&t.networks[&old.host.name]) else {
                return false;
            };
            t.egress == next.egress
                && t.peer == next.peer
                && (matches!(t.egress, Egress::Peer | Egress::Isolated)
                    || t.networks
                        .iter()
                        .all(|(h, n)| next.networks.get(h) == Some(n)))
        };
        let remotes: BTreeMap<_, _> = self.peers.iter().map(|h| (&h.name, h)).collect();
        self.host == old.host
            && self.generation != old.generation
            && old
                .peers
                .iter()
                .all(|h| remotes.get(&h.name).is_none_or(|r| *r == h))
            && old.tenants.iter().all(retained)
            && old
                .managed
                .iter()
                .all(|&(a, b)| covers(&self.managed, a, b))
            && old.hosts.iter().all(|&(a, b)| covers(&self.hosts, a, b))
    }
}

fn api(client: &Client) -> Api<Network> {
    Api::new(&client.platform(), crate::API_VERSION, "blipnodenetworks")
}

pub async fn load(client: &Client, node: &str) -> Result<Network, Box<dyn Error>> {
    let api = api(client);
    loop {
        match api.get("", node).await {
            Ok(o) if o.valid(node) => return Ok(o),
            Ok(_) => return Err(format!("invalid or deleting BlipNodeNetwork {node}").into()),
            Err(e) if matches!(e.code, 0 | 403 | 404 | 429 | 500..=599) => {
                eprintln!("waiting for BlipNodeNetwork {node}: {e}");
            }
            Err(e) => return Err(e.into()),
        }
        sleep(Duration::from_secs(5)).await;
    }
}

impl Network {
    fn valid(&self, node: &str) -> bool {
        let m = &self.metadata;
        m.name == node
            && m.namespace.is_empty()
            && !m.uid.is_empty()
            && m.deletion_timestamp.is_empty()
            && m.labels.get(crate::NODE).is_some_and(|n| n == node)
            && self.spec.host.name == node
            && !self.spec.host.uid.is_empty()
            && !self.spec.generation.is_empty()
            && self.status.keys.len() == self.spec.peers.len()
    }

    // A normal informer intentionally retains its cache on disconnect. A key
    // grant must instead disappear until a complete fresh snapshot arrives.
    pub fn watch(
        mut self,
        client: &Client,
        agent: bool,
        ifaces: Arc<Notify>,
    ) -> Result<Grants, String> {
        let api = api(client);
        let selector = format!("{}={}", crate::NODE, self.metadata.name);
        let (send, recv) = watch::channel(Projection {
            mesh: Arc::new(Mesh::new(&self.spec, agent)?),
            status: None,
        });
        tokio::spawn(async move {
            let mut watermark = self.metadata.resource_version.parse().unwrap_or_default();
            loop {
                let follow = async {
                    let mut stream = api.watch("", &selector, "", false).await?;
                    let mut replay = Replay::default();
                    while let Some(event) =
                        timeout(Duration::from_secs(30), stream.next()).await??
                    {
                        if replay.accept(&mut self, event, &mut watermark, &send, agent)? {
                            ifaces.notify_one();
                        }
                    }
                    Ok::<_, Box<dyn Error + Send + Sync>>(())
                };
                tokio::select! {
                    _ = send.closed() => return,
                    result = follow => if let Err(e) = result {
                        eprintln!("blip: network watch: {e}");
                    },
                }
                send.send_if_modified(|old| old.status.take().is_some());
                sleep(Duration::from_millis(300)).await;
            }
        });
        Ok(recv)
    }
}

#[derive(Default)]
struct Replay {
    live: bool,
    current: Option<Network>,
}

impl Replay {
    fn accept(
        &mut self,
        pin: &mut Network,
        event: Event<Network>,
        watermark: &mut u64,
        send: &watch::Sender<Projection>,
        agent: bool,
    ) -> Result<bool, String> {
        let m = match &event {
            Event::Added(o) | Event::Modified(o) => &o.metadata,
            Event::Deleted(m) | Event::Bookmark(m) => m,
        };
        // Initial rows need not be ordered. Only the final bookmark may
        // advance the watermark; never reinstall a key from a stale replay.
        if self.live || event.initial_end() {
            let rv = m
                .resource_version
                .parse()
                .map_err(|_| "invalid network revision")?;
            if rv < *watermark {
                return Err("stale network snapshot".into());
            }
            if self.live && rv == *watermark {
                return Ok(false);
            }
            *watermark = rv;
        }
        match event {
            Event::Bookmark(_) if event.initial_end() => self.live = true,
            Event::Bookmark(_) => return Ok(false),
            _ if m.name != pin.metadata.name => return Ok(false),
            Event::Added(o) | Event::Modified(o) => {
                self.current = (o.valid(&pin.metadata.name) && o.metadata.uid == pin.metadata.uid)
                    .then_some(o);
            }
            Event::Deleted(_) => self.current = None,
        }
        if !self.live {
            return Ok(false);
        }
        let Some(o) = self.current.take() else {
            send.send_if_modified(|old| old.status.take().is_some());
            return Ok(false);
        };
        let changed = o.spec != pin.spec;
        if !changed {
            send.send_modify(|p| p.status = Some(Arc::new(o.status)));
            return Ok(false);
        }
        let mesh = if o.spec.extends(&pin.spec) {
            Mesh::new(&o.spec, agent)
        } else {
            Err("cannot replace active fabric policy".into())
        };
        match mesh {
            Ok(mesh) => {
                pin.spec = o.spec;
                send.send_replace(Projection {
                    mesh: Arc::new(mesh),
                    status: Some(Arc::new(o.status)),
                });
                Ok(true)
            }
            Err(e) => {
                eprintln!("blip: network projection: {e}");
                send.send_if_modified(|old| old.status.take().is_some());
                Ok(false)
            }
        }
    }
}

#[cfg(test)]
#[path = "../tests/unit/fabric.rs"]
mod tests;

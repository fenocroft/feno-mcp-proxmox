mod api;
mod events;
mod protection;
mod schema;
mod tasks;

use std::{env, path::Path, sync::LazyLock, time::Duration};

use anyhow::{Context, Result, bail, ensure};
use api::{Api, HttpError, Pbs, Source};
pub use api::{Endpoint, PbsEndpoint};
use feno_plugin_sdk::{ToolPlugin, events::CursorCodec};
use futures_util::{StreamExt, stream};
pub use protection::{HostEnvironment, HostHints, Protection};
use regex::Regex;
use reqwest::{Method, StatusCode};
pub use schema::tools;
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Map, Value, json};

const PARALLEL_REQUESTS: usize = 8;

pub struct Proxmox {
    pve: Api,
    pbs: Option<Pbs>,
    protected: Protection,
    cursors: CursorCodec,
}

impl Proxmox {
    pub fn from_env() -> Result<Self> {
        let pve_url = env::var("PROXMOX_URL").context("PROXMOX_URL is required")?;
        let pve_token = env::var("PROXMOX_API_TOKEN").context("PROXMOX_API_TOKEN is required")?;
        let pve_ca = optional_env("PROXMOX_CA_CERT_PATH")?;
        let pve_fingerprint = optional_env("PROXMOX_TLS_SHA256_FINGERPRINT")?;
        let pbs_url = optional_env("PBS_URL")?;
        let pbs_token = optional_env("PBS_API_TOKEN")?;
        let pbs_ca = optional_env("PBS_CA_CERT_PATH")?;
        let pbs_fingerprint = optional_env("PBS_TLS_SHA256_FINGERPRINT")?;
        let pbs_node = optional_env("PBS_NODE")?;
        let pbs = match (pbs_url.as_deref(), pbs_token.as_deref()) {
            (Some(url), Some(token)) => Some(PbsEndpoint {
                endpoint: Endpoint {
                    url,
                    token,
                    ca_cert_path: pbs_ca.as_deref().map(Path::new),
                    fingerprint: pbs_fingerprint.as_deref(),
                },
                node: pbs_node.as_deref(),
            }),
            (None, None) if pbs_ca.is_none() && pbs_fingerprint.is_none() && pbs_node.is_none() => {
                None
            }
            _ => bail!("PBS configuration requires both PBS_URL and PBS_API_TOKEN"),
        };
        let configured_key = optional_env("PROXMOX_CURSOR_KEY")?;
        let mut random_key = [0; 32];
        let key = match &configured_key {
            Some(key) => key.as_bytes(),
            None => {
                getrandom::fill(&mut random_key)
                    .map_err(|_| anyhow::anyhow!("could not generate event cursor key"))?;
                &random_key
            }
        };
        Self::new(
            Endpoint {
                url: &pve_url,
                token: &pve_token,
                ca_cert_path: pve_ca.as_deref().map(Path::new),
                fingerprint: pve_fingerprint.as_deref(),
            },
            pbs,
            Protection::discover(
                &optional_env("PROXMOX_PROTECTED_VMIDS")?.unwrap_or_default(),
                optional_env("PROXMOX_SELF_VMID")?.as_deref(),
            )?,
            key,
        )
    }

    pub fn new(
        pve: Endpoint<'_>,
        pbs: Option<PbsEndpoint<'_>>,
        protected: Protection,
        key: &[u8],
    ) -> Result<Self> {
        let pve = Api::new(pve, Source::Pve)?;
        let pbs = pbs.map(Pbs::new).transpose()?;
        let scope = json!([
            pve.base.as_str(),
            pbs.as_ref()
                .map(|pbs| (pbs.api.base.as_str(), pbs.configured_node()))
        ]);
        Ok(Self {
            pve,
            pbs,
            protected,
            cursors: CursorCodec::new(key)?.scoped(scope.to_string()),
        })
    }

    async fn resources(&self, kind: Option<&str>) -> Result<Vec<Value>> {
        let filter: Vec<_> = kind.map(|kind| ("type", kind)).into_iter().collect();
        self.pve.get(&["cluster", "resources"], &filter).await
    }

    async fn summary(&self) -> Result<Value> {
        let (resources, quorum, pbs_storage) = tokio::join!(
            self.resources(None),
            self.pve.get::<Vec<Value>>(&["cluster", "status"], &[]),
            self.pbs_storage(),
        );
        let resources = resources?;
        let storage = pve_storage(&resources);
        let nodes = stream::iter(resources.into_iter().filter(|r| r["type"] == "node"))
            .map(|node| async move {
                let name = node["node"].as_str().context("PVE node missing name")?;
                valid_name(name)?;
                let mut summary = json!({
                    "node": name, "status": node["status"], "cpu_pct": percent(&node["cpu"]),
                    "mem_used": node["mem"], "mem_max": node["maxmem"], "loadavg": null
                });
                if node["status"] != "offline" {
                    match self.pve.get::<Value>(&["nodes", name, "status"], &[]).await {
                        Ok(status) => {
                            if let Some(cpu) = percent(&status["cpu"]) {
                                summary["cpu_pct"] = json!(cpu);
                            }
                            for (key, value) in [
                                ("mem_used", &status["memory"]["used"]),
                                ("mem_max", &status["memory"]["total"]),
                            ] {
                                if value.is_number() {
                                    summary[key] = value.clone();
                                }
                            }
                            if let Some(load) = status["loadavg"].as_array() {
                                summary["loadavg"] =
                                    json!(load.iter().take(3).map(number).collect::<Vec<_>>());
                            }
                        }
                        Err(error) => summary["status_error"] = json!(error.to_string()),
                    }
                }
                Ok(summary)
            })
            .buffered(PARALLEL_REQUESTS)
            .collect::<Vec<Result<Value>>>()
            .await
            .into_iter()
            .collect::<Result<Vec<_>>>()?;
        let quorum = match quorum {
            Ok(rows) => rows
                .iter()
                .find(|row| row["type"] == "cluster")
                .map(|row| json!(fields(row, &["name", "quorate", "nodes", "version"])))
                .unwrap_or(Value::Null),
            Err(error) => json!({"error":error.to_string()}),
        };
        let pbs_storage = match pbs_storage {
            Ok(datastores) => json!(datastores),
            Err(error) => json!({"error":error.to_string()}),
        };
        Ok(json!({"nodes":nodes, "quorum":quorum, "storage":storage, "pbs_datastores":pbs_storage}))
    }

    async fn pbs_storage(&self) -> Result<Vec<Value>> {
        let Some(pbs) = &self.pbs else {
            return Ok(vec![]);
        };
        let stores: Vec<Value> = pbs.api.get(&["admin", "datastore"], &[]).await?;
        stream::iter(stores)
            .map(|row| async move {
                let store = row["store"]
                    .as_str()
                    .context("PBS datastore missing name")?;
                valid_name(store)?;
                let status: Value = pbs
                    .api
                    .get(&["admin", "datastore", store, "status"], &[])
                    .await?;
                Ok(json!({
                    "source":"pbs", "storage":store, "status":row["maintenance"],
                    "used_bytes":status["used"], "total_bytes":status["total"],
                    "used_pct":usage(&status["used"], &status["total"])
                }))
            })
            .buffered(PARALLEL_REQUESTS)
            .collect::<Vec<Result<Value>>>()
            .await
            .into_iter()
            .collect()
    }

    async fn list(&self, args: ListArgs) -> Result<Value> {
        if let Some(node) = &args.node {
            valid_name(node)?;
        }
        if let Some(tag) = &args.tag {
            valid_name(tag)?;
        }
        let guests = self.resources(Some("vm")).await?;
        let mut rows: Vec<_> = guests
            .iter()
            .filter(|row| {
                is_guest(row)
                    && args.node.as_deref().is_none_or(|node| row["node"] == node)
                    && (args.kind == GuestFilter::All || row["type"] == args.kind.name())
                    && (args.status == StatusFilter::All || row["status"] == args.status.name())
                    && args
                        .tag
                        .as_deref()
                        .is_none_or(|tag| tags(row).any(|actual| actual.eq_ignore_ascii_case(tag)))
            })
            .collect();
        rows.sort_by_key(|row| row["vmid"].as_u64());
        Ok(json!({
            "columns":["vmid","type","name","node","status","cpu_pct","mem_used","mem_max","uptime","tags","lock"],
            "guests":rows.into_iter().map(|row| json!([
                row["vmid"], row["type"], row["name"], row["node"], row["status"], percent(&row["cpu"]),
                row["mem"], row["maxmem"], row["uptime"], row["tags"], row["lock"],
            ])).collect::<Vec<_>>()
        }))
    }

    async fn config(&self, target: &Guest) -> Result<Value> {
        let id = target.vmid.to_string();
        let config: Value = self
            .pve
            .get(
                &["nodes", &target.node, target.kind.name(), &id, "config"],
                &[("current", "1")],
            )
            .await?;
        ensure!(config.is_object(), "invalid guest configuration");
        Ok(config)
    }

    async fn inspect(&self, target: Guest) -> Result<Value> {
        target.validate()?;
        let vmid = target.vmid.to_string();
        let base = ["nodes", &target.node, target.kind.name(), &vmid];
        let snapshot_path = [base.as_slice(), &["snapshot"]].concat();
        let agent_path = [base.as_slice(), &["agent", "network-get-interfaces"]].concat();
        let (config, snapshots, ips) = tokio::join!(
            self.config(&target),
            self.pve.get::<Vec<Value>>(&snapshot_path, &[]),
            async {
                if target.kind == Kind::Qemu {
                    self.pve.get::<Value>(&agent_path, &[]).await.ok()
                } else {
                    None
                }
            }
        );
        let config = config?;
        let config_fields = [
            "name", "hostname", "cores", "sockets", "vcpus", "memory", "balloon", "swap", "boot",
            "bootdisk", "onboot", "startup", "lock", "tags", "ostype", "agent",
        ];
        static DEVICE: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(
                r"^(?:(?:ide|sata|scsi|virtio|unused|mp|net)[0-9]+|rootfs|efidisk0|tpmstate0)$",
            )
            .expect("valid guest device regex")
        });
        let config: Map<String, Value> = config
            .as_object()
            .expect("validated object")
            .iter()
            .filter(|(key, value)| {
                (config_fields.contains(&key.as_str()) || DEVICE.is_match(key))
                    && !value.is_object()
                    && !value.is_array()
            })
            .map(|(key, value)| (key.clone(), self.safe_scalar(value, 1024)))
            .collect();
        let snapshots: Vec<_> = snapshots?
            .into_iter()
            .map(|row| {
                let mut snapshot =
                    fields(&row, &["name", "parent", "snaptime", "vmstate", "running"]);
                if let Some(description) = row.get("description") {
                    snapshot.insert("description".into(), self.safe_scalar(description, 512));
                }
                snapshot
            })
            .collect();
        let ips = ips.and_then(|ips| {
            Some(
                ips["result"]
                    .as_array()?
                    .iter()
                    .flat_map(|interface| {
                        interface["ip-addresses"].as_array().into_iter().flatten()
                    })
                    .filter_map(|ip| {
                        let address = ip["ip-address"]
                            .as_str()?
                            .parse::<std::net::IpAddr>()
                            .ok()?;
                        Some(json!({"address":address.to_string(),"prefix":ip["prefix"]}))
                    })
                    .collect::<Vec<_>>(),
            )
        });
        Ok(
            json!({"node":target.node,"kind":target.kind.name(),"vmid":target.vmid,
            "config":config,"agent_ips":ips,"snapshots":snapshots}),
        )
    }

    async fn power(&self, args: PowerArgs) -> Result<Value> {
        let target = args.target;
        target.validate()?;
        if self.protected.ids.contains(&target.vmid) {
            bail!("PROTECTED_GUEST_DENIED: VMID is protected");
        }
        if matches!(args.action, Action::Shutdown | Action::Reboot) {
            let self_vmid = self.resolve_self_vmid().await.context(
                "PROTECTED_GUEST_DENIED: host guest identity could not be resolved; set PROXMOX_SELF_VMID",
            )?;
            if self_vmid == Some(target.vmid) {
                bail!("PROTECTED_GUEST_DENIED: VMID runs this plugin");
            }
        }
        let config = self
            .config(&target)
            .await
            .context("PROTECTED_GUEST_DENIED: guest identity could not be verified")?;
        ensure!(
            config["tags"].is_null() || config["tags"].is_string(),
            "PROTECTED_GUEST_DENIED: guest tags could not be verified"
        );
        let name_key = if target.kind == Kind::Qemu {
            "name"
        } else {
            "hostname"
        };
        let name = config[name_key]
            .as_str()
            .filter(|name| valid_name(name).is_ok())
            .context("PROTECTED_GUEST_DENIED: guest name could not be verified")?;
        if self.protected.protected(name, &config) {
            bail!("PROTECTED_GUEST_DENIED: guest matches a protected identity");
        }
        let vmid = target.vmid.to_string();
        let action = args.action.name();
        // fenod applies require_approval before this call. No forceStop or hard-stop path.
        let upid: String = self
            .pve
            .request(
                Method::POST,
                &[
                    "nodes",
                    &target.node,
                    target.kind.name(),
                    &vmid,
                    "status",
                    action,
                ],
                &[],
            )
            .await?
            .data;
        tasks::upid_node(&upid)?;
        Ok(json!({"upid":upid,"vmid":target.vmid,"action":action,"state":"submitted"}))
    }

    async fn snapshot(&self, args: SnapshotArgs) -> Result<Value> {
        let target = args.target;
        target.validate()?;
        ensure!(
            (2..=32).contains(&args.snap_name.len())
                && args
                    .snap_name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_'),
            "invalid snapshot name"
        );
        ensure!(
            args.snap_name != "current",
            "current is a reserved snapshot name"
        );
        ensure!(
            !args.include_ram || target.kind == Kind::Qemu,
            "RAM snapshots require a QEMU guest"
        );
        let vmid = target.vmid.to_string();
        let mut form = vec![("snapname", args.snap_name.as_str())];
        if let Some(description) = &args.description {
            ensure!(
                description.len() <= 4096,
                "snapshot description is too long"
            );
            form.push(("description", description));
        }
        if args.include_ram {
            form.push(("vmstate", "1"));
        }
        // fenod applies require_approval before this call.
        let upid: String = self
            .pve
            .request(
                Method::POST,
                &["nodes", &target.node, target.kind.name(), &vmid, "snapshot"],
                &form,
            )
            .await?
            .data;
        let node = tasks::upid_node(&upid)?;
        let poll = async {
            loop {
                let status: Value = match self
                    .pve
                    .get(&["nodes", node, "tasks", &upid, "status"], &[])
                    .await
                {
                    Ok(status) => status,
                    Err(error)
                        if error
                            .downcast_ref::<HttpError>()
                            .is_some_and(|error| error.0 == StatusCode::NOT_FOUND) =>
                    {
                        // The task may not yet be visible on the node that accepted it.
                        tokio::time::sleep(Duration::from_secs(1)).await;
                        continue;
                    }
                    Err(error) => return Err(error),
                };
                match status["status"].as_str() {
                    Some("stopped") if status["exitstatus"] == "OK" => {
                        return Ok(("completed", None));
                    }
                    Some("stopped") => {
                        let error = status["exitstatus"]
                            .as_str()
                            .map(|text| self.redact(text, 512));
                        return Ok(("failed", error));
                    }
                    Some("running") => tokio::time::sleep(Duration::from_secs(1)).await,
                    _ => bail!("invalid snapshot task status"),
                }
            }
        };
        let (state, error) = match tokio::time::timeout(Duration::from_secs(60), poll).await {
            Ok(Ok(outcome)) => outcome,
            Ok(Err(error)) => ("unknown", Some(error.to_string())),
            Err(_) => ("pending", None),
        };
        Ok(
            json!({"upid":upid,"vmid":target.vmid,"snap_name":args.snap_name,"state":state,"error":error}),
        )
    }

    fn safe_scalar(&self, value: &Value, limit: usize) -> Value {
        if let Some(text) = value.as_str() {
            return json!(self.redact(text, limit));
        }
        value.clone()
    }

    fn redact(&self, text: &str, limit: usize) -> String {
        static SECRETS: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r#"(?i)(\b(?:PVEAPIToken|PBSAPIToken|[a-z0-9_-]*(?:password|passwd|secret|token|api[_-]?key))["']?\s*[:=]\s*)(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s,"']+)"#)
                .expect("valid credential regex")
        });
        static URL_AUTH: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r"(?i)([a-z][a-z0-9+.-]*://)[^/@\s]+:[^/@\s]+@")
                .expect("valid URL credential regex")
        });
        let text = self.pve.redact(text);
        let text = self
            .pbs
            .as_ref()
            .map_or(text.clone(), |pbs| pbs.api.redact(&text));
        let text = feno_plugin_sdk::redact_secrets(&text);
        let text = SECRETS.replace_all(&text, "${1}[REDACTED]");
        let text = URL_AUTH.replace_all(&text, "${1}[REDACTED]@");
        text[..text.floor_char_boundary(limit)].to_owned()
    }
}

#[feno_plugin_sdk::async_trait]
impl ToolPlugin for Proxmox {
    fn tools(&self) -> Vec<Value> {
        tools()
    }

    async fn call(&self, name: &str, arguments: Value) -> Result<Value> {
        match name {
            "cluster_and_node_summary" => {
                ensure!(
                    arguments.as_object().is_some_and(Map::is_empty),
                    "invalid arguments"
                );
                self.summary().await
            }
            "list_guests" => self.list(parse_args(arguments)?).await,
            "inspect_guest_and_snapshots" => self.inspect(parse_args(arguments)?).await,
            "get_task_or_backup_log" => self.task_log(parse_args(arguments)?).await,
            "create_snapshot" => self.snapshot(parse_args(arguments)?).await,
            "manage_guest_power" => self.power(parse_args(arguments)?).await,
            _ => bail!("unknown Proxmox tool"),
        }
    }
}

#[derive(Clone, Copy, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
enum Kind {
    Qemu,
    Lxc,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Self::Qemu => "qemu",
            Self::Lxc => "lxc",
        }
    }
}

#[derive(Default, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
enum GuestFilter {
    Qemu,
    Lxc,
    #[default]
    All,
}

impl GuestFilter {
    fn name(&self) -> &'static str {
        match self {
            Self::Qemu => "qemu",
            Self::Lxc => "lxc",
            Self::All => "all",
        }
    }
}

#[derive(Default, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
enum StatusFilter {
    Running,
    Stopped,
    #[default]
    All,
}

impl StatusFilter {
    fn name(&self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Stopped => "stopped",
            Self::All => "all",
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListArgs {
    node: Option<String>,
    #[serde(default)]
    kind: GuestFilter,
    #[serde(default)]
    status: StatusFilter,
    tag: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Guest {
    node: String,
    kind: Kind,
    vmid: u32,
}

impl Guest {
    fn validate(&self) -> Result<()> {
        valid_name(&self.node)?;
        valid_vmid(self.vmid)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SnapshotArgs {
    #[serde(flatten)]
    target: Guest,
    snap_name: String,
    description: Option<String>,
    #[serde(default)]
    include_ram: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PowerArgs {
    #[serde(flatten)]
    target: Guest,
    action: Action,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Action {
    Start,
    Shutdown,
    Reboot,
}

impl Action {
    fn name(&self) -> &'static str {
        match self {
            Self::Start => "start",
            Self::Shutdown => "shutdown",
            Self::Reboot => "reboot",
        }
    }
}

fn fields(value: &Value, keys: &[&str]) -> Map<String, Value> {
    keys.iter()
        .filter_map(|key| Some(((*key).into(), value.get(key)?.clone())))
        .collect()
}

fn number(value: &Value) -> Option<f64> {
    value
        .as_f64()
        .or_else(|| value.as_str()?.parse().ok())
        .filter(|v| v.is_finite())
}

fn integer(value: &Value) -> Option<u64> {
    value.as_u64().or_else(|| value.as_str()?.parse().ok())
}

fn percent(value: &Value) -> Option<f64> {
    number(value).map(|v| (v * 10_000.0).round() / 100.0)
}

fn usage(used: &Value, total: &Value) -> Option<f64> {
    let total = number(total).filter(|&v| v > 0.0)?;
    let used = number(used).filter(|&v| v >= 0.0)?;
    let used_pct = used / total * 100.0;
    used_pct.is_finite().then_some(used_pct)
}

fn pve_storage(resources: &[Value]) -> Vec<Value> {
    resources.iter().filter(|row| row["type"] == "storage").map(|row| json!({
        "source":"pve","node":row["node"],"storage":row["storage"],"plugin_type":row["plugintype"],
        "shared":row["shared"],"status":row["status"],"used_bytes":row["disk"],"total_bytes":row["maxdisk"],
        "used_pct":usage(&row["disk"], &row["maxdisk"]),
    })).collect()
}

fn is_guest(row: &Value) -> bool {
    matches!(row["type"].as_str(), Some("qemu" | "lxc"))
}

fn tags(row: &Value) -> impl Iterator<Item = &str> {
    row["tags"]
        .as_str()
        .unwrap_or_default()
        .split([';', ',', ' '])
        .filter(|s| !s.is_empty())
}

fn valid_name(name: &str) -> Result<()> {
    ensure!(
        name.len() <= 253
            && name
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphanumeric)
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte)),
        "invalid name"
    );
    Ok(())
}

fn valid_vmid(vmid: u32) -> Result<()> {
    ensure!((100..=999_999_999).contains(&vmid), "invalid VMID");
    Ok(())
}

fn parse_args<T: DeserializeOwned>(value: Value) -> Result<T> {
    ensure!(value.is_object(), "arguments must be an object");
    serde_json::from_value(value).map_err(|_| anyhow::anyhow!("invalid arguments"))
}

fn optional_env(name: &str) -> Result<Option<String>> {
    match env::var(name) {
        Ok(value) => Ok(Some(value)),
        Err(env::VarError::NotPresent) => Ok(None),
        Err(error) => Err(error).with_context(|| format!("invalid {name}")),
    }
}

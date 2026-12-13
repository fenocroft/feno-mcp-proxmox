use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result};
use feno_plugin_sdk::events::{
    CursorCodec, EventDescriptor, EventOccurrence, EventsPollPage, McpEventDeliveryMode,
    Sep3415Error, Sep3415EventSource, now_ms,
};
use futures_util::{StreamExt, stream};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

use crate::{
    Guest, Kind, PARALLEL_REQUESTS, Proxmox,
    api::Source,
    integer, is_guest, number, parse_args, pve_storage, tags,
    tasks::{failed, task_kind, upid_node},
    valid_name, valid_vmid,
};

const MAX_REPLAY_MS: u64 = 60 * 60 * 1000;
const TASK_OVERLAP_MS: u64 = 120_000;
const MAX_KEYS: usize = 500;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct TaskFilter {
    task_type: Option<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct GuestFilter {
    tag: Option<String>,
    #[serde(default)]
    ignore_vmids: BTreeSet<u32>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct StorageFilter {
    #[serde(default = "storage_threshold")]
    threshold_pct: u8,
}

fn storage_threshold() -> u8 {
    85
}

enum Filter {
    Task(TaskFilter),
    Guest(GuestFilter),
    Storage(StorageFilter),
}

impl Filter {
    fn parse(
        name: &str,
        args: &Value,
        base: &CursorCodec,
    ) -> Result<(Self, CursorCodec), Sep3415Error> {
        fn typed<T: serde::de::DeserializeOwned>(args: &Value) -> Result<T, Sep3415Error> {
            parse_args(args.clone())
                .map_err(|_| Sep3415Error::invalid_params("invalid event filter"))
        }

        let invalid = |_| Sep3415Error::invalid_params("invalid event filter");
        let (filter, scope) = match name {
            "task.failed" => {
                let filter: TaskFilter = typed(args)?;
                if let Some(task_type) = &filter.task_type {
                    valid_name(task_type).map_err(invalid)?;
                }
                let scope = json!([name, filter]);
                (Self::Task(filter), scope)
            }
            "guest.unexpected_stop" => {
                let mut filter: GuestFilter = typed(args)?;
                if let Some(tag) = &mut filter.tag {
                    valid_name(tag).map_err(invalid)?;
                    tag.make_ascii_lowercase();
                }
                if filter.ignore_vmids.len() > MAX_KEYS
                    || filter
                        .ignore_vmids
                        .iter()
                        .any(|&id| valid_vmid(id).is_err())
                {
                    return Err(Sep3415Error::invalid_params("invalid ignore_vmids"));
                }
                let scope = json!([name, filter]);
                (Self::Guest(filter), scope)
            }
            "storage.high_usage" => {
                let filter: StorageFilter = typed(args)?;
                if filter.threshold_pct > 100 {
                    return Err(Sep3415Error::invalid_params(
                        "threshold_pct must be at most 100",
                    ));
                }
                let scope = json!([name, filter]);
                (Self::Storage(filter), scope)
            }
            _ => return Err(Sep3415Error::invalid_params("unknown Proxmox event")),
        };
        Ok((filter, base.scoped(scope.to_string())))
    }
}

#[derive(Default)]
struct Observation {
    marked: BTreeSet<u64>,
    events: Vec<Change>,
    truncated: bool,
}

struct Change {
    key: u64,
    timestamp: u64,
    data: Value,
    marked: bool,
}

#[feno_plugin_sdk::async_trait]
impl Sep3415EventSource for Proxmox {
    fn descriptors(&self) -> Vec<EventDescriptor> {
        [
            ("task.failed", "A backup, maintenance or HA task failed.", json!({
                "task_type":{"type":"string"}
            })),
            ("guest.unexpected_stop", "A watched guest stopped without an operator power task.", json!({
                "tag":{"type":"string"}, "ignore_vmids":{"type":"array","items":{"type":"integer","minimum":100,"maximum":999999999}}
            })),
            ("storage.high_usage", "Storage crossed the usage threshold.", json!({
                "threshold_pct":{"type":"integer","minimum":0,"maximum":100,"default":85}
            })),
        ].into_iter().map(|(name, description, properties)| EventDescriptor {
            name:name.into(), description:description.into(),
            input_schema:json!({"type":"object","properties":properties,"additionalProperties":false}),
            delivery:vec![McpEventDeliveryMode::Poll, McpEventDeliveryMode::Push],
        }).collect()
    }

    async fn poll_events(
        &self,
        name: &str,
        args: &Value,
        cursor: Option<&str>,
        max_age_ms: Option<u64>,
        limit: usize,
    ) -> Result<EventsPollPage, Sep3415Error> {
        if limit == 0 {
            return Err(Sep3415Error::invalid_params("limit must be positive"));
        }
        let (filter, codec) = Filter::parse(name, args, &self.cursors)?;
        let now = now_ms();
        let floor = now.saturating_sub(max_age_ms.unwrap_or(MAX_REPLAY_MS).min(MAX_REPLAY_MS));
        let previous = cursor.map(|cursor| codec.decode(cursor)).transpose()?;
        let seen: BTreeSet<u64> = previous
            .as_ref()
            .map(|previous| {
                serde_json::from_str(&previous.last_id).map_err(|_| Sep3415Error::InvalidCursor)
            })
            .transpose()?
            .unwrap_or_default();
        let previous_ms = previous.as_ref().map_or(now, |previous| previous.ts_ms);
        let expired = previous_ms < floor;
        let task_feed = matches!(filter, Filter::Task(_));
        let mut observation = match filter {
            Filter::Task(filter) => {
                self.observe_tasks(
                    &filter,
                    &seen,
                    previous_ms.saturating_sub(TASK_OVERLAP_MS).max(floor),
                    previous.is_some(),
                )
                .await?
            }
            Filter::Guest(filter) => {
                self.observe_guests(&filter, (!expired).then_some(&seen), previous_ms, now)
                    .await?
            }
            Filter::Storage(filter) => {
                self.observe_storage(&filter, (!expired).then_some(&seen), now)
                    .await?
            }
        };
        if previous.is_none() {
            return Ok(EventsPollPage::bootstrap(encode(
                &codec,
                now,
                &observation.marked,
            )?));
        }
        let count = limit.min(100);
        let has_more = observation.events.len() > count;
        // Commit each transition in delivery order. Undelivered changes retain their
        // old watermark so the next poll can still recognize them.
        for change in &observation.events {
            update(&mut observation.marked, change.key, !change.marked);
        }
        let mut events = Vec::new();
        for change in observation.events.into_iter().take(count) {
            update(&mut observation.marked, change.key, change.marked);
            let timestamp =
                OffsetDateTime::from_unix_timestamp_nanos(i128::from(change.timestamp) * 1_000_000)
                    .context("invalid Proxmox event time")?
                    .format(&Rfc3339)
                    .context("could not format Proxmox event time")?;
            let occurrence_time = if task_feed {
                change.timestamp
            } else {
                previous_ms
            };
            let event_id = hex::encode(Sha256::digest(format!(
                "{}:{name}:{}:{occurrence_time}",
                self.pve.base, change.key
            )));
            events.push(EventOccurrence {
                event_id,
                name: name.into(),
                timestamp,
                data: change.data,
                cursor: Some(encode(&codec, previous_ms.max(floor), &observation.marked)?),
            });
        }
        let next_ms = if has_more {
            previous_ms.max(floor)
        } else {
            now
        };
        Ok(EventsPollPage {
            events,
            cursor: Some(encode(&codec, next_ms, &observation.marked)?),
            has_more,
            truncated: expired || observation.truncated,
            next_poll_ms: Some(15_000),
        })
    }
}

impl Proxmox {
    async fn observe_tasks(
        &self,
        filter: &TaskFilter,
        seen: &BTreeSet<u64>,
        floor: u64,
        emit: bool,
    ) -> Result<Observation> {
        let (pve, pbs) = tokio::try_join!(
            self.pve.get::<Vec<Value>>(&["cluster", "tasks"], &[]),
            async {
                match &self.pbs {
                    Some(pbs) => {
                        let node = pbs.node().await?;
                        pbs.api
                            .get(
                                &["nodes", node, "tasks"],
                                &[("errors", "1"), ("limit", "501")],
                            )
                            .await
                    }
                    None => Ok(Vec::new()),
                }
            }
        )?;
        let mut tasks = Vec::new();
        for (source, rows) in [(Source::Pve, &pve), (Source::Pbs, &pbs)] {
            for row in rows {
                let Some(kind) = task_kind(row, source).as_str() else {
                    continue;
                };
                let watched = filter
                    .task_type
                    .as_deref()
                    .map_or_else(|| monitored_task(kind), |task_type| kind == task_type);
                if !watched || !failed(row) {
                    continue;
                }
                let Some(upid) = row["upid"].as_str().filter(|upid| upid_node(upid).is_ok()) else {
                    continue;
                };
                let Some(end) = integer(&row["endtime"]).and_then(|end| end.checked_mul(1000))
                else {
                    continue;
                };
                let key = fingerprint(&[source.name(), upid]);
                tasks.push((end, key, source, row));
            }
        }
        tasks.sort_by_key(|(end, key, _, _)| (*end, *key));
        tasks.dedup_by_key(|(_, key, _, _)| *key);
        let truncated = tasks.len() > MAX_KEYS || pbs.len() > MAX_KEYS;
        let offset = tasks.len().saturating_sub(MAX_KEYS);
        let mut result = Observation {
            truncated,
            ..Default::default()
        };
        for (timestamp, key, source, row) in tasks.into_iter().skip(offset) {
            result.marked.insert(key);
            if emit && timestamp >= floor && !seen.contains(&key) {
                result.events.push(Change {
                    key,
                    timestamp,
                    data: self.task_summary(row, source),
                    marked: true,
                });
            }
        }
        Ok(result)
    }

    async fn observe_guests(
        &self,
        filter: &GuestFilter,
        seen: Option<&BTreeSet<u64>>,
        previous_ms: u64,
        now: u64,
    ) -> Result<Observation> {
        let resources = self.resources(Some("vm")).await?;
        let mut stopped = BTreeMap::new();
        let mut result = Observation::default();
        let running = stream::iter(
            resources
                .into_iter()
                .filter(|row| is_guest(row) && flag(&row["template"]) != Some(true)),
        )
        .map(|row| async move {
            let Some(id) = integer(&row["vmid"]).and_then(|id| u32::try_from(id).ok()) else {
                return Ok(None);
            };
            if filter.ignore_vmids.contains(&id) {
                return Ok(None);
            }
            let node = row["node"].as_str().context("guest node is missing")?;
            let tag_matches = |tag: &str| tags(&row).any(|actual| actual.eq_ignore_ascii_case(tag));
            if filter.tag.as_deref().is_some_and(|tag| !tag_matches(tag)) {
                return Ok(None);
            }
            let tracked = seen.is_some_and(|seen| seen.contains(&u64::from(id)));
            match row["status"].as_str() {
                Some("stopped") if tracked => Ok(Some((id, Some(row)))),
                Some("running") => {
                    let watch = filter.tag.is_some() || tag_matches("watch");
                    let is_watched = if watch {
                        true
                    } else if let Some(onboot) = row.get("onboot").and_then(flag) {
                        onboot
                    } else if tracked {
                        // Retain the running baseline without re-fetching static config every poll.
                        true
                    } else {
                        let kind = if row["type"] == "qemu" {
                            Kind::Qemu
                        } else {
                            Kind::Lxc
                        };
                        let guest = Guest {
                            node: node.into(),
                            kind,
                            vmid: id,
                        };
                        guest.validate()?;
                        let config = self.config(&guest).await?;
                        config.get("onboot").and_then(flag).unwrap_or(false)
                    };
                    Ok(is_watched.then_some((id, None)))
                }
                // Unknown state is not a stop; retain the baseline if the guest remains visible.
                status if status != Some("stopped") && tracked => Ok(Some((id, None))),
                _ => Ok(None),
            }
        })
        .buffered(PARALLEL_REQUESTS)
        .collect::<Vec<Result<_>>>()
        .await;
        for guest in running {
            if let Some((id, row)) = guest? {
                if let Some(row) = row {
                    stopped.insert(id, row);
                } else {
                    result.marked.insert(u64::from(id));
                }
            }
        }
        if !stopped.is_empty() {
            let tasks: Vec<Value> = self.pve.get(&["cluster", "tasks"], &[]).await?;
            for (id, row) in stopped {
                if !tasks
                    .iter()
                    .any(|task| operator_stop(task, id, &row["node"], previous_ms, now))
                {
                    result.events.push(Change { key: u64::from(id), timestamp: now, marked: false, data: json!({
                        "vmid":id,"name":row["name"],"node":row["node"],"kind":row["type"],"tags":row["tags"]
                    }) });
                }
            }
        }
        Ok(result)
    }

    async fn observe_storage(
        &self,
        filter: &StorageFilter,
        seen: Option<&BTreeSet<u64>>,
        now: u64,
    ) -> Result<Observation> {
        let (resources, pbs) =
            tokio::try_join!(self.resources(Some("storage")), self.pbs_storage())?;
        let mut rows = BTreeMap::new();
        for row in pve_storage(&resources).into_iter().chain(pbs) {
            let source = row["source"].as_str().unwrap_or_default();
            let node = row["node"].as_str().unwrap_or_default();
            let store = row["storage"]
                .as_str()
                .context("storage resource has no name")?;
            rows.insert(fingerprint(&[source, node, store]), row);
        }
        let mut result = Observation::default();
        for (key, row) in rows {
            let already_high = seen.is_some_and(|seen| seen.contains(&key));
            let used_pct = number(&row["used_pct"]);
            let high =
                used_pct.map_or(already_high, |used| used >= f64::from(filter.threshold_pct));
            if high {
                result.marked.insert(key);
                if seen.is_some() && !already_high {
                    let mut data = row;
                    data["threshold_pct"] = json!(filter.threshold_pct);
                    result.events.push(Change {
                        key,
                        timestamp: now,
                        data,
                        marked: true,
                    });
                }
            }
        }
        Ok(result)
    }
}

fn flag(value: &Value) -> Option<bool> {
    value
        .as_bool()
        .or_else(|| integer(value).map(|value| value == 1))
}

fn update(set: &mut BTreeSet<u64>, key: u64, marked: bool) {
    if marked {
        set.insert(key);
    } else {
        set.remove(&key);
    }
}

fn encode(
    codec: &CursorCodec,
    timestamp: u64,
    marked: &BTreeSet<u64>,
) -> Result<String, Sep3415Error> {
    if marked.len() > MAX_KEYS {
        return Err(Sep3415Error::upstream(format!(
            "event watermark exceeds {MAX_KEYS} tracked resources"
        )));
    }
    let encoded = serde_json::to_string(marked)
        .map_err(|_| Sep3415Error::upstream("could not serialize event watermark"))?;
    codec.encode(timestamp, &encoded)
}

fn fingerprint(parts: &[&str]) -> u64 {
    let hash = Sha256::digest(json!(parts).to_string());
    u64::from_be_bytes(
        hash[..8]
            .try_into()
            .expect("SHA-256 is at least eight bytes"),
    )
}

fn monitored_task(kind: &str) -> bool {
    matches!(
        kind,
        "vzdump"
            | "backup"
            | "prune"
            | "prunejob"
            | "qmigrate"
            | "vzmigrate"
            | "hamigrate"
            | "harelocate"
            | "replicate"
            | "replication"
            | "sync"
            | "syncjob"
            | "qmstart"
    ) || kind.starts_with("verif")
}

fn operator_stop(task: &Value, vmid: u32, node: &Value, previous_ms: u64, now: u64) -> bool {
    let target = &task["id"];
    let target_id = integer(target).or_else(|| {
        let (kind, id) = target.as_str()?.split_once(':')?;
        matches!(kind, "vm" | "ct").then_some(())?;
        id.parse().ok()
    });
    let node_stop = task["type"] == "stopall"
        && node.as_str().is_some_and(|node| {
            task["node"] == node
                || task["upid"].as_str().and_then(|id| upid_node(id).ok()) == Some(node)
        });
    if !matches!(
        task["type"].as_str(),
        Some(
            "qmshutdown"
                | "qmstop"
                | "qmreboot"
                | "vzshutdown"
                | "vzstop"
                | "vzreboot"
                | "hastop"
                | "stopall"
        )
    ) || (target_id != Some(u64::from(vmid)) && !node_stop)
        || failed(task)
    {
        return false;
    }
    let Some(start) = integer(&task["starttime"]).and_then(|time| time.checked_mul(1000)) else {
        return false;
    };
    let end = integer(&task["endtime"]).and_then(|time| time.checked_mul(1000));
    start <= now
        && end.map_or_else(
            || start >= previous_ms.saturating_sub(300_000),
            // Proxmox task timestamps have second granularity.
            |end| end.saturating_add(999) >= previous_ms,
        )
}

use std::sync::LazyLock;

use anyhow::{Context, Result, ensure};
use regex::Regex;
use reqwest::Method;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{
    Proxmox,
    api::{Api, Envelope, Source},
    fields, integer, valid_name,
};

const MAX_LOG_BYTES: usize = 32 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LogArgs {
    source: Option<Source>,
    node: Option<String>,
    upid: Option<String>,
    #[serde(default)]
    failed_only: bool,
    limit: Option<u8>,
}

impl Proxmox {
    pub(crate) async fn task_log(&self, args: LogArgs) -> Result<Value> {
        let limit = args.limit.unwrap_or(30);
        ensure!(limit > 0, "limit must be positive");
        if let Some(node) = &args.node {
            valid_name(node)?;
        }
        let task_node = args.upid.as_deref().map(upid_node).transpose()?;
        let (api, node) = match args.source.unwrap_or(Source::Pve) {
            Source::Pve => (&self.pve, args.node.as_deref()),
            Source::Pbs => {
                let pbs = self.pbs.as_ref().context("PBS is not configured")?;
                let node = match args.node.as_deref() {
                    Some(node) => node,
                    None => pbs.node().await?,
                };
                (&pbs.api, Some(node))
            }
        };
        if let Some(upid) = args.upid.as_deref() {
            let task_node = task_node.expect("UPID was validated");
            let node = node.unwrap_or(task_node);
            ensure!(
                api.source == Source::Pbs || node == task_node,
                "node does not match the task UPID"
            );
            return self
                .tail(api, node, upid, usize::from(limit), args.failed_only)
                .await;
        }

        let limit_query = limit.to_string();
        let query = [
            ("limit", limit_query.as_str()),
            ("errors", if args.failed_only { "1" } else { "0" }),
        ];
        let mut rows: Vec<Value> = match (api.source, node) {
            (_, None) => api.get(&["cluster", "tasks"], &[]).await?,
            (Source::Pve, Some(node)) => {
                api.get(
                    &["nodes", node, "tasks"],
                    &[query[0], query[1], ("source", "all")],
                )
                .await?
            }
            (Source::Pbs, Some(node)) => api.get(&["nodes", node, "tasks"], &query).await?,
        };
        rows.sort_by_key(|row| std::cmp::Reverse(integer(&row["starttime"])));
        let tasks: Vec<_> = rows
            .into_iter()
            .filter(|row| !args.failed_only || failed(row))
            .take(usize::from(limit))
            .map(|row| self.task_summary(&row, api.source))
            .collect();
        Ok(json!({"source":api.source.name(),"tasks":tasks}))
    }

    pub(crate) fn task_summary(&self, row: &Value, source: Source) -> Value {
        let mut task = fields(row, &["upid", "node", "starttime", "endtime"]);
        for (key, value) in [
            ("type", task_kind(row, source)),
            ("id", task_target(row, source)),
        ] {
            if !value.is_null() {
                task.insert(key.into(), self.safe_scalar(value, 512));
            }
        }
        task.insert("source".into(), json!(source.name()));
        task.insert("status".into(), self.safe_scalar(task_status(row), 512));
        json!(task)
    }

    async fn tail(
        &self,
        api: &Api,
        node: &str,
        upid: &str,
        limit: usize,
        failures_only: bool,
    ) -> Result<Value> {
        let path = ["nodes", node, "tasks", upid, "log"];
        let status_path = ["nodes", node, "tasks", upid, "status"];
        let request =
            api.request::<Vec<Value>>(Method::GET, &path, &[("start", "0"), ("limit", "1")]);
        let status = api.get::<Value>(&status_path, &[]);
        let (probe, status) = tokio::join!(request, status);
        let Envelope { data, total } = probe?;
        let total = total
            .as_ref()
            .and_then(integer)
            .context("task log response has no line count")?;
        let status = status?;
        let failed = failed(&status);
        let count = if failures_only || failed {
            (limit * 4).min(1020)
        } else {
            limit
        };
        // The log rows use one-based line numbers; only PBS uses them for the offset.
        let start = total
            .saturating_sub(count as u64)
            .saturating_add(u64::from(api.source == Source::Pbs))
            .to_string();
        let count_query = count.to_string();
        let raw = if total <= 1 {
            data
        } else {
            api.get::<Vec<Value>>(&path, &[("start", &start), ("limit", &count_query)])
                .await?
        };
        let mut rows: Vec<_> = raw
            .iter()
            .filter_map(|line| Some((integer(&line["n"])?, line["t"].as_str()?)))
            .collect();
        if failures_only || failed {
            static FAIL: LazyLock<Regex> = LazyLock::new(|| {
                Regex::new(r"(?i)\b(?:error|failed|failure|fatal|panic|aborted|unable to)\b")
                    .expect("valid log failure regex")
            });
            let matched: Vec<_> = rows
                .iter()
                .copied()
                .filter(|(_, text)| FAIL.is_match(text))
                .collect();
            if !matched.is_empty() || failures_only {
                rows = matched;
            }
        }
        let mut bytes = 0;
        let mut lines = Vec::new();
        for (n, text) in rows.iter().rev().take(limit) {
            let text = self.redact(text, 2048);
            bytes += text.len();
            if bytes > MAX_LOG_BYTES {
                break;
            }
            lines.push(json!({"n":n,"text":text}));
        }
        lines.reverse();
        Ok(
            json!({"source":api.source.name(),"node":node,"upid":upid,"failed":failed,
            "status":self.safe_scalar(task_status(&status), 512),
            "total_lines":total,"lines":lines}),
        )
    }
}

pub(crate) fn task_status(row: &Value) -> &Value {
    row.get("exitstatus").unwrap_or(&row["status"])
}

pub(crate) fn task_kind(row: &Value, source: Source) -> &Value {
    &row[if source == Source::Pbs {
        "worker_type"
    } else {
        "type"
    }]
}

fn task_target(row: &Value, source: Source) -> &Value {
    &row[if source == Source::Pbs {
        "worker_id"
    } else {
        "id"
    }]
}

pub(crate) fn failed(row: &Value) -> bool {
    task_status(row).as_str().is_some_and(|status| {
        let status = status.trim().to_ascii_lowercase();
        !status.is_empty()
            && !matches!(status.as_str(), "ok" | "running" | "stopped" | "unknown")
            && !status.starts_with("warnings:")
    })
}

pub(crate) fn upid_node(upid: &str) -> Result<&str> {
    ensure!(
        upid.len() <= 1024
            && upid.ends_with(':')
            && upid
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b":@!._-\\+=%".contains(&byte)),
        "invalid task UPID"
    );
    let mut parts = upid.split(':');
    ensure!(parts.next() == Some("UPID"), "invalid task UPID");
    let node = parts.next().context("invalid task UPID")?;
    valid_name(node)?;
    ensure!(parts.count() >= 7, "invalid task UPID");
    Ok(node)
}

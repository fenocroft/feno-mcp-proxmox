use serde_json::{Value, json};

pub fn tools() -> Vec<Value> {
    fn tool(
        name: &str,
        description: &str,
        properties: Value,
        required: &[&str],
        read: bool,
    ) -> Value {
        json!({
            "name": name, "description": description,
            "inputSchema": {"type": "object", "properties": properties,
                "required": required, "additionalProperties": false},
            "annotations": {"readOnlyHint": read}
        })
    }

    let string = json!({"type":"string"});
    let kind = json!({"type":"string","enum":["qemu","lxc"]});
    let vmid = json!({"type":"integer","minimum":100,"maximum":999999999});
    let guest = ["node", "kind", "vmid"];
    vec![
        tool(
            "cluster_and_node_summary",
            "Summarize quorum, nodes and storage.",
            json!({}),
            &[],
            true,
        ),
        tool(
            "list_guests",
            "List guest status and usage.",
            json!({
                "node":string, "kind":{"type":"string","enum":["qemu","lxc","all"]},
                "status":{"type":"string","enum":["running","stopped","all"]}, "tag":string
            }),
            &[],
            true,
        ),
        tool(
            "inspect_guest_and_snapshots",
            "Inspect guest config, agent IPs and snapshots.",
            json!({
                "node":string, "kind":kind, "vmid":vmid
            }),
            &guest,
            true,
        ),
        tool(
            "get_task_or_backup_log",
            "List recent tasks or tail a task log.",
            json!({
                "source":{"type":"string","enum":["pve","pbs"]}, "node":string, "upid":string,
                "failed_only":{"type":"boolean"}, "limit":{"type":"integer","minimum":1,"maximum":255}
            }),
            &[],
            true,
        ),
        tool(
            "create_snapshot",
            "Create a snapshot with fenod approval.",
            json!({
                "node":string, "kind":kind, "vmid":vmid,
                "snap_name":{"type":"string","pattern":"^[a-zA-Z0-9_]{2,32}$"},
                "description":string, "include_ram":{"type":"boolean"}
            }),
            &["node", "kind", "vmid", "snap_name"],
            false,
        ),
        tool(
            "manage_guest_power",
            "Start, gracefully shut down or reboot an unprotected guest with fenod approval.",
            json!({
                "node":string, "kind":kind, "vmid":vmid,
                "action":{"type":"string","enum":["start","shutdown","reboot"]}
            }),
            &["node", "kind", "vmid", "action"],
            false,
        ),
    ]
}

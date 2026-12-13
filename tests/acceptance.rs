mod support;

use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use std::time::Duration;

use anyhow::Result;
use feno_mcp_proxmox::{Endpoint, Proxmox, tools};
use feno_plugin_sdk::{
    ToolPlugin,
    events::{Sep3415Error, Sep3415EventSource, now_ms},
    testing::{assert_tools_token_budget, spawn_tools_events},
};
use serde_json::json;
use support::{Mock, data, not_found};

const PVE_TOKEN: &str = "operator@pve!feno=pve-secret-for-tests";
const PBS_TOKEN: &str = "audit@pbs!feno:pbs-secret-for-tests";
const CURSOR_KEY: &[u8] = b"mock-only-key-with-at-least-32-bytes";
const PVE_UPID: &str = "UPID:pve1:00000001:00000001:00000001:qmstart:205:operator@pve:";
const PBS_UPID: &str =
    "UPID:backup:00000001:00000001:00000001:00000001:verify:datastore:audit@pbs:";

fn endpoint<'a>(mock: &'a Mock, token: &'a str) -> Endpoint<'a> {
    Endpoint {
        url: &mock.url,
        token,
        ca_cert_path: None,
        fingerprint: Some(&mock.fingerprint),
    }
}

fn plugin(pve: &Mock, pbs: Option<&Mock>, protected: &str) -> Result<Proxmox> {
    Proxmox::new(
        endpoint(pve, PVE_TOKEN),
        pbs.map(|mock| endpoint(mock, PBS_TOKEN)),
        protected,
        CURSOR_KEY,
    )
}

#[test]
fn schema_contract_and_budget() {
    let tools = tools();
    assert_tools_token_budget(&tools, 920);
    assert_eq!(tools.len(), 6);
    assert!(
        tools[0..4]
            .iter()
            .all(|tool| tool["annotations"]["readOnlyHint"] == true)
    );
    assert!(
        tools[4..]
            .iter()
            .all(|tool| tool["annotations"]["readOnlyHint"] == false)
    );
    assert_eq!(
        tools[5]["inputSchema"]["properties"]["action"]["enum"],
        json!(["start", "shutdown", "reboot"])
    );
}

#[tokio::test]
async fn proxmox_protected_vmid_and_tls_test() -> Result<()> {
    let mock = Mock::start("127.0.0.1", |request| {
        assert_eq!(request.authorization, format!("PVEAPIToken={PVE_TOKEN}"));
        match (request.method.as_str(), request.path.as_str()) {
            ("GET", "/api2/json/nodes/pve1/qemu/205/config") => {
                data(json!({"name":"build-runner"}))
            }
            ("GET", "/api2/json/nodes/pve1/qemu/301/config") => {
                data(json!({"name":"edge-opnsense.lab"}))
            }
            ("GET", "/api2/json/nodes/pve1/lxc/302/config") => {
                data(json!({"hostname":"guest302","tags":"web;storage"}))
            }
            ("POST", "/api2/json/nodes/pve1/qemu/205/status/reboot") => data(json!(PVE_UPID)),
            ("POST", "/api2/json/nodes/pve1/qemu/205/status/shutdown") => {
                assert!(!request.body.contains("force"));
                data(json!(PVE_UPID))
            }
            _ => not_found(),
        }
    })
    .await?;
    let plugin = plugin(&mock, None, "100")?;
    let power = |kind, id, action| json!({"node":"pve1","kind":kind,"vmid":id,"action":action});
    let blocked = plugin
        .call("manage_guest_power", power("qemu", 100, "reboot"))
        .await
        .unwrap_err();
    assert!(blocked.to_string().contains("PROTECTED_GUEST_DENIED"));
    assert!(mock.requests.lock().unwrap().is_empty());
    for action in ["stop", "rollback"] {
        assert!(
            plugin
                .call("manage_guest_power", power("qemu", 205, action))
                .await
                .is_err()
        );
    }
    assert!(
        plugin
            .call(
                "manage_guest_power",
                json!({
                    "node":"pve1","kind":"qemu","vmid":205,"action":"shutdown","forceStop":true
                })
            )
            .await
            .is_err()
    );
    assert!(mock.requests.lock().unwrap().is_empty());
    let result = plugin
        .call("manage_guest_power", power("qemu", 205, "reboot"))
        .await?;
    assert_eq!(result["state"], "submitted");
    assert_eq!(result["upid"], PVE_UPID);
    assert_eq!(
        mock.requests.lock().unwrap()[1].path,
        "/api2/json/nodes/pve1/qemu/205/status/reboot"
    );
    for (kind, id) in [("qemu", 301), ("lxc", 302), ("qemu", 401)] {
        let error = plugin
            .call("manage_guest_power", power(kind, id, "shutdown"))
            .await
            .unwrap_err();
        assert!(error.to_string().contains("PROTECTED_GUEST_DENIED"));
    }
    let posts = |mock: &Mock| {
        mock.requests
            .lock()
            .unwrap()
            .iter()
            .filter(|request| request.method == "POST")
            .count()
    };
    assert_eq!(posts(&mock), 1);
    plugin
        .call("manage_guest_power", power("qemu", 205, "shutdown"))
        .await?;
    assert_eq!(posts(&mock), 2);

    let bad = "00".repeat(32);
    let mismatched = Proxmox::new(
        Endpoint {
            fingerprint: Some(&bad),
            ..endpoint(&mock, PVE_TOKEN)
        },
        None,
        "",
        CURSOR_KEY,
    )?;
    let before = mock.requests.lock().unwrap().len();
    assert!(
        mismatched
            .call("manage_guest_power", power("qemu", 205, "reboot"))
            .await
            .is_err()
    );
    assert_eq!(mock.requests.lock().unwrap().len(), before);
    let ca = tempfile::NamedTempFile::new()?;
    std::fs::write(ca.path(), &mock.pem)?;
    for fingerprint in [None, Some(mock.fingerprint.as_str())] {
        let client = Proxmox::new(
            Endpoint {
                fingerprint,
                ca_cert_path: Some(ca.path()),
                ..endpoint(&mock, PVE_TOKEN)
            },
            None,
            "",
            CURSOR_KEY,
        )?;
        client
            .call("manage_guest_power", power("qemu", 205, "reboot"))
            .await?;
    }
    let both_mismatched = Proxmox::new(
        Endpoint {
            fingerprint: Some(&bad),
            ca_cert_path: Some(ca.path()),
            ..endpoint(&mock, PVE_TOKEN)
        },
        None,
        "",
        CURSOR_KEY,
    )?;
    assert!(
        both_mismatched
            .call("manage_guest_power", power("qemu", 205, "reboot"))
            .await
            .is_err()
    );
    let untrusted = Proxmox::new(
        Endpoint {
            fingerprint: None,
            ..endpoint(&mock, PVE_TOKEN)
        },
        None,
        "",
        CURSOR_KEY,
    )?;
    assert!(
        untrusted
            .call("manage_guest_power", power("qemu", 205, "reboot"))
            .await
            .is_err()
    );
    let wrong_host = Mock::start("wrong.invalid", |_| data(json!([]))).await?;
    let client = Proxmox::new(endpoint(&wrong_host, PVE_TOKEN), None, "", CURSOR_KEY)?;
    assert!(client.call("list_guests", json!({})).await.is_err());
    assert!(wrong_host.requests.lock().unwrap().is_empty());
    Ok(())
}

#[tokio::test]
async fn pve_tools_snapshot_and_pbs_log() -> Result<()> {
    let progress = Arc::new(AtomicUsize::new(0));
    let mock = Mock::start("127.0.0.1", move |request| match request.path.as_str() {
        "/api2/json/cluster/resources" => data(json!([
            {"type":"node","node":"pve1","status":"online","cpu":0.15,"mem":100,"maxmem":200},
            {"type":"storage","node":"pve1","storage":"tank","plugintype":"zfspool","disk":85,"maxdisk":100},
            {"type":"qemu","node":"pve1","name":"app","vmid":205,"status":"running","cpu":0.1,"tags":"web;watch"}
        ])),
        "/api2/json/nodes/pve1/status" => data(json!({"cpu":0.2,"memory":{"used":101,"total":200},"loadavg":["0.1","1.1","2.1"]})),
        "/api2/json/cluster/status" => data(json!([{"name":"cluster1","type":"cluster","quorate":1,"nodes":1}])),
        "/api2/json/nodes/pve1/qemu/205/config" => data(json!({
            "name":"app","cores":2,"memory":1024,"startup":"order=11","net0":"virtio=B0:AA:CC:DD:EE:FF,bridge=vmbr0",
            "scsi0":"tank:disk","cipassword":"do-not-leak","sshkeys":"do-not-leak","args":"do-not-leak"
        })),
        "/api2/json/nodes/pve1/qemu/205/agent/network-get-interfaces" => data(json!({
            "result":[{"name":"eth0","ip-addresses":[{"ip-address":"192.0.2.1","prefix":24}]}]
        })),
        "/api2/json/nodes/pve1/qemu/205/snapshot" if request.method == "GET" => data(json!([
            {"name":"baseline","snaptime":100},{"name":"current","parent":"baseline"}
        ])),
        "/api2/json/nodes/pve1/qemu/205/snapshot" => {
            assert_eq!(request.body, "snapname=pre_update&description=maintenance+window&vmstate=1");
            data(json!(PVE_UPID))
        }
        path if path.ends_with("/status") && path.contains(PVE_UPID) => {
            if progress.fetch_add(1, Ordering::SeqCst) == 0 {
                data(json!({"status":"running"}))
            } else {
                data(json!({"status":"stopped","exitstatus":"OK"}))
            }
        }
        _ => not_found(),
    }).await?;
    let pbs = Mock::start("127.0.0.1", |request| {
        assert_eq!(request.authorization, format!("PBSAPIToken={PBS_TOKEN}"));
        match request.path.as_str() {
            "/api2/json/admin/datastore" => data(json!([{"store":"secondary"}])),
            "/api2/json/admin/datastore/secondary/status" => data(json!({"total":1000,"used":150})),
            "/api2/json/nodes/localhost/tasks" => data(json!([
                {"worker_type":"verify","worker_id":"secondary","upid":PBS_UPID,"status":"verification failed","starttime":123,"endtime":125},
                {"worker_type":"backup","status":"OK","starttime":122,"endtime":124}
            ])),
            path if path.contains(PBS_UPID) && path.ends_with("/status") => data(json!({"status":"stopped","exitstatus":"dictionary failed"})),
            path if path.contains(PBS_UPID) && path.ends_with("/log") => {
                if request.query["limit"] == "1" {
            (200, json!({"total":15,"data":[{"n":1,"t":"begin"}]}))
                } else {
                    assert_eq!(request.query["start"], "8");
                    (200, json!({"total":15,"data":[
                        {"n":12,"t":"verified chunk"},{"n":13,"t":"ERROR secret=pbs-secret-for-tests"},
                        {"n":14,"t":"progress"},{"n":15,"t":"TASK ERROR: verification failed"}
                    ]}))
                }
            }
            _ => not_found(),
        }
    }).await?;
    let plugin = plugin(&mock, Some(&pbs), "100")?;
    let summary = plugin.call("cluster_and_node_summary", json!({})).await?;
    assert_eq!(summary["quorum"]["quorate"], 1);
    assert_eq!(summary["nodes"][0]["cpu_pct"], 20.0);
    assert_eq!(summary["nodes"][0]["loadavg"], json!([0.1, 1.1, 2.1]));
    assert_eq!(summary["storage"][0]["used_pct"], 85.0);
    assert_eq!(summary["pbs_datastores"][0]["used_pct"], 15.0);
    let listed = plugin
        .call(
            "list_guests",
            json!({"node":"pve1","kind":"qemu","status":"running","tag":"WEB"}),
        )
        .await?;
    assert_eq!(listed["guests"][0][0], 205);
    let inspect = plugin
        .call(
            "inspect_guest_and_snapshots",
            json!({"node":"pve1","kind":"qemu","vmid":205}),
        )
        .await?;
    assert_eq!(inspect["config"]["scsi0"], "tank:disk");
    assert!(!inspect.to_string().contains("do-not-leak"));
    assert_eq!(inspect["agent_ips"][0]["address"], "192.0.2.1");
    assert_eq!(inspect["snapshots"][1]["parent"], "baseline");
    let snapshot = plugin.call("create_snapshot", json!({
        "node":"pve1","kind":"qemu","vmid":205,"snap_name":"pre_update","description":"maintenance window","include_ram":true
    })).await?;
    assert_eq!(snapshot["state"], "completed");
    assert!(plugin.call("create_snapshot", json!({
        "node":"pve1","kind":"lxc","vmid":205,"snap_name":"pre_update","include_ram":true
    })).await.is_err());
    let tasks = plugin
        .call(
            "get_task_or_backup_log",
            json!({"source":"pbs","failed_only":true}),
        )
        .await?;
    assert_eq!(tasks["tasks"].as_array().unwrap().len(), 1);
    assert_eq!(tasks["tasks"][0]["type"], "verify");
    assert_eq!(tasks["tasks"][0]["id"], "secondary");
    let log = plugin
        .call(
            "get_task_or_backup_log",
            json!({"source":"pbs","upid":PBS_UPID,"limit":2}),
        )
        .await?;
    assert_eq!(
        log["lines"],
        json!([{"n":13,"text":"ERROR secret=[REDACTED]"},{"n":15,"text":"TASK ERROR: verification failed"}])
    );
    Ok(())
}

#[tokio::test]
async fn event_transitions_filters_pagination_and_stdio() -> Result<()> {
    let phase = Arc::new(AtomicUsize::new(0));
    let pve_phase = phase.clone();
    let mock = Mock::start("127.0.0.1", move |r| {
        let phase = pve_phase.load(Ordering::SeqCst);
        let pivot = now_ms() / 1000;
        match r.path.as_str() {
            "/api2/json/cluster/resources" if r.query["type"] == "vm" => {
                let status = if phase == 2 { "stopped" } else { "running" };
                data(json!([
                    {"type":"qemu","vmid":205,"node":"pve1","name":"app","status":status,"tags":"watch"},
                    {"type":"qemu","vmid":206,"node":"pve1","name":"jobs","status":status,"onboot":1},
                    {"type":"lxc","vmid":207,"node":"pve1","name":"cache","status":status}
                ]))
            }
            "/api2/json/nodes/pve1/lxc/207/config" => data(json!({"hostname":"cache","onboot":1})),
            "/api2/json/cluster/resources" => {
                let used = if phase == 2 { 96 } else { 20 };
                data(json!([
                    {"type":"storage","node":"pve1","storage":"tank","disk":used,"maxdisk":100},
                    {"type":"storage","node":"pve1","storage":"fast","disk":used,"maxdisk":100}
                ]))
            }
            "/api2/json/cluster/tasks" if phase == 2 => data(json!([
                {"type":"qmshutdown","id":"206","status":"OK","starttime":pivot,"endtime":pivot},
                {"type":"vzdump","upid":PVE_UPID,"status":"backup failed","starttime":pivot,"endtime":pivot}
            ])),
            "/api2/json/cluster/tasks" => data(json!([])),
            _ => not_found(),
        }
    }).await?;
    let pbs_phase = phase.clone();
    let pbs = Mock::start("127.0.0.1", move |request| match request.path.as_str() {
        "/api2/json/admin/datastore" => data(json!([])),
        "/api2/json/nodes/localhost/tasks" if pbs_phase.load(Ordering::SeqCst) == 2 => {
            let pivot = now_ms() / 1000;
            data(json!([{"worker_type":"verify","upid":PBS_UPID,"status":"verification failed","starttime":pivot,"endtime":pivot}]))
        }
        "/api2/json/nodes/localhost/tasks" => data(json!([])),
        _ => not_found(),
    }).await?;
    let plugin = plugin(&mock, Some(&pbs), "")?;
    let mut cursors = Vec::new();
    for name in ["guest.unexpected_stop", "task.failed", "storage.high_usage"] {
        let page = plugin.poll_events(name, &json!({}), None, None, 10).await?;
        assert!(page.events.is_empty());
        cursors.push(page.cursor);
    }
    let ignored = json!({"tag":"watch","ignore_vmids":[205]});
    let ignored_cursor = plugin
        .poll_events("guest.unexpected_stop", &ignored, None, None, 10)
        .await?
        .cursor;
    phase.store(2, Ordering::SeqCst);
    let page = plugin
        .poll_events(
            "guest.unexpected_stop",
            &json!({}),
            cursors[0].as_deref(),
            None,
            1,
        )
        .await?;
    assert!(page.has_more);
    assert_eq!(page.events[0].data["vmid"], 205);
    let page = plugin
        .poll_events(
            "guest.unexpected_stop",
            &json!({}),
            page.events[0].cursor.as_deref(),
            None,
            10,
        )
        .await?;
    assert_eq!(page.events.len(), 1);
    assert_eq!(page.events[0].data["vmid"], 207);
    let ignored_page = plugin
        .poll_events(
            "guest.unexpected_stop",
            &ignored,
            ignored_cursor.as_deref(),
            None,
            10,
        )
        .await?;
    assert!(ignored_page.events.is_empty());
    assert!(matches!(
        plugin
            .poll_events(
                "guest.unexpected_stop",
                &ignored,
                cursors[0].as_deref(),
                None,
                10
            )
            .await,
        Err(Sep3415Error::InvalidCursor)
    ));
    let page = plugin
        .poll_events("task.failed", &json!({}), cursors[1].as_deref(), None, 10)
        .await?;
    assert_eq!(page.events.len(), 2);
    assert!(
        page.events
            .iter()
            .any(|event| event.data["source"] == "pbs")
    );
    assert!(
        page.events
            .iter()
            .any(|event| event.data["source"] == "pve")
    );
    let page = plugin
        .poll_events("task.failed", &json!({}), page.cursor.as_deref(), None, 10)
        .await?;
    assert!(page.events.is_empty());
    let page = plugin
        .poll_events(
            "storage.high_usage",
            &json!({}),
            cursors[2].as_deref(),
            None,
            1,
        )
        .await?;
    assert!(page.has_more);
    assert_eq!(page.events[0].data["used_pct"], 96.0);
    let next = plugin
        .poll_events(
            "storage.high_usage",
            &json!({}),
            page.cursor.as_deref(),
            None,
            1,
        )
        .await?;
    assert!(!next.has_more);
    assert_ne!(
        page.events[0].data["storage"],
        next.events[0].data["storage"]
    );
    let high = plugin
        .poll_events(
            "storage.high_usage",
            &json!({}),
            next.cursor.as_deref(),
            None,
            1,
        )
        .await?;
    assert!(high.events.is_empty());

    let mut sdk = spawn_tools_events(plugin);
    sdk.initialize().await?;
    for (method, key, count) in [("tools/list", "tools", 6), ("events/list", "events", 3)] {
        sdk.send(&json!({"jsonrpc":"2.0","id":1,"method":method,"params":{}}))
            .await?;
        let reply = sdk.recv().await?.unwrap();
        assert_eq!(reply["result"][key].as_array().unwrap().len(), count);
    }
    sdk.send(
        &json!({"jsonrpc":"2.0","id":2,"method":"events/poll","params":{
            "name":"storage.high_usage","arguments":{"threshold_pct":90}
        }}),
    )
    .await?;
    let reply = sdk.recv().await?.unwrap();
    assert_eq!(reply["result"]["events"], json!([]));
    assert!(reply["result"]["cursor"].is_string());
    sdk.send(
        &json!({"jsonrpc":"2.0","id":3,"method":"events/stream","params":{
            "name":"storage.high_usage","arguments":{},"cursor":cursors[2]
        }}),
    )
    .await?;
    let reply = sdk.recv().await?.unwrap();
    assert!(reply["result"]["subscriptionId"].is_string());
    let active = tokio::time::timeout(Duration::from_secs(3), sdk.recv())
        .await??
        .unwrap();
    assert_eq!(active["method"], "notifications/events/active");
    let event = tokio::time::timeout(Duration::from_secs(3), sdk.recv())
        .await??
        .unwrap();
    assert_eq!(event["method"], "notifications/events/event");
    assert_eq!(event["params"]["occurrence"]["data"]["used_pct"], 96.0);
    sdk.shutdown().await
}

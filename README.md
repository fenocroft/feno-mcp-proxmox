# feno-mcp-proxmox

Local stdio MCP server for Proxmox VE 8+ and optional Proxmox Backup
Server 3+. It uses the [Feno Plugin SDK](https://github.com/fenocroft/feno-plugin-sdk)
and makes HTTPS API calls from the host running the plugin.

## Configuration

| Environment variable | Value |
| --- | --- |
| `PROXMOX_URL` | Required HTTPS origin, e.g. `https://pve.example.net:8006`. |
| `PROXMOX_API_TOKEN` | Required `USER@REALM!TOKENID=SECRET`. |
| `PROXMOX_CA_CERT_PATH` | Optional path to the PVE CA certificate or PEM bundle. |
| `PROXMOX_TLS_SHA256_FINGERPRINT` | Optional SHA-256 of the PVE leaf certificate's DER bytes. Accepts hex with or without colons. |
| `PROXMOX_PROTECTED_VMIDS` | Comma-separated VMIDs denied by `manage_guest_power`, e.g. `100,101`. |
| `PROXMOX_SELF_VMID` | VMID of the guest running `fenod`. Set this when automatic identity checks cannot identify the guest unambiguously. |
| `PBS_URL` | Optional PBS HTTPS origin, e.g. `https://pbs.example.net:8007`. Set with `PBS_API_TOKEN`. |
| `PBS_API_TOKEN` | `USER@REALM!TOKENID:SECRET` (PBS uses `:` before the secret). |
| `PBS_NODE` | Optional PBS node name for task lists, logs and events. If omitted, the plugin discovers the single name from PBS `/api2/json/nodes` and caches it until restart. |
| `PBS_CA_CERT_PATH` | Optional PBS CA PEM file. |
| `PBS_TLS_SHA256_FINGERPRINT` | Optional SHA-256 of the PBS leaf DER certificate, same format as PVE. |
| `PROXMOX_CURSOR_KEY` | Optional secret of at least 32 bytes for cursors that survive restarts; otherwise a random key is generated at startup. |

PVE and PBS trust settings are independent. With no overrides the client
uses built-in public roots; a PEM file replaces those roots. With a pin
alone, rustls verifies the exact leaf fingerprint, hostname, certificate
dates and TLS handshake signatures. With both options it also requires a
valid chain to the supplied CA. Obtain the fingerprint over an independently
trusted channel, for example from the provisioned certificate with
`openssl x509 -in server.pem -noout -fingerprint -sha256`. Rotate the pin
when the leaf changes. The HTTP client follows neither redirects nor
environment proxy settings.

### Permissions and approval

Use a privilege-separated PVE API token with `PVEAuditor` for the resources
it needs to observe. For management, grant `VM.Snapshot` and `VM.PowerMgmt`
only on selected `/vms/<vmid>` paths. QEMU's optional agent IP lookup depends
on the installed agent and the PVE version's audit permissions for that
agent endpoint. PBS uses a separate audit-only token: grant `DatastoreAudit`
on the desired `/datastore/<name>` paths and `Sys.Audit` on `/system/tasks`
for access to other users' tasks and logs.

Set `fenod` policy to `require_approval` for both mutations. The plugin
accepts stdio calls from its host; `fenod` enforces approval before
dispatch. Its read-only annotations alone do not enforce approval.

```toml
[mcp_plugins.proxmox]
transport = "stdio"
command = "/usr/bin/feno-mcp-proxmox"
env_passthrough = [
  "PROXMOX_URL", "PROXMOX_PROTECTED_VMIDS", "PROXMOX_SELF_VMID",
  "PROXMOX_CA_CERT_PATH", "PROXMOX_TLS_SHA256_FINGERPRINT",
]
call_timeout_ms = 75000
max_output_bytes = 131072

[mcp_plugins.proxmox.env_from_host]
PROXMOX_API_TOKEN = "PROXMOX_API_TOKEN"

[[agents.mcp]]
plugin = "proxmox"
expose_tools = [
  "cluster_and_node_summary", "list_guests", "inspect_guest_and_snapshots",
  "get_task_or_backup_log", "create_snapshot", "manage_guest_power",
]
readonly_tools = [
  "cluster_and_node_summary", "list_guests", "inspect_guest_and_snapshots",
  "get_task_or_backup_log",
]

[agents.policy]
require_approval = ["mcp.proxmox.create_snapshot", "mcp.proxmox.manage_guest_power"]

[[agents.mcp_events]]
plugin = "proxmox"
event = "guest.unexpected_stop"
arguments = { tag = "essential", ignore_vmids = [100] }
delivery = "push"
max_run_mode = "readonly"
```

If enabling PBS, pass `PBS_URL`, any TLS settings and any `PBS_NODE` override
through and add `PBS_API_TOKEN` to `env_from_host`. Set `PBS_NODE` if node
discovery is unavailable or does not return one valid name. Map
`PROXMOX_CURSOR_KEY` to `env_from_host` when stable cursors are needed.
For a read-only deployment, grant audit privileges only and omit the two
mutations from `expose_tools`.

### Protected guests

The power tool rejects explicitly protected VMIDs, `PROXMOX_SELF_VMID`,
and VMIDs found in `/etc/hostname` or tagged Linux DMI/SMBIOS hints
(`vmid=100`, `qemu-100`, `lxc-100`, or `Proxmox VM: 100`) before any network
request. It also checks the target's current configuration for matching
host identity and names or tags identifying critical infrastructure
(e.g. `opnsense`, `pfsense`, `truenas`, `router`, or `storage`).

When the plugin detects that it is running in a VM or container, shutdown
and reboot require a unique match in the PVE guest inventory. Containers
match by short hostname; VMs prefer the local DMI system UUID matched
against the QEMU `smbios1` UUID, and can use a unique hostname when UUID
information is unavailable. The check fails closed on missing, ambiguous
or unreadable inventory and conflicting identities. Set `PROXMOX_SELF_VMID`
to pin the correct guest ID when names are duplicated, the guest is outside
the token's inventory visibility, or Linux does not expose the needed hints.
This override bypasses host inventory matching; the target's identity and
critical-infrastructure checks still apply. The PVE API offers no atomic
read-config-and-power operation; use VMID guards and scoped ACLs for
protection across guest renames.

`shutdown` is graceful. Hard stop and rollback are outside the tool
contract; there is no `--allow-hard-stop` switch.

## Tools

| Tool | Inputs and result |
| --- | --- |
| `cluster_and_node_summary` | No arguments. Node CPU, RAM, load averages, quorum, PVE storage fill and optional PBS datastore fill. Node, quorum or PBS errors are reported in the result when the PVE resource list is available. |
| `list_guests` | Optional `node`, `kind` (`qemu`, `lxc`, `all`), `status` (`running`, `stopped`, `all`), or exact `tag`. Returns table columns and guest rows. |
| `inspect_guest_and_snapshots` | Requires `node`, `kind` (`qemu` or `lxc`), `vmid`. Returns selected config, QEMU agent IPs if available, and snapshots with their parent links. Sensitive cloud-init fields and arbitrary guest args are omitted. |
| `get_task_or_backup_log` | `source` defaults to `pve`; PBS uses the tool's `node`, `PBS_NODE`, or the discovered PBS node in that order. Without `upid`, lists recent tasks. With `upid`, returns the status and the log tail, preferring failure lines on failed tasks. `failed_only` filters listings or keeps just matching log lines. `limit` defaults to 30 (max 255); returned log text is capped at 32 KiB and redacted for common credential formats. Restrict log access using ACLs. |
| `create_snapshot` | Requires `node`, `kind`, `vmid`, and `snap_name` (2–32 ASCII letters, digits or underscores; PVE may impose additional rules). Optional `description` and QEMU-only `include_ram` (default `false`). After submission, polls the task for up to 60 seconds and returns its UPID and state. `pending` means PVE may still be working; `unknown` means status could not be verified. Query the UPID before retrying. |
| `manage_guest_power` | Requires `node`, `kind`, `vmid`, and `action` (`start`, `shutdown`, `reboot`). Returns the submitted UPID; use the task tool to check completion. |

## SEP-3415 events

| Event | Filters and behavior |
| --- | --- |
| `task.failed` | Optional exact `task_type`; by default watches failures from backup, verification, pruning, migration, replication and related tasks. Includes PVE and configured PBS. |
| `guest.unexpected_stop` | Optional exact `tag` and `ignore_vmids`. Without a tag, watches `onboot=1` guests and guests tagged `watch`. Reports a running-to-stopped transition unless a corresponding recent PVE operator power task is visible. |
| `storage.high_usage` | Optional `threshold_pct` (default 85). Reports transitions to or above the threshold for a PVE pool or PBS datastore. |

Events support polling and SDK-backed push. Bootstrap records the current
state without emitting history. Polling can miss transient changes and only
knows about operator actions and task failures visible in the upstream task
feeds. Replay is bounded by feed retention and cursor `max_age_ms` (at most
one hour). After expiry the guest and storage observers take a new baseline.
A configured but unreachable PBS interrupts the combined task and storage
feeds until it is reachable again.
A cursor tracks at most 500 marked resources; cursors are authenticated and
scoped to endpoint and filter, but not encrypted.

## Build and test

`cargo test --locked --all-targets` runs against loopback HTTPS mocks with
injected host identity hints; no Proxmox host or real token is required.
`--tools-json` exports all six tool
schemas without credentials or network access. CI enforces a 920-token
schema budget and verifies a static x86-64 musl build; tagged releases use
the organization workflow for x86-64 and ARM64 musl artifacts.

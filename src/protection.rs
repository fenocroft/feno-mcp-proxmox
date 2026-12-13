use std::{collections::BTreeSet, env, fs, sync::LazyLock};

use anyhow::{Context, Result, bail};
use futures_util::{StreamExt, TryStreamExt, stream};
use regex::Regex;
use serde_json::Value;
use uuid::Uuid;

use crate::{Guest, Kind, PARALLEL_REQUESTS, Proxmox, integer, tags, valid_vmid};

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub enum HostEnvironment {
    #[default]
    BareMetal,
    VirtualMachine,
    Container,
}

#[derive(Default)]
pub struct HostHints<'a> {
    pub environment: HostEnvironment,
    pub hostname: Option<&'a str>,
    pub smbios_uuid: Option<&'a str>,
    pub dmi: &'a [&'a str],
}

pub struct Protection {
    pub(crate) ids: BTreeSet<u32>,
    self_vmid: Option<u32>,
    environment: HostEnvironment,
    hostname: Option<String>,
    smbios_uuid: Option<Uuid>,
}

impl Protection {
    pub fn new(explicit: &str, self_vmid: Option<&str>, host: HostHints<'_>) -> Result<Self> {
        static VMID: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r"(?i)(?:^|[^a-z0-9])(?:vmid|qemu|lxc|pve[-_ ]?vm|proxmox[-_ ]?(?:ve[-_ ]?)?vm)[=:_ -]+([0-9]+)(?:$|[^a-z0-9])")
                .expect("valid VMID hint regex")
        });
        let mut ids = BTreeSet::new();
        if !explicit.trim().is_empty() {
            for id in explicit.split(',') {
                let id = id
                    .trim()
                    .parse()
                    .context("invalid PROXMOX_PROTECTED_VMIDS")?;
                valid_vmid(id).context("invalid PROXMOX_PROTECTED_VMIDS")?;
                ids.insert(id);
            }
        }
        let self_vmid = self_vmid
            .map(|id| {
                let id = id.trim().parse().context("invalid PROXMOX_SELF_VMID")?;
                valid_vmid(id).context("invalid PROXMOX_SELF_VMID")?;
                Ok::<_, anyhow::Error>(id)
            })
            .transpose()?;
        ids.extend(self_vmid);
        if let Some(id) = host
            .hostname
            .map(short_name)
            .and_then(|name| name.parse().ok())
            && valid_vmid(id).is_ok()
        {
            ids.insert(id);
        }
        for hint in host.hostname.into_iter().chain(host.dmi.iter().copied()) {
            for capture in VMID.captures_iter(hint) {
                if let Ok(id) = capture[1].parse()
                    && valid_vmid(id).is_ok()
                {
                    ids.insert(id);
                }
            }
        }
        Ok(Self {
            ids,
            self_vmid,
            environment: host.environment,
            hostname: host
                .hostname
                .map(normalize)
                .filter(|name| valid_hostname(name))
                .map(str::to_owned),
            // Containers can see the hardware identity of their parent.
            smbios_uuid: host
                .smbios_uuid
                .filter(|_| host.environment == HostEnvironment::VirtualMachine)
                .and_then(parse_uuid),
        })
    }

    pub(crate) fn discover(explicit: &str, self_vmid: Option<&str>) -> Result<Self> {
        let hostname = ["/etc/hostname", "/proc/sys/kernel/hostname"]
            .into_iter()
            .filter_map(|path| fs::read_to_string(path).ok())
            .find(|name| valid_hostname(name));
        let smbios_uuid = read_dmi("product_uuid");
        let dmi: Vec<_> = [
            "product_name",
            "product_serial",
            "product_sku",
            "product_version",
            "board_asset_tag",
            "chassis_asset_tag",
            "sys_vendor",
            "bios_vendor",
            "board_vendor",
        ]
        .iter()
        .filter_map(|name| read_dmi(name))
        .collect();
        let hints: Vec<_> = dmi.iter().map(String::as_str).collect();
        let container = env::var("container")
            .ok()
            .is_some_and(|value| !value.is_empty())
            || fs::read_to_string("/run/systemd/container")
                .is_ok_and(|value| !value.trim().is_empty())
            || ["/run/.containerenv", "/.dockerenv"]
                .iter()
                .any(|path| fs::exists(path).unwrap_or(false))
            || fs::read("/proc/1/environ").is_ok_and(|data| {
                data.split(|&byte| byte == 0).any(|entry| {
                    entry
                        .strip_prefix(b"container=")
                        .is_some_and(|value| !value.is_empty())
                })
            })
            || fs::read_to_string("/proc/1/cgroup").is_ok_and(|cgroup| {
                ["lxc", "docker", "libpod", "kubepods"]
                    .iter()
                    .any(|name| cgroup.contains(name))
            });
        let hypervisor = fs::read_to_string("/sys/hypervisor/type")
            .is_ok_and(|value| !value.trim().is_empty())
            || fs::read_to_string("/proc/cpuinfo").is_ok_and(|data| {
                data.lines()
                    .filter_map(|line| line.split_once(':'))
                    .any(|(key, value)| {
                        key.trim() == "flags"
                            && value.split_whitespace().any(|flag| flag == "hypervisor")
                    })
            });
        Self::new(
            explicit,
            self_vmid,
            HostHints {
                environment: detect_environment(container, hypervisor, &hints),
                hostname: hostname.as_deref(),
                smbios_uuid: smbios_uuid.as_deref(),
                dmi: &hints,
            },
        )
    }

    pub(crate) fn protected(&self, name: &str, record: &Value) -> bool {
        self.matches_hostname(name)
            || self
                .smbios_uuid
                .is_some_and(|uuid| config_uuid(record) == Some(uuid))
            || infrastructure(name)
            || tags(record).any(infrastructure)
    }

    fn matches_hostname(&self, name: &str) -> bool {
        self.hostname
            .as_ref()
            .is_some_and(|hostname| short_name(hostname).eq_ignore_ascii_case(short_name(name)))
    }

    fn guest_kind(&self) -> Option<Kind> {
        match self.environment {
            HostEnvironment::BareMetal => None,
            HostEnvironment::VirtualMachine => Some(Kind::Qemu),
            HostEnvironment::Container => Some(Kind::Lxc),
        }
    }
}

impl Proxmox {
    pub(crate) async fn resolve_self_vmid(&self) -> Result<Option<u32>> {
        let protection = &self.protected;
        if let Some(vmid) = protection.self_vmid {
            return Ok(Some(vmid));
        }
        let Some(kind) = protection.guest_kind() else {
            return Ok(None);
        };
        if protection.hostname.is_none() && protection.smbios_uuid.is_none() {
            bail!("local guest did not expose a hostname or SMBIOS UUID");
        }
        let inventory = self.resources(Some("vm")).await?;
        let candidates = inventory
            .into_iter()
            .filter(|row| {
                row["type"] == kind.name()
                    && integer(&row["template"]) != Some(1)
                    && row["template"] != true
            })
            .map(|row| {
                let vmid = integer(&row["vmid"])
                    .and_then(|id| u32::try_from(id).ok())
                    .context("invalid VMID in guest inventory")?;
                valid_vmid(vmid)?;
                let matches = row["name"]
                    .as_str()
                    .is_some_and(|name| protection.matches_hostname(name));
                Ok((row, vmid, matches))
            })
            .collect::<Result<Vec<_>>>()?;
        let Some(local_uuid) = protection.smbios_uuid else {
            return unique_vmid(
                candidates
                    .into_iter()
                    .filter(|(_, _, matches)| *matches)
                    .map(|(_, id, _)| id),
            )
            .map(Some);
        };

        let matches: Vec<_> = stream::iter(candidates)
            .map(|(row, vmid, name_matches)| async move {
                let node = row["node"]
                    .as_str()
                    .context("guest inventory row missing node")?;
                let guest = Guest {
                    node: node.into(),
                    kind,
                    vmid,
                };
                guest.validate()?;
                let config = self.config(&guest).await?;
                let uuid = config_uuid(&config);
                let name_matches = name_matches
                    || config["name"]
                        .as_str()
                        .is_some_and(|name| protection.matches_hostname(name));
                Ok::<_, anyhow::Error>((vmid, uuid, name_matches))
            })
            .buffered(PARALLEL_REQUESTS)
            .try_collect()
            .await?;
        let uuid_matches: BTreeSet<_> = matches
            .iter()
            .filter_map(|&(id, uuid, _)| (uuid == Some(local_uuid)).then_some(id))
            .collect();
        if !uuid_matches.is_empty() {
            return unique_vmid(uuid_matches).map(Some);
        }
        let hostname = unique_vmid(
            matches
                .iter()
                .filter_map(|&(id, _, matches)| matches.then_some(id)),
        )?;
        if matches
            .iter()
            .any(|&(id, uuid, _)| id == hostname && uuid.is_some())
        {
            bail!("host hostname matches a guest with a different SMBIOS UUID");
        }
        Ok(Some(hostname))
    }
}

fn unique_vmid(vmids: impl IntoIterator<Item = u32>) -> Result<u32> {
    let matches: BTreeSet<_> = vmids.into_iter().collect();
    match matches.len() {
        0 => bail!("host guest does not match the PVE inventory"),
        1 => Ok(*matches.first().expect("one matching VMID")),
        _ => bail!("host guest matches multiple VMIDs in the PVE inventory"),
    }
}

fn detect_environment(container: bool, hypervisor: bool, dmi: &[&str]) -> HostEnvironment {
    if container {
        return HostEnvironment::Container;
    }
    let virtual_dmi = dmi
        .iter()
        .map(|hint| hint.to_ascii_lowercase())
        .any(|hint| {
            [
                "qemu",
                "kvm",
                "bochs",
                "virtual machine",
                "virtualbox",
                "vmware",
                "bhyve",
                "xen",
                "proxmox vm",
                "openstack",
                "amazon ec2",
                "google compute engine",
                "parallels",
            ]
            .iter()
            .any(|vendor| hint.contains(vendor))
        });
    if hypervisor || virtual_dmi {
        HostEnvironment::VirtualMachine
    } else {
        HostEnvironment::BareMetal
    }
}

fn read_dmi(name: &str) -> Option<String> {
    fs::read_to_string(format!("/sys/class/dmi/id/{name}")).ok()
}

fn parse_uuid(value: &str) -> Option<Uuid> {
    Uuid::parse_str(value.trim())
        .ok()
        .filter(|id| !id.is_nil() && id.as_u128() != u128::MAX)
}

fn config_uuid(record: &Value) -> Option<Uuid> {
    record["smbios1"].as_str()?.split(',').find_map(|option| {
        let (key, value) = option.trim().split_once('=')?;
        key.eq_ignore_ascii_case("uuid")
            .then(|| parse_uuid(value))
            .flatten()
    })
}

fn normalize(name: &str) -> &str {
    name.trim().trim_end_matches('.')
}

fn valid_hostname(name: &str) -> bool {
    let name = short_name(name);
    !name.is_empty() && !name.eq_ignore_ascii_case("localhost")
}

fn short_name(name: &str) -> &str {
    normalize(name).split('.').next().unwrap_or_default()
}

fn infrastructure(name: &str) -> bool {
    name.to_ascii_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|part| {
            if ["opnsense", "pfsense", "truenas", "freenas"]
                .iter()
                .any(|brand| part.starts_with(brand))
            {
                return true;
            }
            [
                "openmediavault",
                "unraid",
                "storage",
                "fileserver",
                "zfs",
                "router",
                "nas",
                "san",
                "pbs",
                "fenod",
            ]
            .into_iter()
            .any(|prefix| {
                part.strip_prefix(prefix)
                    .is_some_and(|suffix| suffix.bytes().all(|c| c.is_ascii_digit()))
            })
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn detects_configured_and_local_guests_and_infrastructure_names() -> Result<()> {
        let protection = Protection::new(
            " 100,101 ",
            None,
            HostHints {
                hostname: Some("feno-lxc-103.example\n"),
                dmi: &["Proxmox VM: 205", "675392", "QEMU=306", "VMID=305"],
                ..HostHints::default()
            },
        )?;
        assert_eq!(
            protection.ids,
            BTreeSet::from([100, 101, 103, 205, 305, 306])
        );
        for name in [
            "feno-LXC-103",
            "edge-opnSense2",
            "pfsense.lab",
            "edge-opnsenseprod",
            "TrueNAS",
            "TrueNASScale",
            "backup-nas01",
            "fenod",
        ] {
            assert!(protection.protected(name, &Value::Null), "{name}");
        }
        assert!(protection.protected("vm1", &json!({"tags":"web;storage"})));
        assert!(!protection.protected("normal-web-vm", &Value::Null));
        assert!(Protection::new("100,typo", None, HostHints::default()).is_err());
        assert!(Protection::new("", Some("typo"), HostHints::default()).is_err());
        Ok(())
    }

    #[test]
    fn virtualization_detection_prioritizes_the_container() {
        assert!(detect_environment(true, true, &["QEMU"]) == HostEnvironment::Container);
        assert!(
            detect_environment(false, false, &["QEMU Standard PC"])
                == HostEnvironment::VirtualMachine
        );
        assert!(detect_environment(false, true, &[]) == HostEnvironment::VirtualMachine);
        assert!(detect_environment(false, false, &["Framework"]) == HostEnvironment::BareMetal);
    }
}

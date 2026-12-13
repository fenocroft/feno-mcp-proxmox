use std::{collections::BTreeSet, fs, sync::LazyLock};

use anyhow::{Context, Result};
use regex::Regex;
use serde_json::Value;

use crate::{tags, valid_vmid};

pub(crate) struct Protection {
    pub(crate) ids: BTreeSet<u32>,
    hostname: Option<String>,
}

impl Protection {
    pub(crate) fn from_hints(explicit: &str, hostname: Option<&str>, dmi: &[&str]) -> Result<Self> {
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
        if let Some(id) = hostname.map(short_name).and_then(|name| name.parse().ok())
            && valid_vmid(id).is_ok()
        {
            ids.insert(id);
        }
        for hint in hostname.into_iter().chain(dmi.iter().copied()) {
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
            hostname: hostname
                .map(normalize)
                .filter(|name| !name.is_empty())
                .map(str::to_owned),
        })
    }

    pub(crate) fn discover(explicit: &str) -> Result<Self> {
        let hostname = fs::read_to_string("/etc/hostname").ok();
        let dmi: Vec<_> = [
            "product_name",
            "product_serial",
            "product_sku",
            "product_version",
            "board_asset_tag",
            "chassis_asset_tag",
        ]
        .iter()
        .filter_map(|name| fs::read_to_string(format!("/sys/class/dmi/id/{name}")).ok())
        .collect();
        let hints: Vec<_> = dmi.iter().map(String::as_str).collect();
        Self::from_hints(explicit, hostname.as_deref(), &hints)
    }

    pub(crate) fn protected(&self, name: &str, record: &Value) -> bool {
        let host_matches = self
            .hostname
            .as_ref()
            .is_some_and(|hostname| short_name(hostname).eq_ignore_ascii_case(short_name(name)));
        host_matches || infrastructure(name) || tags(record).any(infrastructure)
    }
}

fn normalize(name: &str) -> &str {
    name.trim().trim_end_matches('.')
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
        let protection = Protection::from_hints(
            " 100,101 ",
            Some("feno-lxc-103.example\n"),
            &["Proxmox VM: 205", "675392", "QEMU=306", "VMID=305"],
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
        assert!(Protection::from_hints("100,typo", None, &[]).is_err());
        Ok(())
    }
}

use anyhow::Result;
use std::fs;
use std::path::PathBuf;

use crate::model::Service;

fn cap_name(bit: u32) -> Option<&'static str> {
    Some(match bit {
        0 => "CAP_CHOWN",
        1 => "CAP_DAC_OVERRIDE",
        2 => "CAP_DAC_READ_SEARCH",
        3 => "CAP_FOWNER",
        4 => "CAP_FSETID",
        5 => "CAP_KILL",
        6 => "CAP_SETGID",
        7 => "CAP_SETUID",
        8 => "CAP_SETPCAP",
        9 => "CAP_LINUX_IMMUTABLE",
        10 => "CAP_NET_BIND_SERVICE",
        11 => "CAP_NET_BROADCAST",
        12 => "CAP_NET_ADMIN",
        13 => "CAP_NET_RAW",
        14 => "CAP_IPC_LOCK",
        15 => "CAP_IPC_OWNER",
        16 => "CAP_SYS_MODULE",
        17 => "CAP_SYS_RAWIO",
        18 => "CAP_SYS_CHROOT",
        19 => "CAP_SYS_PTRACE",
        20 => "CAP_SYS_PACCT",
        21 => "CAP_SYS_ADMIN",
        22 => "CAP_SYS_BOOT",
        23 => "CAP_SYS_NICE",
        24 => "CAP_SYS_RESOURCE",
        25 => "CAP_SYS_TIME",
        26 => "CAP_SYS_TTY_CONFIG",
        27 => "CAP_MKNOD",
        28 => "CAP_LEASE",
        29 => "CAP_AUDIT_WRITE",
        30 => "CAP_AUDIT_CONTROL",
        31 => "CAP_SETFCAP",
        32 => "CAP_MAC_OVERRIDE",
        33 => "CAP_MAC_ADMIN",
        34 => "CAP_SYSLOG",
        35 => "CAP_WAKE_ALARM",
        36 => "CAP_BLOCK_SUSPEND",
        37 => "CAP_AUDIT_READ",
        _ => return None,
    })
}

fn decode_caps(hex: &str) -> Vec<String> {
    let raw = u64::from_str_radix(hex.trim(), 16).unwrap_or(0);
    let mut out = Vec::new();
    for bit in 0..64u32 {
        if ((raw >> bit) & 1) == 1 {
            if let Some(n) = cap_name(bit) {
                out.push(n.to_string());
            } else {
                out.push(format!("CAP_BIT_{bit}"));
            }
        }
    }
    out
}

fn lookup_user(uid: u32) -> Option<String> {
    let s = fs::read_to_string("/etc/passwd").ok()?;
    for line in s.lines() {
        let parts: Vec<&str> = line.split(':').collect();
        if parts.len() >= 3 && parts[2].parse::<u32>().ok() == Some(uid) {
            return Some(parts[0].to_string());
        }
    }
    None
}

fn lookup_group(gid: u32) -> Option<String> {
    let s = fs::read_to_string("/etc/group").ok()?;
    for line in s.lines() {
        let parts: Vec<&str> = line.split(':').collect();
        if parts.len() >= 3 && parts[2].parse::<u32>().ok() == Some(gid) {
            return Some(parts[0].to_string());
        }
    }
    None
}

pub fn enrich_services(services: &mut [Service]) -> Result<()> {
    for s in services.iter_mut() {
        let Some(pid) = s.pid else {
            continue;
        };

        let status_path = format!("/proc/{pid}/status");
        if let Ok(status) = fs::read_to_string(&status_path) {
            let mut uid: Option<u32> = None;
            let mut gid: Option<u32> = None;
            let mut capeff: Option<String> = None;

            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("Uid:") {
                    let v: Vec<&str> = rest.split_whitespace().collect();
                    uid = v.get(0).and_then(|x| x.parse::<u32>().ok());
                } else if let Some(rest) = line.strip_prefix("Gid:") {
                    let v: Vec<&str> = rest.split_whitespace().collect();
                    gid = v.get(0).and_then(|x| x.parse::<u32>().ok());
                } else if let Some(rest) = line.strip_prefix("CapEff:") {
                    let v: Vec<&str> = rest.split_whitespace().collect();
                    capeff = v.get(0).map(|x| x.to_string());
                }
            }

            s.uid = uid;
            s.gid = gid;
            s.username = uid.and_then(lookup_user);
            s.groupname = gid.and_then(lookup_group);

            s.caps_eff = capeff.clone();
            s.caps_eff_names = capeff.as_deref().map(decode_caps);
        }

        let exe_link = PathBuf::from(format!("/proc/{pid}/exe"));
        if let Ok(target) = fs::read_link(&exe_link) {
            s.exe = Some(target.to_string_lossy().to_string());
        }
    }
    Ok(())
}

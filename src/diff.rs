use crate::model::{Finding, Service};
use serde_json::json;
use std::collections::HashMap;

fn is_public_bind(ip: &str) -> bool {
    matches!(ip, "0.0.0.0" | "::" | ":::") || ip == "*" || ip.starts_with("::")
}

fn is_loopback(ip: &str) -> bool {
    ip == "127.0.0.1" || ip == "::1"
}

fn is_multicast(ip: &str) -> bool {
    ip == "224.0.0.251" || ip.starts_with("ff")
}

fn port_risk(port: u16) -> &'static str {
    match port {
        21 | 22 | 23 | 25 | 53 | 67 | 69 | 80 | 110 | 111 | 123 | 135 | 137 | 138 | 139 | 143
        | 161 | 389 | 443 | 445 | 465 | 514 | 587 | 636 | 873 | 902 | 993 | 995 | 1080 | 1433
        | 1521 | 2049 | 2375 | 2376 | 2483 | 2484 | 27017 | 3000 | 3306 | 3389 | 5000 | 5432
        | 5601 | 5900 | 5985 | 5986 | 6379 | 8080 | 8443 | 8888 | 9200 | 9300 | 11211 | 27036
        | 47808 => "high",
        631 | 5353 => "low",
        _ => "med",
    }
}

fn classify_listener(s: &Service) -> (String, String) {
    let ip = s.key.ip.as_str();
    let port = s.key.port;

    if is_multicast(ip) {
        return ("info".into(), "multicast/broadcast service".into());
    }
    if is_loopback(ip) {
        let pr = port_risk(port);
        let sev = if pr == "high" { "low" } else { "info" };
        return (
            sev.into(),
            format!("loopback-only service (port risk={pr})"),
        );
    }
    if is_public_bind(ip) {
        let pr = port_risk(port);
        let sev = match pr {
            "high" => "high",
            "med" => "med",
            _ => "low",
        };
        return (sev.into(), format!("public bind (port risk={pr})"));
    }

    let pr = port_risk(port);
    let sev = match pr {
        "high" => "med",
        "med" => "low",
        _ => "info",
    };
    (sev.into(), format!("interface bind (port risk={pr})"))
}

fn sev_rank(s: &str) -> i32 {
    match s {
        "high" => 0,
        "med" => 1,
        "low" => 2,
        "info" => 3,
        _ => 9,
    }
}

pub fn diff_services(prev: &[Service], now: &[Service]) -> Vec<Finding> {
    let mut out = Vec::new();

    let mut prev_map: HashMap<(String, String, u16), &Service> = HashMap::new();
    for s in prev {
        prev_map.insert((s.key.proto.clone(), s.key.ip.clone(), s.key.port), s);
    }

    let mut now_map: HashMap<(String, String, u16), &Service> = HashMap::new();
    for s in now {
        now_map.insert((s.key.proto.clone(), s.key.ip.clone(), s.key.port), s);
    }

    // New listeners
    for (k, now_s) in &now_map {
        if !prev_map.contains_key(k) {
            let (sev, why) = classify_listener(now_s);
            let msg = format!(
                "New listener: {} {}:{}",
                now_s.key.proto, now_s.key.ip, now_s.key.port
            );
            let evidence = json!({
                "reason": why,
                "proto": now_s.key.proto,
                "ip": now_s.key.ip,
                "port": now_s.key.port,
                "pid": now_s.pid,
                "proc_name": now_s.proc_name,
                "program": now_s.program,
                "uid": now_s.uid,
                "gid": now_s.gid,
                "username": now_s.username,
                "groupname": now_s.groupname,
                "caps_eff": now_s.caps_eff,
                "caps_eff_names": now_s.caps_eff_names,
                "exe": now_s.exe,
            });

            out.push(Finding::from_service_base(
                sev,
                "new_listener".to_string(),
                msg,
                evidence,
                now_s,
            ));
        }
    }

    // Closed listeners
    for (k, prev_s) in &prev_map {
        if !now_map.contains_key(k) {
            let msg = format!(
                "Listener closed: {} {}:{}",
                prev_s.key.proto, prev_s.key.ip, prev_s.key.port
            );
            let evidence = json!({
                "proto": prev_s.key.proto,
                "ip": prev_s.key.ip,
                "port": prev_s.key.port,
                "pid": prev_s.pid,
                "proc_name": prev_s.proc_name,
                "program": prev_s.program,
                "uid": prev_s.uid,
                "gid": prev_s.gid,
                "username": prev_s.username,
                "groupname": prev_s.groupname,
                "caps_eff": prev_s.caps_eff,
                "caps_eff_names": prev_s.caps_eff_names,
                "exe": prev_s.exe,
            });

            out.push(Finding::from_service_base(
                "info".to_string(),
                "closed_listener".to_string(),
                msg,
                evidence,
                prev_s,
            ));
        }
    }

    // Owner changes (pid/proc/program/uid/gid/caps/exe)
    for (k, now_s) in &now_map {
        if let Some(prev_s) = prev_map.get(k) {
            let changed = prev_s.pid != now_s.pid
                || prev_s.proc_name != now_s.proc_name
                || prev_s.program != now_s.program
                || prev_s.uid != now_s.uid
                || prev_s.gid != now_s.gid
                || prev_s.caps_eff != now_s.caps_eff
                || prev_s.exe != now_s.exe;

            if changed {
                let (sev, _why) = classify_listener(now_s);
                let msg = format!(
                    "Owner changed: {} {}:{}",
                    now_s.key.proto, now_s.key.ip, now_s.key.port
                );

                let evidence = json!({
                    "proto": now_s.key.proto,
                    "ip": now_s.key.ip,
                    "port": now_s.key.port,
                    "prev": {
                        "pid": prev_s.pid,
                        "proc_name": prev_s.proc_name,
                        "program": prev_s.program,
                        "uid": prev_s.uid,
                        "gid": prev_s.gid,
                        "username": prev_s.username,
                        "groupname": prev_s.groupname,
                        "caps_eff": prev_s.caps_eff,
                        "caps_eff_names": prev_s.caps_eff_names,
                        "exe": prev_s.exe,
                    },
                    "now": {
                        "pid": now_s.pid,
                        "proc_name": now_s.proc_name,
                        "program": now_s.program,
                        "uid": now_s.uid,
                        "gid": now_s.gid,
                        "username": now_s.username,
                        "groupname": now_s.groupname,
                        "caps_eff": now_s.caps_eff,
                        "caps_eff_names": now_s.caps_eff_names,
                        "exe": now_s.exe,
                    }
                });

                out.push(Finding::from_service_base(
                    sev,
                    "changed_owner".to_string(),
                    msg,
                    evidence,
                    now_s,
                ));
            }
        }
    }

    out.sort_by(|a, b| {
        sev_rank(&a.severity)
            .cmp(&sev_rank(&b.severity))
            .then(a.kind.cmp(&b.kind))
    });
    out
}

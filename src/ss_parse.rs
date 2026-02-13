use anyhow::Result;

use crate::model::{Service, ServiceKey};

pub fn parse_ss_output(proto: &str, text: &str) -> Result<Vec<Service>> {
    let mut services = Vec::new();

    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }

        // Example:
        // LISTEN 0 4096 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1546,fd=3))
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 4 {
            continue;
        }

        let state = Some(parts[0].to_string());
        let local = parts.get(3).copied().unwrap_or("");
        let (ip, port) = split_ip_port(local);

        let (proc_name, pid) = parse_users_pid(line);

        services.push(Service {
            key: ServiceKey {
                proto: proto.to_string(),
                ip,
                port,
            },
            state,
            pid,
            proc_name,
            program: None,

            uid: None,
            gid: None,
            username: None,
            groupname: None,
            caps_eff: None,
            caps_eff_names: None,
            exe: None,
            priv_class: None,
            bind_scope: None,
            tls_hint: None,
            cred_service: None,
            tunnelable: None,
        });
    }

    Ok(services)
}

fn parse_users_pid(line: &str) -> (Option<String>, Option<u32>) {
    // Find: users:(("NAME",pid=1234,fd=...
    let u = match line.find("users:(") {
        None => return (None, None),
        Some(i) => &line[i..],
    };

    // proc name between ((" and "
    let name = if let Some(start) = u.find("((") {
        let rest = &u[start + 2..];
        if let Some(q1) = rest.find('"') {
            let rest2 = &rest[q1 + 1..];
            if let Some(q2) = rest2.find('"') {
                Some(rest2[..q2].to_string())
            } else {
                None
            }
        } else {
            None
        }
    } else {
        None
    };

    // pid after "pid="
    let pid = if let Some(p) = u.find("pid=") {
        let rest = &u[p + 4..];
        let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        digits.parse::<u32>().ok()
    } else {
        None
    };

    (name, pid)
}

fn split_ip_port(s: &str) -> (String, u16) {
    let s = s.trim();

    if s.starts_with('[') {
        if let Some(end) = s.find(']') {
            let ip = s[1..end].to_string();
            let rest = &s[end + 1..];
            let port = rest.trim_start_matches(':').parse::<u16>().unwrap_or(0);
            return (ip, port);
        }
    }

    // strip zone for 127.0.0.53%lo:53
    let mut base = s.to_string();
    if let Some(idx) = base.find('%') {
        if let Some(colon) = base[idx..].find(':') {
            let colon_abs = idx + colon;
            base = format!("{}{}", &base[..idx], &base[colon_abs..]);
        }
    }

    if let Some(pos) = base.rfind(':') {
        let ip = base[..pos].to_string();
        let port = base[pos + 1..].parse::<u16>().unwrap_or(0);
        return (ip, port);
    }

    (base, 0)
}

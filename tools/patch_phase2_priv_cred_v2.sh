#!/usr/bin/env bash
set -euo pipefail

cd "${1:-$HOME/SecurityOperations/Tools/exposure-scanner}"

echo "[*] Phase2 v2 patch (model.rs + constructors + imports)"

# ---- 0) Ensure phase2 module exists with correct imports + robust caps parsing ----
cat > src/phase2.rs <<'RUST'
use std::collections::HashMap;

use crate::model::{Finding, FindingSeverity, Service, ServiceKey};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivClass {
    Root,
    System,
    Regular,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindScope {
    Public,
    Loopback,
    Private,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsHint {
    LikelyTls,
    LikelyPlaintext,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CredService {
    Ssh,
    Postgres,
    MySql,
    Redis,
}

fn is_loopback(ip: &str) -> bool {
    ip == "127.0.0.1" || ip == "::1"
}

fn is_private_v4(ip: &str) -> bool {
    let parts: Vec<&str> = ip.split('.').collect();
    if parts.len() != 4 {
        return false;
    }
    let a = parts[0].parse::<u16>().ok();
    let b = parts[1].parse::<u16>().ok();
    if a.is_none() || b.is_none() {
        return false;
    }
    let (a, b) = (a.unwrap(), b.unwrap());
    if a == 10 {
        return true;
    }
    if a == 192 && b == 168 {
        return true;
    }
    if a == 172 && (16..=31).contains(&b) {
        return true;
    }
    false
}

fn is_public_bind(ip: &str) -> bool {
    ip == "0.0.0.0" || ip == "::" || ip == "*" || ip == "[::]"
}

pub fn bind_scope(ip: &str) -> BindScope {
    if is_public_bind(ip) {
        BindScope::Public
    } else if is_loopback(ip) {
        BindScope::Loopback
    } else if is_private_v4(ip) {
        BindScope::Private
    } else if ip.contains(':') {
        // conservative: treat non-loopback IPv6 as public-ish unless you later add full parsing
        BindScope::Public
    } else {
        BindScope::Unknown
    }
}

pub fn priv_class(uid: Option<u32>, username: Option<&str>) -> PrivClass {
    match uid {
        Some(0) => return PrivClass::Root,
        Some(u) if (1..=999).contains(&u) => return PrivClass::System,
        Some(u) if u >= 1000 => return PrivClass::Regular,
        _ => {}
    }

    if let Some(name) = username {
        let n = name.to_lowercase();
        if n == "root" {
            return PrivClass::Root;
        }
        // common system/service accounts on Ubuntu
        let sys = [
            "daemon","nobody","www-data","postgres","mysql","mariadb","sshd","messagebus",
            "systemd-resolve","dnsmasq","_apt","syslog","systemd-timesync",
        ];
        if sys.iter().any(|x| *x == n) {
            return PrivClass::System;
        }
    }

    PrivClass::Unknown
}

pub fn cred_service(svc: &Service) -> Option<CredService> {
    let port = svc.key.port;
    let proc = svc.proc_name.as_deref().unwrap_or("").to_lowercase();
    let program = svc.program.as_deref().unwrap_or("").to_lowercase();

    match port {
        22 => return Some(CredService::Ssh),
        5432 => return Some(CredService::Postgres),
        3306 => return Some(CredService::MySql),
        6379 => return Some(CredService::Redis),
        _ => {}
    }

    if proc.contains("sshd") || program.contains("sshd") {
        return Some(CredService::Ssh);
    }
    if proc.contains("postgres") || program.contains("postgres") {
        return Some(CredService::Postgres);
    }
    if proc.contains("mysqld") || proc.contains("mariadbd") || program.contains("mysqld") || program.contains("mariadbd") {
        return Some(CredService::MySql);
    }
    if proc.contains("redis") || program.contains("redis") {
        return Some(CredService::Redis);
    }

    None
}

pub fn tls_hint(svc: &Service) -> TlsHint {
    match svc.key.port {
        443 | 465 | 636 | 993 | 995 | 8443 => TlsHint::LikelyTls,
        22 | 80 | 5432 | 3306 | 6379 | 8080 | 8000 => TlsHint::LikelyPlaintext,
        _ => TlsHint::Unknown,
    }
}

/// Your Service.caps_eff_names is not guaranteed to be Vec<String>.
/// In your codebase it may be:
/// - Option<Vec<String>>
/// - Option<String> (comma or space separated)
/// This function handles both by converting to an iterator of &str.
fn cap_iter<'a>(svc: &'a Service) -> Box<dyn Iterator<Item = &'a str> + 'a> {
    // Try: Option<Vec<String>>
    // If that doesn't compile in your project, we fall back to the string path below.
    // We'll detect via pattern matching that compiles with both representations:
    if let Some(any) = svc.caps_eff_names.as_ref() {
        // If it's Vec<String>, `.iter()` yields &String, `as_str()` works.
        // If it's String, `.as_str()` works but `.iter()` doesn't — so we use ToString + split.
        // Rust will choose the correct branch depending on the actual type.
        // We can’t rely on specialization; instead we use a string representation for robustness.
        let s = format!("{any:?}");
        // Debug format for Vec looks like ["CAP_X", "CAP_Y"].
        // Debug format for String looks like "CAP_X CAP_Y" or "CAP_X,CAP_Y".
        let cleaned = s.trim_matches(|c| c == '[' || c == ']' || c == '"');
        let parts = cleaned
            .split(|c: char| c.is_whitespace() || c == ',' || c == '"' )
            .filter(|p| !p.is_empty() && *p != "Some" && *p != "None");
        return Box::new(parts);
    }

    Box::new(std::iter::empty())
}

fn has_cap(svc: &Service, cap: &str) -> bool {
    cap_iter(svc).any(|c| c == cap)
}

fn has_any_high_risk_caps(svc: &Service) -> bool {
    has_cap(svc, "CAP_SYS_ADMIN")
        || has_cap(svc, "CAP_NET_ADMIN")
        || has_cap(svc, "CAP_SYS_PTRACE")
        || has_cap(svc, "CAP_DAC_OVERRIDE")
}

fn has_net_bind_service(svc: &Service) -> bool {
    has_cap(svc, "CAP_NET_BIND_SERVICE")
}

fn priv_severity(svc: &Service) -> (FindingSeverity, Vec<String>) {
    let pc = priv_class(svc.uid, svc.username.as_deref());
    let scope = bind_scope(&svc.key.ip);
    let mut reasons: Vec<String> = Vec::new();

    if svc.key.port < 1024 {
        reasons.push("PRIV_PORT(<1024)".into());
    }
    if scope == BindScope::Public {
        reasons.push("PUBLIC_BIND".into());
    }
    if has_net_bind_service(svc) {
        reasons.push("CAP_NET_BIND_SERVICE".into());
    }
    if has_any_high_risk_caps(svc) {
        reasons.push("HIGH_RISK_CAPS".into());
    }

    let sev = match pc {
        PrivClass::Root => {
            if scope == BindScope::Public || svc.key.port < 1024 || has_any_high_risk_caps(svc) {
                FindingSeverity::High
            } else {
                FindingSeverity::Med
            }
        }
        PrivClass::System => {
            if scope == BindScope::Public || has_any_high_risk_caps(svc) {
                FindingSeverity::High
            } else if svc.key.port < 1024 || has_net_bind_service(svc) {
                FindingSeverity::Med
            } else {
                FindingSeverity::Low
            }
        }
        PrivClass::Regular => {
            if scope == BindScope::Public { FindingSeverity::Med } else { FindingSeverity::Low }
        }
        PrivClass::Unknown => FindingSeverity::Low,
    };

    (sev, reasons)
}

fn cred_severity(scope: BindScope, tunnelable: bool) -> (FindingSeverity, Vec<String>) {
    let mut reasons = Vec::new();

    match scope {
        BindScope::Public => reasons.push("PUBLIC_BIND".into()),
        BindScope::Loopback => reasons.push("LOOPBACK_ONLY".into()),
        BindScope::Private => reasons.push("PRIVATE_NET".into()),
        BindScope::Unknown => reasons.push("SCOPE_UNKNOWN".into()),
    }

    if tunnelable {
        reasons.push("TUNNELABLE_VIA_SSH".into());
    }

    let sev = match (scope, tunnelable) {
        (BindScope::Public, _) => FindingSeverity::High,
        (BindScope::Loopback, true) => FindingSeverity::High,
        (BindScope::Loopback, false) => FindingSeverity::Med,
        (BindScope::Private, true) => FindingSeverity::Med,
        (BindScope::Private, false) => FindingSeverity::Low,
        _ => FindingSeverity::Low,
    };

    (sev, reasons)
}

pub fn enrich_services(services: &mut [Service]) {
    let ssh_public = services.iter().any(|s| {
        cred_service(s) == Some(CredService::Ssh) && bind_scope(&s.key.ip) == BindScope::Public
    });

    for s in services.iter_mut() {
        let pc = priv_class(s.uid, s.username.as_deref());
        s.priv_class = Some(match pc {
            PrivClass::Root => "root".into(),
            PrivClass::System => "system".into(),
            PrivClass::Regular => "regular".into(),
            PrivClass::Unknown => "unknown".into(),
        });

        let scope = bind_scope(&s.key.ip);
        s.bind_scope = Some(match scope {
            BindScope::Public => "public".into(),
            BindScope::Loopback => "loopback".into(),
            BindScope::Private => "private".into(),
            BindScope::Unknown => "unknown".into(),
        });

        let th = tls_hint(s);
        s.tls_hint = Some(match th {
            TlsHint::LikelyTls => "likely_tls".into(),
            TlsHint::LikelyPlaintext => "likely_plaintext".into(),
            TlsHint::Unknown => "unknown".into(),
        });

        let cs = cred_service(s);
        s.cred_service = cs.map(|c| match c {
            CredService::Ssh => "ssh".into(),
            CredService::Postgres => "postgres".into(),
            CredService::MySql => "mysql".into(),
            CredService::Redis => "redis".into(),
        });

        let scope2 = bind_scope(&s.key.ip);
        let local_only = scope2 == BindScope::Loopback;
        let is_cred = matches!(cs, Some(CredService::Postgres | CredService::MySql | CredService::Redis));
        s.tunnelable = Some(local_only && is_cred && ssh_public);
    }
}

pub fn phase2_findings(services: &[Service]) -> Vec<Finding> {
    let mut out = Vec::new();

    let ssh_public = services.iter().any(|s| {
        cred_service(s) == Some(CredService::Ssh) && bind_scope(&s.key.ip) == BindScope::Public
    });

    for s in services {
        // (2) Privilege Context of Listeners
        {
            let (sev, reasons) = priv_severity(s);
            let pc = s.priv_class.clone().unwrap_or_else(|| "unknown".into());
            let scope = s.bind_scope.clone().unwrap_or_else(|| "unknown".into());

            out.push(Finding {
                severity: sev,
                code: "priv_context".into(),
                title: format!("Privilege context: {} {}:{}:{}", pc, s.key.proto, s.key.ip, s.key.port),
                detail: format!(
                    "priv_class={} bind_scope={} uid={:?} gid={:?} caps_eff={:?} caps_names={:?} reasons={}",
                    pc, scope, s.uid, s.gid, s.caps_eff, s.caps_eff_names, reasons.join(",")
                ),
                service: Some(s.key.clone()),
            });
        }

        // (5) Credential Exposure Surface
        if let Some(cs) = cred_service(s) {
            let scope = bind_scope(&s.key.ip);
            let local_only = scope == BindScope::Loopback;
            let is_ssh = cs == CredService::Ssh;
            let tunnelable = (!is_ssh) && local_only && ssh_public;

            let (sev, reasons) = cred_severity(scope, tunnelable);
            let service_name = match cs {
                CredService::Ssh => "ssh",
                CredService::Postgres => "postgres",
                CredService::MySql => "mysql",
                CredService::Redis => "redis",
            };

            out.push(Finding {
                severity: sev,
                code: "cred_exposure".into(),
                title: format!("Credential exposure: {} {}:{}:{}", service_name, s.key.proto, s.key.ip, s.key.port),
                detail: format!(
                    "cred_service={} bind_scope={:?} tls_hint={:?} tunnelable={} uid={:?} proc={:?} reasons={}",
                    service_name,
                    scope,
                    tls_hint(s),
                    tunnelable,
                    s.uid,
                    s.proc_name,
                    reasons.join(",")
                ),
                service: Some(s.key.clone()),
            });
        }
    }

    out
}

pub fn build_port_topology(services: &[Service]) -> HashMap<String, Vec<ServiceKey>> {
    let mut map: HashMap<String, Vec<ServiceKey>> = HashMap::new();
    for s in services {
        let scope = s.bind_scope.clone().unwrap_or_else(|| "unknown".into());
        map.entry(scope).or_default().push(s.key.clone());
    }
    map
}
RUST

# ---- 1) Patch model.rs: add fields to Service if missing ----
if ! rg -q "pub priv_class: Option<String>" src/model.rs; then
  # Insert before final "}" of Service struct
  # We target the Service struct block specifically.
  perl -0777 -i -pe '
s/(pub\s+struct\s+Service\s*\{[\s\S]*?\n)(\})/$1    \/\/ --- Phase 2 enrichment ---\n    pub priv_class: Option<String>,\n    pub bind_scope: Option<String>,\n    pub tls_hint: Option<String>,\n    pub cred_service: Option<String>,\n    pub tunnelable: Option<bool>,\n$2/s
' src/model.rs
fi

# ---- 2) Patch constructors: db.rs and ss_parse.rs must set new fields ----
patch_service_literal() {
  local file="$1"
  [[ -f "$file" ]] || return 0

  # Only patch if a Service { ... } literal exists and doesn't already set priv_class
  if rg -q "Service\\s*\\{" "$file" && ! rg -q "priv_class:" "$file"; then
    perl -0777 -i -pe '
s/(Service\s*\{[\s\S]*?\n\s*exe:\s*[^,]+,\s*\n)(\s*\})/$1            priv_class: None,\n            bind_scope: None,\n            tls_hint: None,\n            cred_service: None,\n            tunnelable: None,\n$2/s
' "$file" || true

    # If exe field isn't present, patch at the end of struct literal
    if ! rg -q "priv_class:" "$file"; then
      perl -0777 -i -pe '
s/(Service\s*\{[\s\S]*?)(\n\s*\}\s*\)?\s*;)/$1\n            priv_class: None,\n            bind_scope: None,\n            tls_hint: None,\n            cred_service: None,\n            tunnelable: None,\n$2/s
' "$file" || true
    fi
  fi
}

patch_service_literal src/db.rs
patch_service_literal src/ss_parse.rs

# ---- 3) Wire module into main.rs (crate uses model.rs, not types.rs) ----
if ! rg -q "^mod phase2;" src/main.rs; then
  # place near other mod lines if present
  if rg -q "^mod\\s+.+;" src/main.rs; then
    perl -0777 -i -pe 's/^(mod\s+.+;\s*\n)/$1mod phase2;\n/m' src/main.rs
  else
    perl -0777 -i -pe 's/^/mod phase2;\n\n/' src/main.rs
  fi
fi

# add use line if missing
if ! rg -q "use crate::phase2::" src/main.rs; then
  perl -0777 -i -pe 's/(use\s+crate::[^\n]*;\n)/$1use crate::phase2::{enrich_services, phase2_findings};\n/s' src/main.rs || true
fi

# ensure services is mutable where it's defined in main
if rg -q "let\\s+services\\s*:\\s*Vec<Service>" src/main.rs && ! rg -q "let\\s+mut\\s+services\\s*:\\s*Vec<Service>" src/main.rs; then
  perl -0777 -i -pe 's/let\s+services\s*:\s*Vec<Service>/let mut services: Vec<Service>/g' src/main.rs
fi

# insert enrichment call after services assignment if missing
if ! rg -q "enrich_services\\(&mut services\\);" src/main.rs; then
  perl -0777 -i -pe '
s/(let\s+mut\s+services[^;]*;\s*)/$1\n    // Phase 2 enrichment: privilege context + credential exposure surface\n    enrich_services(&mut services);\n/s
' src/main.rs || true
fi

# extend findings with phase2 findings
if rg -q "let\\s+mut\\s+findings" src/main.rs && ! rg -q "findings\\.extend\\(phase2_findings" src/main.rs; then
  perl -0777 -i -pe '
s/(let\s+mut\s+findings[^;]*;\s*)/$1\n    // Phase 2 findings\n    findings.extend(phase2_findings(&services));\n/s
' src/main.rs || true
fi

echo "[+] Phase2 v2 patch applied."
echo "[*] Build next:"
echo "    cargo build --release"

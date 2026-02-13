#!/usr/bin/env bash
set -euo pipefail

cd "${1:-$HOME/SecurityOperations/Tools/exposure-scanner}"

echo "[*] Phase2 v3 patch: enrichment-only (no Finding struct assumptions)"

# -----------------------------------------------------------------------------
# 1) Replace src/phase2.rs with enrichment-only module
# -----------------------------------------------------------------------------
cat > src/phase2.rs <<'RUST'
use crate::model::Service;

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
        // Conservative default for non-loopback IPv6 (treat as public-ish)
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

/// NOTE: Your Service.caps_eff_names type is unknown (Option<String> vs Option<Vec<String>>).
/// We avoid borrowing/lifetime traps by converting to an OWNED Vec<String> via Debug.
fn caps_list_owned(svc: &Service) -> Vec<String> {
    if let Some(any) = svc.caps_eff_names.as_ref() {
        // This yields a stable string for both Vec and String representations.
        let s = format!("{any:?}");
        // Strip common debug wrappers and split on whitespace/commas/quotes.
        s.trim_matches(|c| c == '[' || c == ']' )
            .split(|c: char| c.is_whitespace() || c == ',' || c == '"' )
            .filter(|p| !p.is_empty() && *p != "Some" && *p != "None")
            .map(|p| p.to_string())
            .collect()
    } else {
        Vec::new()
    }
}

fn has_cap(svc: &Service, cap: &str) -> bool {
    caps_list_owned(svc).iter().any(|c| c == cap)
}

fn high_risk_caps(svc: &Service) -> bool {
    has_cap(svc, "CAP_SYS_ADMIN")
        || has_cap(svc, "CAP_NET_ADMIN")
        || has_cap(svc, "CAP_SYS_PTRACE")
        || has_cap(svc, "CAP_DAC_OVERRIDE")
}

fn net_bind_service(svc: &Service) -> bool {
    has_cap(svc, "CAP_NET_BIND_SERVICE")
}

/// Enrichment-only:
/// - priv_class: root/system/regular/unknown
/// - bind_scope: public/loopback/private/unknown
/// - tls_hint: likely_tls/likely_plaintext/unknown
/// - cred_service: ssh/postgres/mysql/redis
/// - tunnelable: true when local-only cred service + public SSH exists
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

        let local_only = scope == BindScope::Loopback;
        let is_cred = matches!(cs, Some(CredService::Postgres | CredService::MySql | CredService::Redis));
        s.tunnelable = Some(local_only && is_cred && ssh_public);

        // Optional: stash extra reasoning into a text field if you later add one.
        // For now we keep it computed via the booleans/strings above.
        let _ = high_risk_caps(s);
        let _ = net_bind_service(s);
    }
}
RUST

# -----------------------------------------------------------------------------
# 2) Update main.rs: only import/call enrich_services; remove phase2_findings usage
# -----------------------------------------------------------------------------
# Ensure module declaration exists
if ! rg -q "^mod phase2;" src/main.rs; then
  if rg -q "^mod\\s+.+;" src/main.rs; then
    perl -0777 -i -pe 's/^(mod\s+.+;\s*\n)/$1mod phase2;\n/m' src/main.rs
  else
    perl -0777 -i -pe 's/^/mod phase2;\n\n/' src/main.rs
  fi
fi

# Replace any old import line that mentions phase2_findings
perl -0777 -i -pe 's/use\s+crate::phase2::\{enrich_services,\s*phase2_findings\};/use crate::phase2::enrich_services;/g' src/main.rs
perl -0777 -i -pe 's/use\s+crate::phase2::\{phase2_findings,\s*enrich_services\};/use crate::phase2::enrich_services;/g' src/main.rs

# Remove any findings.extend(phase2_findings(...)) line
perl -0777 -i -pe 's/\n\s*findings\.extend\(\s*phase2_findings\([^\n]*\)\s*\);\s*//g' src/main.rs

# Ensure services is mutable where defined (so enrichment can write fields)
perl -0777 -i -pe 's/\blet\s+services:\s*Vec<Service>\b/let mut services: Vec<Service>/g' src/main.rs

# Insert enrichment call right after services is created (best-effort)
if ! rg -q "enrich_services\(&mut services\);" src/main.rs; then
  perl -0777 -i -pe 's/(let\s+mut\s+services[^;]*;\s*)/$1\n    enrich_services(&mut services);\n/s' src/main.rs || true
fi

echo "[+] Phase2 v3 patch applied."
echo "[*] Next: cargo build --release"

# If the import doesn't exist at all, add it after the first crate:: import
if ! rg -q "use crate::phase2::enrich_services;" src/main.rs; then
  perl -0777 -i -pe 's/(use\s+crate::[^\n]*;\n)/$1use crate::phase2::enrich_services;\n/s' src/main.rs || true
fi

# Remove any findings.extend(phase2_findings(...)) line (duplicate removed)

# Ensure services is mutable where defined (so enrichment can write fields)
perl -0777 -i -pe 's/\blet\s+services:\s*Vec<Service>\b/let mut services: Vec<Service>/g' src/main.rs

# Insert enrichment call right after services is created (duplicate removed)

echo "[+] Phase2 v3 patch applied."
echo "[*] Next: cargo build --release"

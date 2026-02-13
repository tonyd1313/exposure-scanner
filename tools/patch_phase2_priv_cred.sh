#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="${1:-$HOME/SecurityOperations/Tools/exposure-scanner}"
cd "$ROOT_DIR"

need() { command -v "$1" >/dev/null 2>&1 || { echo "[-] Missing dependency: $1"; exit 1; }; }
need rg
need perl

echo "[*] Phase 2 patch: Privilege Context + Credential Exposure Surface"
echo "[*] Root: $ROOT_DIR"

backup_dir="$ROOT_DIR/.patch_backups/phase2_$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$backup_dir"

backup_file() {
  local f="$1"
  [[ -f "$f" ]] || return 0
  mkdir -p "$backup_dir/$(dirname "$f")"
  cp -a "$f" "$backup_dir/$f"
}

# --- Add new module src/phase2.rs ---
backup_file "src/phase2.rs"
cat > src/phase2.rs <<'RUST'
use std::collections::{HashMap, HashSet};

use crate::types::{Finding, FindingSeverity, Service, ServiceKey};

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
        let sys: HashSet<&'static str> = HashSet::from([
            "daemon","nobody","www-data","postgres","mysql","mariadb","sshd","messagebus",
            "systemd-resolve","dnsmasq","_apt","syslog","systemd-timesync",
        ]);
        if sys.contains(n.as_str()) {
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
    if proc.contains("mysqld")
        || proc.contains("mariadbd")
        || program.contains("mysqld")
        || program.contains("mariadbd")
    {
        return Some(CredService::MySql);
    }
    if proc.contains("redis") || program.contains("redis") {
        return Some(CredService::Redis);
    }

    None
}

pub fn tls_hint(svc: &Service) -> TlsHint {
    match svc.key.port {
        636 | 993 | 995 | 465 | 8443 | 443 => TlsHint::LikelyTls,
        22 | 5432 | 3306 | 6379 | 80 | 8080 | 8000 => TlsHint::LikelyPlaintext,
        _ => TlsHint::Unknown,
    }
}

fn has_cap(svc: &Service, cap: &str) -> bool {
    svc.caps_eff_names
        .as_ref()
        .map(|v| v.iter().any(|c| c == cap))
        .unwrap_or(false)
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
            if scope == BindScope::Public {
                FindingSeverity::Med
            } else {
                FindingSeverity::Low
            }
        }
        PrivClass::Unknown => FindingSeverity::Low,
    };

    (sev, reasons)
}

fn cred_severity(svc: &Service, tunnelable: bool) -> (FindingSeverity, Vec<String>) {
    let scope = bind_scope(&svc.key.ip);
    let mut reasons = Vec::new();

    match scope {
        BindScope::Public => reasons.push("PUBLIC_BIND".into()),
        BindScope::Loopback => reasons.push("LOOPBACK_ONLY".into()),
        BindScope::Private => reasons.push("PRIVATE_NET".into()),
        BindScope::Unknown => reasons.push("SCOPE_UNKNOWN".into()),
    }

    let th = tls_hint(svc);
    match th {
        TlsHint::LikelyPlaintext => reasons.push("TLS_HINT=PLAIN".into()),
        TlsHint::LikelyTls => reasons.push("TLS_HINT=TLS".into()),
        TlsHint::Unknown => reasons.push("TLS_HINT=UNKNOWN".into()),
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
    let mut ssh_public = false;

    for s in services.iter() {
        if cred_service(s) == Some(CredService::Ssh) {
            if bind_scope(&s.key.ip) == BindScope::Public {
                ssh_public = true;
                break;
            }
        }
    }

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
        let is_cred = cs.is_some() && cs != Some(CredService::Ssh);
        s.tunnelable = Some(local_only && is_cred && ssh_public);
    }
}

pub fn phase2_findings(services: &[Service]) -> Vec<Finding> {
    let mut out = Vec::new();

    let ssh_public = services.iter().any(|s| {
        cred_service(s) == Some(CredService::Ssh) && bind_scope(&s.key.ip) == BindScope::Public
    });

    for s in services {
        // Privilege Context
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
                    pc,
                    scope,
                    s.uid,
                    s.gid,
                    s.caps_eff,
                    s.caps_eff_names,
                    reasons.join(",")
                ),
                service: Some(s.key.clone()),
            });
        }

        // Credential Exposure Surface
        if let Some(cs) = cred_service(s) {
            let scope = bind_scope(&s.key.ip);
            let local_only = scope == BindScope::Loopback;
            let is_ssh = cs == CredService::Ssh;
            let tunnelable = (!is_ssh) && local_only && ssh_public;

            let (sev, reasons) = cred_severity(s, tunnelable);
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

# Find Service and Finding structs
types_file="$(rg -l "pub struct Service\\s*\\{" src | head -n 1 || true)"
finding_file="$(rg -l "pub struct Finding\\s*\\{" src | head -n 1 || true)"

if [[ -z "$types_file" ]]; then
  echo "[-] Could not find Service struct in src/. (rg 'pub struct Service {')"
  exit 1
fi
if [[ -z "$finding_file" ]]; then
  echo "[-] Could not find Finding struct in src/. (rg 'pub struct Finding {')"
  exit 1
fi

echo "[*] Service struct file: $types_file"
echo "[*] Finding struct file: $finding_file"

backup_file "$types_file"
backup_file "$finding_file"

# Add optional Phase2 fields to Service struct (safe even without DB migrations)
if ! rg -q "priv_class:\\s*Option<String>" "$types_file"; then
  perl -0777 -i -pe '
s/(pub\s+struct\s+Service\s*\{)([\s\S]*?)(\n\})/$1$2\n    \/\/ --- Phase 2: privilege + credential exposure enrichment ---\n    pub priv_class: Option<String>,\n    pub bind_scope: Option<String>,\n    pub tls_hint: Option<String>,\n    pub cred_service: Option<String>,\n    pub tunnelable: Option<bool>,\n$3/s
' "$types_file"
fi

# Seed defaults if Service::default exists
if rg -q "impl\\s+Default\\s+for\\s+Service" "$types_file" && ! rg -q "tunnelable:\\s*None" "$types_file"; then
  perl -0777 -i -pe '
s/(impl\s+Default\s+for\s+Service\s*\{\s*fn\s+default\s*\(\)\s*->\s*Self\s*\{\s*Self\s*\{)([\s\S]*?)(\}\s*\}\s*\})/$1$2\n            priv_class: None,\n            bind_scope: None,\n            tls_hint: None,\n            cred_service: None,\n            tunnelable: None,\n$3/s
' "$types_file"
fi

# Ensure db loader sets new fields to None if it constructs Service literal
if [[ -f "src/db.rs" ]] && ! rg -q "priv_class:" src/db.rs; then
  backup_file "src/db.rs"
  perl -0777 -i -pe '
s/(out\.push\(Service\s*\{\s*[\s\S]*?\n\s*exe:\s*[^,]+,\s*\n)(\s*\}\)\s*;)/$1            priv_class: None,\n            bind_scope: None,\n            tls_hint: None,\n            cred_service: None,\n            tunnelable: None,\n$2/s
' src/db.rs
fi

# Wire phase2 into main
main_file="src/main.rs"
backup_file "$main_file"

# Add module
if ! rg -q "^mod phase2;" "$main_file"; then
  # insert after the last "mod ..." line if present, else prepend
  if rg -q "^mod\\s+.+;" "$main_file"; then
    perl -0777 -i -pe 's/^(mod\s+.+;\s*\n)(?!mod)/$1mod phase2;\n/m' "$main_file"
  else
    perl -0777 -i -pe 's/^/mod phase2;\n\n/' "$main_file"
  fi
fi

# Add use line
if ! rg -q "use crate::phase2::" "$main_file"; then
  perl -0777 -i -pe 's/(use\s+crate::[^\n]*;\n)/$1use crate::phase2::{enrich_services, phase2_findings};\n/s' "$main_file" || true
fi

# Make services mutable (if not already)
if rg -q "let\\s+services\\s*:\\s*Vec<Service>" "$main_file" && ! rg -q "let\\s+mut\\s+services\\s*:\\s*Vec<Service>" "$main_file"; then
  perl -0777 -i -pe 's/let\s+services\s*:\s*Vec<Service>/let mut services: Vec<Service>/g' "$main_file"
fi

# Add enrichment immediately after services are loaded/captured.
if ! rg -q "enrich_services\\(&mut services\\);" "$main_file"; then
  perl -0777 -i -pe '
s/(let\s+mut\s+services[^;]*;\s*)/$1\n    // Phase 2 enrichment: privilege context + credential exposure surface\n    enrich_services(&mut services);\n/s
' "$main_file" || true
fi

# Extend findings with phase2 findings if there is a `findings` vec.
if rg -q "let\\s+mut\\s+findings" "$main_file" && ! rg -q "phase2_findings\\(&services\\)" "$main_file"; then
  perl -0777 -i -pe '
s/(let\s+mut\s+findings[^;]*;\s*)/$1\n    // Phase 2 findings\n    findings.extend(phase2_findings(&services));\n/s
' "$main_file" || true
fi

# Wrapper defaults
wrapper="/usr/local/bin/exposure"
if [[ -f "$wrapper" ]]; then
  echo "[*] Updating wrapper: $wrapper (default RUST_BACKTRACE=1)"
  sudo cp -a "$wrapper" "$backup_dir/exposure.wrapper.bak" || true
  sudo tee "$wrapper" >/dev/null <<'WRAP'
#!/usr/bin/env bash
set -euo pipefail

REAL_USER="${SUDO_USER:-$USER}"
REAL_HOME="$(getent passwd "$REAL_USER" | cut -d: -f6)"
export HOME="$REAL_HOME"
export XDG_STATE_HOME="$REAL_HOME/.local/state"

export RUST_BACKTRACE="${RUST_BACKTRACE:-1}"

exec /usr/local/bin/exposure-scanner "$@"
WRAP
  sudo chmod 0755 "$wrapper"
fi

echo "[*] Backup saved at: $backup_dir"
echo "[*] Next:"
echo "    cargo build --release"
echo "    sudo install -Dm755 ./target/release/exposure-scanner /usr/local/bin/exposure-scanner"

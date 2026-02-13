use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ServiceKey {
    pub proto: String,
    pub ip: String,
    pub port: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Service {
    pub key: ServiceKey,

    // Parsed from ss output
    pub state: Option<String>,
    pub pid: Option<u32>,
    pub proc_name: Option<String>,
    pub program: Option<String>,

    // Phase 🔴 2: Privilege context (proc enrichment)
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub username: Option<String>,
    pub groupname: Option<String>,
    pub caps_eff: Option<String>, // hex string from /proc/<pid>/status CapEff
    pub caps_eff_names: Option<Vec<String>>, // decoded names (best-effort)
    pub exe: Option<String>,      // /proc/<pid>/exe target (best-effort)
    // --- Phase 2: privilege + credential exposure enrichment ---
    pub priv_class: Option<String>,
    pub bind_scope: Option<String>,
    pub tls_hint: Option<String>,
    pub cred_service: Option<String>,
    pub tunnelable: Option<bool>,

}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub severity: String,
    pub kind: String,
    pub message: String,
    pub evidence: serde_json::Value,

    // Optional process/security context (filled when available)
    pub pid: Option<u32>,
    pub proc_name: Option<String>,
    pub program: Option<String>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub username: Option<String>,
    pub groupname: Option<String>,
    pub caps_eff: Option<String>,
    pub caps_eff_names: Option<Vec<String>>,
    pub exe: Option<String>,
}

impl Finding {
    pub fn from_service_base(
        severity: String,
        kind: String,
        message: String,
        evidence: serde_json::Value,
        s: &Service,
    ) -> Self {
        Self {
            severity,
            kind,
            message,
            evidence,
            pid: s.pid,
            proc_name: s.proc_name.clone(),
            program: s.program.clone(),
            uid: s.uid,
            gid: s.gid,
            username: s.username.clone(),
            groupname: s.groupname.clone(),
            caps_eff: s.caps_eff.clone(),
            caps_eff_names: s.caps_eff_names.clone(),
            exe: s.exe.clone(),
        }
    }
}

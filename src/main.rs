mod db;
mod diff;
mod model;
mod proc_info;
mod ss_parse;

mod phase2;
use anyhow::{Context, Result};
use chrono::Utc;
use clap::Parser;
use hostname::get;
use mysql::{Opts, Pool};
use std::fs;
use std::path::PathBuf;
use std::process::Command;

use crate::db::{init_db, insert_services, load_services_for_run};
use crate::phase2::enrich_services;
use crate::diff::diff_services;
use crate::model::{Finding, Service};
use crate::ss_parse::parse_ss_output;

#[derive(Parser, Debug)]
#[command(name = "exposure-scanner")]
struct Args {
    // MySQL URL (e.g. mysql://user:pass@127.0.0.1:3306/exposure_scanner)
    #[arg(long)]
    db: Option<String>,

    #[arg(long)]
    out_json: Option<String>,

    #[arg(long)]
    tcp_only: bool,

    #[arg(long)]
    udp_only: bool,

    #[arg(long)]
    verbose: bool,
}

fn run_cmd(args: &[&str]) -> Result<String> {
    let mut cmd = Command::new(args[0]);
    if args.len() > 1 {
        cmd.args(&args[1..]);
    }
    let out = cmd
        .output()
        .with_context(|| format!("failed to execute {:?}", args))?;
    if !out.status.success() {
        return Err(anyhow::anyhow!(
            "command {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

fn real_user_home() -> Result<PathBuf> {
    if let Ok(sudo_user) = std::env::var("SUDO_USER") {
        let passwd = fs::read_to_string("/etc/passwd").context("read /etc/passwd")?;
        for line in passwd.lines() {
            let parts: Vec<&str> = line.split(':').collect();
            if parts.len() >= 6 && parts[0] == sudo_user {
                return Ok(PathBuf::from(parts[5]));
            }
        }
    }
    Ok(PathBuf::from(
        std::env::var("HOME").context("HOME not set")?,
    ))
}

fn default_state_dir() -> Result<PathBuf> {
    Ok(real_user_home()?.join(".local/state/exposure-scanner"))
}

fn collect_services(args: &Args) -> Result<Vec<Service>> {
    let mut services = Vec::new();
    
    enrich_services(&mut services);
let do_tcp = !args.udp_only;
    let do_udp = !args.tcp_only;

    if do_tcp {
        let tcp = run_cmd(&["ss", "-ltnpH"]).context("ss tcp failed")?;
        services.extend(parse_ss_output("tcp", &tcp)?);
    }
    if do_udp {
        let udp = run_cmd(&["ss", "-lunpH"]).context("ss udp failed")?;
        services.extend(parse_ss_output("udp", &udp)?);
    }
    Ok(services)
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

fn main() -> Result<()> {
    let args = Args::parse();

    let host = get().unwrap_or_default().to_string_lossy().to_string();
    let ts = Utc::now();

    let state_dir = default_state_dir()?;
    fs::create_dir_all(&state_dir)
        .with_context(|| format!("create state dir: {}", state_dir.display()))?;

    let json_path = args
        .out_json
        .as_deref()
        .map(PathBuf::from)
        .unwrap_or_else(|| state_dir.join("findings.json"));

    // MySQL URL: --db > EXPOSURE_DB_URL > default
    let db_url = if let Some(ref db) = args.db {
        db.clone()
    } else if let Ok(env_url) = std::env::var("EXPOSURE_DB_URL") {
        env_url
    } else {
        "mysql://root@127.0.0.1:3306/exposure_scanner".to_string()
    };

    let opts = Opts::from_url(&db_url).context("parse MySQL URL")?;
    let opts = Opts::from_url(&db_url).context("parse MySQL URL")?;
    let pool = Pool::new(opts).context("create MySQL pool")?;
    let mut conn = pool.get_conn().context("get MySQL connection")?;

    init_db(&mut conn)?;

    let (run_id, prev_run) = crate::db::insert_run_and_get_prev(&mut conn, &host, ts)?;

    let mut services = collect_services(&args)?;
    proc_info::enrich_services(&mut services)?;

    insert_services(&mut conn, run_id, &services)?;

    let prev_services = match prev_run {
        Some(id) => load_services_for_run(&mut conn, id)?,
        None => Vec::new(),
    };

    let findings: Vec<Finding> =
        if prev_run.is_some() {
            diff_services(&prev_services, &services)
        } else {
            services
            .iter()
            .map(|s| {
                let msg = format!("Baseline listener: {} {}:{}", s.key.proto, s.key.ip, s.key.port);
                let evidence = serde_json::json!({
                    "proto": s.key.proto, "ip": s.key.ip, "port": s.key.port,
                    "pid": s.pid, "proc_name": s.proc_name, "program": s.program,
                    "uid": s.uid, "gid": s.gid, "username": s.username, "groupname": s.groupname,
                    "caps_eff": s.caps_eff, "caps_eff_names": s.caps_eff_names, "exe": s.exe
                });
                Finding::from_service_base(
                    "info".to_string(),
                    "baseline_listener".to_string(),
                    msg,
                    evidence,
                    s,
                )
            })
            .collect()
        };

    let mut new_n = 0usize;
    let mut closed_n = 0usize;
    let mut changed_n = 0usize;
    for f in &findings {
        match f.kind.as_str() {
            "new_listener" => new_n += 1,
            "closed_listener" => closed_n += 1,
            "changed_owner" => changed_n += 1,
            _ => {}
        }
    }

    println!("== Exposure Scanner ==");
    println!("host: {host}");
    println!("ts  : {}", ts.to_rfc3339());
    println!("run : {run_id}");
    if let Some(pid) = prev_run {
        println!("prev: {pid}");
    } else {
        println!("prev: (none)");
    }
    println!("listeners captured: {}", services.len());
    println!("findings: {}", findings.len());
    println!();

    if prev_run.is_some() {
        println!("diff summary:");
        println!("- new listeners   : {new_n}");
        println!("- closed listeners: {closed_n}");
        println!("- owner changes   : {changed_n}");
        println!();
    }

    if args.verbose {
        println!("current listeners:");
        for s in &services {
            println!(
                "- {} {}:{}  pid={:?} proc={:?} uid={:?} caps_eff={:?}",
                s.key.proto, s.key.ip, s.key.port, s.pid, s.proc_name, s.uid, s.caps_eff
            );
        }
        println!();
    }

    let mut sorted = findings.clone();
    sorted.sort_by(|a, b| {
        sev_rank(&a.severity)
            .cmp(&sev_rank(&b.severity))
            .then(a.kind.cmp(&b.kind))
    });
    for f in &sorted {
        println!("[{}] {} — {}", f.severity, f.kind, f.message);
    }

    let payload = serde_json::json!({
        "ts": ts.to_rfc3339(),
        "host": host,
        "run_id": run_id,
        "prev_run_id": prev_run,
        "findings": sorted
    });
    fs::write(&json_path, serde_json::to_vec_pretty(&payload)?)?;

    println!();
    println!("FILES WRITTEN:");
    println!("DB : {db_url}");
    println!("JSON: {}", json_path.display());
    println!();
    println!("scan complete");

    Ok(())
}

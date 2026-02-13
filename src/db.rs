use anyhow::Result;
use chrono::{DateTime, Utc};
use mysql::{params, prelude::*, PooledConn};

use crate::model::{Service, ServiceKey};

pub fn init_db(conn: &mut PooledConn) -> Result<()> {
    conn.query_drop(
        r#"
        CREATE TABLE IF NOT EXISTS runs (
            id BIGINT PRIMARY KEY AUTO_INCREMENT,
            host VARCHAR(255) NOT NULL,
            ts_utc VARCHAR(64) NOT NULL
        )
        "#,
    )?;

    conn.query_drop(
        r#"
        CREATE TABLE IF NOT EXISTS services (
            run_id BIGINT NOT NULL,
            proto VARCHAR(16) NOT NULL,
            ip VARCHAR(255) NOT NULL,
            port INT NOT NULL,
            state VARCHAR(32),

            pid BIGINT,
            proc_name VARCHAR(255),
            program TEXT,

            uid BIGINT,
            gid BIGINT,
            username VARCHAR(255),
            groupname VARCHAR(255),

            caps_eff TEXT,
            caps_eff_names TEXT,
            exe TEXT,

            PRIMARY KEY (run_id, proto, ip, port),
            CONSTRAINT fk_services_runs FOREIGN KEY (run_id) REFERENCES runs(id)
              ON DELETE CASCADE ON UPDATE CASCADE
        )
        "#,
    )?;

    Ok(())
}

pub fn insert_run(conn: &mut PooledConn, host: &str, ts: DateTime<Utc>) -> Result<i64> {
    let ts_s = ts.to_rfc3339();
    conn.exec_drop(
        "INSERT INTO runs (host, ts_utc) VALUES (:host, :ts)",
        params! { "host" => host, "ts" => ts_s },
    )?;
    Ok(conn.last_insert_id() as i64)
}

pub fn get_last_run_id(conn: &mut PooledConn, host: &str) -> Result<Option<i64>> {
    let row: Option<(i64,)> = conn.exec_first(
        "SELECT id FROM runs WHERE host = :host ORDER BY id DESC LIMIT 1",
        params! { "host" => host },
    )?;
    Ok(row.map(|(id,)| id))
}

pub fn insert_run_and_get_prev(
    conn: &mut PooledConn,
    host: &str,
    ts: DateTime<Utc>,
) -> Result<(i64, Option<i64>)> {
    let prev = get_last_run_id(conn, host)?;
    let run_id = insert_run(conn, host, ts)?;
    Ok((run_id, prev))
}

pub fn insert_services(conn: &mut PooledConn, run_id: i64, services: &[Service]) -> Result<()> {
    use mysql::TxOpts;
    let mut tx = conn.start_transaction(TxOpts::default())?;

    let stmt = r#"
        INSERT INTO services
        (run_id, proto, ip, port, state, pid, proc_name, program,
         uid, gid, username, groupname, caps_eff, caps_eff_names, exe)
        VALUES
        (:run_id, :proto, :ip, :port, :state, :pid, :proc_name, :program,
         :uid, :gid, :username, :groupname, :caps_eff, :caps_eff_names, :exe)
        ON DUPLICATE KEY UPDATE
            state = VALUES(state),
            pid = VALUES(pid),
            proc_name = VALUES(proc_name),
            program = VALUES(program),
            uid = VALUES(uid),
            gid = VALUES(gid),
            username = VALUES(username),
            groupname = VALUES(groupname),
            caps_eff = VALUES(caps_eff),
            caps_eff_names = VALUES(caps_eff_names),
            exe = VALUES(exe)
    "#;

    for s in services {
        let caps_names_json = s
            .caps_eff_names
            .as_ref()
            .map(|v| serde_json::to_string(v).unwrap_or_else(|_| "[]".to_string()));

        tx.exec_drop(
            stmt,
            params! {
                "run_id" => run_id,
                "proto" => &s.key.proto,
                "ip" => &s.key.ip,
                "port" => s.key.port as i64,
                "state" => &s.state,

                "pid" => s.pid.map(|p| p as i64),
                "proc_name" => &s.proc_name,
                "program" => &s.program,

                "uid" => s.uid.map(|u| u as i64),
                "gid" => s.gid.map(|g| g as i64),
                "username" => &s.username,
                "groupname" => &s.groupname,

                "caps_eff" => &s.caps_eff,
                "caps_eff_names" => caps_names_json,
                "exe" => &s.exe,
            },
        )?;
    }

    tx.commit()?;
    Ok(())
}

pub fn load_services_for_run(conn: &mut PooledConn, run_id: i64) -> Result<Vec<Service>> {
    // Fetch mysql::Row and map manually. Also COALESCE non-null fields to avoid Row::get<String> panics.
    let rows: Vec<mysql::Row> = conn.exec(
        r#"
        SELECT
            COALESCE(proto, '')          AS proto,
            COALESCE(ip, '')             AS ip,
            COALESCE(port, 0)            AS port,
            state,
            pid,
            proc_name,
            program,
            uid,
            gid,
            username,
            groupname,
            caps_eff,
            caps_eff_names,
            exe
        FROM services
        WHERE run_id = :run_id
        "#,
        params! { "run_id" => run_id },
    )?;

    let mut out = Vec::new();

    for row in rows {
        // These are COALESCE'd, so safe to decode as String.
        let proto: String = row.get::<String, _>(0).unwrap_or_default();
        let ip: String = row.get::<String, _>(1).unwrap_or_default();

        // Port might still come back as various numeric types; keep it tolerant.
        let port_i64: i64 = row.get::<Option<i64>, _>(2).flatten().unwrap_or(0);

        let state: Option<String> = row.get::<Option<String>, _>(3).flatten();
        let pid_i64: Option<i64> = row.get::<Option<i64>, _>(4).flatten();
        let proc_name: Option<String> = row.get::<Option<String>, _>(5).flatten();
        let program: Option<String> = row.get::<Option<String>, _>(6).flatten();

        let uid_i64: Option<i64> = row.get::<Option<i64>, _>(7).flatten();
        let gid_i64: Option<i64> = row.get::<Option<i64>, _>(8).flatten();
        let username: Option<String> = row.get::<Option<String>, _>(9).flatten();
        let groupname: Option<String> = row.get::<Option<String>, _>(10).flatten();

        let caps_eff: Option<String> = row.get::<Option<String>, _>(11).flatten();
        let caps_eff_names_s: Option<String> = row.get::<Option<String>, _>(12).flatten();
        let exe: Option<String> = row.get::<Option<String>, _>(13).flatten();

        let pid: Option<u32> = pid_i64.and_then(|v| u32::try_from(v).ok());
        let uid: Option<u32> = uid_i64.and_then(|v| u32::try_from(v).ok());
        let gid: Option<u32> = gid_i64.and_then(|v| u32::try_from(v).ok());

        let caps_eff_names: Option<Vec<String>> = match caps_eff_names_s {
            None => None,
            Some(s) => serde_json::from_str::<Vec<String>>(&s).ok(),
        };

        out.push(Service {
            key: ServiceKey {
                proto,
                ip,
                port: u16::try_from(port_i64).unwrap_or(0),
            },
            state,
            pid,
            proc_name,
            program,
            uid,
            gid,
            username,
            groupname,
            caps_eff,
            caps_eff_names,
            exe,
            priv_class: None,
            bind_scope: None,
            tls_hint: None,
            cred_service: None,
            tunnelable: None,

        });
    }

    Ok(out)
}


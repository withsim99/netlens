use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use rusqlite::{params, Connection};

use crate::model::{Direction, FilterSpec, ProcessInfo, Protocol, TrafficRecord};

/// Lightweight disk-backed SQLite (WAL mode) capture store for `.nlcap` files.
#[derive(Clone)]
pub struct CaptureStore {
    path: PathBuf,
    conn: Arc<Mutex<Connection>>,
}

impl CaptureStore {
    pub fn open<P: AsRef<Path>>(path: P) -> Result<Self> {
        let path_buf = path.as_ref().to_path_buf();
        if let Some(parent) = path_buf.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let conn = Connection::open(&path_buf)
            .with_context(|| format!("failed to open capture store {}", path_buf.display()))?;

        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA temp_store = MEMORY;
            PRAGMA cache_size = -4000;

            CREATE TABLE IF NOT EXISTS traffic_records (
                id TEXT PRIMARY KEY,
                timestamp TEXT NOT NULL,
                protocol TEXT NOT NULL,
                direction TEXT NOT NULL,
                pid INTEGER,
                process_name TEXT NOT NULL,
                exe_path TEXT,
                src_addr TEXT NOT NULL,
                dst_host TEXT NOT NULL,
                dst_port INTEGER NOT NULL,
                method TEXT NOT NULL,
                url_or_target TEXT NOT NULL,
                status_code INTEGER,
                content_type TEXT NOT NULL,
                file_type TEXT NOT NULL,
                request_headers TEXT NOT NULL,
                response_headers TEXT NOT NULL,
                request_body TEXT NOT NULL,
                response_body TEXT NOT NULL,
                bytes_sent INTEGER NOT NULL,
                bytes_received INTEGER NOT NULL,
                duration_ms INTEGER NOT NULL,
                intercepted INTEGER NOT NULL,
                modified INTEGER NOT NULL,
                dropped INTEGER NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_traffic_timestamp ON traffic_records(timestamp DESC);
            CREATE INDEX IF NOT EXISTS idx_traffic_host ON traffic_records(dst_host);
            CREATE INDEX IF NOT EXISTS idx_traffic_process ON traffic_records(process_name);
            CREATE INDEX IF NOT EXISTS idx_traffic_filetype ON traffic_records(file_type);
            CREATE INDEX IF NOT EXISTS idx_traffic_protocol ON traffic_records(protocol);
            ",
        )?;

        Ok(Self {
            path: path_buf,
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn insert(&self, rec: &TrafficRecord) -> Result<()> {
        let req_h = serde_json::to_string(&rec.request_headers)?;
        let res_h = serde_json::to_string(&rec.response_headers)?;
        let conn = self.conn.lock().expect("capture store mutex poisoned");
        conn.execute(
            "INSERT OR REPLACE INTO traffic_records (
                id, timestamp, protocol, direction, pid, process_name, exe_path,
                src_addr, dst_host, dst_port, method, url_or_target, status_code,
                content_type, file_type, request_headers, response_headers,
                request_body, response_body, bytes_sent, bytes_received,
                duration_ms, intercepted, modified, dropped
            ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6, ?7,
                ?8, ?9, ?10, ?11, ?12, ?13,
                ?14, ?15, ?16, ?17,
                ?18, ?19, ?20, ?21,
                ?22, ?23, ?24, ?25
            )",
            params![
                rec.id,
                rec.timestamp.to_rfc3339(),
                rec.protocol.as_str(),
                rec.direction.as_str(),
                rec.process.pid.map(|p| p as i64),
                rec.process.name,
                rec.process.exe_path,
                rec.src_addr,
                rec.dst_host,
                rec.dst_port as i64,
                rec.method,
                rec.url_or_target,
                rec.status_code.map(|c| c as i64),
                rec.content_type,
                rec.file_type,
                req_h,
                res_h,
                rec.request_body,
                rec.response_body,
                rec.bytes_sent as i64,
                rec.bytes_received as i64,
                rec.duration_ms as i64,
                rec.intercepted as i64,
                rec.modified as i64,
                rec.dropped as i64,
            ],
        )?;
        Ok(())
    }

    pub fn query(&self, filter: &FilterSpec, limit: usize) -> Result<Vec<TrafficRecord>> {
        let conn = self.conn.lock().expect("capture store mutex poisoned");
        let mut stmt = conn.prepare(
            "SELECT
                id, timestamp, protocol, direction, pid, process_name, exe_path,
                src_addr, dst_host, dst_port, method, url_or_target, status_code,
                content_type, file_type, request_headers, response_headers,
                request_body, response_body, bytes_sent, bytes_received,
                duration_ms, intercepted, modified, dropped
             FROM traffic_records
             ORDER BY timestamp DESC
             LIMIT ?1",
        )?;

        let fetch_limit = (limit.max(1) * 4).min(10_000) as i64;
        let rows = stmt.query_map(params![fetch_limit], |row| {
            let ts_str: String = row.get(1)?;
            let timestamp = DateTime::parse_from_rfc3339(&ts_str)
                .map(|dt| dt.with_timezone(&Utc))
                .unwrap_or_else(|_| Utc::now());

            let proto_str: String = row.get(2)?;
            let protocol = Protocol::from_str_loose(&proto_str).unwrap_or(Protocol::Tcp);

            let dir_str: String = row.get(3)?;
            let direction = match dir_str.as_str() {
                "IN" => Direction::Inbound,
                "BI" => Direction::Bidirectional,
                _ => Direction::Outbound,
            };

            let req_h_str: String = row.get(15)?;
            let res_h_str: String = row.get(16)?;

            Ok(TrafficRecord {
                id: row.get(0)?,
                timestamp,
                protocol,
                direction,
                process: ProcessInfo {
                    pid: row.get::<_, Option<i64>>(4)?.map(|v| v as u32),
                    name: row.get(5)?,
                    exe_path: row.get(6)?,
                },
                src_addr: row.get(7)?,
                dst_host: row.get(8)?,
                dst_port: row.get::<_, i64>(9)? as u16,
                method: row.get(10)?,
                url_or_target: row.get(11)?,
                status_code: row.get::<_, Option<i64>>(12)?.map(|v| v as u16),
                content_type: row.get(13)?,
                file_type: row.get(14)?,
                request_headers: serde_json::from_str(&req_h_str).unwrap_or_default(),
                response_headers: serde_json::from_str(&res_h_str).unwrap_or_default(),
                request_body: row.get(17)?,
                response_body: row.get(18)?,
                bytes_sent: row.get::<_, i64>(19)? as u64,
                bytes_received: row.get::<_, i64>(20)? as u64,
                duration_ms: row.get::<_, i64>(21)? as u64,
                intercepted: row.get::<_, i64>(22)? != 0,
                modified: row.get::<_, i64>(23)? != 0,
                dropped: row.get::<_, i64>(24)? != 0,
            })
        })?;

        let mut out = Vec::new();
        for row in rows {
            let rec = row?;
            if record_matches_filter(&rec, filter) {
                out.push(rec);
                if out.len() >= limit {
                    break;
                }
            }
        }
        Ok(out)
    }

    pub fn count(&self) -> Result<usize> {
        let conn = self.conn.lock().expect("capture store mutex poisoned");
        let n: i64 = conn.query_row("SELECT COUNT(*) FROM traffic_records", [], |r| r.get(0))?;
        Ok(n as usize)
    }
}

pub fn domain_matches(host: &str, pattern: &str) -> bool {
    let host_l = host.to_ascii_lowercase();
    let pat_l = pattern.trim().to_ascii_lowercase();
    if pat_l.is_empty() {
        return true;
    }
    if let Some(suffix) = pat_l.strip_prefix("*.") {
        host_l == suffix || host_l.ends_with(&format!(".{suffix}"))
    } else {
        host_l == pat_l || host_l.contains(&pat_l)
    }
}

pub fn record_matches_filter(rec: &TrafficRecord, filter: &FilterSpec) -> bool {
    if let Some(pid) = filter.pid {
        if rec.process.pid != Some(pid) {
            return false;
        }
    }
    if let Some(ref app) = filter.app_name {
        let app_l = app.trim().to_ascii_lowercase();
        if !app_l.is_empty() && !rec.process.name.to_ascii_lowercase().contains(&app_l) {
            return false;
        }
    }
    if !filter.protocols.is_empty() && !filter.protocols.contains(&rec.protocol) {
        return false;
    }
    if !filter.include_domains.is_empty()
        && !filter
            .include_domains
            .iter()
            .any(|p| domain_matches(&rec.dst_host, p))
    {
        return false;
    }
    if filter
        .exclude_domains
        .iter()
        .any(|p| domain_matches(&rec.dst_host, p))
    {
        return false;
    }
    if !filter.file_types.is_empty() {
        let ft_l = rec.file_type.to_ascii_lowercase();
        let ct_l = rec.content_type.to_ascii_lowercase();
        let url_path = rec
            .url_or_target
            .split('?')
            .next()
            .unwrap_or(&rec.url_or_target)
            .to_ascii_lowercase();
        let matched = filter.file_types.iter().any(|f| {
            let f_l = f.trim().trim_start_matches('.').to_ascii_lowercase();
            ft_l == f_l
                || ct_l.contains(&f_l)
                || url_path.ends_with(&format!(".{f_l}"))
        });
        if !matched {
            return false;
        }
    }
    if !filter.request_types.is_empty() {
        let matched = filter
            .request_types
            .iter()
            .any(|rt| record_matches_request_type(rec, rt));
        if !matched {
            return false;
        }
    }
    if let Some(ref u) = filter.url_contains {
        let u_l = u.trim().to_ascii_lowercase();
        if !u_l.is_empty() && !rec.url_or_target.to_ascii_lowercase().contains(&u_l) {
            return false;
        }
    }
    if let Some(ref m) = filter.method {
        let m_l = m.trim().to_ascii_lowercase();
        if !m_l.is_empty() && !rec.method.to_ascii_lowercase().contains(&m_l) {
            return false;
        }
    }
    if let Some(ref st) = filter.status_filter {
        let st_l = st.trim().to_ascii_lowercase();
        if !st_l.is_empty() {
            let Some(code) = rec.status_code else {
                return false;
            };
            let code_s = code.to_string();
            let matched = if st_l.ends_with("xx") && st_l.len() == 3 {
                code_s.starts_with(&st_l[..1])
            } else {
                code_s == st_l
            };
            if !matched {
                return false;
            }
        }
    }
    if let Some(ref q) = filter.search_text {
        let q_l = q.trim().to_ascii_lowercase();
        if !q_l.is_empty() {
            let in_meta = rec.dst_host.to_ascii_lowercase().contains(&q_l)
                || rec.url_or_target.to_ascii_lowercase().contains(&q_l)
                || rec.process.name.to_ascii_lowercase().contains(&q_l)
                || rec.file_type.to_ascii_lowercase().contains(&q_l)
                || rec.method.to_ascii_lowercase().contains(&q_l);
            let in_body = rec.request_body.to_ascii_lowercase().contains(&q_l)
                || rec.response_body.to_ascii_lowercase().contains(&q_l);
            if !in_meta && !in_body {
                return false;
            }
        }
    }
    true
}

fn record_matches_request_type(rec: &TrafficRecord, rt: &str) -> bool {
    let r = rt.trim().to_ascii_lowercase();
    let ft = rec.file_type.to_ascii_lowercase();
    let ct = rec.content_type.to_ascii_lowercase();
    match r.as_str() {
        "xhr" | "fetch" | "api" => {
            let has_xhr_hdr = rec.request_headers.iter().any(|(k, v)| {
                (k.eq_ignore_ascii_case("x-requested-with") && v.to_ascii_lowercase().contains("xmlhttprequest"))
                    || (k.eq_ignore_ascii_case("sec-fetch-mode") && v.eq_ignore_ascii_case("cors"))
                    || (k.eq_ignore_ascii_case("sec-fetch-dest") && v.eq_ignore_ascii_case("empty"))
            });
            has_xhr_hdr || matches!(ft.as_str(), "json" | "xml" | "protobuf") || ct.contains("json")
        }
        "doc" | "document" | "html" => ft == "html" || ct.contains("text/html"),
        "script" | "js" => ft == "js" || ct.contains("javascript"),
        "style" | "stylesheet" | "css" => ft == "css" || ct.contains("text/css"),
        "img" | "image" => ft == "image" || ct.starts_with("image/"),
        "media" => ft == "video" || ft == "audio" || ct.starts_with("video/") || ct.starts_with("audio/"),
        "font" => ft == "font" || ct.contains("font"),
        "ws" | "websocket" => matches!(rec.protocol, Protocol::Ws | Protocol::Wss),
        "wss" => rec.protocol == Protocol::Wss,
        "http" => rec.protocol == Protocol::Http,
        "https" => rec.protocol == Protocol::Https,
        "tcp" => rec.protocol == Protocol::Tcp,
        "udp" => rec.protocol == Protocol::Udp,
        other => {
            rec.method.eq_ignore_ascii_case(other)
                || rec.protocol.as_str().eq_ignore_ascii_case(other)
                || ft == other
        }
    }
}

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Protocol {
    Http,
    Https,
    Ws,
    Wss,
    Tcp,
    Udp,
}

impl Protocol {
    pub fn as_str(&self) -> &'static str {
        match self {
            Protocol::Http => "HTTP",
            Protocol::Https => "HTTPS",
            Protocol::Ws => "WS",
            Protocol::Wss => "WSS",
            Protocol::Tcp => "TCP",
            Protocol::Udp => "UDP",
        }
    }

    pub fn from_str_loose(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "http" => Some(Protocol::Http),
            "https" => Some(Protocol::Https),
            "ws" | "websocket" => Some(Protocol::Ws),
            "wss" => Some(Protocol::Wss),
            "tcp" => Some(Protocol::Tcp),
            "udp" => Some(Protocol::Udp),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    Outbound,
    Inbound,
    Bidirectional,
}

impl Direction {
    pub fn as_str(&self) -> &'static str {
        match self {
            Direction::Outbound => "OUT",
            Direction::Inbound => "IN",
            Direction::Bidirectional => "BI",
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: Option<u32>,
    pub name: String,
    pub exe_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrafficRecord {
    pub id: String,
    pub timestamp: DateTime<Utc>,
    pub protocol: Protocol,
    pub direction: Direction,
    pub process: ProcessInfo,
    pub src_addr: String,
    pub dst_host: String,
    pub dst_port: u16,
    pub method: String,
    pub url_or_target: String,
    pub status_code: Option<u16>,
    pub content_type: String,
    pub file_type: String,
    pub request_headers: Vec<(String, String)>,
    pub response_headers: Vec<(String, String)>,
    /// UTF-8 text preview or base64-encoded binary payload (prefixed with `base64:`)
    pub request_body: String,
    pub response_body: String,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub duration_ms: u64,
    pub intercepted: bool,
    pub modified: bool,
    pub dropped: bool,
}

impl TrafficRecord {
    pub fn format_headers(headers: &[(String, String)]) -> String {
        headers
            .iter()
            .map(|(k, v)| format!("{k}: {v}"))
            .collect::<Vec<_>>()
            .join("\n")
    }

    pub fn parse_headers_block(block: &str) -> Vec<(String, String)> {
        block
            .lines()
            .filter_map(|line| {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    return None;
                }
                let (k, v) = trimmed.split_once(':')?;
                Some((k.trim().to_string(), v.trim().to_string()))
            })
            .collect()
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FilterSpec {
    /// Substring or wildcard match against process name (e.g. "firefox", "chrome.exe")
    pub app_name: Option<String>,
    /// Exact PID filter
    pub pid: Option<u32>,
    /// Allowed domains (supports wildcards like `*.example.com` or substring)
    pub include_domains: Vec<String>,
    /// Excluded domains
    pub exclude_domains: Vec<String>,
    /// File types to include (e.g. `json`, `js`, `html`, `image`, `pdf`, `wasm`)
    pub file_types: Vec<String>,
    /// Allowed protocols
    pub protocols: Vec<Protocol>,
    /// Free-text search across URL, host, headers, or body
    pub search_text: Option<String>,
}

/// Classify a request/response into a normalized file-type bucket for fast searching.
pub fn detect_file_type(url_or_path: &str, content_type: &str) -> String {
    let ct = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();

    if !ct.is_empty() {
        if ct.contains("json") {
            return "json".to_string();
        }
        if ct.contains("javascript") || ct.contains("ecmascript") {
            return "js".to_string();
        }
        if ct.contains("html") {
            return "html".to_string();
        }
        if ct.contains("css") {
            return "css".to_string();
        }
        if ct.contains("xml") || ct.contains("rss") || ct.contains("atom") {
            return "xml".to_string();
        }
        if ct.starts_with("image/") {
            return "image".to_string();
        }
        if ct.starts_with("video/") {
            return "video".to_string();
        }
        if ct.starts_with("audio/") {
            return "audio".to_string();
        }
        if ct.contains("pdf") {
            return "pdf".to_string();
        }
        if ct.contains("wasm") {
            return "wasm".to_string();
        }
        if ct.contains("font") || ct.contains("woff") {
            return "font".to_string();
        }
        if ct.contains("protobuf") || ct.contains("grpc") {
            return "protobuf".to_string();
        }
        if ct.starts_with("text/") {
            return "text".to_string();
        }
        if ct.contains("octet-stream") {
            return "binary".to_string();
        }
    }

    // Fallback to URL path extension
    let path_only = url_or_path
        .split('?')
        .next()
        .unwrap_or(url_or_path)
        .split('#')
        .next()
        .unwrap_or(url_or_path);

    if let Some((_, ext)) = path_only.rsplit_once('.') {
        let ext = ext.to_ascii_lowercase();
        match ext.as_str() {
            "json" | "map" => return "json".to_string(),
            "js" | "mjs" | "cjs" => return "js".to_string(),
            "html" | "htm" => return "html".to_string(),
            "css" => return "css".to_string(),
            "xml" | "svg" => return "xml".to_string(),
            "png" | "jpg" | "jpeg" | "gif" | "webp" | "ico" | "avif" => return "image".to_string(),
            "mp4" | "webm" | "mkv" | "m3u8" | "ts" => return "video".to_string(),
            "mp3" | "ogg" | "wav" | "aac" | "flac" => return "audio".to_string(),
            "pdf" => return "pdf".to_string(),
            "wasm" => return "wasm".to_string(),
            "woff" | "woff2" | "ttf" | "otf" => return "font".to_string(),
            "txt" | "csv" | "md" => return "text".to_string(),
            "zip" | "gz" | "tar" | "bin" | "exe" | "dll" => return "binary".to_string(),
            _ => {}
        }
    }

    "other".to_string()
}

/// Encode raw bytes into UTF-8 text if printable, otherwise `base64:<encoded>` (capped for low RAM).
pub fn encode_payload_preview(bytes: &[u8], max_bytes: usize) -> String {
    let slice = if bytes.len() > max_bytes {
        &bytes[..max_bytes]
    } else {
        bytes
    };
    match std::str::from_utf8(slice) {
        Ok(text) => text.to_string(),
        Err(_) => {
            use base64::Engine;
            format!(
                "base64:{}",
                base64::engine::general_purpose::STANDARD.encode(slice)
            )
        }
    }
}

/// Decode a payload string back to raw bytes (handles `base64:` prefix).
pub fn decode_payload_bytes(text: &str) -> Vec<u8> {
    if let Some(b64) = text.strip_prefix("base64:") {
        use base64::Engine;
        if let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(b64.trim()) {
            return decoded;
        }
    }
    text.as_bytes().to_vec()
}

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

    pub fn format_raw_request(&self) -> String {
        let mut out = String::new();
        match self.protocol {
            Protocol::Http | Protocol::Https => {
                let path = if let Some(idx) = self.url_or_target.find("://") {
                    let rest = &self.url_or_target[idx + 3..];
                    match rest.find('/') {
                        Some(s) => &rest[s..],
                        None => "/",
                    }
                } else {
                    self.url_or_target.as_str()
                };
                out.push_str(&format!("{} {} HTTP/1.1\n", self.method, path));
                for (k, v) in &self.request_headers {
                    out.push_str(&format!("{k}: {v}\n"));
                }
                if !self.request_body.is_empty() {
                    out.push('\n');
                    out.push_str(&self.request_body);
                }
            }
            _ => {
                out.push_str(&format!(
                    "[{}] {} {} ({} -> {}:{})\n",
                    self.protocol.as_str(),
                    self.method,
                    self.url_or_target,
                    self.src_addr,
                    self.dst_host,
                    self.dst_port
                ));
                if !self.request_headers.is_empty() {
                    for (k, v) in &self.request_headers {
                        out.push_str(&format!("{k}: {v}\n"));
                    }
                }
                if !self.request_body.is_empty() {
                    out.push('\n');
                    out.push_str(&self.request_body);
                }
            }
        }
        out
    }

    pub fn format_raw_response(&self) -> String {
        let mut out = String::new();
        match self.protocol {
            Protocol::Http | Protocol::Https => {
                let code = self.status_code.unwrap_or(0);
                if code > 0 {
                    out.push_str(&format!("HTTP/1.1 {code}\n"));
                } else {
                    out.push_str(&format!("[{}] No HTTP response status\n", self.method));
                }
                for (k, v) in &self.response_headers {
                    out.push_str(&format!("{k}: {v}\n"));
                }
                if !self.response_body.is_empty() {
                    out.push('\n');
                    out.push_str(&self.response_body);
                }
            }
            _ => {
                out.push_str(&format!(
                    "[{}] {} ({} bytes received)\n",
                    self.protocol.as_str(),
                    self.url_or_target,
                    self.bytes_received
                ));
                if !self.response_headers.is_empty() {
                    for (k, v) in &self.response_headers {
                        out.push_str(&format!("{k}: {v}\n"));
                    }
                }
                if !self.response_body.is_empty() {
                    out.push('\n');
                    out.push_str(&self.response_body);
                }
            }
        }
        out
    }

    pub fn format_overview(&self) -> String {
        let status = self
            .status_code
            .map(|c| c.to_string())
            .unwrap_or_else(|| "-".to_string());
        let pid = self
            .process
            .pid
            .map(|p| p.to_string())
            .unwrap_or_else(|| "-".to_string());
        format!(
            "General\n  URL / Target : {}\n  Method       : {}\n  Protocol     : {}\n  Status Code  : {}\n  Host         : {}:{}\n  Content-Type : {}\n  File Type    : {}\n  Process      : {} (PID {})\n  Client Addr  : {}\n  Transferred  : {} B sent / {} B recv\n  Duration     : {} ms\n  Flags        : intercepted={}, modified={}, dropped={}",
            self.url_or_target,
            self.method,
            self.protocol.as_str(),
            status,
            self.dst_host,
            self.dst_port,
            self.content_type,
            self.file_type,
            self.process.name,
            pid,
            self.src_addr,
            self.bytes_sent,
            self.bytes_received,
            self.duration_ms,
            self.intercepted,
            self.modified,
            self.dropped
        )
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FilterSpec {
    /// Substring or wildcard match against process name (e.g. "firefox", "chrome.exe")
    #[serde(default)]
    pub app_name: Option<String>,
    /// Exact PID filter
    #[serde(default)]
    pub pid: Option<u32>,
    /// Allowed domains (supports wildcards like `*.example.com` or substring)
    #[serde(default)]
    pub include_domains: Vec<String>,
    /// Excluded domains
    #[serde(default)]
    pub exclude_domains: Vec<String>,
    /// File types to include (e.g. `json`, `js`, `html`, `image`, `pdf`, `wasm`)
    #[serde(default)]
    pub file_types: Vec<String>,
    /// Allowed protocols
    #[serde(default)]
    pub protocols: Vec<Protocol>,
    /// DevTools-style request types (e.g. xhr, fetch, doc, script, style, image, media, font, ws, tcp, udp)
    #[serde(default)]
    pub request_types: Vec<String>,
    /// Substring match specifically against URL/target
    #[serde(default)]
    pub url_contains: Option<String>,
    /// HTTP/protocol method filter (e.g. GET, POST)
    #[serde(default)]
    pub method: Option<String>,
    /// Status filter (e.g. 200, 404, 2xx, 4xx, 5xx)
    #[serde(default)]
    pub status_filter: Option<String>,
    /// Free-text search across URL, host, headers, or body
    #[serde(default)]
    pub search_text: Option<String>,
}

impl FilterSpec {
    /// Parse a unified search query string such as:
    /// `domain:"*.example.com" url:"/api" app:firefox type:json proto:https status:200 method:POST -domain:ads.com token`
    pub fn parse_query(input: &str) -> Self {
        let mut spec = FilterSpec::default();
        let mut free_terms: Vec<String> = Vec::new();
        let chars: Vec<char> = input.chars().collect();
        let n = chars.len();
        let mut i = 0;

        while i < n {
            while i < n && chars[i].is_whitespace() {
                i += 1;
            }
            if i >= n {
                break;
            }

            // Read token key or standalone quoted/unquoted term
            if chars[i] == '"' {
                let val = read_quoted(&chars, &mut i);
                if !val.is_empty() {
                    free_terms.push(val);
                }
                continue;
            }

            let start = i;
            while i < n && !chars[i].is_whitespace() && chars[i] != ':' {
                i += 1;
            }
            let head: String = chars[start..i].iter().collect();

            if i < n && chars[i] == ':' {
                i += 1; // skip ':'
                // Allow optional spaces after ':' e.g. `url: "/api"`
                while i < n && chars[i].is_whitespace() {
                    i += 1;
                }
                let val = if i < n && chars[i] == '"' {
                    read_quoted(&chars, &mut i)
                } else {
                    let vstart = i;
                    while i < n && !chars[i].is_whitespace() {
                        i += 1;
                    }
                    chars[vstart..i].iter().collect()
                };
                if val.is_empty() {
                    continue;
                }

                match head.to_ascii_lowercase().as_str() {
                    "domain" | "host" => {
                        for part in val.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                            spec.include_domains.push(part.to_string());
                        }
                    }
                    "-domain" | "-host" | "!domain" => {
                        for part in val.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                            spec.exclude_domains.push(part.to_string());
                        }
                    }
                    "url" | "path" => spec.url_contains = Some(val),
                    "app" | "process" | "proc" => spec.app_name = Some(val),
                    "pid" => {
                        if let Ok(p) = val.parse::<u32>() {
                            spec.pid = Some(p);
                        }
                    }
                    "file" | "filetype" | "ext" | "mime" => {
                        for part in val.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                            if !part.eq_ignore_ascii_case("all") {
                                spec.file_types.push(part.to_string());
                            }
                        }
                    }
                    "req" | "request" | "reqtype" | "kind" => {
                        for part in val.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                            if !part.eq_ignore_ascii_case("all") {
                                spec.request_types.push(part.to_string());
                            }
                        }
                    }
                    "type" => {
                        for part in val.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                            if part.eq_ignore_ascii_case("all") {
                                continue;
                            }
                            let p_l = part.to_ascii_lowercase();
                            if matches!(
                                p_l.as_str(),
                                "xhr" | "fetch" | "doc" | "document" | "script" | "style" | "stylesheet" | "media" | "ws" | "wss" | "websocket" | "http" | "https" | "tcp" | "udp"
                            ) {
                                spec.request_types.push(part.to_string());
                            } else {
                                spec.file_types.push(part.to_string());
                            }
                        }
                    }
                    "proto" | "protocol" => {
                        for part in val.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                            if let Some(p) = Protocol::from_str_loose(part) {
                                spec.protocols.push(p);
                            }
                        }
                    }
                    "method" => spec.method = Some(val),
                    "status" | "code" => spec.status_filter = Some(val),
                    _ => free_terms.push(format!("{head}:{val}")),
                }
            } else if !head.is_empty() {
                free_terms.push(head);
            }
        }

        if !free_terms.is_empty() {
            spec.search_text = Some(free_terms.join(" "));
        }
        spec
    }
}

fn read_quoted(chars: &[char], i: &mut usize) -> String {
    if *i < chars.len() && chars[*i] == '"' {
        *i += 1;
    }
    let mut out = String::new();
    while *i < chars.len() {
        let ch = chars[*i];
        *i += 1;
        if ch == '\\' && *i < chars.len() {
            out.push(chars[*i]);
            *i += 1;
        } else if ch == '"' {
            break;
        } else {
            out.push(ch);
        }
    }
    out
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

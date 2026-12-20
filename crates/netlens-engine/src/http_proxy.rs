use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use anyhow::{anyhow, Result};
use chrono::Utc;
use netlens_proto::{
    decode_payload_bytes, detect_file_type, encode_payload_preview, Direction, InterceptDecision,
    InterceptStage, PendingIntercept, ProcessInfo, Protocol, TrafficRecord,
};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tracing::{debug, info, warn};
use uuid::Uuid;

use crate::EngineState;

const MAX_CAPTURE_BODY: usize = 512 * 1024; // 512 KB cap per record to stay light on 4 GB RAM

pub async fn run_http_proxy(bind_addr: String, state: Arc<EngineState>) -> Result<()> {
    let listener = TcpListener::bind(&bind_addr).await?;
    info!("HTTP/HTTPS/WebSocket proxy listening on {bind_addr}");

    loop {
        let (stream, peer) = listener.accept().await?;
        let state_clone = state.clone();
        tokio::spawn(async move {
            if let Err(err) = handle_proxy_connection(stream, peer, state_clone).await {
                debug!("proxy connection {peer} ended: {err}");
            }
        });
    }
}

async fn handle_proxy_connection(
    mut client: TcpStream,
    peer: SocketAddr,
    state: Arc<EngineState>,
) -> Result<()> {
    let process = state.process_resolver.resolve_tcp(peer);
    let Some(req) = read_http_request(&mut client).await? else {
        return Ok(());
    };

    if req.method.eq_ignore_ascii_case("CONNECT") {
        handle_connect_tunnel(client, peer, process, req, state).await
    } else {
        handle_plain_http(client, peer, process, req, state).await
    }
}

async fn handle_connect_tunnel(
    mut client: TcpStream,
    peer: SocketAddr,
    process: ProcessInfo,
    req: ParsedHttpRequest,
    state: Arc<EngineState>,
) -> Result<()> {
    let (host, port) = split_host_port(&req.target, 443);

    // Reply 200 Connection Established to begin TLS handshake
    client
        .write_all(b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: NetLens\r\n\r\n")
        .await?;
    client.flush().await?;

    // Generate or retrieve cached leaf certificate for this host
    let server_cfg = match state.ca.server_config_for_host(&host) {
        Ok(cfg) => cfg,
        Err(err) => {
            warn!("CA cert generation failed for {host}: {err}; falling back to raw tunnel");
            let mut upstream = TcpStream::connect((host.as_str(), port)).await?;
            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            return Ok(());
        }
    };

    let acceptor = TlsAcceptor::from(server_cfg);
    let mut tls_client = match acceptor.accept(client).await {
        Ok(s) => s,
        Err(err) => {
            // Surface TLS handshake rejections (e.g., untrusted CA or cert pinning) visibly in GUI
            state.record_traffic(TrafficRecord {
                id: Uuid::new_v4().to_string(),
                timestamp: Utc::now(),
                protocol: Protocol::Https,
                direction: Direction::Outbound,
                process,
                src_addr: peer.to_string(),
                dst_host: host.clone(),
                dst_port: port,
                method: "TLS-ERR".to_string(),
                url_or_target: format!("https://{host}:{port}"),
                status_code: None,
                content_type: "text/plain".to_string(),
                file_type: "error".to_string(),
                request_headers: vec![],
                response_headers: vec![],
                request_body: String::new(),
                response_body: format!(
                    "Client TLS handshake failed ({err}). Ensure NetLens Root CA is trusted, or the app may use certificate pinning."
                ),
                bytes_sent: 0,
                bytes_received: 0,
                duration_ms: 0,
                intercepted: false,
                modified: false,
                dropped: false,
            });
            return Err(err.into());
        }
    };

    let upstream_tcp = TcpStream::connect((host.as_str(), port)).await?;
    let server_name = ServerName::try_from(host.clone())
        .map_err(|_| anyhow!("invalid TLS server name: {host}"))?;
    let connector = TlsConnector::from(state.ca.upstream_client_config());
    let mut tls_upstream = connector.connect(server_name, upstream_tcp).await?;

    proxy_http_loop(
        &mut tls_client,
        &mut tls_upstream,
        peer,
        &process,
        &host,
        port,
        true,
        &state,
    )
    .await
}

async fn handle_plain_http(
    mut client: TcpStream,
    peer: SocketAddr,
    process: ProcessInfo,
    first_req: ParsedHttpRequest,
    state: Arc<EngineState>,
) -> Result<()> {
    let mut current_req = Some(first_req);
    let mut cached_upstream: Option<(String, u16, TcpStream)> = None;

    while let Some(mut req) = current_req {
        let (host, port, path) = extract_http_target(&req);
        req.target = path;
        req.ensure_host_header(&host, port, false);
        let keep_alive = !req.has_connection_close();

        // Reuse upstream socket only when host and port match; reconnect otherwise.
        let need_connect = match &cached_upstream {
            Some((h, p, _)) => h != &host || *p != port,
            None => true,
        };
        if need_connect {
            let stream = TcpStream::connect((host.as_str(), port)).await?;
            cached_upstream = Some((host.clone(), port, stream));
        }

        let (_, _, ref mut upstream) = cached_upstream.as_mut().unwrap();
        let upgraded = process_single_http_exchange(
            &mut client,
            upstream,
            peer,
            &process,
            &host,
            port,
            false,
            req,
            &state,
        )
        .await?;

        if upgraded || !keep_alive {
            break;
        }
        current_req = read_http_request(&mut client).await?;
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn proxy_http_loop<C, U>(
    client: &mut C,
    upstream: &mut U,
    peer: SocketAddr,
    process: &ProcessInfo,
    host: &str,
    port: u16,
    is_tls: bool,
    state: &Arc<EngineState>,
) -> Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    loop {
        let Some(mut req) = read_http_request(client).await? else {
            break;
        };
        req.ensure_host_header(host, port, is_tls);
        let keep_alive = !req.has_connection_close();
        let upgraded = process_single_http_exchange(
            client, upstream, peer, process, host, port, is_tls, req, state,
        )
        .await?;
        if upgraded || !keep_alive {
            break;
        }
    }
    Ok(())
}

/// Returns `Ok(true)` if the connection upgraded to WebSocket (and has now finished) or closed.
#[allow(clippy::too_many_arguments)]
async fn process_single_http_exchange<C, U>(
    client: &mut C,
    upstream: &mut U,
    peer: SocketAddr,
    process: &ProcessInfo,
    host: &str,
    port: u16,
    is_tls: bool,
    mut req: ParsedHttpRequest,
    state: &Arc<EngineState>,
) -> Result<bool>
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let start = Instant::now();
    let scheme = if is_tls { "https" } else { "http" };
    let is_ws_upgrade = req.is_websocket_upgrade();
    let proto = if is_ws_upgrade {
        if is_tls {
            Protocol::Wss
        } else {
            Protocol::Ws
        }
    } else if is_tls {
        Protocol::Https
    } else {
        Protocol::Http
    };

    let mut full_url = if req.target.starts_with("http://") || req.target.starts_with("https://") {
        req.target.clone()
    } else {
        format!("{scheme}://{host}{}", req.target)
    };

    let req_ct = req.header_value("content-type").unwrap_or_default();
    let mut intercepted = false;
    let mut modified = false;

    // 1. Optional GUI-gated request interception
    if state.should_intercept(process, host, proto, &full_url, &req_ct) {
        intercepted = true;
        let pending = PendingIntercept {
            intercept_id: Uuid::new_v4().to_string(),
            stage: InterceptStage::HttpRequest,
            protocol: proto,
            direction: Direction::Outbound,
            process: process.clone(),
            dst_host: host.to_string(),
            dst_port: port,
            method: req.method.clone(),
            url_or_target: full_url.clone(),
            status_code: None,
            headers: req.headers.clone(),
            body: encode_payload_preview(&req.body, MAX_CAPTURE_BODY),
        };
        match state.intercept.intercept(pending).await {
            InterceptDecision::Forward => {}
            InterceptDecision::Drop => {
                let _ = client
                    .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 23\r\nConnection: close\r\n\r\nBlocked by NetLens GUI\n")
                    .await;
                let rec = TrafficRecord {
                    id: Uuid::new_v4().to_string(),
                    timestamp: Utc::now(),
                    protocol: proto,
                    direction: Direction::Outbound,
                    process: process.clone(),
                    src_addr: peer.to_string(),
                    dst_host: host.to_string(),
                    dst_port: port,
                    method: req.method.clone(),
                    url_or_target: full_url,
                    status_code: Some(403),
                    content_type: req_ct.clone(),
                    file_type: detect_file_type(&req.target, &req_ct),
                    request_headers: req.headers,
                    response_headers: vec![],
                    request_body: encode_payload_preview(&req.body, MAX_CAPTURE_BODY),
                    response_body: "Dropped by user in NetLens GUI".to_string(),
                    bytes_sent: req.body.len() as u64,
                    bytes_received: 0,
                    duration_ms: start.elapsed().as_millis() as u64,
                    intercepted: true,
                    modified: false,
                    dropped: true,
                };
                state.record_traffic(rec);
                return Ok(true);
            }
            InterceptDecision::Modify {
                url_or_target,
                headers,
                body,
                ..
            } => {
                modified = true;
                if let Some(new_url) = url_or_target {
                    full_url = new_url.clone();
                    if let Some(idx) = new_url.find("://") {
                        let rest = &new_url[idx + 3..];
                        if let Some(slash) = rest.find('/') {
                            req.target = rest[slash..].to_string();
                        }
                    } else if new_url.starts_with('/') {
                        req.target = new_url;
                    }
                }
                if let Some(new_headers) = headers {
                    req.headers = new_headers;
                }
                if let Some(new_body) = body {
                    req.body = decode_payload_bytes(&new_body);
                    req.set_content_length(req.body.len());
                }
            }
        }
    }

    // 2. Forward request to upstream
    let raw_req = req.serialize();
    upstream.write_all(&raw_req).await?;
    upstream.flush().await?;

    // 3. Read upstream HTTP response (skipping any interim 100 Continue)
    let is_head = req.method.eq_ignore_ascii_case("HEAD");
    let mut res = loop {
        let Some(r) = read_http_response(upstream, is_head).await? else {
            return Ok(true);
        };
        if r.status_code == 100 {
            let _ = client.write_all(&r.serialize()).await;
            let _ = client.flush().await;
            continue;
        }
        break r;
    };

    let res_ct = res.header_value("content-type").unwrap_or_default();
    let res_conn_close = res.has_connection_close();

    // 4. Optional GUI-gated response interception (skip pausing 101 Switching Protocols)
    if res.status_code != 101
        && state.should_intercept(process, host, proto, &full_url, &res_ct)
    {
        intercepted = true;
        let pending = PendingIntercept {
            intercept_id: Uuid::new_v4().to_string(),
            stage: InterceptStage::HttpResponse,
            protocol: proto,
            direction: Direction::Inbound,
            process: process.clone(),
            dst_host: host.to_string(),
            dst_port: port,
            method: req.method.clone(),
            url_or_target: full_url.clone(),
            status_code: Some(res.status_code),
            headers: res.headers.clone(),
            body: encode_payload_preview(&res.body, MAX_CAPTURE_BODY),
        };
        match state.intercept.intercept(pending).await {
            InterceptDecision::Forward => {}
            InterceptDecision::Drop => {
                res.status_code = 502;
                res.reason = "Dropped by NetLens".to_string();
                res.body = b"Response dropped by NetLens GUI".to_vec();
                res.set_content_length(res.body.len());
            }
            InterceptDecision::Modify {
                status_code,
                headers,
                body,
                ..
            } => {
                modified = true;
                if let Some(code) = status_code {
                    res.status_code = code;
                }
                if let Some(new_headers) = headers {
                    res.headers = new_headers;
                }
                if let Some(new_body) = body {
                    res.body = decode_payload_bytes(&new_body);
                    res.set_content_length(res.body.len());
                }
            }
        }
    }

    // 5. Write response back to client
    let raw_res = res.serialize();
    client.write_all(&raw_res).await?;
    client.flush().await?;

    let file_type = detect_file_type(&full_url, &res_ct);
    let record = TrafficRecord {
        id: Uuid::new_v4().to_string(),
        timestamp: Utc::now(),
        protocol: proto,
        direction: Direction::Bidirectional,
        process: process.clone(),
        src_addr: peer.to_string(),
        dst_host: host.to_string(),
        dst_port: port,
        method: req.method,
        url_or_target: full_url.clone(),
        status_code: Some(res.status_code),
        content_type: res_ct,
        file_type,
        request_headers: req.headers,
        response_headers: res.headers,
        request_body: encode_payload_preview(&req.body, MAX_CAPTURE_BODY),
        response_body: encode_payload_preview(&res.body, MAX_CAPTURE_BODY),
        bytes_sent: raw_req.len() as u64,
        bytes_received: raw_res.len() as u64,
        duration_ms: start.elapsed().as_millis() as u64,
        intercepted,
        modified,
        dropped: false,
    };
    state.record_traffic(record);

    // 6. If 101 Switching Protocols, enter full RFC 6455 WebSocket frame relay!
    if res.status_code == 101 {
        relay_websocket_frames(
            client,
            upstream,
            peer,
            process,
            host,
            port,
            &full_url,
            if is_tls { Protocol::Wss } else { Protocol::Ws },
            state,
        )
        .await?;
        return Ok(true);
    }

    Ok(res_conn_close)
}

/// Relay RFC 6455 WebSocket frames in both directions with real-time recording and GUI interception.
#[allow(clippy::too_many_arguments)]
async fn relay_websocket_frames<C, U>(
    client: &mut C,
    upstream: &mut U,
    peer: SocketAddr,
    process: &ProcessInfo,
    host: &str,
    port: u16,
    ws_url: &str,
    proto: Protocol,
    state: &Arc<EngineState>,
) -> Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let (mut c_read, mut c_write) = tokio::io::split(client);
    let (mut u_read, mut u_write) = tokio::io::split(upstream);

    let c2u = async {
        loop {
            let Some(mut frame) = read_ws_frame(&mut c_read).await? else {
                break;
            };
            let opcode_name = ws_opcode_name(frame.opcode);
            let mut intercepted = false;
            let mut modified = false;
            let mut dropped = false;

            if matches!(frame.opcode, 1 | 2)
                && state.should_intercept(process, host, proto, ws_url, "websocket")
            {
                intercepted = true;
                let pending = PendingIntercept {
                    intercept_id: Uuid::new_v4().to_string(),
                    stage: InterceptStage::WebSocketFrame,
                    protocol: proto,
                    direction: Direction::Outbound,
                    process: process.clone(),
                    dst_host: host.to_string(),
                    dst_port: port,
                    method: format!("WS-{opcode_name}"),
                    url_or_target: ws_url.to_string(),
                    status_code: None,
                    headers: vec![],
                    body: encode_payload_preview(&frame.payload, MAX_CAPTURE_BODY),
                };
                match state.intercept.intercept(pending).await {
                    InterceptDecision::Forward => {}
                    InterceptDecision::Drop => {
                        dropped = true;
                    }
                    InterceptDecision::Modify { body, .. } => {
                        if let Some(new_body) = body {
                            frame.payload = decode_payload_bytes(&new_body);
                            modified = true;
                        }
                    }
                }
            }

            if !dropped {
                write_ws_frame(&mut u_write, &frame, true).await?;
            }

            state.record_traffic(TrafficRecord {
                id: Uuid::new_v4().to_string(),
                timestamp: Utc::now(),
                protocol: proto,
                direction: Direction::Outbound,
                process: process.clone(),
                src_addr: peer.to_string(),
                dst_host: host.to_string(),
                dst_port: port,
                method: format!("WS-SEND({opcode_name})"),
                url_or_target: ws_url.to_string(),
                status_code: None,
                content_type: "websocket/frame".to_string(),
                file_type: if frame.opcode == 1 { "text" } else { "binary" }.to_string(),
                request_headers: vec![],
                response_headers: vec![],
                request_body: encode_payload_preview(&frame.payload, MAX_CAPTURE_BODY),
                response_body: String::new(),
                bytes_sent: frame.payload.len() as u64,
                bytes_received: 0,
                duration_ms: 0,
                intercepted,
                modified,
                dropped,
            });

            if frame.opcode == 8 {
                break;
            }
        }
        Ok::<(), anyhow::Error>(())
    };

    let u2c = async {
        loop {
            let Some(mut frame) = read_ws_frame(&mut u_read).await? else {
                break;
            };
            let opcode_name = ws_opcode_name(frame.opcode);
            let mut intercepted = false;
            let mut modified = false;
            let mut dropped = false;

            if matches!(frame.opcode, 1 | 2)
                && state.should_intercept(process, host, proto, ws_url, "websocket")
            {
                intercepted = true;
                let pending = PendingIntercept {
                    intercept_id: Uuid::new_v4().to_string(),
                    stage: InterceptStage::WebSocketFrame,
                    protocol: proto,
                    direction: Direction::Inbound,
                    process: process.clone(),
                    dst_host: host.to_string(),
                    dst_port: port,
                    method: format!("WS-{opcode_name}"),
                    url_or_target: ws_url.to_string(),
                    status_code: None,
                    headers: vec![],
                    body: encode_payload_preview(&frame.payload, MAX_CAPTURE_BODY),
                };
                match state.intercept.intercept(pending).await {
                    InterceptDecision::Forward => {}
                    InterceptDecision::Drop => {
                        dropped = true;
                    }
                    InterceptDecision::Modify { body, .. } => {
                        if let Some(new_body) = body {
                            frame.payload = decode_payload_bytes(&new_body);
                            modified = true;
                        }
                    }
                }
            }

            if !dropped {
                write_ws_frame(&mut c_write, &frame, false).await?;
            }

            state.record_traffic(TrafficRecord {
                id: Uuid::new_v4().to_string(),
                timestamp: Utc::now(),
                protocol: proto,
                direction: Direction::Inbound,
                process: process.clone(),
                src_addr: peer.to_string(),
                dst_host: host.to_string(),
                dst_port: port,
                method: format!("WS-RECV({opcode_name})"),
                url_or_target: ws_url.to_string(),
                status_code: None,
                content_type: "websocket/frame".to_string(),
                file_type: if frame.opcode == 1 { "text" } else { "binary" }.to_string(),
                request_headers: vec![],
                response_headers: vec![],
                request_body: String::new(),
                response_body: encode_payload_preview(&frame.payload, MAX_CAPTURE_BODY),
                bytes_sent: 0,
                bytes_received: frame.payload.len() as u64,
                duration_ms: 0,
                intercepted,
                modified,
                dropped,
            });

            if frame.opcode == 8 {
                break;
            }
        }
        Ok::<(), anyhow::Error>(())
    };

    let _ = tokio::try_join!(c2u, u2c);
    Ok(())
}

// ---------------------------------------------------------------------------
// Minimal zero-bloat HTTP/1.1 & RFC 6455 WebSocket parsers
// ---------------------------------------------------------------------------

struct ParsedHttpRequest {
    method: String,
    target: String,
    version: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl ParsedHttpRequest {
    fn header_value(&self, name: &str) -> Option<String> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.clone())
    }

    fn has_connection_close(&self) -> bool {
        self.header_value("connection")
            .map(|v| v.to_ascii_lowercase().contains("close"))
            .unwrap_or(false)
    }

    fn is_websocket_upgrade(&self) -> bool {
        self.header_value("upgrade")
            .map(|v| v.eq_ignore_ascii_case("websocket"))
            .unwrap_or(false)
    }

    fn ensure_host_header(&mut self, host: &str, port: u16, is_tls: bool) {
        if !self.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("host")) {
            let default_port = if is_tls { 443 } else { 80 };
            let val = if port == default_port {
                host.to_string()
            } else {
                format!("{host}:{port}")
            };
            self.headers.insert(0, ("Host".to_string(), val));
        }
    }

    fn set_content_length(&mut self, len: usize) {
        self.headers.retain(|(k, _)| {
            !k.eq_ignore_ascii_case("content-length") && !k.eq_ignore_ascii_case("transfer-encoding")
        });
        self.headers
            .push(("Content-Length".to_string(), len.to_string()));
    }

    fn serialize(&self) -> Vec<u8> {
        let mut buf = format!("{} {} {}\r\n", self.method, self.target, self.version).into_bytes();
        for (k, v) in &self.headers {
            if k.eq_ignore_ascii_case("proxy-connection")
                || k.eq_ignore_ascii_case("proxy-authorization")
            {
                continue;
            }
            buf.extend_from_slice(k.as_bytes());
            buf.extend_from_slice(b": ");
            buf.extend_from_slice(v.as_bytes());
            buf.extend_from_slice(b"\r\n");
        }
        buf.extend_from_slice(b"\r\n");
        buf.extend_from_slice(&self.body);
        buf
    }
}

struct ParsedHttpResponse {
    version: String,
    status_code: u16,
    reason: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl ParsedHttpResponse {
    fn header_value(&self, name: &str) -> Option<String> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.clone())
    }

    fn has_connection_close(&self) -> bool {
        self.header_value("connection")
            .map(|v| v.to_ascii_lowercase().contains("close"))
            .unwrap_or(false)
    }

    fn set_content_length(&mut self, len: usize) {
        self.headers.retain(|(k, _)| {
            !k.eq_ignore_ascii_case("content-length") && !k.eq_ignore_ascii_case("transfer-encoding")
        });
        self.headers
            .push(("Content-Length".to_string(), len.to_string()));
    }

    fn serialize(&self) -> Vec<u8> {
        let mut buf = format!("{} {} {}\r\n", self.version, self.status_code, self.reason).into_bytes();
        for (k, v) in &self.headers {
            if k.eq_ignore_ascii_case("transfer-encoding") {
                continue;
            }
            buf.extend_from_slice(k.as_bytes());
            buf.extend_from_slice(b": ");
            buf.extend_from_slice(v.as_bytes());
            buf.extend_from_slice(b"\r\n");
        }
        if !self
            .headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("content-length"))
            && self.status_code != 100
            && self.status_code != 101
            && self.status_code != 204
            && self.status_code != 304
        {
            buf.extend_from_slice(format!("Content-Length: {}\r\n", self.body.len()).as_bytes());
        }
        buf.extend_from_slice(b"\r\n");
        buf.extend_from_slice(&self.body);
        buf
    }
}

async fn read_until_header_end<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Option<Vec<u8>>> {
    let mut buf = Vec::with_capacity(1024);
    let mut byte = [0u8; 1];
    loop {
        let n = reader.read(&mut byte).await?;
        if n == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err(anyhow!("unexpected EOF while reading HTTP headers"));
        }
        buf.push(byte[0]);
        if buf.len() >= 4 && &buf[buf.len() - 4..] == b"\r\n\r\n" {
            return Ok(Some(buf));
        }
        if buf.len() > 64 * 1024 {
            return Err(anyhow!("HTTP header block exceeds 64 KB"));
        }
    }
}

async fn read_http_request<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Option<ParsedHttpRequest>> {
    let Some(head_bytes) = read_until_header_end(reader).await? else {
        return Ok(None);
    };
    let head_str = String::from_utf8_lossy(&head_bytes);
    let mut lines = head_str.split("\r\n");
    let request_line = lines.next().ok_or_else(|| anyhow!("empty HTTP request"))?;
    let mut parts = request_line.splitn(3, ' ');
    let method = parts.next().unwrap_or("GET").to_string();
    let target = parts.next().unwrap_or("/").to_string();
    let version = parts.next().unwrap_or("HTTP/1.1").to_string();

    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }

    let body = read_http_body(reader, &headers, false).await?;
    Ok(Some(ParsedHttpRequest {
        method,
        target,
        version,
        headers,
        body,
    }))
}

async fn read_http_response<R: AsyncRead + Unpin>(
    reader: &mut R,
    is_head: bool,
) -> Result<Option<ParsedHttpResponse>> {
    let Some(head_bytes) = read_until_header_end(reader).await? else {
        return Ok(None);
    };
    let head_str = String::from_utf8_lossy(&head_bytes);
    let mut lines = head_str.split("\r\n");
    let status_line = lines.next().ok_or_else(|| anyhow!("empty HTTP response"))?;
    let mut parts = status_line.splitn(3, ' ');
    let version = parts.next().unwrap_or("HTTP/1.1").to_string();
    let status_code: u16 = parts.next().unwrap_or("200").parse().unwrap_or(200);
    let reason = parts.next().unwrap_or("OK").to_string();

    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }

    let no_body =
        is_head || (100..200).contains(&status_code) || status_code == 204 || status_code == 304;
    let body = if no_body {
        Vec::new()
    } else {
        read_http_body(reader, &headers, true).await?
    };

    Ok(Some(ParsedHttpResponse {
        version,
        status_code,
        reason,
        headers,
        body,
    }))
}

async fn read_http_body<R: AsyncRead + Unpin>(
    reader: &mut R,
    headers: &[(String, String)],
    allow_eof_read: bool,
) -> Result<Vec<u8>> {
    let is_chunked = headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked")
    });

    if is_chunked {
        let mut out = Vec::new();
        loop {
            let size_line = read_crlf_line(reader).await?;
            let size_hex = size_line.split(';').next().unwrap_or("0").trim();
            let chunk_len = usize::from_str_radix(size_hex, 16).unwrap_or(0);
            if chunk_len == 0 {
                let _ = read_crlf_line(reader).await;
                break;
            }
            let mut chunk = vec![0u8; chunk_len];
            reader.read_exact(&mut chunk).await?;
            out.extend_from_slice(&chunk);
            let mut crlf = [0u8; 2];
            let _ = reader.read_exact(&mut crlf).await;
        }
        return Ok(out);
    }

    if let Some((_, cl_str)) = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
    {
        let len: usize = cl_str.trim().parse().unwrap_or(0);
        let mut body = vec![0u8; len];
        if len > 0 {
            reader.read_exact(&mut body).await?;
        }
        return Ok(body);
    }

    if allow_eof_read {
        let conn_close = headers.iter().any(|(k, v)| {
            k.eq_ignore_ascii_case("connection") && v.to_ascii_lowercase().contains("close")
        });
        if conn_close {
            let mut body = Vec::new();
            reader.read_to_end(&mut body).await?;
            return Ok(body);
        }
    }

    Ok(Vec::new())
}

async fn read_crlf_line<R: AsyncRead + Unpin>(reader: &mut R) -> Result<String> {
    let mut line = Vec::new();
    let mut b = [0u8; 1];
    loop {
        if reader.read(&mut b).await? == 0 {
            break;
        }
        line.push(b[0]);
        if line.ends_with(b"\r\n") {
            line.truncate(line.len() - 2);
            break;
        }
    }
    Ok(String::from_utf8_lossy(&line).to_string())
}

fn split_host_port(authority: &str, default_port: u16) -> (String, u16) {
    if let Some((h, p)) = authority.rsplit_once(':') {
        if let Ok(port) = p.parse::<u16>() {
            return (h.trim_matches(['[', ']']).to_string(), port);
        }
    }
    (authority.trim_matches(['[', ']']).to_string(), default_port)
}

fn extract_http_target(req: &ParsedHttpRequest) -> (String, u16, String) {
    if let Some(rest) = req.target.strip_prefix("http://") {
        let (auth, path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], rest[idx..].to_string()),
            None => (rest, "/".to_string()),
        };
        let (h, p) = split_host_port(auth, 80);
        return (h, p, path);
    }
    let host_hdr = req
        .header_value("host")
        .unwrap_or_else(|| "127.0.0.1".to_string());
    let (h, p) = split_host_port(&host_hdr, 80);
    (h, p, req.target.clone())
}

struct WsFrame {
    fin: bool,
    opcode: u8,
    payload: Vec<u8>,
}

fn ws_opcode_name(op: u8) -> &'static str {
    match op {
        0 => "CONT",
        1 => "TEXT",
        2 => "BIN",
        8 => "CLOSE",
        9 => "PING",
        10 => "PONG",
        _ => "OTHER",
    }
}

async fn read_ws_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Option<WsFrame>> {
    let mut header = [0u8; 2];
    match reader.read_exact(&mut header).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let fin = (header[0] & 0x80) != 0;
    let opcode = header[0] & 0x0F;
    let masked = (header[1] & 0x80) != 0;
    let mut len = (header[1] & 0x7F) as u64;

    if len == 126 {
        let mut ext = [0u8; 2];
        reader.read_exact(&mut ext).await?;
        len = u16::from_be_bytes(ext) as u64;
    } else if len == 127 {
        let mut ext = [0u8; 8];
        reader.read_exact(&mut ext).await?;
        len = u64::from_be_bytes(ext);
    }

    let mask_key = if masked {
        let mut k = [0u8; 4];
        reader.read_exact(&mut k).await?;
        Some(k)
    } else {
        None
    };

    let mut payload = vec![0u8; len.min(8 * 1024 * 1024) as usize];
    if !payload.is_empty() {
        reader.read_exact(&mut payload).await?;
    }
    if let Some(mask) = mask_key {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= mask[i % 4];
        }
    }

    Ok(Some(WsFrame {
        fin,
        opcode,
        payload,
    }))
}

async fn write_ws_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &WsFrame,
    mask_payload: bool,
) -> Result<()> {
    let mut out = Vec::with_capacity(frame.payload.len() + 14);
    let b0 = (if frame.fin { 0x80 } else { 0 }) | (frame.opcode & 0x0F);
    out.push(b0);

    let mask_bit = if mask_payload { 0x80 } else { 0 };
    let len = frame.payload.len();
    if len < 126 {
        out.push(mask_bit | (len as u8));
    } else if len <= 65535 {
        out.push(mask_bit | 126);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(mask_bit | 127);
        out.extend_from_slice(&(len as u64).to_be_bytes());
    }

    if mask_payload {
        let mask_key = [0x37u8, 0xFA, 0x21, 0x3D];
        out.extend_from_slice(&mask_key);
        for (i, &b) in frame.payload.iter().enumerate() {
            out.push(b ^ mask_key[i % 4]);
        }
    } else {
        out.extend_from_slice(&frame.payload);
    }

    writer.write_all(&out).await?;
    writer.flush().await?;
    Ok(())
}

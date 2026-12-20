use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use anyhow::{anyhow, Result};
use chrono::Utc;
use netlens_proto::{
    decode_payload_bytes, encode_payload_preview, Direction, InterceptDecision, InterceptStage,
    PendingIntercept, ProcessInfo, Protocol, TrafficRecord,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tracing::{debug, info};
use uuid::Uuid;

use crate::EngineState;

const MAX_CHUNK_CAPTURE: usize = 64 * 1024;

/// SOCKS5 server supporting both TCP (`CONNECT`, cmd 0x01) and UDP (`UDP ASSOCIATE`, cmd 0x03)
/// so arbitrary non-HTTP TCP and UDP traffic can be recorded and interactively modified.
pub async fn run_socks5_proxy(bind_addr: String, state: Arc<EngineState>) -> Result<()> {
    let listener = TcpListener::bind(&bind_addr).await?;
    info!("SOCKS5 (TCP + UDP) proxy listening on {bind_addr}");

    loop {
        let (stream, peer) = listener.accept().await?;
        let state_clone = state.clone();
        tokio::spawn(async move {
            if let Err(err) = handle_socks5_client(stream, peer, state_clone).await {
                debug!("SOCKS5 client {peer} ended: {err}");
            }
        });
    }
}

async fn handle_socks5_client(
    mut client: TcpStream,
    peer: SocketAddr,
    state: Arc<EngineState>,
) -> Result<()> {
    let process = state.process_resolver.resolve_tcp(peer);

    // 1. Greeting: VER(1) NMETHODS(1) METHODS(1..255)
    let mut head = [0u8; 2];
    client.read_exact(&mut head).await?;
    if head[0] != 0x05 {
        return Err(anyhow!("unsupported SOCKS version {}", head[0]));
    }
    let mut methods = vec![0u8; head[1] as usize];
    client.read_exact(&mut methods).await?;
    // Reply: NO AUTH REQUIRED (0x00)
    client.write_all(&[0x05, 0x00]).await?;

    // 2. Request: VER(1) CMD(1) RSV(1) ATYP(1) DST.ADDR DST.PORT(2)
    let mut req_head = [0u8; 4];
    client.read_exact(&mut req_head).await?;
    let cmd = req_head[1];
    let atyp = req_head[3];
    let (dst_host, dst_port) = read_socks_addr(&mut client, atyp).await?;

    match cmd {
        0x01 => handle_socks_tcp(client, peer, process, dst_host, dst_port, state).await,
        0x03 => handle_socks_udp(client, peer, process, state).await,
        _ => {
            client
                .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await?;
            Err(anyhow!("unsupported SOCKS5 command {cmd}"))
        }
    }
}

async fn handle_socks_tcp(
    mut client: TcpStream,
    peer: SocketAddr,
    process: ProcessInfo,
    dst_host: String,
    dst_port: u16,
    state: Arc<EngineState>,
) -> Result<()> {
    let upstream = match TcpStream::connect((dst_host.as_str(), dst_port)).await {
        Ok(s) => s,
        Err(err) => {
            let _ = client
                .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Err(err.into());
        }
    };

    // Success reply
    client
        .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
        .await?;

    let (mut c_read, mut c_write) = client.into_split();
    let (mut u_read, mut u_write) = upstream.into_split();

    let target = format!("{dst_host}:{dst_port}");
    let p1 = process.clone();
    let h1 = dst_host.clone();
    let t1 = target.clone();
    let s1 = state.clone();

    let c2u = async move {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            let n = c_read.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            let mut payload = buf[..n].to_vec();
            let mut intercepted = false;
            let mut modified = false;
            let mut dropped = false;

            if s1.should_intercept(&p1, &h1, Protocol::Tcp, &t1, "tcp") {
                intercepted = true;
                let pending = PendingIntercept {
                    intercept_id: Uuid::new_v4().to_string(),
                    stage: InterceptStage::TcpChunk,
                    protocol: Protocol::Tcp,
                    direction: Direction::Outbound,
                    process: p1.clone(),
                    dst_host: h1.clone(),
                    dst_port,
                    method: "TCP-SEND".to_string(),
                    url_or_target: t1.clone(),
                    status_code: None,
                    headers: vec![],
                    body: encode_payload_preview(&payload, MAX_CHUNK_CAPTURE),
                };
                match s1.intercept.intercept(pending).await {
                    InterceptDecision::Forward => {}
                    InterceptDecision::Drop => dropped = true,
                    InterceptDecision::Modify { body, .. } => {
                        if let Some(new_body) = body {
                            payload = decode_payload_bytes(&new_body);
                            modified = true;
                        }
                    }
                }
            }

            if !dropped {
                u_write.write_all(&payload).await?;
            }

            s1.record_traffic(TrafficRecord {
                id: Uuid::new_v4().to_string(),
                timestamp: Utc::now(),
                protocol: Protocol::Tcp,
                direction: Direction::Outbound,
                process: p1.clone(),
                src_addr: peer.to_string(),
                dst_host: h1.clone(),
                dst_port,
                method: "TCP-SEND".to_string(),
                url_or_target: t1.clone(),
                status_code: None,
                content_type: "application/octet-stream".to_string(),
                file_type: "binary".to_string(),
                request_headers: vec![],
                response_headers: vec![],
                request_body: encode_payload_preview(&payload, MAX_CHUNK_CAPTURE),
                response_body: String::new(),
                bytes_sent: payload.len() as u64,
                bytes_received: 0,
                duration_ms: 0,
                intercepted,
                modified,
                dropped,
            });
        }
        Ok::<(), anyhow::Error>(())
    };

    let p2 = process;
    let h2 = dst_host;
    let t2 = target;
    let s2 = state;

    let u2c = async move {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            let n = u_read.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            let mut payload = buf[..n].to_vec();
            let mut intercepted = false;
            let mut modified = false;
            let mut dropped = false;

            if s2.should_intercept(&p2, &h2, Protocol::Tcp, &t2, "tcp") {
                intercepted = true;
                let pending = PendingIntercept {
                    intercept_id: Uuid::new_v4().to_string(),
                    stage: InterceptStage::TcpChunk,
                    protocol: Protocol::Tcp,
                    direction: Direction::Inbound,
                    process: p2.clone(),
                    dst_host: h2.clone(),
                    dst_port,
                    method: "TCP-RECV".to_string(),
                    url_or_target: t2.clone(),
                    status_code: None,
                    headers: vec![],
                    body: encode_payload_preview(&payload, MAX_CHUNK_CAPTURE),
                };
                match s2.intercept.intercept(pending).await {
                    InterceptDecision::Forward => {}
                    InterceptDecision::Drop => dropped = true,
                    InterceptDecision::Modify { body, .. } => {
                        if let Some(new_body) = body {
                            payload = decode_payload_bytes(&new_body);
                            modified = true;
                        }
                    }
                }
            }

            if !dropped {
                c_write.write_all(&payload).await?;
            }

            s2.record_traffic(TrafficRecord {
                id: Uuid::new_v4().to_string(),
                timestamp: Utc::now(),
                protocol: Protocol::Tcp,
                direction: Direction::Inbound,
                process: p2.clone(),
                src_addr: peer.to_string(),
                dst_host: h2.clone(),
                dst_port,
                method: "TCP-RECV".to_string(),
                url_or_target: t2.clone(),
                status_code: None,
                content_type: "application/octet-stream".to_string(),
                file_type: "binary".to_string(),
                request_headers: vec![],
                response_headers: vec![],
                request_body: String::new(),
                response_body: encode_payload_preview(&payload, MAX_CHUNK_CAPTURE),
                bytes_sent: 0,
                bytes_received: payload.len() as u64,
                duration_ms: 0,
                intercepted,
                modified,
                dropped,
            });
        }
        Ok::<(), anyhow::Error>(())
    };

    let _ = tokio::try_join!(c2u, u2c);
    Ok(())
}

/// RFC 1928 SOCKS5 `UDP ASSOCIATE` relay with live datagram recording and GUI interception.
async fn handle_socks_udp(
    mut tcp_control: TcpStream,
    peer: SocketAddr,
    process: ProcessInfo,
    state: Arc<EngineState>,
) -> Result<()> {
    let client_udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await?);
    let upstream_udp = Arc::new(UdpSocket::bind("0.0.0.0:0").await?);
    let bind_addr = client_udp.local_addr()?;
    let port_bytes = bind_addr.port().to_be_bytes();

    // Reply with bound UDP relay IP (127.0.0.1) and ephemeral port
    tcp_control
        .write_all(&[
            0x05,
            0x00,
            0x00,
            0x01,
            127,
            0,
            0,
            1,
            port_bytes[0],
            port_bytes[1],
        ])
        .await?;

    let client_endpoint = Arc::new(tokio::sync::RwLock::new(None::<SocketAddr>));
    let c_udp_1 = client_udp.clone();
    let u_udp_1 = upstream_udp.clone();
    let ep_1 = client_endpoint.clone();
    let s1 = state.clone();
    let p1 = process.clone();

    let out_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        while let Ok((n, src)) = c_udp_1.recv_from(&mut buf).await {
            *ep_1.write().await = Some(src);
            let Ok((dst_host, dst_port, hdr_len)) = parse_socks_udp_header(&buf[..n]) else {
                continue;
            };
            let mut payload = buf[hdr_len..n].to_vec();
            let target = format!("{dst_host}:{dst_port}");
            let udp_proc = if p1.pid.is_some() {
                p1.clone()
            } else {
                s1.process_resolver.resolve_udp(src)
            };

            let mut intercepted = false;
            let mut modified = false;
            let mut dropped = false;

            if s1.should_intercept(&udp_proc, &dst_host, Protocol::Udp, &target, "udp") {
                intercepted = true;
                let pending = PendingIntercept {
                    intercept_id: Uuid::new_v4().to_string(),
                    stage: InterceptStage::UdpDatagram,
                    protocol: Protocol::Udp,
                    direction: Direction::Outbound,
                    process: udp_proc.clone(),
                    dst_host: dst_host.clone(),
                    dst_port,
                    method: "UDP-SEND".to_string(),
                    url_or_target: target.clone(),
                    status_code: None,
                    headers: vec![],
                    body: encode_payload_preview(&payload, MAX_CHUNK_CAPTURE),
                };
                match s1.intercept.intercept(pending).await {
                    InterceptDecision::Forward => {}
                    InterceptDecision::Drop => dropped = true,
                    InterceptDecision::Modify { body, .. } => {
                        if let Some(new_body) = body {
                            payload = decode_payload_bytes(&new_body);
                            modified = true;
                        }
                    }
                }
            }

            if !dropped {
                let _ = u_udp_1.send_to(&payload, (dst_host.as_str(), dst_port)).await;
            }

            s1.record_traffic(TrafficRecord {
                id: Uuid::new_v4().to_string(),
                timestamp: Utc::now(),
                protocol: Protocol::Udp,
                direction: Direction::Outbound,
                process: udp_proc,
                src_addr: src.to_string(),
                dst_host,
                dst_port,
                method: "UDP-SEND".to_string(),
                url_or_target: target,
                status_code: None,
                content_type: "application/octet-stream".to_string(),
                file_type: "binary".to_string(),
                request_headers: vec![],
                response_headers: vec![],
                request_body: encode_payload_preview(&payload, MAX_CHUNK_CAPTURE),
                response_body: String::new(),
                bytes_sent: payload.len() as u64,
                bytes_received: 0,
                duration_ms: 0,
                intercepted,
                modified,
                dropped,
            });
        }
    });

    let c_udp_2 = client_udp;
    let u_udp_2 = upstream_udp;
    let ep_2 = client_endpoint;
    let s2 = state;
    let p2 = process;

    let in_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        while let Ok((n, remote)) = u_udp_2.recv_from(&mut buf).await {
            let Some(client_addr) = *ep_2.read().await else {
                continue;
            };
            let mut payload = buf[..n].to_vec();
            let dst_host = remote.ip().to_string();
            let dst_port = remote.port();
            let target = remote.to_string();

            let mut intercepted = false;
            let mut modified = false;
            let mut dropped = false;

            if s2.should_intercept(&p2, &dst_host, Protocol::Udp, &target, "udp") {
                intercepted = true;
                let pending = PendingIntercept {
                    intercept_id: Uuid::new_v4().to_string(),
                    stage: InterceptStage::UdpDatagram,
                    protocol: Protocol::Udp,
                    direction: Direction::Inbound,
                    process: p2.clone(),
                    dst_host: dst_host.clone(),
                    dst_port,
                    method: "UDP-RECV".to_string(),
                    url_or_target: target.clone(),
                    status_code: None,
                    headers: vec![],
                    body: encode_payload_preview(&payload, MAX_CHUNK_CAPTURE),
                };
                match s2.intercept.intercept(pending).await {
                    InterceptDecision::Forward => {}
                    InterceptDecision::Drop => dropped = true,
                    InterceptDecision::Modify { body, .. } => {
                        if let Some(new_body) = body {
                            payload = decode_payload_bytes(&new_body);
                            modified = true;
                        }
                    }
                }
            }

            if !dropped {
                let mut pkt = build_socks_udp_header(remote);
                pkt.extend_from_slice(&payload);
                let _ = c_udp_2.send_to(&pkt, client_addr).await;
            }

            s2.record_traffic(TrafficRecord {
                id: Uuid::new_v4().to_string(),
                timestamp: Utc::now(),
                protocol: Protocol::Udp,
                direction: Direction::Inbound,
                process: p2.clone(),
                src_addr: peer.to_string(),
                dst_host,
                dst_port,
                method: "UDP-RECV".to_string(),
                url_or_target: target,
                status_code: None,
                content_type: "application/octet-stream".to_string(),
                file_type: "binary".to_string(),
                request_headers: vec![],
                response_headers: vec![],
                request_body: String::new(),
                response_body: encode_payload_preview(&payload, MAX_CHUNK_CAPTURE),
                bytes_sent: 0,
                bytes_received: payload.len() as u64,
                duration_ms: 0,
                intercepted,
                modified,
                dropped,
            });
        }
    });

    // Keep UDP relay alive while TCP control connection stays open (per RFC 1928)
    let mut drain = [0u8; 64];
    while tcp_control.read(&mut drain).await.unwrap_or(0) > 0 {}

    out_task.abort();
    in_task.abort();
    Ok(())
}

async fn read_socks_addr(stream: &mut TcpStream, atyp: u8) -> Result<(String, u16)> {
    let host = match atyp {
        0x01 => {
            let mut ip = [0u8; 4];
            stream.read_exact(&mut ip).await?;
            IpAddr::V4(Ipv4Addr::from(ip)).to_string()
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut domain = vec![0u8; len[0] as usize];
            stream.read_exact(&mut domain).await?;
            String::from_utf8_lossy(&domain).to_string()
        }
        0x04 => {
            let mut ip = [0u8; 16];
            stream.read_exact(&mut ip).await?;
            IpAddr::V6(Ipv6Addr::from(ip)).to_string()
        }
        _ => return Err(anyhow!("unsupported SOCKS5 ATYP {atyp}")),
    };
    let mut port = [0u8; 2];
    stream.read_exact(&mut port).await?;
    Ok((host, u16::from_be_bytes(port)))
}

fn parse_socks_udp_header(pkt: &[u8]) -> Result<(String, u16, usize)> {
    if pkt.len() < 7 {
        return Err(anyhow!("UDP SOCKS5 packet too short"));
    }
    let atyp = pkt[3];
    match atyp {
        0x01 if pkt.len() >= 10 => {
            let ip = Ipv4Addr::new(pkt[4], pkt[5], pkt[6], pkt[7]);
            let port = u16::from_be_bytes([pkt[8], pkt[9]]);
            Ok((ip.to_string(), port, 10))
        }
        0x03 => {
            let dlen = pkt[4] as usize;
            if pkt.len() < 5 + dlen + 2 {
                return Err(anyhow!("truncated SOCKS5 UDP domain"));
            }
            let domain = String::from_utf8_lossy(&pkt[5..5 + dlen]).to_string();
            let port = u16::from_be_bytes([pkt[5 + dlen], pkt[6 + dlen]]);
            Ok((domain, port, 7 + dlen))
        }
        0x04 if pkt.len() >= 22 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&pkt[4..20]);
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([pkt[20], pkt[21]]);
            Ok((ip.to_string(), port, 22))
        }
        _ => Err(anyhow!("unsupported SOCKS5 UDP ATYP {atyp}")),
    }
}

fn build_socks_udp_header(remote: SocketAddr) -> Vec<u8> {
    let mut out = vec![0x00, 0x00, 0x00];
    match remote {
        SocketAddr::V4(v4) => {
            out.push(0x01);
            out.extend_from_slice(&v4.ip().octets());
            out.extend_from_slice(&v4.port().to_be_bytes());
        }
        SocketAddr::V6(v6) => {
            out.push(0x04);
            out.extend_from_slice(&v6.ip().octets());
            out.extend_from_slice(&v6.port().to_be_bytes());
        }
    }
    out
}

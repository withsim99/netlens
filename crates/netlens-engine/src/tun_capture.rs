use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Result;
use chrono::Utc;
use netlens_proto::{encode_payload_preview, Direction, Protocol, TrafficRecord};
use tracing::{info, warn};
use uuid::Uuid;

use crate::EngineState;

const MAX_TUN_PAYLOAD: usize = 16 * 1024;

#[cfg(target_os = "windows")]
pub async fn run_tun_capture(
    tun_ip: String,
    dll_path: Option<PathBuf>,
    state: Arc<EngineState>,
) -> Result<()> {
    use std::process::Command;

    let wintun = unsafe {
        match dll_path {
            Some(ref p) => wintun::load_from_path(p)?,
            None => wintun::load()?,
        }
    };

    let adapter_name = "NetLens";
    let adapter = match wintun::Adapter::open(&wintun, adapter_name) {
        Ok(existing) => existing,
        Err(_) => wintun::Adapter::create(&wintun, adapter_name, "NetLens TUN", None)?,
    };

    // Configure IPv4 address on the virtual TUN interface via netsh (requires Administrator)
    let status = Command::new("netsh")
        .args([
            "interface",
            "ip",
            "set",
            "address",
            &format!("name={adapter_name}"),
            "static",
            &tun_ip,
            "255.255.255.0",
        ])
        .status();

    match status {
        Ok(s) if s.success() => {
            info!("Wintun adapter '{adapter_name}' configured with IP {tun_ip}/24");
        }
        Ok(s) => {
            warn!("netsh exited with {s}; ensure NetLens is running as Administrator to assign {tun_ip}");
        }
        Err(err) => {
            warn!("failed running netsh to configure TUN IP: {err}");
        }
    }

    let session = Arc::new(adapter.start_session(wintun::MAX_RING_CAPACITY)?);
    info!("Wintun Layer-3 capture active on '{adapter_name}' ({tun_ip})");

    // Blocking packet read loop runs on Tokio's dedicated blocking thread pool
    tokio::task::spawn_blocking(move || {
        loop {
            match session.receive_blocking() {
                Ok(packet) => {
                    handle_ip_packet(packet.bytes(), &state);
                }
                Err(err) => {
                    warn!("Wintun session receive ended: {err}");
                    break;
                }
            }
        }
    })
    .await?;

    Ok(())
}

#[cfg(not(target_os = "windows"))]
pub async fn run_tun_capture(
    _tun_ip: String,
    _dll_path: Option<PathBuf>,
    _state: Arc<EngineState>,
) -> Result<()> {
    anyhow::bail!("Wintun TUN mode is currently supported on Windows only")
}

/// Parse raw IPv4 TCP/UDP packets from the TUN adapter, resolve owning process, and record traffic.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn handle_ip_packet(pkt: &[u8], state: &EngineState) {
    if pkt.len() < 20 {
        return;
    }
    let version = pkt[0] >> 4;
    if version != 4 {
        return;
    }
    let ihl = ((pkt[0] & 0x0F) as usize) * 4;
    if ihl < 20 || pkt.len() < ihl {
        return;
    }

    let ip_proto = pkt[9];
    let src_ip = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
    let dst_ip = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
    let l4 = &pkt[ihl..];

    match ip_proto {
        // TCP
        6 if l4.len() >= 20 => {
            let src_port = u16::from_be_bytes([l4[0], l4[1]]);
            let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
            let tcp_hdr_len = ((l4[12] >> 4) as usize) * 4;
            if tcp_hdr_len < 20 || l4.len() < tcp_hdr_len {
                return;
            }
            let flags = l4[13];
            let payload = &l4[tcp_hdr_len..];
            let src_sock = SocketAddr::V4(SocketAddrV4::new(src_ip, src_port));
            let process = state.process_resolver.resolve_tcp(src_sock);

            let flag_label = format_tcp_flags(flags);
            let target = format!("{dst_ip}:{dst_port}");

            state.record_traffic(TrafficRecord {
                id: Uuid::new_v4().to_string(),
                timestamp: Utc::now(),
                protocol: Protocol::Tcp,
                direction: Direction::Outbound,
                process,
                src_addr: src_sock.to_string(),
                dst_host: dst_ip.to_string(),
                dst_port,
                method: format!("TUN-TCP({flag_label})"),
                url_or_target: target,
                status_code: None,
                content_type: "application/octet-stream".to_string(),
                file_type: if payload.is_empty() {
                    "control".to_string()
                } else {
                    "binary".to_string()
                },
                request_headers: vec![],
                response_headers: vec![],
                request_body: encode_payload_preview(payload, MAX_TUN_PAYLOAD),
                response_body: String::new(),
                bytes_sent: payload.len() as u64,
                bytes_received: 0,
                duration_ms: 0,
                intercepted: false,
                modified: false,
                dropped: false,
            });
        }

        // UDP
        17 if l4.len() >= 8 => {
            let src_port = u16::from_be_bytes([l4[0], l4[1]]);
            let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
            let payload = &l4[8..];
            let src_sock = SocketAddr::V4(SocketAddrV4::new(src_ip, src_port));
            let process = state.process_resolver.resolve_udp(src_sock);
            let target = format!("{dst_ip}:{dst_port}");

            state.record_traffic(TrafficRecord {
                id: Uuid::new_v4().to_string(),
                timestamp: Utc::now(),
                protocol: Protocol::Udp,
                direction: Direction::Outbound,
                process,
                src_addr: src_sock.to_string(),
                dst_host: dst_ip.to_string(),
                dst_port,
                method: "TUN-UDP".to_string(),
                url_or_target: target,
                status_code: None,
                content_type: "application/octet-stream".to_string(),
                file_type: "binary".to_string(),
                request_headers: vec![],
                response_headers: vec![],
                request_body: encode_payload_preview(payload, MAX_TUN_PAYLOAD),
                response_body: String::new(),
                bytes_sent: payload.len() as u64,
                bytes_received: 0,
                duration_ms: 0,
                intercepted: false,
                modified: false,
                dropped: false,
            });
        }

        _ => {}
    }
}

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn format_tcp_flags(flags: u8) -> String {
    let mut parts = Vec::new();
    if flags & 0x02 != 0 {
        parts.push("SYN");
    }
    if flags & 0x10 != 0 {
        parts.push("ACK");
    }
    if flags & 0x08 != 0 {
        parts.push("PSH");
    }
    if flags & 0x01 != 0 {
        parts.push("FIN");
    }
    if flags & 0x04 != 0 {
        parts.push("RST");
    }
    if parts.is_empty() {
        "NONE".to_string()
    } else {
        parts.join(",")
    }
}

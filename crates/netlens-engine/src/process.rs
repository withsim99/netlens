use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use netlens_proto::ProcessInfo;
use netstat2::{get_sockets_info, AddressFamilyFlags, ProtocolFlags, ProtocolSocketInfo};
use sysinfo::{Pid, ProcessesToUpdate, System};

/// Resolves a local client socket (TCP or UDP source port) to the owning OS process
/// using OS socket tables (`netstat2`) and process metadata (`sysinfo`).
/// No DLL injection or invasive process hooking is required.
pub struct ProcessResolver {
    sys: Mutex<(System, Instant)>,
}

impl Default for ProcessResolver {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessResolver {
    pub fn new() -> Self {
        let mut sys = System::new();
        sys.refresh_processes(ProcessesToUpdate::All, true);
        Self {
            sys: Mutex::new((sys, Instant::now())),
        }
    }

    pub fn resolve_tcp(&self, peer: SocketAddr) -> ProcessInfo {
        self.resolve(peer.port(), ProtocolFlags::TCP)
    }

    pub fn resolve_udp(&self, peer: SocketAddr) -> ProcessInfo {
        self.resolve(peer.port(), ProtocolFlags::UDP)
    }

    fn resolve(&self, local_port: u16, proto: ProtocolFlags) -> ProcessInfo {
        let af = AddressFamilyFlags::IPV4 | AddressFamilyFlags::IPV6;
        let Ok(sockets) = get_sockets_info(af, proto) else {
            return ProcessInfo {
                pid: None,
                name: "unknown".to_string(),
                exe_path: None,
            };
        };

        let mut matched_pid: Option<u32> = None;
        for si in sockets {
            let port = match si.protocol_socket_info {
                ProtocolSocketInfo::Tcp(ref tcp) => tcp.local_port,
                ProtocolSocketInfo::Udp(ref udp) => udp.local_port,
            };
            if port == local_port {
                if let Some(&pid) = si.associated_pids.first() {
                    matched_pid = Some(pid);
                    break;
                }
            }
        }

        let Some(pid) = matched_pid else {
            return ProcessInfo {
                pid: None,
                name: "unknown".to_string(),
                exe_path: None,
            };
        };

        let mut guard = self.sys.lock().expect("process resolver mutex poisoned");
        let (sys, last_refresh) = &mut *guard;
        // Refresh at most every 750ms to keep CPU and RAM overhead minimal.
        if last_refresh.elapsed() > Duration::from_millis(750) || sys.process(Pid::from_u32(pid)).is_none() {
            sys.refresh_processes(ProcessesToUpdate::All, true);
            *last_refresh = Instant::now();
        }

        if let Some(proc_info) = sys.process(Pid::from_u32(pid)) {
            ProcessInfo {
                pid: Some(pid),
                name: proc_info.name().to_string_lossy().to_string(),
                exe_path: proc_info.exe().map(|p| p.display().to_string()),
            }
        } else {
            ProcessInfo {
                pid: Some(pid),
                name: format!("pid-{pid}"),
                exe_path: None,
            }
        }
    }
}

pub mod ca;
pub mod http_proxy;
pub mod intercept;
pub mod ipc_server;
pub mod process;
pub mod socks5;
pub mod tun_capture;
pub mod win_setup;

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};

use anyhow::Result;
use netlens_proto::{
    detect_file_type, domain_matches, record_matches_filter, CaptureStore, EngineEvent, FilterSpec,
    ProcessInfo, Protocol, TrafficRecord,
};
use tokio::sync::broadcast;
use tracing::{error, info};

use crate::ca::CertificateAuthority;
use crate::intercept::InterceptController;
use crate::process::ProcessResolver;

#[derive(Debug, Clone)]
pub struct EngineConfig {
    pub proxy_addr: String,
    pub socks_addr: String,
    /// When `Some`, starts the loopback IPC server and enables GUI-gated interception.
    /// When `None`, runs in CLI record-only mode (modification/interception disabled).
    pub ipc_addr: Option<String>,
    pub capture_path: Option<PathBuf>,
    pub ca_dir: PathBuf,
    pub initial_filter: FilterSpec,
    pub print_cli_summary: bool,
    pub enable_tun: bool,
    pub tun_ip: String,
    pub tun_dll: Option<PathBuf>,
}

pub struct EngineState {
    pub config: EngineConfig,
    pub ca: Arc<CertificateAuthority>,
    pub process_resolver: ProcessResolver,
    pub intercept: Arc<InterceptController>,
    pub events: broadcast::Sender<EngineEvent>,
    store: Option<CaptureStore>,
    recording: AtomicBool,
    filter: RwLock<FilterSpec>,
}

impl EngineState {
    pub fn new(config: EngineConfig) -> Result<Arc<Self>> {
        let ca = CertificateAuthority::load_or_create(&config.ca_dir)?;
        let store = match &config.capture_path {
            Some(path) => Some(CaptureStore::open(path)?),
            None => None,
        };
        let (events, _) = broadcast::channel(512);
        let allow_interception = config.ipc_addr.is_some();
        let intercept = InterceptController::new(allow_interception, events.clone());
        let initial_filter = config.initial_filter.clone();

        Ok(Arc::new(Self {
            config,
            ca,
            process_resolver: ProcessResolver::new(),
            intercept,
            events,
            store,
            recording: AtomicBool::new(true),
            filter: RwLock::new(initial_filter),
        }))
    }

    pub fn is_recording(&self) -> bool {
        self.recording.load(Ordering::Relaxed)
    }

    pub fn set_recording(&self, enabled: bool) {
        self.recording.store(enabled, Ordering::Relaxed);
    }

    pub fn current_filter(&self) -> FilterSpec {
        self.filter.read().expect("filter lock poisoned").clone()
    }

    pub fn set_filter(&self, filter: FilterSpec) {
        *self.filter.write().expect("filter lock poisoned") = filter;
    }

    pub fn should_intercept(
        &self,
        process: &ProcessInfo,
        host: &str,
        protocol: Protocol,
        url_or_target: &str,
        content_type: &str,
    ) -> bool {
        if !self.intercept.is_enabled() {
            return false;
        }
        let filter = self.current_filter();
        if let Some(pid) = filter.pid {
            if process.pid != Some(pid) {
                return false;
            }
        }
        if let Some(ref app) = filter.app_name {
            let app_l = app.trim().to_ascii_lowercase();
            if !app_l.is_empty() && !process.name.to_ascii_lowercase().contains(&app_l) {
                return false;
            }
        }
        if !filter.protocols.is_empty() && !filter.protocols.contains(&protocol) {
            return false;
        }
        if !filter.include_domains.is_empty()
            && !filter
                .include_domains
                .iter()
                .any(|p| domain_matches(host, p))
        {
            return false;
        }
        if filter
            .exclude_domains
            .iter()
            .any(|p| domain_matches(host, p))
        {
            return false;
        }
        if !filter.file_types.is_empty() {
            let ft = detect_file_type(url_or_target, content_type);
            if !filter
                .file_types
                .iter()
                .any(|f| f.eq_ignore_ascii_case(&ft) || content_type.to_ascii_lowercase().contains(&f.to_ascii_lowercase()))
            {
                return false;
            }
        }
        true
    }

    pub fn record_traffic(&self, record: TrafficRecord) {
        let filter = self.current_filter();
        if !record_matches_filter(&record, &filter) {
            return;
        }

        if self.config.print_cli_summary {
            let status = record
                .status_code
                .map(|c| c.to_string())
                .unwrap_or_else(|| "-".to_string());
            let pid_str = record
                .process
                .pid
                .map(|p| format!("({})", p))
                .unwrap_or_default();
            println!(
                "[{}] {:<5} {:<16} {:<8} {:<4} {:<6} {}",
                record.timestamp.format("%H:%M:%S"),
                record.protocol.as_str(),
                format!("{}{}", record.process.name, pid_str),
                record.method,
                status,
                record.file_type,
                record.url_or_target
            );
        }

        if self.is_recording() {
            if let Some(ref store) = self.store {
                if let Err(err) = store.insert(&record) {
                    error!("failed persisting traffic record: {err}");
                }
            }
        }

        let _ = self.events.send(EngineEvent::TrafficRecorded { record });
    }

    pub fn status_event(&self) -> EngineEvent {
        EngineEvent::Status {
            proxy_addr: self.config.proxy_addr.clone(),
            socks_addr: self.config.socks_addr.clone(),
            ipc_addr: self.config.ipc_addr.clone().unwrap_or_default(),
            recording: self.is_recording(),
            intercept_enabled: self.intercept.is_enabled(),
            capture_path: self
                .config
                .capture_path
                .as_ref()
                .map(|p| p.display().to_string()),
            active_filter: self.current_filter(),
            pending_count: self.intercept.pending_count(),
        }
    }
}

pub async fn run_engine(config: EngineConfig) -> Result<()> {
    let state = EngineState::new(config.clone())?;
    info!(
        "NetLens CA certificate path: {}",
        state.ca.cert_path().display()
    );

    let http_task = http_proxy::run_http_proxy(config.proxy_addr.clone(), state.clone());
    let socks_task = socks5::run_socks5_proxy(config.socks_addr.clone(), state.clone());

    if config.enable_tun {
        let tun_state = state.clone();
        let tun_ip = config.tun_ip.clone();
        let tun_dll = config.tun_dll.clone();
        tokio::spawn(async move {
            if let Err(err) = tun_capture::run_tun_capture(tun_ip, tun_dll, tun_state).await {
                error!("Wintun TUN capture stopped: {err}");
            }
        });
    }

    if let Some(ipc_addr) = config.ipc_addr.clone() {
        let ipc_task = ipc_server::run_ipc_server(ipc_addr, state.clone());
        tokio::try_join!(http_task, socks_task, ipc_task)?;
    } else {
        tokio::try_join!(http_task, socks_task)?;
    }

    Ok(())
}

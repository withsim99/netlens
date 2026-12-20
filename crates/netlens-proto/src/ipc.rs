use serde::{Deserialize, Serialize};

use crate::model::{Direction, FilterSpec, ProcessInfo, Protocol, TrafficRecord};

/// Pending item paused by the engine waiting for a GUI user decision.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingIntercept {
    pub intercept_id: String,
    pub stage: InterceptStage,
    pub protocol: Protocol,
    pub direction: Direction,
    pub process: ProcessInfo,
    pub dst_host: String,
    pub dst_port: u16,
    pub method: String,
    pub url_or_target: String,
    pub status_code: Option<u16>,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InterceptStage {
    HttpRequest,
    HttpResponse,
    WebSocketFrame,
    TcpChunk,
    UdpDatagram,
}

impl InterceptStage {
    pub fn as_str(&self) -> &'static str {
        match self {
            InterceptStage::HttpRequest => "HTTP_REQ",
            InterceptStage::HttpResponse => "HTTP_RES",
            InterceptStage::WebSocketFrame => "WS_FRAME",
            InterceptStage::TcpChunk => "TCP_CHUNK",
            InterceptStage::UdpDatagram => "UDP_DGRAM",
        }
    }
}

/// Decision sent from the Slint GUI back to the CLI engine.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum InterceptDecision {
    Forward,
    Drop,
    Modify {
        url_or_target: Option<String>,
        status_code: Option<u16>,
        headers: Option<Vec<(String, String)>>,
        body: Option<String>,
    },
}

/// Commands sent from the Slint GUI to the CLI engine over localhost JSON-lines IPC.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum EngineCommand {
    /// Request current engine status and config.
    GetStatus,
    /// Enable or disable interactive interception (only permitted when GUI is connected).
    SetInterceptMode { enabled: bool },
    /// Enable or disable recording to disk.
    SetRecording { enabled: bool },
    /// Update live capture/interception filters.
    UpdateFilter { filter: FilterSpec },
    /// Resolve a paused intercept item.
    ResolveIntercept {
        intercept_id: String,
        decision: InterceptDecision,
    },
    /// Forward all currently paused items immediately.
    ForwardAllPending,
}

/// Events streamed from the CLI engine to the Slint GUI over localhost JSON-lines IPC.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum EngineEvent {
    Status {
        proxy_addr: String,
        socks_addr: String,
        ipc_addr: String,
        recording: bool,
        intercept_enabled: bool,
        capture_path: Option<String>,
        active_filter: FilterSpec,
        pending_count: usize,
    },
    TrafficRecorded {
        record: TrafficRecord,
    },
    InterceptPaused {
        item: PendingIntercept,
    },
    InterceptResolved {
        intercept_id: String,
    },
    Error {
        message: String,
    },
}

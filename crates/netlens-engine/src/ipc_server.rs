use std::sync::Arc;

use anyhow::Result;
use netlens_proto::{EngineCommand, EngineEvent};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tracing::{info, warn};

use crate::EngineState;

/// Loopback-only JSON-lines IPC server allowing `netlens-gui` to stream live traffic
/// and control interception mode.
pub async fn run_ipc_server(bind_addr: String, state: Arc<EngineState>) -> Result<()> {
    let listener = TcpListener::bind(&bind_addr).await?;
    info!("IPC control server listening on {bind_addr}");

    loop {
        let (stream, peer) = listener.accept().await?;
        info!("GUI client connected from {peer}");
        let state_clone = state.clone();
        tokio::spawn(async move {
            if let Err(err) = handle_client(stream, state_clone).await {
                warn!("IPC client {peer} disconnected: {err}");
            }
        });
    }
}

async fn handle_client(stream: TcpStream, state: Arc<EngineState>) -> Result<()> {
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half).lines();
    let mut rx = state.events.subscribe();

    // Send initial status immediately on connect
    let status = state.status_event();
    send_event(&mut write_half, &status).await?;

    let state_for_writer = state.clone();
    let writer_task = tokio::spawn(async move {
        loop {
            match rx.recv().await {
                Ok(evt) => {
                    if send_event(&mut write_half, &evt).await.is_err() {
                        break;
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            }
        }
        // If GUI disconnects, safely disable intercept mode so traffic isn't stuck paused.
        state_for_writer.intercept.set_enabled(false);
    });

    while let Some(line) = reader.next_line().await? {
        if line.trim().is_empty() {
            continue;
        }
        match serde_json::from_str::<EngineCommand>(&line) {
            Ok(cmd) => handle_command(cmd, &state),
            Err(err) => {
                let _ = state.events.send(EngineEvent::Error {
                    message: format!("Invalid IPC command: {err}"),
                });
            }
        }
    }

    writer_task.abort();
    // Auto-disable interception when GUI closes so client apps don't hang.
    state.intercept.set_enabled(false);
    let _ = state.events.send(state.status_event());
    Ok(())
}

fn handle_command(cmd: EngineCommand, state: &EngineState) {
    match cmd {
        EngineCommand::GetStatus => {
            let _ = state.events.send(state.status_event());
        }
        EngineCommand::SetInterceptMode { enabled } => {
            if !state.intercept.set_enabled(enabled) {
                let _ = state.events.send(EngineEvent::Error {
                    message: "Interception is disabled in CLI record-only mode.".to_string(),
                });
            }
            let _ = state.events.send(state.status_event());
        }
        EngineCommand::SetRecording { enabled } => {
            state.set_recording(enabled);
            let _ = state.events.send(state.status_event());
        }
        EngineCommand::UpdateFilter { filter } => {
            state.set_filter(filter);
            let _ = state.events.send(state.status_event());
        }
        EngineCommand::ResolveIntercept {
            intercept_id,
            decision,
        } => {
            state.intercept.resolve(&intercept_id, decision);
        }
        EngineCommand::ForwardAllPending => {
            state.intercept.forward_all();
        }
    }
}

async fn send_event(
    writer: &mut tokio::net::tcp::OwnedWriteHalf,
    event: &EngineEvent,
) -> Result<()> {
    let mut json = serde_json::to_string(event)?;
    json.push('\n');
    writer.write_all(json.as_bytes()).await?;
    writer.flush().await?;
    Ok(())
}

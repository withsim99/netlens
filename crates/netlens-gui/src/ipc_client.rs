use anyhow::Result;
use netlens_proto::{EngineCommand, EngineEvent};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

pub struct IpcClientHandle {
    pub cmd_tx: mpsc::UnboundedSender<EngineCommand>,
}

/// Connect to the running `netlens-cli serve` IPC server on loopback, forwarding
/// `EngineEvent`s to `on_event` and sending `EngineCommand`s from the GUI.
pub async fn connect_ipc<F>(addr: String, on_event: F) -> Result<IpcClientHandle>
where
    F: Fn(EngineEvent) + Send + Sync + 'static,
{
    let stream = TcpStream::connect(&addr).await?;
    let (read_half, mut write_half) = stream.into_split();
    let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<EngineCommand>();

    // Writer task: GUI -> CLI engine
    tokio::spawn(async move {
        while let Some(cmd) = cmd_rx.recv().await {
            if let Ok(mut json) = serde_json::to_string(&cmd) {
                json.push('\n');
                if write_half.write_all(json.as_bytes()).await.is_err() {
                    break;
                }
                let _ = write_half.flush().await;
            }
        }
    });

    // Reader task: CLI engine -> GUI
    tokio::spawn(async move {
        let mut lines = BufReader::new(read_half).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            if line.trim().is_empty() {
                continue;
            }
            if let Ok(evt) = serde_json::from_str::<EngineEvent>(&line) {
                on_event(evt);
            }
        }
        on_event(EngineEvent::Error {
            message: "Disconnected from NetLens engine".to_string(),
        });
    });

    Ok(IpcClientHandle { cmd_tx })
}

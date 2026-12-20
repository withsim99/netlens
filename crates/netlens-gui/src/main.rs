mod ipc_client;

use std::collections::VecDeque;
use std::path::PathBuf;
use std::process::{Child, Command};
use std::sync::{Arc, Mutex};

use netlens_proto::{
    CaptureStore, EngineCommand, EngineEvent, FilterSpec, InterceptDecision, PendingIntercept,
    Protocol, TrafficRecord,
};
use slint::{ModelRc, SharedString, VecModel};
use tokio::sync::mpsc;

slint::include_modules!();

const MAX_LIVE_ROWS: usize = 500;

struct GuiState {
    live_records: VecDeque<TrafficRecord>,
    capture_records: Vec<TrafficRecord>,
    capture_store: Option<CaptureStore>,
    pending_items: Vec<PendingIntercept>,
    cmd_tx: Option<mpsc::UnboundedSender<EngineCommand>>,
    spawned_engine: Option<Child>,
    recording: bool,
    intercept_enabled: bool,
}

impl Default for GuiState {
    fn default() -> Self {
        Self {
            live_records: VecDeque::with_capacity(MAX_LIVE_ROWS),
            capture_records: Vec::new(),
            capture_store: None,
            pending_items: Vec::new(),
            cmd_tx: None,
            spawned_engine: None,
            recording: true,
            intercept_enabled: false,
        }
    }
}

fn format_bytes(n: u64) -> String {
    if n >= 1024 * 1024 {
        format!("{:.1} MB", n as f64 / (1024.0 * 1024.0))
    } else if n >= 1024 {
        format!("{:.1} KB", n as f64 / 1024.0)
    } else {
        format!("{n} B")
    }
}

fn to_traffic_row(rec: &TrafficRecord) -> TrafficRow {
    let status = rec
        .status_code
        .map(|c| c.to_string())
        .unwrap_or_else(|| "-".to_string());
    let flags = format!(
        "{}{}{}",
        if rec.intercepted { "I" } else { "" },
        if rec.modified { "M" } else { "" },
        if rec.dropped { "D" } else { "" }
    );
    let proc_label = match rec.process.pid {
        Some(pid) => format!("{} ({pid})", rec.process.name),
        None => rec.process.name.clone(),
    };
    TrafficRow {
        id: SharedString::from(&rec.id),
        time: SharedString::from(rec.timestamp.format("%H:%M:%S").to_string()),
        protocol: SharedString::from(rec.protocol.as_str()),
        process: SharedString::from(proc_label),
        method: SharedString::from(&rec.method),
        status: SharedString::from(status),
        file_type: SharedString::from(&rec.file_type),
        host: SharedString::from(&rec.dst_host),
        target: SharedString::from(&rec.url_or_target),
        size: SharedString::from(format_bytes(rec.bytes_sent + rec.bytes_received)),
        flags: SharedString::from(flags),
    }
}

fn to_pending_row(item: &PendingIntercept) -> PendingRow {
    PendingRow {
        intercept_id: SharedString::from(&item.intercept_id),
        stage: SharedString::from(item.stage.as_str()),
        protocol: SharedString::from(item.protocol.as_str()),
        process: SharedString::from(&item.process.name),
        method: SharedString::from(&item.method),
        target: SharedString::from(&item.url_or_target),
    }
}

fn read_filter_from_ui(app: &AppWindow) -> FilterSpec {
    let app_str = app.get_filter_app().to_string();
    let domain_str = app.get_filter_domain().to_string();
    let ft_str = app.get_filter_file_type().to_string();
    let proto_str = app.get_filter_protocol().to_string();
    let search_str = app.get_filter_search().to_string();

    let include_domains = domain_str
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();

    let file_types = if ft_str.eq_ignore_ascii_case("all") || ft_str.trim().is_empty() {
        vec![]
    } else {
        vec![ft_str]
    };

    let protocols = if proto_str.eq_ignore_ascii_case("ALL") || proto_str.trim().is_empty() {
        vec![]
    } else {
        Protocol::from_str_loose(&proto_str).into_iter().collect()
    };

    FilterSpec {
        app_name: if app_str.trim().is_empty() {
            None
        } else {
            Some(app_str)
        },
        pid: None,
        include_domains,
        exclude_domains: vec![],
        file_types,
        protocols,
        search_text: if search_str.trim().is_empty() {
            None
        } else {
            Some(search_str)
        },
    }
}

fn refresh_traffic_model(app: &AppWindow, state: &GuiState) {
    let active_tab = app.get_active_tab();
    let rows: Vec<TrafficRow> = if active_tab == 2 {
        state.capture_records.iter().map(to_traffic_row).collect()
    } else {
        state.live_records.iter().map(to_traffic_row).collect()
    };
    app.set_traffic_rows(ModelRc::new(VecModel::from(rows)));
}

fn refresh_pending_model(app: &AppWindow, state: &GuiState) {
    let rows: Vec<PendingRow> = state.pending_items.iter().map(to_pending_row).collect();
    app.set_pending_rows(ModelRc::new(VecModel::from(rows)));
}

fn show_record_details(app: &AppWindow, rec: &TrafficRecord) {
    let status = rec
        .status_code
        .map(|c| c.to_string())
        .unwrap_or_else(|| "-".to_string());
    let summary = format!(
        "[{}] {} {} -> {} (status: {}, app: {}, type: {}, {}ms)",
        rec.protocol.as_str(),
        rec.method,
        rec.url_or_target,
        rec.dst_host,
        status,
        rec.process.name,
        rec.file_type,
        rec.duration_ms
    );
    app.set_detail_summary(SharedString::from(summary));
    app.set_detail_req_headers(SharedString::from(TrafficRecord::format_headers(
        &rec.request_headers,
    )));
    app.set_detail_req_body(SharedString::from(&rec.request_body));
    app.set_detail_res_headers(SharedString::from(TrafficRecord::format_headers(
        &rec.response_headers,
    )));
    app.set_detail_res_body(SharedString::from(&rec.response_body));
}

fn load_pending_into_editor(app: &AppWindow, item: &PendingIntercept) {
    app.set_edit_intercept_id(SharedString::from(&item.intercept_id));
    app.set_edit_target(SharedString::from(&item.url_or_target));
    app.set_edit_status_code(SharedString::from(
        item.status_code.map(|c| c.to_string()).unwrap_or_default(),
    ));
    app.set_edit_headers(SharedString::from(TrafficRecord::format_headers(
        &item.headers,
    )));
    app.set_edit_body(SharedString::from(&item.body));
}

fn clear_editor(app: &AppWindow) {
    app.set_edit_intercept_id(SharedString::from(""));
    app.set_edit_target(SharedString::from(""));
    app.set_edit_status_code(SharedString::from(""));
    app.set_edit_headers(SharedString::from(""));
    app.set_edit_body(SharedString::from(""));
}

fn find_cli_binary() -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let candidate = if cfg!(windows) {
                dir.join("netlens-cli.exe")
            } else {
                dir.join("netlens-cli")
            };
            if candidate.exists() {
                return candidate;
            }
        }
    }
    PathBuf::from(if cfg!(windows) {
        "netlens-cli.exe"
    } else {
        "netlens-cli"
    })
}

fn main() -> anyhow::Result<()> {
    let rt = Arc::new(tokio::runtime::Runtime::new()?);
    let app = AppWindow::new()?;
    let state = Arc::new(Mutex::new(GuiState::default()));

    // Switch tabs (Live Monitor / Intercept Queue / Capture Reader)
    {
        let app_weak = app.as_weak();
        let state_c = state.clone();
        app.on_switch_tab(move |tab| {
            let Some(app) = app_weak.upgrade() else { return };
            app.set_active_tab(tab);
            app.set_selected_record_index(-1);
            let st = state_c.lock().unwrap();
            refresh_traffic_model(&app, &st);
        });
    }

    // Start local netlens-cli engine in `serve` mode
    {
        let app_weak = app.as_weak();
        let state_c = state.clone();
        app.on_start_engine(move || {
            let Some(app) = app_weak.upgrade() else { return };
            let ipc_addr = app.get_ipc_addr().to_string();
            let cli_bin = find_cli_binary();
            match Command::new(&cli_bin)
                .args([
                    "serve",
                    "--proxy-addr",
                    "127.0.0.1:8080",
                    "--socks-addr",
                    "127.0.0.1:1080",
                    "--ipc-addr",
                    &ipc_addr,
                    "--output",
                    "live_session.nlcap",
                ])
                .spawn()
            {
                Ok(child) => {
                    let mut st = state_c.lock().unwrap();
                    if let Some(mut old) = st.spawned_engine.take() {
                        let _ = old.kill();
                    }
                    st.spawned_engine = Some(child);
                    app.set_status_text(SharedString::from(format!(
                        "Engine started ({ipc_addr}) — Click Connect"
                    )));
                }
                Err(err) => {
                    app.set_status_text(SharedString::from(format!(
                        "Failed spawning {}: {err}",
                        cli_bin.display()
                    )));
                }
            }
        });
    }

    // Connect / Disconnect to CLI engine IPC
    {
        let app_weak = app.as_weak();
        let state_c = state.clone();
        let rt_c = rt.clone();
        app.on_toggle_connect(move || {
            let Some(app) = app_weak.upgrade() else { return };
            let already_connected = { state_c.lock().unwrap().cmd_tx.is_some() };
            if already_connected {
                let mut st = state_c.lock().unwrap();
                st.cmd_tx = None;
                app.set_connected(false);
                app.set_intercept_enabled(false);
                app.set_status_text(SharedString::from("Disconnected"));
                return;
            }

            let addr = app.get_ipc_addr().to_string();
            let app_weak_evt = app.as_weak();
            let state_evt = state_c.clone();
            let app_weak_conn = app.as_weak();
            let state_conn = state_c.clone();

            rt_c.spawn(async move {
                let res = ipc_client::connect_ipc(addr.clone(), move |evt| {
                    let aw = app_weak_evt.clone();
                    let st_ref = state_evt.clone();
                    let _ = slint::invoke_from_event_loop(move || {
                        let Some(app) = aw.upgrade() else { return };
                        let mut st = st_ref.lock().unwrap();
                        match evt {
                            EngineEvent::Status {
                                proxy_addr,
                                socks_addr,
                                recording,
                                intercept_enabled,
                                ..
                            } => {
                                st.recording = recording;
                                st.intercept_enabled = intercept_enabled;
                                app.set_connected(true);
                                app.set_recording(recording);
                                app.set_intercept_enabled(intercept_enabled);
                                app.set_status_text(SharedString::from(format!(
                                    "Live | HTTP/S: {proxy_addr} | SOCKS5: {socks_addr}"
                                )));
                            }
                            EngineEvent::TrafficRecorded { record } => {
                                st.live_records.push_front(record);
                                while st.live_records.len() > MAX_LIVE_ROWS {
                                    st.live_records.pop_back();
                                }
                                if app.get_active_tab() == 0 {
                                    refresh_traffic_model(&app, &st);
                                }
                            }
                            EngineEvent::InterceptPaused { item } => {
                                let should_autoload = st.pending_items.is_empty();
                                st.pending_items.push(item.clone());
                                refresh_pending_model(&app, &st);
                                if should_autoload {
                                    app.set_selected_pending_index(0);
                                    load_pending_into_editor(&app, &item);
                                }
                            }
                            EngineEvent::InterceptResolved { intercept_id } => {
                                st.pending_items.retain(|p| p.intercept_id != intercept_id);
                                refresh_pending_model(&app, &st);
                                if app.get_edit_intercept_id().as_str() == intercept_id {
                                    if let Some(first) = st.pending_items.first().cloned() {
                                        app.set_selected_pending_index(0);
                                        load_pending_into_editor(&app, &first);
                                    } else {
                                        app.set_selected_pending_index(-1);
                                        clear_editor(&app);
                                    }
                                }
                            }
                            EngineEvent::Error { message } => {
                                if message.contains("Disconnected") {
                                    st.cmd_tx = None;
                                    app.set_connected(false);
                                    app.set_intercept_enabled(false);
                                }
                                app.set_status_text(SharedString::from(message));
                            }
                        }
                    });
                })
                .await;

                let _ = slint::invoke_from_event_loop(move || {
                    let Some(app) = app_weak_conn.upgrade() else {
                        return;
                    };
                    match res {
                        Ok(handle) => {
                            let mut st = state_conn.lock().unwrap();
                            let _ = handle.cmd_tx.send(EngineCommand::GetStatus);
                            st.cmd_tx = Some(handle.cmd_tx);
                            app.set_connected(true);
                        }
                        Err(err) => {
                            app.set_connected(false);
                            app.set_status_text(SharedString::from(format!(
                                "Connect failed ({addr}): {err}"
                            )));
                        }
                    }
                });
            });
        });
    }

    // Toggle Recording
    {
        let state_c = state.clone();
        app.on_toggle_recording(move || {
            let mut st = state_c.lock().unwrap();
            let next = !st.recording;
            st.recording = next;
            if let Some(ref tx) = st.cmd_tx {
                let _ = tx.send(EngineCommand::SetRecording { enabled: next });
            }
        });
    }

    // Toggle Interception Mode (GUI-only capability)
    {
        let state_c = state.clone();
        let app_weak = app.as_weak();
        app.on_toggle_intercept(move || {
            let mut st = state_c.lock().unwrap();
            let next = !st.intercept_enabled;
            st.intercept_enabled = next;
            if let Some(ref tx) = st.cmd_tx {
                let _ = tx.send(EngineCommand::SetInterceptMode { enabled: next });
            }
            if let Some(app) = app_weak.upgrade() {
                app.set_intercept_enabled(next);
            }
        });
    }

    // Open saved `.nlcap` SQLite capture file for offline inspection
    {
        let app_weak = app.as_weak();
        let state_c = state.clone();
        app.on_open_capture_file(move || {
            let Some(app) = app_weak.upgrade() else { return };
            let picked = rfd::FileDialog::new()
                .add_filter("NetLens Capture", &["nlcap", "db", "sqlite"])
                .pick_file();
            let Some(path) = picked else { return };

            match CaptureStore::open(&path) {
                Ok(store) => {
                    let filter = read_filter_from_ui(&app);
                    let rows = store.query(&filter, 500).unwrap_or_default();
                    let count = rows.len();
                    let mut st = state_c.lock().unwrap();
                    st.capture_store = Some(store);
                    st.capture_records = rows;
                    app.set_active_tab(2);
                    app.set_capture_file_label(SharedString::from(format!(
                        "{} ({count} shown)",
                        path.file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("capture.nlcap")
                    )));
                    refresh_traffic_model(&app, &st);
                }
                Err(err) => {
                    app.set_status_text(SharedString::from(format!(
                        "Failed opening capture: {err}"
                    )));
                }
            }
        });
    }

    // Apply Filters (pushes live filter to engine AND re-queries open capture file)
    {
        let app_weak = app.as_weak();
        let state_c = state.clone();
        app.on_apply_filters(move || {
            let Some(app) = app_weak.upgrade() else { return };
            let filter = read_filter_from_ui(&app);
            let mut st = state_c.lock().unwrap();
            if let Some(ref tx) = st.cmd_tx {
                let _ = tx.send(EngineCommand::UpdateFilter {
                    filter: filter.clone(),
                });
            }
            if let Some(ref store) = st.capture_store {
                if let Ok(rows) = store.query(&filter, 500) {
                    st.capture_records = rows;
                }
            }
            refresh_traffic_model(&app, &st);
        });
    }

    // Clear live table
    {
        let app_weak = app.as_weak();
        let state_c = state.clone();
        app.on_clear_traffic(move || {
            let Some(app) = app_weak.upgrade() else { return };
            let mut st = state_c.lock().unwrap();
            if app.get_active_tab() == 2 {
                st.capture_records.clear();
            } else {
                st.live_records.clear();
            }
            app.set_selected_record_index(-1);
            refresh_traffic_model(&app, &st);
        });
    }

    // Select a traffic record to inspect
    {
        let app_weak = app.as_weak();
        let state_c = state.clone();
        app.on_select_record(move |idx| {
            let Some(app) = app_weak.upgrade() else { return };
            app.set_selected_record_index(idx);
            let st = state_c.lock().unwrap();
            let rec_opt = if app.get_active_tab() == 2 {
                st.capture_records.get(idx as usize)
            } else {
                st.live_records.get(idx as usize)
            };
            if let Some(rec) = rec_opt {
                show_record_details(&app, rec);
            }
        });
    }

    // Select a pending intercept item to edit
    {
        let app_weak = app.as_weak();
        let state_c = state.clone();
        app.on_select_pending(move |idx| {
            let Some(app) = app_weak.upgrade() else { return };
            app.set_selected_pending_index(idx);
            let st = state_c.lock().unwrap();
            if let Some(item) = st.pending_items.get(idx as usize) {
                load_pending_into_editor(&app, item);
            }
        });
    }

    // Interception actions: Forward / Modify & Send / Drop / Forward All
    {
        let app_weak = app.as_weak();
        let state_c = state.clone();
        app.on_intercept_forward(move || {
            let Some(app) = app_weak.upgrade() else { return };
            let id = app.get_edit_intercept_id().to_string();
            if id.is_empty() {
                return;
            }
            let st = state_c.lock().unwrap();
            if let Some(ref tx) = st.cmd_tx {
                let _ = tx.send(EngineCommand::ResolveIntercept {
                    intercept_id: id,
                    decision: InterceptDecision::Forward,
                });
            }
        });
    }

    {
        let app_weak = app.as_weak();
        let state_c = state.clone();
        app.on_intercept_modify(move || {
            let Some(app) = app_weak.upgrade() else { return };
            let id = app.get_edit_intercept_id().to_string();
            if id.is_empty() {
                return;
            }
            let target = app.get_edit_target().to_string();
            let status_code = app.get_edit_status_code().trim().parse::<u16>().ok();
            let headers = TrafficRecord::parse_headers_block(&app.get_edit_headers());
            let body = app.get_edit_body().to_string();

            let st = state_c.lock().unwrap();
            if let Some(ref tx) = st.cmd_tx {
                let _ = tx.send(EngineCommand::ResolveIntercept {
                    intercept_id: id,
                    decision: InterceptDecision::Modify {
                        url_or_target: if target.is_empty() { None } else { Some(target) },
                        status_code,
                        headers: Some(headers),
                        body: Some(body),
                    },
                });
            }
        });
    }

    {
        let app_weak = app.as_weak();
        let state_c = state.clone();
        app.on_intercept_drop(move || {
            let Some(app) = app_weak.upgrade() else { return };
            let id = app.get_edit_intercept_id().to_string();
            if id.is_empty() {
                return;
            }
            let st = state_c.lock().unwrap();
            if let Some(ref tx) = st.cmd_tx {
                let _ = tx.send(EngineCommand::ResolveIntercept {
                    intercept_id: id,
                    decision: InterceptDecision::Drop,
                });
            }
        });
    }

    {
        let state_c = state.clone();
        app.on_intercept_forward_all(move || {
            let st = state_c.lock().unwrap();
            if let Some(ref tx) = st.cmd_tx {
                let _ = tx.send(EngineCommand::ForwardAllPending);
            }
        });
    }

    app.run()?;

    // Cleanly stop any engine child process spawned by the GUI
    if let Some(mut child) = state.lock().unwrap().spawned_engine.take() {
        let _ = child.kill();
    }

    Ok(())
}

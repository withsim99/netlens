mod ipc_client;

use std::collections::VecDeque;
use std::path::PathBuf;
use std::process::{Child, Command};
use std::sync::{Arc, Mutex};

use netlens_proto::{
    record_matches_filter, CaptureStore, EngineCommand, EngineEvent, FilterSpec, InterceptDecision,
    PendingIntercept, TrafficRecord,
};
use slint::{ModelRc, SharedString, VecModel};
use tokio::sync::mpsc;

slint::include_modules!();

const MAX_LIVE_ROWS: usize = 500;

struct GuiState {
    live_records: VecDeque<TrafficRecord>,
    visible_records: Vec<TrafficRecord>,
    capture_records: Vec<TrafficRecord>,
    capture_store: Option<CaptureStore>,
    pending_items: Vec<PendingIntercept>,
    selected_record_id: Option<String>,
    active_filter: FilterSpec,
    cmd_tx: Option<mpsc::UnboundedSender<EngineCommand>>,
    spawned_engine: Option<Child>,
    recording: bool,
    intercept_enabled: bool,
    sys_proxy_enabled: bool,
}

impl Default for GuiState {
    fn default() -> Self {
        Self {
            live_records: VecDeque::with_capacity(MAX_LIVE_ROWS),
            visible_records: Vec::new(),
            capture_records: Vec::new(),
            capture_store: None,
            pending_items: Vec::new(),
            selected_record_id: None,
            active_filter: FilterSpec::default(),
            cmd_tx: None,
            spawned_engine: None,
            recording: true,
            intercept_enabled: false,
            sys_proxy_enabled: false,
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
    FilterSpec::parse_query(&app.get_filter_query())
}

fn refresh_traffic_model(app: &AppWindow, state: &mut GuiState) {
    let active_tab = app.get_active_tab();
    if active_tab == 2 {
        state.visible_records = state.capture_records.clone();
    } else {
        state.visible_records = state
            .live_records
            .iter()
            .filter(|rec| record_matches_filter(rec, &state.active_filter))
            .cloned()
            .collect();
    }
    let rows: Vec<TrafficRow> = state.visible_records.iter().map(to_traffic_row).collect();
    app.set_traffic_rows(ModelRc::new(VecModel::from(rows)));

    // Keep the currently opened request highlighted at its updated row index without opening new ones
    if let Some(ref sel_id) = state.selected_record_id {
        let new_idx = state
            .visible_records
            .iter()
            .position(|r| &r.id == sel_id)
            .map(|i| i as i32)
            .unwrap_or(-1);
        app.set_selected_record_index(new_idx);
    } else {
        app.set_selected_record_index(-1);
    }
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
        "[{}] {} {} ({} | {} | {}ms)",
        rec.protocol.as_str(),
        rec.method,
        rec.url_or_target,
        status,
        rec.process.name,
        rec.duration_ms
    );
    app.set_detail_summary(SharedString::from(summary));
    app.set_detail_raw_request(SharedString::from(rec.format_raw_request()));
    app.set_detail_raw_response(SharedString::from(rec.format_raw_response()));
    app.set_detail_overview(SharedString::from(rec.format_overview()));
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

#[cfg(target_os = "windows")]
fn is_ca_trusted_win() -> bool {
    Command::new("certutil")
        .args(["-user", "-verifystore", "Root", "NetLens Local Root CA"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

#[cfg(not(target_os = "windows"))]
fn is_ca_trusted_win() -> bool {
    false
}

#[cfg(target_os = "windows")]
#[link(name = "wininet")]
extern "system" {
    fn InternetSetOptionW(
        h_internet: *mut core::ffi::c_void,
        dw_option: u32,
        lp_buffer: *mut core::ffi::c_void,
        dw_buffer_length: u32,
    ) -> i32;
}

#[cfg(target_os = "windows")]
fn notify_wininet_proxy_change() {
    const INTERNET_OPTION_REFRESH: u32 = 37;
    const INTERNET_OPTION_SETTINGS_CHANGED: u32 = 39;
    unsafe {
        let _ = InternetSetOptionW(
            core::ptr::null_mut(),
            INTERNET_OPTION_SETTINGS_CHANGED,
            core::ptr::null_mut(),
            0,
        );
        let _ = InternetSetOptionW(
            core::ptr::null_mut(),
            INTERNET_OPTION_REFRESH,
            core::ptr::null_mut(),
            0,
        );
    }
}

#[cfg(target_os = "windows")]
fn set_windows_system_proxy(enable: bool, proxy_addr: &str) -> anyhow::Result<()> {
    let key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    if enable {
        for args in [
            vec!["add", key, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", "1", "/f"],
            vec!["add", key, "/v", "ProxyServer", "/t", "REG_SZ", "/d", proxy_addr, "/f"],
            vec![
                "add",
                key,
                "/v",
                "ProxyOverride",
                "/t",
                "REG_SZ",
                "/d",
                "localhost;127.0.0.1;<local>",
                "/f",
            ],
        ] {
            let out = Command::new("reg").args(&args).output()?;
            if !out.status.success() {
                anyhow::bail!("reg.exe failed");
            }
        }
    } else {
        let out = Command::new("reg")
            .args(["add", key, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", "0", "/f"])
            .output()?;
        if !out.status.success() {
            anyhow::bail!("reg.exe failed disabling proxy");
        }
    }
    notify_wininet_proxy_change();
    Ok(())
}

#[cfg(not(target_os = "windows"))]
fn set_windows_system_proxy(_enable: bool, _proxy_addr: &str) -> anyhow::Result<()> {
    Ok(())
}

fn main() -> anyhow::Result<()> {
    let rt = Arc::new(tokio::runtime::Runtime::new()?);
    let app = AppWindow::new()?;
    let state = Arc::new(Mutex::new(GuiState::default()));
    app.set_ca_trusted(is_ca_trusted_win());

    // Switch tabs (Live Monitor / Intercept Queue / Capture Reader)
    {
        let app_weak = app.as_weak();
        let state_c = state.clone();
        app.on_switch_tab(move |tab| {
            let Some(app) = app_weak.upgrade() else { return };
            app.set_active_tab(tab);
            app.set_selected_record_index(-1);
            let mut st = state_c.lock().unwrap();
            refresh_traffic_model(&app, &mut st);
        });
    }

    // Trust local Root CA automatically via netlens-cli ca --install
    {
        let app_weak = app.as_weak();
        app.on_trust_ca(move || {
            let Some(app) = app_weak.upgrade() else { return };
            let cli_bin = find_cli_binary();
            match Command::new(&cli_bin).args(["ca", "--install"]).output() {
                Ok(out) if out.status.success() => {
                    app.set_ca_trusted(true);
                    app.set_status_text(SharedString::from(
                        "NetLens Root CA trusted — HTTPS/WSS ready",
                    ));
                }
                Ok(out) => {
                    let msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
                    app.set_status_text(SharedString::from(format!("CA trust failed: {msg}")));
                }
                Err(err) => {
                    app.set_status_text(SharedString::from(format!(
                        "Failed running {}: {err}",
                        cli_bin.display()
                    )));
                }
            }
        });
    }

    // Toggle Windows System Proxy (127.0.0.1:8080) with clean restore on exit
    {
        let app_weak = app.as_weak();
        let state_c = state.clone();
        app.on_toggle_sys_proxy(move || {
            let Some(app) = app_weak.upgrade() else { return };
            let mut st = state_c.lock().unwrap();
            let next = !st.sys_proxy_enabled;
            match set_windows_system_proxy(next, "127.0.0.1:8080") {
                Ok(()) => {
                    st.sys_proxy_enabled = next;
                    app.set_sys_proxy_enabled(next);
                    app.set_status_text(SharedString::from(if next {
                        "Windows System Proxy ENABLED (127.0.0.1:8080)"
                    } else {
                        "Windows System Proxy DISABLED"
                    }));
                }
                Err(err) => {
                    app.set_status_text(SharedString::from(format!(
                        "System proxy toggle failed: {err}"
                    )));
                }
            }
        });
    }

    // Start local netlens-cli engine in `serve` mode (auto-CA + auto-connect)
    {
        let app_weak = app.as_weak();
        let state_c = state.clone();
        let rt_c = rt.clone();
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
                    "--auto-ca",
                ])
                .spawn()
            {
                Ok(child) => {
                    {
                        let mut st = state_c.lock().unwrap();
                        if let Some(mut old) = st.spawned_engine.take() {
                            let _ = old.kill();
                        }
                        st.spawned_engine = Some(child);
                    }
                    app.set_status_text(SharedString::from(format!(
                        "Starting engine ({ipc_addr}) & connecting..."
                    )));
                    let aw = app.as_weak();
                    let st_check = state_c.clone();
                    rt_c.spawn(async move {
                        for _ in 0..10 {
                            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                            let already_conn = st_check.lock().unwrap().cmd_tx.is_some();
                            if already_conn {
                                break;
                            }
                            let aw_inner = aw.clone();
                            let _ = slint::invoke_from_event_loop(move || {
                                if let Some(app) = aw_inner.upgrade() {
                                    app.set_ca_trusted(is_ca_trusted_win());
                                    if !app.get_connected() {
                                        app.invoke_toggle_connect();
                                    }
                                }
                            });
                        }
                    });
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
                                    refresh_traffic_model(&app, &mut st);
                                }
                            }
                            EngineEvent::InterceptPaused { item } => {
                                st.pending_items.push(item);
                                refresh_pending_model(&app, &st);
                                // Do not auto-open new requests; keep current selection intact
                                let current_id = app.get_edit_intercept_id().to_string();
                                if !current_id.is_empty() {
                                    let idx = st
                                        .pending_items
                                        .iter()
                                        .position(|p| p.intercept_id == current_id)
                                        .map(|i| i as i32)
                                        .unwrap_or(-1);
                                    app.set_selected_pending_index(idx);
                                }
                            }
                            EngineEvent::InterceptResolved { intercept_id } => {
                                st.pending_items.retain(|p| p.intercept_id != intercept_id);
                                refresh_pending_model(&app, &st);
                                let current_id = app.get_edit_intercept_id().to_string();
                                if current_id == intercept_id {
                                    app.set_selected_pending_index(-1);
                                    clear_editor(&app);
                                } else if !current_id.is_empty() {
                                    let idx = st
                                        .pending_items
                                        .iter()
                                        .position(|p| p.intercept_id == current_id)
                                        .map(|i| i as i32)
                                        .unwrap_or(-1);
                                    app.set_selected_pending_index(idx);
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
                    st.active_filter = filter;
                    st.capture_store = Some(store);
                    st.capture_records = rows;
                    app.set_active_tab(2);
                    app.set_capture_file_label(SharedString::from(format!(
                        "{} ({count} shown)",
                        path.file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("capture.nlcap")
                    )));
                    refresh_traffic_model(&app, &mut st);
                }
                Err(err) => {
                    app.set_status_text(SharedString::from(format!(
                        "Failed opening capture: {err}"
                    )));
                }
            }
        });
    }

    // Apply unified search filter (updates live view, pushes to engine, and re-queries capture)
    {
        let app_weak = app.as_weak();
        let state_c = state.clone();
        app.on_apply_filters(move || {
            let Some(app) = app_weak.upgrade() else { return };
            let filter = read_filter_from_ui(&app);
            let mut st = state_c.lock().unwrap();
            st.active_filter = filter.clone();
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
            app.set_selected_record_index(-1);
            refresh_traffic_model(&app, &mut st);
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
            st.selected_record_id = None;
            app.set_selected_record_index(-1);
            refresh_traffic_model(&app, &mut st);
        });
    }

    // Select a traffic record to inspect in DevTools raw tabs
    {
        let app_weak = app.as_weak();
        let state_c = state.clone();
        app.on_select_record(move |idx| {
            let Some(app) = app_weak.upgrade() else { return };
            app.set_selected_record_index(idx);
            let mut st = state_c.lock().unwrap();
            if let Some(rec) = st.visible_records.get(idx as usize).cloned() {
                st.selected_record_id = Some(rec.id.clone());
                show_record_details(&app, &rec);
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

    // Cleanly restore Windows System Proxy and stop any engine child process spawned by the GUI
    {
        let mut st = state.lock().unwrap();
        if st.sys_proxy_enabled {
            let _ = set_windows_system_proxy(false, "127.0.0.1:8080");
        }
        if let Some(mut child) = st.spawned_engine.take() {
            let _ = child.kill();
        }
    }

    Ok(())
}

use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand};
use netlens_engine::ca::CertificateAuthority;
use netlens_engine::win_setup;
use netlens_engine::{run_engine, EngineConfig};
use netlens_proto::{CaptureStore, FilterSpec, Protocol};
use tracing_subscriber::EnvFilter;

#[derive(Parser, Debug)]
#[command(
    name = "netlens-cli",
    version,
    about = "Lightweight Rust network recorder & proxy engine (use netlens-gui for interactive interception)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Record-only mode: passively capture and filter TCP/UDP/HTTP/HTTPS/WebSocket traffic to SQLite (.nlcap).
    /// Request modification is disabled in CLI record mode; use `serve` + `netlens-gui` to intercept.
    Record {
        /// HTTP/HTTPS/WebSocket proxy bind address
        #[arg(long, default_value = "127.0.0.1:8080")]
        proxy_addr: String,

        /// SOCKS5 (TCP + UDP) proxy bind address
        #[arg(long, default_value = "127.0.0.1:1080")]
        socks_addr: String,

        /// Output SQLite capture file (.nlcap)
        #[arg(short, long, default_value = "capture.nlcap")]
        output: PathBuf,

        /// Dedicated app/process name filter (substring, e.g. firefox, chrome, curl)
        #[arg(long)]
        app: Option<String>,

        /// Dedicated OS process ID (PID) filter
        #[arg(long)]
        pid: Option<u32>,

        /// Include domain pattern(s) (e.g. --domain *.example.com --domain api.site.org)
        #[arg(long)]
        domain: Vec<String>,

        /// Exclude domain pattern(s)
        #[arg(long)]
        exclude_domain: Vec<String>,

        /// Filter by file type (json, js, html, css, image, video, audio, pdf, wasm, text, binary)
        #[arg(long)]
        file_type: Vec<String>,

        /// Filter by protocol (http, https, ws, wss, tcp, udp)
        #[arg(long)]
        protocol: Vec<String>,

        /// Directory storing NetLens local Root CA
        #[arg(long)]
        ca_dir: Option<PathBuf>,

        /// Suppress live per-request terminal printing
        #[arg(long)]
        quiet: bool,

        /// Enable Windows Wintun Layer-3 TUN adapter capture (requires Administrator + wintun.dll)
        #[arg(long)]
        tun: bool,

        /// Static IPv4 address for the NetLens TUN virtual interface
        #[arg(long, default_value = "10.88.0.1")]
        tun_ip: String,

        /// Optional explicit path to wintun.dll (defaults to executable directory / PATH)
        #[arg(long)]
        tun_dll: Option<PathBuf>,

        /// Ensure NetLens Root CA is trusted in Windows Current User Root store before starting
        #[arg(long)]
        auto_ca: bool,

        /// Enable Windows System Proxy pointing at --proxy-addr (restored on Ctrl+C)
        #[arg(long)]
        sys_proxy: bool,
    },

    /// Run the engine with the loopback IPC control server so `netlens-gui` can stream traffic
    /// and interactively intercept/modify requests.
    Serve {
        #[arg(long, default_value = "127.0.0.1:8080")]
        proxy_addr: String,

        #[arg(long, default_value = "127.0.0.1:1080")]
        socks_addr: String,

        #[arg(long, default_value = "127.0.0.1:9099")]
        ipc_addr: String,

        /// Optional capture file (.nlcap) to record traffic while serving the GUI
        #[arg(short, long)]
        output: Option<PathBuf>,

        #[arg(long)]
        app: Option<String>,

        #[arg(long)]
        pid: Option<u32>,

        #[arg(long)]
        domain: Vec<String>,

        #[arg(long)]
        exclude_domain: Vec<String>,

        #[arg(long)]
        file_type: Vec<String>,

        #[arg(long)]
        protocol: Vec<String>,

        #[arg(long)]
        ca_dir: Option<PathBuf>,

        /// Enable Windows Wintun Layer-3 TUN adapter capture (requires Administrator + wintun.dll)
        #[arg(long)]
        tun: bool,

        /// Static IPv4 address for the NetLens TUN virtual interface
        #[arg(long, default_value = "10.88.0.1")]
        tun_ip: String,

        /// Optional explicit path to wintun.dll (defaults to executable directory / PATH)
        #[arg(long)]
        tun_dll: Option<PathBuf>,

        /// Ensure NetLens Root CA is trusted in Windows Current User Root store before starting
        #[arg(long)]
        auto_ca: bool,

        /// Enable Windows System Proxy pointing at --proxy-addr (restored on Ctrl+C)
        #[arg(long)]
        sys_proxy: bool,
    },

    /// Query and search a recorded `.nlcap` capture file from the terminal.
    Query {
        /// Path to the `.nlcap` SQLite capture file
        capture: PathBuf,

        #[arg(long)]
        app: Option<String>,

        #[arg(long)]
        pid: Option<u32>,

        #[arg(long)]
        domain: Vec<String>,

        #[arg(long)]
        file_type: Vec<String>,

        #[arg(long)]
        protocol: Vec<String>,

        /// Search text across URL, host, headers, or body
        #[arg(short, long)]
        search: Option<String>,

        #[arg(short, long, default_value_t = 50)]
        limit: usize,

        /// Export matching records as JSON
        #[arg(long)]
        json: bool,
    },

    /// Manage the local NetLens Root CA certificate used for HTTPS / WSS inspection.
    Ca {
        #[arg(long)]
        ca_dir: Option<PathBuf>,

        /// Install NetLens Root CA into Windows Current User Trusted Root store
        #[arg(long)]
        install: bool,

        /// Remove NetLens Root CA from Windows Current User Trusted Root store
        #[arg(long)]
        uninstall: bool,
    },
}

fn build_filter(
    app: Option<String>,
    pid: Option<u32>,
    domain: Vec<String>,
    exclude_domain: Vec<String>,
    file_type: Vec<String>,
    protocol: Vec<String>,
    search: Option<String>,
) -> FilterSpec {
    let protocols = protocol
        .iter()
        .filter_map(|p| Protocol::from_str_loose(p))
        .collect();
    FilterSpec {
        app_name: app,
        pid,
        include_domains: domain,
        exclude_domains: exclude_domain,
        file_types: file_type,
        protocols,
        search_text: search,
        ..Default::default()
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_target(false)
        .init();

    let cli = Cli::parse();

    match cli.command {
        Commands::Record {
            proxy_addr,
            socks_addr,
            output,
            app,
            pid,
            domain,
            exclude_domain,
            file_type,
            protocol,
            ca_dir,
            quiet,
            tun,
            tun_ip,
            tun_dll,
            auto_ca,
            sys_proxy,
        } => {
            let ca_dir = ca_dir.unwrap_or_else(CertificateAuthority::default_dir);
            if auto_ca {
                let ca = CertificateAuthority::load_or_create(&ca_dir)?;
                if let Err(err) = win_setup::ensure_ca_trusted(ca.cert_path()) {
                    eprintln!("Warning: auto CA trust skipped ({err})");
                }
            }
            if sys_proxy {
                if let Err(err) = win_setup::enable_system_proxy(&proxy_addr) {
                    eprintln!("Warning: could not enable Windows system proxy ({err})");
                } else {
                    println!("  Windows System Proxy: ENABLED ({proxy_addr})");
                }
            }
            println!("NetLens CLI — Record-Only Mode (interception requires netlens-gui)");
            println!("  HTTP/HTTPS/WS Proxy : http://{proxy_addr}");
            println!("  SOCKS5 (TCP + UDP)  : socks5://{socks_addr}");
            println!("  Capture File        : {}", output.display());
            println!("Press Ctrl+C to stop recording.\n");

            let config = EngineConfig {
                proxy_addr,
                socks_addr,
                ipc_addr: None, // Strictly disables interception in CLI record mode
                capture_path: Some(output),
                ca_dir,
                initial_filter: build_filter(
                    app,
                    pid,
                    domain,
                    exclude_domain,
                    file_type,
                    protocol,
                    None,
                ),
                print_cli_summary: !quiet,
                enable_tun: tun,
                tun_ip,
                tun_dll,
            };
            tokio::select! {
                res = run_engine(config) => {
                    if sys_proxy {
                        let _ = win_setup::disable_system_proxy();
                    }
                    res?;
                }
                _ = tokio::signal::ctrl_c() => {
                    if sys_proxy {
                        let _ = win_setup::disable_system_proxy();
                        println!("\nWindows System Proxy restored.");
                    }
                }
            }
        }

        Commands::Serve {
            proxy_addr,
            socks_addr,
            ipc_addr,
            output,
            app,
            pid,
            domain,
            exclude_domain,
            file_type,
            protocol,
            ca_dir,
            tun,
            tun_ip,
            tun_dll,
            auto_ca,
            sys_proxy,
        } => {
            let ca_dir = ca_dir.unwrap_or_else(CertificateAuthority::default_dir);
            if auto_ca {
                let ca = CertificateAuthority::load_or_create(&ca_dir)?;
                if let Err(err) = win_setup::ensure_ca_trusted(ca.cert_path()) {
                    eprintln!("Warning: auto CA trust skipped ({err})");
                }
            }
            if sys_proxy {
                if let Err(err) = win_setup::enable_system_proxy(&proxy_addr) {
                    eprintln!("Warning: could not enable Windows system proxy ({err})");
                } else {
                    println!("  Windows System Proxy: ENABLED ({proxy_addr})");
                }
            }
            println!("NetLens Engine — GUI Interception Server Mode");
            println!("  HTTP/HTTPS/WS Proxy : http://{proxy_addr}");
            println!("  SOCKS5 (TCP + UDP)  : socks5://{socks_addr}");
            println!("  GUI IPC Control     : {ipc_addr}");
            if let Some(ref p) = output {
                println!("  Capture File        : {}", p.display());
            }

            let config = EngineConfig {
                proxy_addr,
                socks_addr,
                ipc_addr: Some(ipc_addr),
                capture_path: output,
                ca_dir,
                initial_filter: build_filter(
                    app,
                    pid,
                    domain,
                    exclude_domain,
                    file_type,
                    protocol,
                    None,
                ),
                print_cli_summary: false,
                enable_tun: tun,
                tun_ip,
                tun_dll,
            };
            tokio::select! {
                res = run_engine(config) => {
                    if sys_proxy {
                        let _ = win_setup::disable_system_proxy();
                    }
                    res?;
                }
                _ = tokio::signal::ctrl_c() => {
                    if sys_proxy {
                        let _ = win_setup::disable_system_proxy();
                        println!("\nWindows System Proxy restored.");
                    }
                }
            }
        }

        Commands::Query {
            capture,
            app,
            pid,
            domain,
            file_type,
            protocol,
            search,
            limit,
            json,
        } => {
            let store = CaptureStore::open(&capture)?;
            let filter = build_filter(app, pid, domain, vec![], file_type, protocol, search);
            let rows = store.query(&filter, limit)?;

            if json {
                println!("{}", serde_json::to_string_pretty(&rows)?);
            } else {
                println!(
                    "Found {} matching record(s) in {} (total stored: {}):\n",
                    rows.len(),
                    capture.display(),
                    store.count()?
                );
                for rec in rows {
                    let status = rec
                        .status_code
                        .map(|c| c.to_string())
                        .unwrap_or_else(|| "-".to_string());
                    let flags = format!(
                        "{}{}{}",
                        if rec.intercepted { "I" } else { "-" },
                        if rec.modified { "M" } else { "-" },
                        if rec.dropped { "D" } else { "-" }
                    );
                    println!(
                        "[{}] {:<5} {:<16} {:<8} {:<4} {:<7} [{}] {}",
                        rec.timestamp.format("%Y-%m-%d %H:%M:%S"),
                        rec.protocol.as_str(),
                        rec.process.name,
                        rec.method,
                        status,
                        rec.file_type,
                        flags,
                        rec.url_or_target
                    );
                }
            }
        }

        Commands::Ca {
            ca_dir,
            install,
            uninstall,
        } => {
            if uninstall {
                win_setup::remove_ca_trust()?;
                println!("Removed NetLens Local Root CA from Windows Current User Root store.");
                return Ok(());
            }
            let dir = ca_dir.unwrap_or_else(CertificateAuthority::default_dir);
            let ca = CertificateAuthority::load_or_create(&dir)?;
            if install {
                match win_setup::ensure_ca_trusted(ca.cert_path())? {
                    true => println!("Installed NetLens Local Root CA into Windows Trusted Root store."),
                    false => println!("NetLens Local Root CA is already trusted."),
                }
                return Ok(());
            }
            println!("NetLens Local Root CA is ready:");
            println!("  Certificate : {}", ca.cert_path().display());
            println!("  Private Key : {}", ca.key_path().display());
            println!();
            println!("To inspect HTTPS and WSS traffic locally:");
            println!("  Windows : Double-click ca-cert.pem -> Install Certificate -> Current User -> Trusted Root Certification Authorities");
            println!("  Linux   : sudo cp {} /usr/local/share/ca-certificates/netlens.crt && sudo update-ca-certificates", ca.cert_path().display());
        }
    }

    Ok(())
}

# NetLens — Lightweight Rust Network Recorder & Slint Interceptor

NetLens is a low-overhead, native Rust network debugging proxy and traffic analyzer paired with a **Slint** desktop GUI. It is engineered for minimal RAM and CPU usage, using disk-backed SQLite (WAL mode) storage and a clean separation between passive CLI recording and interactive GUI interception.

## Architecture

- **`netlens-proto`**: Shared traffic models (`HTTP`, `HTTPS`, `WS`, `WSS`, `TCP`, `UDP`), filter specs, JSON-lines loopback IPC protocol, and bundled SQLite (`.nlcap`) capture store.
- **`netlens-engine`**: Async Tokio proxy engine featuring:
  - **HTTP/1.1 & HTTPS MITM Proxy** (`rustls` + dynamic per-host certificates via `rcgen` signed by a local Root CA).
  - **WebSocket Frame Inspection (`ws://` & `wss://`)**: Decodes RFC 6455 text/binary frames in both directions with real-time pause/modify support.
  - **SOCKS5 TCP & UDP Proxy**: Handles arbitrary `CONNECT` TCP streams and `UDP ASSOCIATE` datagrams with live payload capture and modification.
  - **Dedicated App / Process Filtering**: Resolves incoming loopback/local socket ports to OS PIDs and executable names via `netstat2` + `sysinfo` (no invasive DLL injection).
  - **Domain & File-Type Filtering**: Wildcard/suffix domain matching, exclusion lists, and file-type classification (`json`, `js`, `html`, `css`, `image`, `video`, `audio`, `pdf`, `wasm`, `xml`, `text`, `binary`).
- **`netlens-cli`**: Standalone CLI binary.
  - `record`: **Strictly passive recording mode** — captures and filters traffic to a `.nlcap` SQLite file without modifying packets.
  - `serve`: Runs the engine with the loopback IPC control server (`127.0.0.1:9099`) so the Slint GUI can stream real-time traffic and enable interactive **Intercept Mode**.
  - `query`: Searches saved `.nlcap` files from the terminal by domain, app, protocol, or file type.
  - `ca`: Generates and exports the local `NetLens Root CA` certificate (`~/.netlens/ca-cert.pem`).
- **`netlens-gui`**: Lightweight Slint desktop application with:
  - **Dark / Light theme toggle** and software-renderer fallback (`SLINT_BACKEND=winit-software` for low-end GPUs).
  - **Live Monitor & Interception Mode**: Connects to `netlens-cli serve` (or launches it automatically), pauses matching requests/responses/frames, lets you edit headers or bodies inline, and **Forward**, **Modify & Send**, or **Drop** them.
  - **Offline Capture Reader**: Opens any `.nlcap` file recorded by the CLI for fast SQLite-backed search and inspection.

## Quick Start

### 1. Generate & Trust the Local Root CA (for HTTPS / WSS)

```bash
netlens-cli ca init
```

This creates `~/.netlens/ca-cert.pem` (and `ca-key.pem`). To decrypt HTTPS/WSS traffic for local debugging:
- **Windows**: Double-click `ca-cert.pem` → **Install Certificate** → **Current User** → **Trusted Root Certification Authorities**.
- **Linux (Debian/Ubuntu)**: Copy to `/usr/local/share/ca-certificates/netlens.crt` and run `sudo update-ca-certificates`.

### 2. Record-Only Mode (CLI)

Record all traffic from a specific app (e.g., `firefox.exe` or `curl`) filtered by domain or file type:

```bash
netlens-cli record \
  --proxy-port 8080 \
  --socks-port 1080 \
  --app firefox \
  --domain "*.example.com" \
  --file-type json \
  --output session.nlcap
```

Configure your target app (or OS proxy settings) to use:
- HTTP/HTTPS/WS proxy: `127.0.0.1:8080`
- SOCKS5 (TCP + UDP) proxy: `127.0.0.1:1080`

### 3. Real-Time Interception & Modification (Slint GUI)

Start the engine in IPC mode (or launch it directly from the GUI's **Start Engine** button):

```bash
netlens-cli serve --proxy-port 8080 --socks-port 1080 --ipc-port 9099 --output live.nlcap
```

Then run `netlens-gui`:
1. Click **Connect** (or **Start Engine** to spawn `netlens-cli serve` automatically).
2. Toggle **Intercept ON** to pause matching requests/frames.
3. Select a paused item in the **Intercept Queue**, edit its headers or body/payload, and click **Modify & Send**, **Forward**, or **Drop**.
4. Switch to **Open Capture (.nlcap)** at any time to browse previously recorded traffic offline.

### 4. Search Saved Captures from CLI

```bash
netlens-cli query session.nlcap --domain api.github.com --file-type json --limit 50
```

## Cloud Build (GitHub Actions)

Push this repository to GitHub and trigger the **Build NetLens Release** workflow under the **Actions** tab. It automatically compiles optimized, stripped release binaries for Windows (`netlens-windows-x86_64.zip`) and Linux (`netlens-linux-x86_64.tar.gz`) without needing a local Rust toolchain.

## Windows TUN Mode (`wintun`)

To capture raw TCP/UDP traffic from desktop apps that ignore Windows system proxy settings, run `netlens-cli` **as Administrator** with `--tun` (using the bundled `wintun.dll` in the same folder):

```powershell
netlens-cli record --tun --tun-ip 10.88.0.1 --output tun_session.nlcap
# or with the Slint GUI engine:
netlens-cli serve --tun --tun-ip 10.88.0.1 --output tun_live.nlcap
```

NetLens creates a visible `NetLens` virtual network adapter at `10.88.0.1/24` and captures IPv4 TCP/UDP packets routed into it alongside OS process attribution. Note that core Windows OS services enforcing certificate pinning still reject custom Root CAs for HTTPS decryption.

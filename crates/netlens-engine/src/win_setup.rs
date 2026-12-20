use std::path::Path;

use anyhow::Result;

/// Check whether `NetLens Local Root CA` is already trusted in the Windows Current User Root store.
#[cfg(target_os = "windows")]
pub fn is_ca_trusted() -> bool {
    use std::process::Command;
    Command::new("certutil")
        .args(["-user", "-verifystore", "Root", "NetLens Local Root CA"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

#[cfg(not(target_os = "windows"))]
pub fn is_ca_trusted() -> bool {
    false
}

/// Ensure the local NetLens Root CA is installed in the Windows Current User Root store.
/// If already installed, returns `Ok(false)` (no action needed).
/// Otherwise runs `certutil -user -addstore Root <cert>` (Windows displays its standard confirmation dialog).
#[cfg(target_os = "windows")]
pub fn ensure_ca_trusted(cert_path: &Path) -> Result<bool> {
    use std::process::Command;

    if is_ca_trusted() {
        return Ok(false);
    }

    let output = Command::new("certutil")
        .args([
            "-user",
            "-addstore",
            "Root",
            &cert_path.display().to_string(),
        ])
        .output()?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        anyhow::bail!("certutil failed: {} {}", stdout.trim(), stderr.trim());
    }
    Ok(true)
}

#[cfg(not(target_os = "windows"))]
pub fn ensure_ca_trusted(_cert_path: &Path) -> Result<bool> {
    anyhow::bail!("Automatic CA trust installation is currently implemented for Windows only")
}

/// Remove `NetLens Local Root CA` from the Windows Current User Root store.
#[cfg(target_os = "windows")]
pub fn remove_ca_trust() -> Result<()> {
    use std::process::Command;

    let output = Command::new("certutil")
        .args(["-user", "-delstore", "Root", "NetLens Local Root CA"])
        .output()?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        anyhow::bail!("failed removing CA: {}", stderr.trim());
    }
    Ok(())
}

#[cfg(not(target_os = "windows"))]
pub fn remove_ca_trust() -> Result<()> {
    Ok(())
}

/// Enable the Windows Current User system HTTP/HTTPS proxy pointing at `proxy_addr` (e.g. `127.0.0.1:8080`).
#[cfg(target_os = "windows")]
pub fn enable_system_proxy(proxy_addr: &str) -> Result<()> {
    use std::process::Command;

    let key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";

    let cmds = [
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
    ];

    for args in cmds {
        let out = Command::new("reg").args(&args).output()?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            anyhow::bail!("reg.exe failed: {}", err.trim());
        }
    }
    notify_wininet_proxy_change();
    Ok(())
}

#[cfg(not(target_os = "windows"))]
pub fn enable_system_proxy(_proxy_addr: &str) -> Result<()> {
    anyhow::bail!("Automatic system proxy configuration is currently implemented for Windows only")
}

/// Disable the Windows Current User system proxy so normal internet connectivity is restored cleanly.
#[cfg(target_os = "windows")]
pub fn disable_system_proxy() -> Result<()> {
    use std::process::Command;

    let key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    let out = Command::new("reg")
        .args(["add", key, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", "0", "/f"])
        .output()?;

    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        anyhow::bail!("reg.exe failed disabling proxy: {}", err.trim());
    }
    notify_wininet_proxy_change();
    Ok(())
}

#[cfg(not(target_os = "windows"))]
pub fn disable_system_proxy() -> Result<()> {
    Ok(())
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

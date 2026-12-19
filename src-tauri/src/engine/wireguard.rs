use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use crate::engine::silent_command;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum WireGuardState {
    Connected,
    Connecting,
    Disconnecting,
    Disconnected,
    Unknown(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WireGuardTunnelInfo {
    pub name: String,
    pub service_id: String,
    pub state: WireGuardState,
}

pub struct WireGuardManager;

impl WireGuardManager {
    /// List all registered WireGuard tunnels on current platform.
    pub fn list_tunnels() -> Vec<WireGuardTunnelInfo> {
        #[cfg(target_os = "macos")]
        {
            let output = silent_command("scutil")
                .args(["--nc", "list"])
                .output();

            let mut tunnels = Vec::new();
            if let Ok(out) = output {
                let stdout = String::from_utf8_lossy(&out.stdout);
                for line in stdout.lines() {
                    if line.contains("com.wireguard.macos") || line.contains("WireGuard") {
                        let state = if line.contains("(Connected)") {
                            WireGuardState::Connected
                        } else if line.contains("(Connecting)") {
                            WireGuardState::Connecting
                        } else if line.contains("(Disconnecting)") {
                            WireGuardState::Disconnecting
                        } else {
                            WireGuardState::Disconnected
                        };

                        if let Some(start) = line.find('"') {
                            if let Some(end) = line[start + 1..].find('"') {
                                let name = &line[start + 1..start + 1 + end];
                                tunnels.push(WireGuardTunnelInfo {
                                    name: name.to_string(),
                                    service_id: "".to_string(),
                                    state,
                                });
                            }
                        }
                    }
                }
            }
            tunnels
        }
        #[cfg(target_os = "windows")]
        {
            let mut tunnels = Vec::new();
            let conf_dir = std::path::Path::new(r"C:\Program Files\WireGuard\Data\Configurations");
            if let Ok(entries) = std::fs::read_dir(conf_dir) {
                for entry in entries.flatten() {
                    let file_name = entry.file_name().to_string_lossy().to_string();
                    let name = if let Some(stripped) = file_name.strip_suffix(".conf.dpapi") {
                        stripped.to_string()
                    } else if let Some(stripped) = file_name.strip_suffix(".conf") {
                        stripped.to_string()
                    } else {
                        continue;
                    };
                    let state = Self::status(&name);
                    tunnels.push(WireGuardTunnelInfo {
                        name,
                        service_id: "".to_string(),
                        state,
                    });
                }
            }

            // Also check running Windows WireGuard network adapters via IP Helper API (zero child process spawn)
            for iface_name in windows_wireguard_adapters() {
                if !tunnels.iter().any(|t| t.name.eq_ignore_ascii_case(&iface_name)) {
                    let state = Self::status(&iface_name);
                    tunnels.push(WireGuardTunnelInfo {
                        name: iface_name,
                        service_id: "".to_string(),
                        state,
                    });
                }
            }

            if tunnels.is_empty() {
                // Fallback default tunnel identifier
                tunnels.push(WireGuardTunnelInfo {
                    name: "wg0-pc".to_string(),
                    service_id: "".to_string(),
                    state: Self::status("wg0-pc"),
                });
            }

            tunnels
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        {
            Vec::new()
        }
    }

    /// Check connection status of a named WireGuard tunnel.
    pub fn status(tunnel_name: &str) -> WireGuardState {
        #[cfg(target_os = "macos")]
        {
            let output = silent_command("scutil")
                .args(["--nc", "status", tunnel_name])
                .output();

            if let Ok(out) = output {
                let stdout = String::from_utf8_lossy(&out.stdout);
                let first_line = stdout.lines().next().unwrap_or("").trim();
                match first_line {
                    "Connected" => WireGuardState::Connected,
                    "Connecting" => WireGuardState::Connecting,
                    "Disconnecting" => WireGuardState::Disconnecting,
                    "Disconnected" => WireGuardState::Disconnected,
                    other => WireGuardState::Unknown(other.to_string()),
                }
            } else {
                WireGuardState::Unknown("Failed to execute scutil".to_string())
            }
        }
        #[cfg(target_os = "windows")]
        {
            // Native Win32 checks (zero child process spawn — avoids netsh.exe / sc.exe
            // polling churn and eliminates 0xc0000142 popups during Windows logoff/shutdown).
            if let Some(svc_state) = query_windows_wg_service_state(tunnel_name) {
                return svc_state;
            }

            if windows_adapter_is_up(tunnel_name) {
                return WireGuardState::Connected;
            }

            WireGuardState::Disconnected
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        {
            let _ = tunnel_name;
            WireGuardState::Disconnected
        }
    }

    /// Connect the named WireGuard tunnel.
    pub fn connect(tunnel_name: &str) -> Result<()> {
        #[cfg(target_os = "macos")]
        {
            use anyhow::Context;
            let status = silent_command("scutil")
                .args(["--nc", "start", tunnel_name])
                .status()
                .with_context(|| format!("Failed to start WireGuard tunnel '{}'", tunnel_name))?;

            if !status.success() {
                return Err(anyhow!("scutil --nc start '{}' exited with code {:?}", tunnel_name, status.code()));
            }
            Ok(())
        }
        #[cfg(target_os = "windows")]
        {
            eprintln!("[WireGuard::connect] Initiating connection for '{}'", tunnel_name);
            let svc_name = format!("WireGuardTunnel${}", tunnel_name);
            let conf_dpapi = format!(r"C:\Program Files\WireGuard\Data\Configurations\{}.conf.dpapi", tunnel_name);
            let conf_plain = format!(r"C:\Program Files\WireGuard\Data\Configurations\{}.conf", tunnel_name);

            // 1. Try starting service if already installed
            let status = silent_command("net.exe")
                .args(["start", &svc_name])
                .status();

            if let Ok(s) = status {
                if s.success() {
                    eprintln!("[WireGuard::connect] Service '{}' started successfully via net.exe", svc_name);
                    return Ok(());
                }
            }

            // 2. Try installing and starting service via wireguard.exe
            let conf_path = if std::path::Path::new(&conf_dpapi).exists() {
                conf_dpapi
            } else {
                conf_plain
            };

            let wg_exe = r"C:\Program Files\WireGuard\wireguard.exe";
            if std::path::Path::new(wg_exe).exists() {
                let status = silent_command(wg_exe)
                    .args(["/installtunnelservice", &conf_path])
                    .status();

                if let Ok(s) = status {
                    if s.success() {
                        eprintln!("[WireGuard::connect] wireguard.exe /installtunnelservice succeeded for '{}'", conf_path);
                        return Ok(());
                    }
                }

                // 3. Fallback: Request elevated execution via PowerShell runAs
                eprintln!("[WireGuard::connect] Non-elevated install failed, attempting elevated start via runAs...");
                let ps_arg = format!(
                    "Start-Process -FilePath '{}' -ArgumentList '/installtunnelservice', '{}' -Verb runAs -WindowStyle Hidden -Wait",
                    wg_exe, conf_path
                );
                let _ = silent_command("powershell.exe")
                    .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", &ps_arg])
                    .status();

                Ok(())
            } else {
                Err(anyhow!("WireGuard is not installed at {}", wg_exe))
            }
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        {
            let _ = tunnel_name;
            Err(anyhow!("WireGuard management not supported on this platform"))
        }
    }

    /// Disconnect the named WireGuard tunnel.
    pub fn disconnect(tunnel_name: &str) -> Result<()> {
        #[cfg(target_os = "macos")]
        {
            use anyhow::Context;
            let status = silent_command("scutil")
                .args(["--nc", "stop", tunnel_name])
                .status()
                .with_context(|| format!("Failed to stop WireGuard tunnel '{}'", tunnel_name))?;

            if !status.success() {
                return Err(anyhow!("scutil --nc stop '{}' exited with code {:?}", tunnel_name, status.code()));
            }
            Ok(())
        }
        #[cfg(target_os = "windows")]
        {
            eprintln!("[WireGuard::disconnect] Initiating disconnection for '{}'", tunnel_name);
            let wg_exe = r"C:\Program Files\WireGuard\wireguard.exe";
            let svc_name = format!("WireGuardTunnel${}", tunnel_name);

            // 1. Try wireguard.exe /uninstalltunnelservice
            if std::path::Path::new(wg_exe).exists() {
                let status = silent_command(wg_exe)
                    .args(["/uninstalltunnelservice", tunnel_name])
                    .status();
                eprintln!("[WireGuard::disconnect] wireguard.exe /uninstalltunnelservice status: {:?}", status);
            }

            // 2. Try net.exe stop
            let net_status = silent_command("net.exe")
                .args(["stop", &svc_name])
                .status();
            eprintln!("[WireGuard::disconnect] net.exe stop status: {:?}", net_status);

            // 3. Fallback: Request elevated uninstall via PowerShell runAs
            let current_state = Self::status(tunnel_name);
            if current_state == WireGuardState::Connected {
                eprintln!("[WireGuard::disconnect] Tunnel still connected, attempting elevated uninstall via runAs...");
                let ps_arg = format!(
                    "Start-Process -FilePath '{}' -ArgumentList '/uninstalltunnelservice', '{}' -Verb runAs -WindowStyle Hidden -Wait",
                    wg_exe, tunnel_name
                );
                let _ = silent_command("powershell.exe")
                    .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", &ps_arg])
                    .status();
            }

            Ok(())
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        {
            let _ = tunnel_name;
            Err(anyhow!("WireGuard management not supported on this platform"))
        }
    }

    /// Connect a tunnel exclusively, disconnecting any conflicting WireGuard tunnel first.
    pub fn connect_exclusive(tunnel_name: &str) -> Result<()> {
        Self::connect(tunnel_name)?;

        #[cfg(target_os = "macos")]
        {
            if tunnel_name == "wg0-daily" {
                std::thread::sleep(std::time::Duration::from_millis(600));
                crate::engine::smart_router::SmartRouter::sync_active_routes();
            }
        }

        Ok(())
    }

    /// Toggle WireGuard tunnel state.
    pub fn toggle_exclusive(tunnel_name: &str) -> Result<WireGuardState> {
        let current = Self::status(tunnel_name);
        eprintln!("[WireGuard::toggle] Tunnel: '{}' | Current detected state: {:?}", tunnel_name, current);
        match current {
            WireGuardState::Connected => {
                eprintln!("[WireGuard::toggle] -> Executing DISCONNECT branch for '{}'", tunnel_name);
                Self::disconnect(tunnel_name)?;
                std::thread::sleep(std::time::Duration::from_millis(400));
                let new_state = Self::status(tunnel_name);
                eprintln!("[WireGuard::toggle] -> Post-disconnect state: {:?}", new_state);
                Ok(new_state)
            }
            _ => {
                eprintln!("[WireGuard::toggle] -> Executing CONNECT branch for '{}'", tunnel_name);
                Self::connect_exclusive(tunnel_name)?;
                std::thread::sleep(std::time::Duration::from_millis(400));
                let new_state = Self::status(tunnel_name);
                eprintln!("[WireGuard::toggle] -> Post-connect state: {:?}", new_state);
                Ok(new_state)
            }
        }
    }

    pub fn toggle(tunnel_name: &str) -> Result<WireGuardState> {
        Self::toggle_exclusive(tunnel_name)
    }
}

/// Query `WireGuardTunnel$<tunnel_name>` service state via Win32 SCM (no admin required,
/// zero child process spawning). Returns `None` if the service is absent or cannot be queried.
#[cfg(target_os = "windows")]
fn query_windows_wg_service_state(tunnel_name: &str) -> Option<WireGuardState> {
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatus,
        SC_MANAGER_CONNECT, SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_START_PENDING,
        SERVICE_STATUS, SERVICE_STOP_PENDING,
    };

    let svc_name: Vec<u16> = format!("WireGuardTunnel${}\0", tunnel_name)
        .encode_utf16()
        .collect();

    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return None;
        }
        let svc = OpenServiceW(scm, svc_name.as_ptr(), SERVICE_QUERY_STATUS);
        if svc.is_null() {
            CloseServiceHandle(scm);
            return None;
        }
        let mut status: SERVICE_STATUS = std::mem::zeroed();
        let ok = QueryServiceStatus(svc, &mut status);
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
        if ok == 0 {
            return None;
        }
        match status.dwCurrentState {
            SERVICE_RUNNING => Some(WireGuardState::Connected),
            SERVICE_START_PENDING => Some(WireGuardState::Connecting),
            SERVICE_STOP_PENDING => Some(WireGuardState::Disconnecting),
            _ => Some(WireGuardState::Disconnected),
        }
    }
}

/// Enumerate WireGuard adapter friendly names (or check whether a specific adapter is Up)
/// using the Windows IP Helper API with zero child process spawning.
#[cfg(target_os = "windows")]
fn windows_enum_adapters<F: FnMut(&str, bool)>(mut cb: F) {
    use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_SUCCESS};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER,
        GAA_FLAG_SKIP_MULTICAST, IP_ADAPTER_ADDRESSES_LH,
    };

    const AF_UNSPEC: u32 = 0;
    const IF_OPER_STATUS_UP: i32 = 1;
    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    let mut size: u32 = 16 * 1024;
    let mut buf: Vec<u64> = Vec::new();
    let u64s_for = |bytes: u32| ((bytes as usize) + 7) / 8;

    unsafe {
        for _ in 0..4 {
            buf.clear();
            buf.resize(u64s_for(size), 0);
            let ret = GetAdaptersAddresses(
                AF_UNSPEC,
                flags,
                std::ptr::null_mut(),
                buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                &mut size,
            );
            if ret == ERROR_BUFFER_OVERFLOW {
                continue;
            }
            if ret != ERROR_SUCCESS {
                return;
            }
            let mut cur = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
            while !cur.is_null() {
                let a = &*cur;
                if !a.FriendlyName.is_null() {
                    let mut len = 0usize;
                    while *a.FriendlyName.add(len) != 0 {
                        len += 1;
                    }
                    let name = String::from_utf16_lossy(std::slice::from_raw_parts(a.FriendlyName, len));
                    cb(&name, a.OperStatus == IF_OPER_STATUS_UP);
                }
                cur = a.Next;
            }
            return;
        }
    }
}

#[cfg(target_os = "windows")]
fn windows_adapter_is_up(tunnel_name: &str) -> bool {
    let mut is_up = false;
    windows_enum_adapters(|name, up| {
        if up && name.eq_ignore_ascii_case(tunnel_name) {
            is_up = true;
        }
    });
    is_up
}

#[cfg(target_os = "windows")]
fn windows_wireguard_adapters() -> Vec<String> {
    let mut found = Vec::new();
    windows_enum_adapters(|name, _up| {
        let low = name.to_lowercase();
        if (low.starts_with("wg") || low.contains("wireguard")) && !found.iter().any(|x: &String| x.eq_ignore_ascii_case(name)) {
            found.push(name.to_string());
        }
    });
    found
}

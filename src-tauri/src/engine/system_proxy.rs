use anyhow::Result;
use serde::{Deserialize, Serialize};
#[cfg(target_os = "macos")]
use anyhow::Context;
#[cfg(target_os = "macos")]
use std::process::Command;

/// Fixed system path that records the exact `networksetup` service name the SOCKS
/// proxy was last enabled on. The primary network service can change while
/// GhostLink runs (Wi-Fi <-> Ethernet) and the teardown may run from a
/// *different* process (`ghostlink_cli stop`, the watchdog, the daemon after a
/// restart); re-detecting the primary service at disable time then turns the
/// proxy off on the wrong service and silently leaves it enabled on the
/// original one — no internet, no error.
///
/// This must NOT be derived from `$HOME`: the production helper runs as a
/// launchd LaunchDaemon, which gets no `HOME`, and even where `HOME` is set the
/// root daemon (`enable`) and the console-user CLI (`stop`) would resolve to
/// different files. `/Library/Application Support/GhostLink` is created by
/// `service install` as root:wheel; the daemon (root) writes the record 0644 so
/// any process can read it. In standalone (non-root, no daemon) mode the write
/// is a harmless no-op and `SystemProxyManager::active_service` in memory covers
/// the single-process enable/disable pair.
#[cfg(target_os = "macos")]
const ACTIVE_SERVICE_FILE: &str = "/Library/Application Support/GhostLink/active_service";

/// Security: `/Library/Application Support` is `root:admin`, group-writable, so
/// any local user in the admin group (the common case for a Mac's primary
/// account) can delete the `GhostLink` subdir `service install` created and
/// replace it with a symlink to an arbitrary directory. Without the defense
/// below, the root daemon would `create_dir_all()` straight through that
/// symlink and write `active_service` wherever the attacker pointed — a local
/// root file-write primitive.
///
/// A path-based check-then-act (`symlink_metadata`, then act on the same path
/// again) still leaves a TOCTOU window: an attacker can swap the parent
/// directory for a symlink *between* the check and the later open, and
/// `O_NOFOLLOW` on the leaf file alone only protects the final path component
/// — it does not stop the OS from walking through a symlinked *intermediate*
/// directory to get there. Closing that requires a directory-fd (`openat`)
/// approach: open the parent directory itself with `O_NOFOLLOW` (refusing to
/// follow it if it's a symlink) and keep that as a file descriptor, then open
/// the leaf *relative to that fd* rather than by path. Once the directory fd is
/// obtained it refers to that specific directory instance — deleting or
/// resymlinking the path afterward cannot redirect writes made through the fd.
#[cfg(target_os = "macos")]
pub fn record_active_service(service: &str) {
    use std::ffi::CString;
    use std::io::Write;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    use std::os::unix::io::{AsRawFd, FromRawFd};

    let path = std::path::Path::new(ACTIVE_SERVICE_FILE);
    let (parent, file_name) = match (path.parent(), path.file_name()) {
        (Some(p), Some(f)) => (p, f),
        _ => return,
    };

    // Best-effort creation on first run (root, before `service install` has
    // ever run); a harmless no-op failure otherwise (non-root, or the
    // directory already exists). This is still a plain path-based create and
    // is NOT the security boundary — the O_NOFOLLOW open right below is.
    let _ = std::fs::create_dir_all(parent);

    let dir = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
        .open(parent)
    {
        Ok(d) => d,
        Err(e) => {
            eprintln!("⚠️ SECURITY: Refusing to write {ACTIVE_SERVICE_FILE}: could not open parent directory safely ({e})");
            return;
        }
    };

    let file_name_c = match CString::new(file_name.as_bytes()) {
        Ok(c) => c,
        Err(_) => return,
    };

    // SAFETY: `dir` is a valid, open directory fd for the lifetime of this
    // call (held in `dir`, closed when it drops after we're done with `fd`).
    // `file_name_c` is a valid NUL-terminated C string for the duration of the
    // call. openat() resolves `file_name_c` relative to `dir`'s specific
    // directory instance, not the current path lookup of ACTIVE_SERVICE_FILE's
    // parent, and O_NOFOLLOW refuses to follow a symlink at that leaf. The
    // `mode` vararg is only consulted by the OS because O_CREAT is set.
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            file_name_c.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC | libc::O_NOFOLLOW,
            0o644 as libc::c_uint,
        )
    };
    if fd < 0 {
        let err = std::io::Error::last_os_error();
        eprintln!("⚠️ SECURITY: Refusing to write {ACTIVE_SERVICE_FILE}: {err}");
        return;
    }

    // SAFETY: `fd` was just returned by a successful openat() above and is not
    // owned/closed anywhere else; File takes ownership and closes it on drop.
    let mut file = unsafe { std::fs::File::from_raw_fd(fd) };
    if file.write_all(service.as_bytes()).is_ok() {
        let _ = file.set_permissions(std::fs::Permissions::from_mode(0o644));
    }
}

#[cfg(target_os = "macos")]
pub fn recorded_active_service() -> Option<String> {
    let raw = std::fs::read_to_string(ACTIVE_SERVICE_FILE).ok()?;
    let name = raw.trim();
    if name.is_empty() { None } else { Some(name.to_string()) }
}

/// Same dirfd defense as `record_active_service()`: `unlink()` never follows a
/// symlink at the final path component, but a plain `std::fs::remove_file`
/// still walks through a symlinked *parent* directory to get there — if an
/// admin-group attacker has swapped `GhostLink` for a symlink, that would
/// unlink a file literally named "active_service" inside whatever directory
/// the attacker chose (they cannot pick the filename, only the directory, so
/// this is narrower than the write primitive `record_active_service()`
/// guards against, but the same class of bug). Opening the parent with
/// `O_NOFOLLOW | O_DIRECTORY` and deleting via `unlinkat` relative to that fd
/// closes it the same way.
#[cfg(target_os = "macos")]
pub fn clear_recorded_service() {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::io::AsRawFd;

    let path = std::path::Path::new(ACTIVE_SERVICE_FILE);
    let (parent, file_name) = match (path.parent(), path.file_name()) {
        (Some(p), Some(f)) => (p, f),
        _ => return,
    };

    let dir = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
        .open(parent)
    {
        Ok(d) => d,
        Err(_) => return, // parent missing or not a plain directory: nothing to clear
    };

    let file_name_c = match CString::new(file_name.as_bytes()) {
        Ok(c) => c,
        Err(_) => return,
    };

    // SAFETY: `dir` is a valid open directory fd for the duration of this
    // call; `file_name_c` is a valid NUL-terminated string. unlinkat() removes
    // the entry relative to `dir`'s specific directory instance, not a fresh
    // path lookup, and (like plain unlink) never follows a symlink at the
    // leaf itself.
    unsafe {
        libc::unlinkat(dir.as_raw_fd(), file_name_c.as_ptr(), 0);
    }
}

pub struct SystemProxyManager {
    #[allow(dead_code)]
    active_service: Option<String>,
    #[allow(dead_code)]
    socks_port: u16,
    proxy_is_active: bool,
}

impl SystemProxyManager {
    pub fn new(socks_port: u16) -> Self {
        Self {
            // Deliberately None, not a pre-fetched detect_primary_macos_service()
            // guess: `active_service` means "the service GhostLink is known to
            // have enabled the proxy on", and disable_macos_proxy() /
            // restore_all_system_settings() treat any Some here as "there is
            // something of ours to tear down". Pre-populating it with a guess at
            // construction time meant stop() (which always calls
            // restore_all_system_settings(), independent of apply_system_proxy)
            // would disable whichever service happened to be primary even when
            // enable_macos_proxy() was never called — silently clobbering a
            // proxy GhostLink never touched. It is set for real only on a
            // successful enable_macos_proxy().
            active_service: None,
            socks_port,
            proxy_is_active: false,
        }
    }

    pub fn is_active(&self) -> bool {
        self.proxy_is_active
    }

    #[cfg(target_os = "windows")]
    pub fn mark_active(&mut self, active: bool) {
        self.proxy_is_active = active;
    }

    /// Dynamically detect the active primary network service on macOS (e.g. "Wi-Fi", "Ethernet", "USB LAN").
    /// Matches the active default gateway interface (e.g. en0) against the macOS Network Service Order table.
    pub fn detect_primary_macos_service() -> Option<String> {
        #[cfg(target_os = "macos")]
        {
            // 1. Determine active default route interface (e.g. en0, en5)
            let mut active_device: Option<String> = None;
            if let Ok(output) = Command::new("route").args(["-n", "get", "default"]).output() {
                let stdout = String::from_utf8_lossy(&output.stdout);
                for line in stdout.lines() {
                    let trimmed = line.trim();
                    if trimmed.starts_with("interface:") {
                        if let Some(dev) = trimmed.split(':').nth(1) {
                            let dev_clean = dev.trim();
                            if !dev_clean.is_empty() && !dev_clean.starts_with("utun") {
                                active_device = Some(dev_clean.to_string());
                                break;
                            }
                        }
                    }
                }
            }

            // 2. Query networkserviceorder table
            let output = Command::new("networksetup")
                .args(["-listnetworkserviceorder"])
                .output()
                .ok()?;

            let stdout = String::from_utf8_lossy(&output.stdout);

            let mut current_service: Option<String> = None;
            let mut first_valid_service: Option<String> = None;

            for line in stdout.lines() {
                let trimmed = line.trim();
                if trimmed.starts_with('(') && trimmed.contains(')') && !trimmed.contains("Hardware Port:") {
                    if let Some(idx) = trimmed.find(')') {
                        let sname = trimmed[idx + 1..].trim();
                        if !sname.is_empty() && !sname.starts_with('*') {
                            current_service = Some(sname.to_string());
                        }
                    }
                } else if trimmed.contains("Device:") && trimmed.contains("Hardware Port:") {
                    if let Some(dev_idx) = trimmed.find("Device:") {
                        let dev_part = &trimmed[dev_idx + 7..];
                        let dev_name = dev_part.trim_end_matches(')').trim();

                        if let Some(ref sname) = current_service {
                            if !dev_name.is_empty() {
                                if first_valid_service.is_none() {
                                    first_valid_service = Some(sname.clone());
                                }
                                if let Some(ref target_dev) = active_device {
                                    if dev_name.eq_ignore_ascii_case(target_dev) {
                                        return Some(sname.clone());
                                    }
                                }
                            }
                        }
                    }
                    current_service = None;
                }
            }

            // 3. Fallback to first non-disabled physical hardware service
            if let Some(svc) = first_valid_service {
                return Some(svc);
            }

            None
        }
        #[cfg(not(target_os = "macos"))]
        {
            None
        }
    }

    /// Enable SOCKS5 proxy and secure DNS on macOS.
    pub fn enable_macos_proxy(&mut self) -> Result<()> {
        #[cfg(target_os = "macos")]
        {
            let detected = self.active_service.clone().or_else(Self::detect_primary_macos_service);
            let service = match detected {
                Some(ref s) => s.as_str(),
                None => anyhow::bail!("Failed to detect active macOS network service (no Wi-Fi/Ethernet found)"),
            };

            println!("🌐 Configuring macOS SOCKS proxy on [{}] -> 127.0.0.1:{}", service, self.socks_port);

            let status = Command::new("networksetup")
                .args(["-setsocksfirewallproxy", service, "127.0.0.1", &self.socks_port.to_string()])
                .status()
                .context("Failed to set SOCKS proxy")?;

            if !status.success() {
                return Err(anyhow::anyhow!("networksetup -setsocksfirewallproxy failed with code {:?}", status.code()));
            }

            let enable_status = Command::new("networksetup")
                .args(["-setsocksfirewallproxystate", service, "on"])
                .status()
                .context("Failed to enable SOCKS proxy state")?;

            if !enable_status.success() {
                return Err(anyhow::anyhow!("networksetup -setsocksfirewallproxystate on failed"));
            }

            // Also configure clean DNS servers (Cloudflare / Google) so DNS poisoning cannot redirect traffic to ISP block splash servers
            let _ = Command::new("networksetup")
                .args(["-setdnsservers", service, "1.1.1.1", "1.0.0.1", "8.8.8.8"])
                .status();

            // Pin the exact service so teardown targets it even if the primary
            // network service changes or a different process performs the stop.
            record_active_service(service);
            self.active_service = Some(service.to_string());
            self.proxy_is_active = true;
        }
        Ok(())
    }

    /// Disable SOCKS5 proxy and reset DNS on macOS.
    pub fn disable_macos_proxy(&mut self) -> Result<()> {
        #[cfg(target_os = "macos")]
        {
            // Only a service GhostLink itself is known to have enabled — recorded
            // to disk, or remembered in this instance's memory — is a valid
            // teardown target. There is deliberately NO fallback to
            // detect_primary_macos_service() here: that would disable whatever
            // SOCKS proxy/DNS happens to be configured on the primary service
            // right now even when GhostLink never touched it (apply_system_proxy
            // was false, enable failed before recording, or this call is not
            // paired with any enable at all) — silently clobbering a proxy that
            // could belong to the user or to an unrelated process. Absence of a
            // recorded/remembered service means there is nothing to restore.
            let target = recorded_active_service().or_else(|| self.active_service.clone());

            if let Some(ref service) = target {
                println!("🌐 Disabling macOS SOCKS proxy and restoring network settings on [{}]...", service);

                let _ = Command::new("networksetup")
                    .args(["-setsocksfirewallproxystate", service, "off"])
                    .status();

                let _ = Command::new("networksetup")
                    .args(["-setdnsservers", service, "Empty"])
                    .status();
            }

            clear_recorded_service();
            self.active_service = None;
            self.proxy_is_active = false;
        }
        Ok(())
    }

    /// Detect active network adapters on Windows.
    ///
    /// Primary path is the IP Helper API (`GetAdaptersAddresses`) — zero process
    /// spawn. This is polled by the daemon's transition monitor, so the old
    /// "spawn powershell.exe every 30s" approach was pure background noise.
    /// PowerShell / netsh remain only as fallbacks if the API yields nothing.
    pub fn detect_active_windows_adapters() -> Vec<String> {
        #[cfg(target_os = "windows")]
        {
            let mut adapters = adapters_via_iphelper();

            // Fallback 1: PowerShell Get-NetAdapter (locale-independent)
            if adapters.is_empty() {
                let ps_output = crate::engine::silent_command("powershell.exe")
                    .args([
                        "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                        "-Command",
                        "Get-NetAdapter -Physical | Where-Object {$_.Status -eq 'Up'} | Select-Object -ExpandProperty InterfaceAlias"
                    ])
                    .output();

                if let Ok(out) = ps_output {
                    let stdout = String::from_utf8_lossy(&out.stdout);
                    for line in stdout.lines() {
                        let name = line.trim();
                        if !name.is_empty() && !name.starts_with("Loopback") && !name.starts_with("wg") {
                            adapters.push(name.to_string());
                        }
                    }
                }
            }

            // Fallback 2: netsh with multi-locale parsing
            if adapters.is_empty() {
                let output = crate::engine::silent_command("netsh.exe")
                    .args(["interface", "ipv4", "show", "interfaces"])
                    .output();

                if let Ok(out) = output {
                    let stdout = String::from_utf8_lossy(&out.stdout);
                    // Known locale keywords for "connected" status
                    let connected_keywords = ["connected", "Bağlandı", "Verbunden", "Connecté", "Conectado", "Подключен"];
                    for line in stdout.lines() {
                        let trimmed = line.trim();
                        for keyword in &connected_keywords {
                            if trimmed.contains(keyword) {
                                if let Some(name_start) = trimmed.rfind(keyword) {
                                    let name = trimmed[name_start + keyword.len()..].trim();
                                    if !name.is_empty() && !name.starts_with("Loopback") && !name.starts_with("wg") {
                                        adapters.push(name.to_string());
                                    }
                                }
                                break;
                            }
                        }
                    }
                }
            }

            // Last resort fallback
            if adapters.is_empty() {
                adapters.push("Ethernet".to_string());
                adapters.push("Wi-Fi".to_string());
            }

            adapters
        }
        #[cfg(not(target_os = "windows"))]
        {
            Vec::new()
        }
    }

    /// Configure static clean DNS servers on all active Windows adapters.
    pub fn configure_windows_dns(servers: &[String]) -> Result<()> {
        #[cfg(target_os = "windows")]
        {
            if servers.is_empty() {
                return Self::reset_windows_dns();
            }

            let mut adapters = Self::detect_active_windows_adapters();
            if adapters.is_empty() {
                adapters.push("Ethernet".to_string());
                adapters.push("Wi-Fi".to_string());
            }

            // Validate DNS server addresses (must be valid IPs)
            for server in servers {
                if !server.chars().all(|c| c.is_ascii_digit() || c == '.' || c == ':') {
                    return Err(anyhow::anyhow!("Invalid DNS server address: {}", server));
                }
            }

            println!("🌐 [Windows DNS] Configuring clean DNS + DoH on active adapters {:?} to {:?}", adapters, servers);

            // Back up current DNS configuration before overwriting
            Self::backup_dns_config(&adapters);

            let safe_adapters: Vec<String> = adapters
                .iter()
                .filter_map(|adapter| {
                    let safe: String = adapter
                        .chars()
                        .filter(|c| c.is_alphanumeric() || *c == ' ' || *c == '-' || *c == '_' || *c == '.' || *c == '(' || *c == ')')
                        .collect();
                    if safe.is_empty() || safe.len() != adapter.len() {
                        eprintln!("⚠️ Skipping adapter with suspicious name: {:?}", adapter);
                        None
                    } else {
                        Some(safe)
                    }
                })
                .collect();

            let s_joined = servers.iter().map(|s| format!("'{}'", s)).collect::<Vec<_>>().join(",");
            let a_joined = safe_adapters.iter().map(|a| format!("'{}'", a)).collect::<Vec<_>>().join(",");

            // Single consolidated PowerShell invocation: enables Windows 11 DoH AutoUpgrade
            // (guarded via Get-Command so Windows 10 never throws CommandNotFoundException),
            // applies static IPv4 DNS (plus IPv6 Cloudflare DNS only when a global ::/0 IPv6
            // default route exists), and flushes the resolver cache.
            let mut doh_cmds: Vec<String> = Vec::new();
            for server in servers {
                if server == "1.1.1.1" || server == "1.0.0.1" || server == "8.8.8.8" || server == "8.8.4.4" {
                    doh_cmds.push(format!(
                        "Set-DnsClientDohServerAddress -ServerAddress '{}' -AutoUpgrade $true -AllowFallbackToUdp $true -ErrorAction SilentlyContinue",
                        server
                    ));
                }
            }
            if servers.iter().any(|s| s == "1.1.1.1" || s == "1.0.0.1") {
                doh_cmds.push("Set-DnsClientDohServerAddress -ServerAddress '2606:4700:4700::1111' -AutoUpgrade $true -AllowFallbackToUdp $true -ErrorAction SilentlyContinue".to_string());
                doh_cmds.push("Set-DnsClientDohServerAddress -ServerAddress '2606:4700:4700::1001' -AutoUpgrade $true -AllowFallbackToUdp $true -ErrorAction SilentlyContinue".to_string());
            }

            let mut ps_parts: Vec<String> = Vec::new();
            if !doh_cmds.is_empty() {
                ps_parts.push(format!(
                    "if (Get-Command Set-DnsClientDohServerAddress -ErrorAction SilentlyContinue) {{ {} }}",
                    doh_cmds.join("; ")
                ));
            }
            if !a_joined.is_empty() {
                ps_parts.push(format!(
                    "@({}) | ForEach-Object {{ if (Get-NetRoute -AddressFamily IPv6 -DestinationPrefix '::/0' -InterfaceAlias $_ -ErrorAction SilentlyContinue) {{ Set-DnsClientServerAddress -InterfaceAlias $_ -ServerAddresses @({},'2606:4700:4700::1111','2606:4700:4700::1001') -ErrorAction SilentlyContinue }} else {{ Set-DnsClientServerAddress -InterfaceAlias $_ -ServerAddresses @({}) -ErrorAction SilentlyContinue }} }}",
                    a_joined, s_joined, s_joined
                ));
            }
            ps_parts.push("Clear-DnsClientCache -ErrorAction SilentlyContinue".to_string());

            let ps_ok = crate::engine::silent_command("powershell.exe")
                .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", &ps_parts.join("; ")])
                .status()
                .map(|s| s.success())
                .unwrap_or(false);

            // Fallback to netsh only if the PowerShell cmdlet path failed
            if !ps_ok {
                for safe_adapter in &safe_adapters {
                    let _ = crate::engine::silent_command("netsh.exe")
                        .args(["interface", "ipv4", "set", "dnsservers", &format!("name={}", safe_adapter), "source=static", &format!("address={}", servers[0]), "validate=no"])
                        .status();

                    for (idx, server) in servers.iter().skip(1).enumerate() {
                        let _ = crate::engine::silent_command("netsh.exe")
                            .args(["interface", "ipv4", "add", "dnsservers", &format!("name={}", safe_adapter), &format!("address={}", server), &format!("index={}", idx + 2), "validate=no"])
                            .status();
                    }
                }
                let _ = crate::engine::silent_command("ipconfig.exe")
                    .args(["/flushdns"])
                    .status();
            }

            println!("✨ [Windows DNS] Clean DNS + DoH configured and cache flushed successfully.");
        }
        Ok(())
    }

    /// Enable clean DNS on Windows for active engine state.
    pub fn enable_windows_dns(&mut self, servers: &[String]) -> Result<()> {
        #[cfg(target_os = "windows")]
        {
            Self::configure_windows_dns(servers)?;
            self.proxy_is_active = true;
        }
        Ok(())
    }

    #[cfg(target_os = "windows")]
    fn get_dns_backup_path() -> std::path::PathBuf {
        let pdata = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".to_string());
        std::path::PathBuf::from(pdata).join("GhostLink").join("dns_backup.json")
    }

    /// Backup the current DNS configuration on Windows adapters before overriding.
    #[cfg(target_os = "windows")]
    pub fn backup_dns_config(adapters: &[String]) {
        let backup_path = Self::get_dns_backup_path();
        if backup_path.exists() {
            // Do not overwrite existing backup; it holds user's true pre-GhostLink settings
            return;
        }

        #[derive(Serialize, Deserialize)]
        struct AdapterDnsInfo {
            adapter: String,
            servers: Vec<String>,
        }

        let mut entries = Vec::new();
        for adapter in adapters {
            let safe_adapter: String = adapter.chars()
                .filter(|c| c.is_alphanumeric() || *c == ' ' || *c == '-' || *c == '_' || *c == '.' || *c == '(' || *c == ')')
                .collect();
            if safe_adapter.is_empty() {
                continue;
            }

            let ps_cmd = format!(
                "(Get-DnsClientServerAddress -InterfaceAlias '{}' -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses -join ','",
                safe_adapter
            );
            if let Ok(out) = crate::engine::silent_command("powershell.exe")
                .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", &ps_cmd])
                .output()
            {
                let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
                let servers: Vec<String> = if stdout.is_empty() {
                    Vec::new()
                } else {
                    stdout.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect()
                };
                entries.push(AdapterDnsInfo {
                    adapter: safe_adapter,
                    servers,
                });
            }
        }

        if !entries.is_empty() {
            if let Some(parent) = backup_path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            if let Ok(json) = serde_json::to_string_pretty(&entries) {
                let _ = std::fs::write(&backup_path, json);
                println!("💾 [Windows DNS] Original DNS configuration backed up to {:?}", backup_path);
            }
        }
    }

    #[cfg(not(target_os = "windows"))]
    pub fn backup_dns_config(_adapters: &[String]) {}

    /// Reset DNS settings on all Windows adapters (restoring backup if present, otherwise DHCP) and flush DNS cache.
    pub fn reset_windows_dns() -> Result<()> {
        #[cfg(target_os = "windows")]
        {
            let mut adapters = Self::detect_active_windows_adapters();
            if !adapters.iter().any(|a| a == "Ethernet") {
                adapters.push("Ethernet".to_string());
            }
            if !adapters.iter().any(|a| a == "Wi-Fi") {
                adapters.push("Wi-Fi".to_string());
            }

            let backup_path = Self::get_dns_backup_path();
            let mut restored_from_backup = false;

            #[derive(Serialize, Deserialize)]
            struct AdapterDnsInfo {
                adapter: String,
                servers: Vec<String>,
            }

            if backup_path.exists() {
                if let Ok(data) = std::fs::read_to_string(&backup_path) {
                    if let Ok(entries) = serde_json::from_str::<Vec<AdapterDnsInfo>>(&data) {
                        println!("🌐 [Windows DNS] Restoring original DNS configuration from backup...");
                        for entry in entries {
                            let safe_adapter: String = entry.adapter.chars()
                                .filter(|c| c.is_alphanumeric() || *c == ' ' || *c == '-' || *c == '_' || *c == '.' || *c == '(' || *c == ')')
                                .collect();
                            if safe_adapter.is_empty() {
                                continue;
                            }

                            if entry.servers.is_empty() {
                                // Original was DHCP
                                let ps_cmd = format!("Set-DnsClientServerAddress -InterfaceAlias '{}' -ResetServerAddresses -ErrorAction SilentlyContinue", safe_adapter);
                                let _ = crate::engine::silent_command("powershell.exe")
                                    .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", &ps_cmd])
                                    .status();
                                let _ = crate::engine::silent_command("netsh.exe")
                                    .args(["interface", "ipv4", "set", "dnsservers", &format!("name={}", safe_adapter), "source=dhcp"])
                                    .status();
                            } else {
                                // Restore original static servers
                                let s_joined = entry.servers.iter().map(|s| format!("'{}'", s)).collect::<Vec<_>>().join(",");
                                let ps_cmd = format!(
                                    "Set-DnsClientServerAddress -InterfaceAlias '{}' -ServerAddresses @({}) -ErrorAction SilentlyContinue",
                                    safe_adapter, s_joined
                                );
                                let _ = crate::engine::silent_command("powershell.exe")
                                    .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", &ps_cmd])
                                    .status();

                                let _ = crate::engine::silent_command("netsh.exe")
                                    .args(["interface", "ipv4", "set", "dnsservers", &format!("name={}", safe_adapter), "source=static", &format!("address={}", entry.servers[0]), "validate=no"])
                                    .status();
                                for (idx, server) in entry.servers.iter().skip(1).enumerate() {
                                    let _ = crate::engine::silent_command("netsh.exe")
                                        .args(["interface", "ipv4", "add", "dnsservers", &format!("name={}", safe_adapter), &format!("address={}", server), &format!("index={}", idx + 2), "validate=no"])
                                        .status();
                                }
                            }
                        }
                        restored_from_backup = true;
                    }
                }
                let _ = std::fs::remove_file(&backup_path);
            }

            if !restored_from_backup {
                println!("🌐 [Windows DNS] Resetting DNS on adapters {:?} to DHCP (Automatic)...", adapters);

                for adapter in &adapters {
                    let safe_adapter: String = adapter.chars()
                        .filter(|c| c.is_alphanumeric() || *c == ' ' || *c == '-' || *c == '_' || *c == '.' || *c == '(' || *c == ')')
                        .collect();
                    if safe_adapter.is_empty() {
                        continue;
                    }

                    // 1. PowerShell Set-DnsClientServerAddress reset
                    let ps_cmd = format!("Set-DnsClientServerAddress -InterfaceAlias '{}' -ResetServerAddresses -ErrorAction SilentlyContinue", safe_adapter);
                    let _ = crate::engine::silent_command("powershell.exe")
                        .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", &ps_cmd])
                        .status();

                    // 2. netsh IPv4 DHCP reset
                    let _ = crate::engine::silent_command("netsh.exe")
                        .args(["interface", "ipv4", "set", "dnsservers", &format!("name={}", safe_adapter), "source=dhcp"])
                        .status();

                    // 3. netsh IPv6 DHCP reset
                    let _ = crate::engine::silent_command("netsh.exe")
                        .args(["interface", "ipv6", "set", "dnsservers", &format!("name={}", safe_adapter), "source=dhcp"])
                        .status();
                }
            }

            // Flush DNS Resolver Cache
            let _ = crate::engine::silent_command("ipconfig.exe")
                .args(["/flushdns"])
                .status();
            let _ = crate::engine::silent_command("powershell.exe")
                .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", "Clear-DnsClientCache -ErrorAction SilentlyContinue"])
                .status();

            println!("✨ [Windows DNS] DNS reset/restored and cache flushed successfully.");
        }
        Ok(())
    }

    /// Restore all system network settings on current platform (Proxy + DNS).
    pub fn restore_all_system_settings(&mut self) -> Result<()> {
        #[cfg(target_os = "macos")]
        {
            self.disable_macos_proxy()?;
        }
        #[cfg(target_os = "windows")]
        {
            Self::reset_windows_dns()?;
        }
        self.proxy_is_active = false;
        Ok(())
    }
}

impl Drop for SystemProxyManager {
    fn drop(&mut self) {
        if self.proxy_is_active {
            let _ = self.restore_all_system_settings();
        }
    }
}

/// Enumerate "Up", non-loopback, non-tunnel adapters via the IP Helper API with no
/// child process. Returns friendly names (e.g. "Wi-Fi", "Ethernet").
#[cfg(target_os = "windows")]
fn adapters_via_iphelper() -> Vec<String> {
    use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_SUCCESS};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER,
        GAA_FLAG_SKIP_MULTICAST, IP_ADAPTER_ADDRESSES_LH,
    };

    const AF_UNSPEC: u32 = 0;
    const IF_TYPE_ETHERNET_CSMACD: u32 = 6;
    const IF_TYPE_IEEE80211: u32 = 71;
    const IF_OPER_STATUS_UP: i32 = 1;

    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    let mut size: u32 = 16 * 1024;
    // GetAdaptersAddresses writes IP_ADAPTER_ADDRESSES_LH structs (64-bit fields and
    // pointers) into this buffer, and MS docs require it to be pointer-aligned. A
    // `Vec<u8>` is only 1-byte aligned, so back the buffer with `u64` — that gives a
    // guaranteed 8-byte alignment, enough for every field in the struct chain.
    let mut buf: Vec<u64> = Vec::new();
    let u64s_for = |bytes: u32| ((bytes as usize) + 7) / 8;
    let mut adapters: Vec<String> = Vec::new();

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
                continue; // `size` was updated with the required length; retry
            }
            if ret != ERROR_SUCCESS {
                break;
            }

            let mut cur = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
            while !cur.is_null() {
                let a = &*cur;
                if (a.IfType == IF_TYPE_ETHERNET_CSMACD || a.IfType == IF_TYPE_IEEE80211)
                    && a.OperStatus == IF_OPER_STATUS_UP
                    && !a.FriendlyName.is_null()
                {
                    let mut len = 0usize;
                    while *a.FriendlyName.add(len) != 0 {
                        len += 1;
                    }
                    let name = String::from_utf16_lossy(std::slice::from_raw_parts(a.FriendlyName, len));
                    let low = name.to_lowercase();
                    // Exclude Wi-Fi Direct (*), Bluetooth PAN, virtual/VM, and VPN adapters so
                    // transient virtual interface flaps don't trigger unnecessary DNS cache flushes.
                    if !name.is_empty()
                        && !name.contains('*')
                        && !low.starts_with("loopback")
                        && !low.starts_with("wg")
                        && !low.contains("wireguard")
                        && !low.contains("bluetooth")
                        && !low.contains("vethernet")
                        && !low.contains("virtual")
                        && !low.contains("vmware")
                        && !low.contains("vbox")
                        && !low.contains("tailscale")
                        && !low.contains("zerotier")
                        && !low.contains("hamachi")
                        && !low.contains("radmin")
                    {
                        adapters.push(name);
                    }
                }
                cur = a.Next;
            }
            break;
        }
    }

    adapters.sort();
    adapters.dedup();
    adapters
}

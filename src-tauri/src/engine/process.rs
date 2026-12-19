use anyhow::{Context, Result};
use std::path::Path;
use std::process::{Child, Command, Stdio};
#[cfg(target_os = "windows")]
use std::time::{Duration, Instant};

/// Candidate service names the WinDivert kernel driver can be registered under,
/// across Flowseal / zapret / GoodbyeDPI builds and driver versions. `winws.exe`
/// installs the driver on first use and (on a clean exit) removes it; a crash
/// leaves it resident and the next `winws` then fails with ERROR_ACCESS_DENIED
/// or "driver already loaded", which is the classic revive-loop trigger.
#[cfg(target_os = "windows")]
pub const WINDIVERT_SERVICE_NAMES: &[&str] = &["WinDivert", "WinDivert14", "windivert", "WinDivert1.4"];

/// True if any WinDivert service is still registered and not fully stopped.
/// Uses native Win32 SCM (zero child process spawn, <0.1ms).
#[cfg(target_os = "windows")]
pub fn windivert_is_resident() -> bool {
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatus,
        SC_MANAGER_CONNECT, SERVICE_PAUSED, SERVICE_QUERY_STATUS, SERVICE_RUNNING,
        SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STOP_PENDING,
    };

    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return false;
        }
        let mut resident = false;
        for name in WINDIVERT_SERVICE_NAMES {
            let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
            let svc = OpenServiceW(scm, wide.as_ptr(), SERVICE_QUERY_STATUS);
            if svc.is_null() {
                continue;
            }
            let mut status: SERVICE_STATUS = std::mem::zeroed();
            let ok = QueryServiceStatus(svc, &mut status);
            CloseServiceHandle(svc);
            if ok != 0
                && matches!(
                    status.dwCurrentState,
                    SERVICE_RUNNING | SERVICE_START_PENDING | SERVICE_STOP_PENDING | SERVICE_PAUSED
                )
            {
                resident = true;
                break;
            }
        }
        CloseServiceHandle(scm);
        resident
    }
}

/// Force any stray `winws.exe` to exit and wait (bounded) for the process list to clear.
#[cfg(target_os = "windows")]
pub fn kill_stray_winws() {
    let _ = crate::engine::silent_command("taskkill.exe")
        .args(["/F", "/T", "/IM", "winws.exe"])
        .status();

    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        match crate::engine::silent_command("tasklist.exe")
            .args(["/FI", "IMAGENAME eq winws.exe", "/NH"])
            .output()
        {
            Ok(out) => {
                let s = String::from_utf8_lossy(&out.stdout);
                if !s.to_lowercase().contains("winws.exe") {
                    return;
                }
            }
            Err(_) => return,
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Stop, wait for, and delete every WinDivert service variant via native Win32 SCM
/// (zero sc.exe/net.exe subprocess storm — cuts teardown from ~2.5s to <150ms).
/// Falls back to sc.exe only if SCM cannot be opened.
#[cfg(target_os = "windows")]
pub fn teardown_windivert(timeout: Duration) -> bool {
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, ControlService, DeleteService, OpenSCManagerW, OpenServiceW,
        SC_MANAGER_CONNECT, SERVICE_CONTROL_STOP, SERVICE_QUERY_STATUS, SERVICE_STATUS,
        SERVICE_STOP,
    };
    const DELETE_RIGHT: u32 = 0x0001_0000;

    let stop_and_delete_native = || -> bool {
        unsafe {
            let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
            if scm.is_null() {
                return false;
            }
            for name in WINDIVERT_SERVICE_NAMES {
                let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
                let svc = OpenServiceW(scm, wide.as_ptr(), SERVICE_STOP | SERVICE_QUERY_STATUS | DELETE_RIGHT);
                if svc.is_null() {
                    continue;
                }
                let mut status: SERVICE_STATUS = std::mem::zeroed();
                let _ = ControlService(svc, SERVICE_CONTROL_STOP, &mut status);
                let _ = DeleteService(svc);
                CloseServiceHandle(svc);
            }
            CloseServiceHandle(scm);
            true
        }
    };

    if !stop_and_delete_native() {
        for name in WINDIVERT_SERVICE_NAMES {
            let _ = crate::engine::silent_command("sc.exe").args(["stop", name]).output();
            let _ = crate::engine::silent_command("sc.exe").args(["delete", name]).output();
        }
    }

    let deadline = Instant::now() + timeout;
    loop {
        if !windivert_is_resident() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(100));
        let _ = stop_and_delete_native();
    }
}

pub struct ProcessHandle {
    child: Child,
    #[cfg(target_os = "windows")]
    _job_handle: Option<isize>,
    pub binary_path: std::path::PathBuf,
    pub args: Vec<String>,
    /// Shared slot this handle's PID is published into (and cleared from on
    /// kill/Drop). Centralizing the publish/clear here — rather than making
    /// every caller remember to update it — is what lets ANY code path that
    /// spawns a ProcessHandle (the real engine's start(), but also
    /// test_strategy()'s short-lived benchmark process) be found and killed by
    /// a shutdown path that only has the shared slot, not this handle.
    pid_slot: std::sync::Arc<std::sync::atomic::AtomicU32>,
}

impl ProcessHandle {
    /// Spawn the DPI engine process (tpws or winws) with the specified
    /// arguments, publishing its PID into `pid_slot` for the duration it's
    /// alive (cleared back to 0 on kill/Drop).
    pub fn spawn(exe_path: &Path, args: &[String], pid_slot: std::sync::Arc<std::sync::atomic::AtomicU32>) -> Result<Self> {
        let mut cmd = Command::new(exe_path);
        cmd.args(args);

        // Set working directory to binary's directory so WinDivert.dll/WinDivert64.sys/cygwin1.dll are found
        if let Some(parent) = exe_path.parent() {
            cmd.current_dir(parent);
        }

        // Security & Stability: Write engine logs to a stable path
        let log_path = {
            #[cfg(target_os = "windows")]
            {
                let pdata = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".to_string());
                let dir = std::path::PathBuf::from(pdata).join("GhostLink").join("logs");
                let _ = std::fs::create_dir_all(&dir);
                dir.join("engine.log")
            }
            #[cfg(not(target_os = "windows"))]
            {
                // The root daemon runs under launchd, which gives it no HOME:
                // the old unwrap_or_else(|_| ".") fallback resolved to a
                // RELATIVE path under whatever the daemon's cwd happened to
                // be, so the engine.log open below silently failed and every
                // tpws spawned by the real installed daemon lost its
                // stdout/stderr with no error surfaced anywhere (the same root
                // cause as EngineConfig::default()'s base_dir, fixed in
                // v2.1.34 for bin/lists/payloads — this is the log-file
                // sibling of that bug). Root gets the same fixed system path
                // EngineConfig::default() now uses as its base_dir, so
                // engine.log sits right next to bin/ and lists/.
                #[cfg(target_os = "macos")]
                let is_root = unsafe { libc::geteuid() == 0 };
                #[cfg(not(target_os = "macos"))]
                let is_root = false;

                let dir = if is_root {
                    std::path::PathBuf::from("/Library/Application Support/GhostLink/data")
                } else {
                    let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
                    std::path::PathBuf::from(home).join(".ghostlink")
                };
                let _ = std::fs::create_dir_all(&dir);
                dir.join("engine.log")
            }
        };

        // Security: Refuse to open if path is a symlink (prevents symlink-following attacks)
        let can_open = if log_path.exists() {
            match std::fs::symlink_metadata(&log_path) {
                Ok(meta) => !meta.file_type().is_symlink(),
                Err(_) => false,
            }
        } else {
            true // File doesn't exist yet, safe to create
        };

        // Cap the raw engine log so a chatty tpws cannot fill the disk over many
        // restarts (logging.rs rotates ~/.ghostlink/logs/*, not this pipe file).
        #[cfg(not(target_os = "windows"))]
        // Cap the raw engine log on Windows as well so 24/7 operation cannot fill disk.
        #[cfg(target_os = "windows")]
        if can_open {
            if let Ok(meta) = std::fs::metadata(&log_path) {
                if meta.len() > 8 * 1024 * 1024 {
                    let _ = std::fs::write(&log_path, b"");
                }
            }
        }

        if can_open {
            if let Ok(meta) = std::fs::metadata(&log_path) {
                if meta.len() > 8 * 1024 * 1024 {
                    let _ = std::fs::write(&log_path, b"");
                }
            }
        }

        // Cap the raw engine log on Windows as well so 24/7 operation cannot fill disk.
        #[cfg(target_os = "windows")]
        if can_open {
            if let Ok(meta) = std::fs::metadata(&log_path) {
                if meta.len() > 8 * 1024 * 1024 {
                    let _ = std::fs::write(&log_path, b"");
                }
            }
        }

        if can_open {
            if let Ok(file) = std::fs::OpenOptions::new().create(true).append(true).open(&log_path) {
                if let Ok(file_err) = file.try_clone() {
                    cmd.stdout(Stdio::from(file));
                    cmd.stderr(Stdio::from(file_err));
                } else {
                    cmd.stdout(Stdio::null()).stderr(Stdio::null());
                }
            } else {
                cmd.stdout(Stdio::null()).stderr(Stdio::null());
            }
        } else {
            eprintln!("⚠️ SECURITY: Refusing to open log file {:?} (symlink detected)", log_path);
            cmd.stdout(Stdio::null()).stderr(Stdio::null());
        }

        #[cfg(target_os = "windows")]
        {
            // On Windows, hide command window
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x08000000;
            cmd.creation_flags(CREATE_NO_WINDOW);

            // NOTE: the WinDivert pre-flight (kill_stray_winws + teardown_windivert)
            // is the caller's job now. It is a multi-second, blocking operation and
            // used to run here synchronously on the tokio worker with the daemon
            // state lock held; UnblockEngine drives it once per transition through
            // spawn_blocking instead. See engine::reset_windivert_driver.
        }

        let child = cmd.spawn()
            .with_context(|| format!("Failed to spawn process {:?}", exe_path))?;

        #[cfg(target_os = "windows")]
        let job_handle = unsafe {
            use std::os::windows::io::AsRawHandle;
            use windows_sys::Win32::Foundation::*;
            use windows_sys::Win32::System::JobObjects::*;
            use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};

            type FnCreateJobObjectW = unsafe extern "system" fn(*const std::ffi::c_void, *const u16) -> HANDLE;
            type FnSetInformationJobObject = unsafe extern "system" fn(HANDLE, u32, *const std::ffi::c_void, u32) -> BOOL;
            type FnAssignProcessToJobObject = unsafe extern "system" fn(HANDLE, HANDLE) -> BOOL;

            let k32_name: Vec<u16> = "kernel32.dll\0".encode_utf16().collect();
            let kernel32 = GetModuleHandleW(k32_name.as_ptr());
            if !kernel32.is_null() {
                if let (Some(p_create), Some(p_set), Some(p_assign)) = (
                    GetProcAddress(kernel32, b"CreateJobObjectW\0".as_ptr()),
                    GetProcAddress(kernel32, b"SetInformationJobObject\0".as_ptr()),
                    GetProcAddress(kernel32, b"AssignProcessToJobObject\0".as_ptr()),
                ) {
                    let create_job: FnCreateJobObjectW = std::mem::transmute(p_create);
                    let set_info: FnSetInformationJobObject = std::mem::transmute(p_set);
                    let assign_job: FnAssignProcessToJobObject = std::mem::transmute(p_assign);

                    let job = create_job(std::ptr::null(), std::ptr::null());
                    if !job.is_null() {
                        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
                        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
                        set_info(
                            job,
                            JobObjectExtendedLimitInformation as u32,
                            &info as *const _ as *const _,
                            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                        );
                        let process_handle = child.as_raw_handle() as HANDLE;
                        assign_job(job, process_handle);
                        Some(job as isize)
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            }
        };

        pid_slot.store(child.id(), std::sync::atomic::Ordering::SeqCst);

        Ok(Self {
            child,
            #[cfg(target_os = "windows")]
            _job_handle: job_handle,
            binary_path: exe_path.to_path_buf(),
            args: args.to_vec(),
            pid_slot,
        })
    }

    /// Check if the child process is still actively running.
    pub fn is_alive(&mut self) -> bool {
        match self.child.try_wait() {
            Ok(None) => true,
            _ => false,
        }
    }

    pub fn id(&self) -> u32 {
        self.child.id()
    }

    /// Terminate the child process and release its job object.
    ///
    /// This is deliberately cheap and non-blocking: it does NOT unload the
    /// WinDivert driver winws leaves resident. Driver teardown is a slow,
    /// blocking operation and is owned by UnblockEngine, which runs it exactly
    /// once per stop/start transition off-thread (see reset_windivert_driver).
    /// Doing it here as well meant kill() + Drop::drop() ran it twice back to
    /// back for every handle.
    pub fn kill(&mut self) -> Result<()> {
        let _ = self.child.kill();
        let _ = self.child.wait();

        // Only clear the shared slot if it still holds *our* PID: a newer
        // handle may already have overwritten it (e.g. this handle is being
        // dropped after its owner already spawned a replacement), and this
        // handle's cleanup must not stomp that.
        let _ = self.pid_slot.compare_exchange(
            self.child.id(),
            0,
            std::sync::atomic::Ordering::SeqCst,
            std::sync::atomic::Ordering::SeqCst,
        );

        #[cfg(target_os = "windows")]
        {
            if let Some(job) = self._job_handle.take() {
                unsafe {
                    windows_sys::Win32::Foundation::CloseHandle(job as windows_sys::Win32::Foundation::HANDLE);
                }
            }
        }
        Ok(())
    }
}

impl Drop for ProcessHandle {
    fn drop(&mut self) {
        let _ = self.kill();
    }
}

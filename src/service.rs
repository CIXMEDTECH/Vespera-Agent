//! Running as a Windows service.
//!
//! install.ps1 registers `vespera-agent.exe --service` with the service control
//! manager. Settings (panel URL, token, ...) live in
//! `%ProgramData%\vespera-agent\agent.env`, readable only by SYSTEM and
//! Administrators, rather than on the command line where any user could read
//! them; logs go to `agent.log` next to it.
//!
//! To restart after a self-update the process simply exits without reporting
//! "stopped": the service control manager treats that as a failure and its
//! recovery action (set by install.ps1) starts the new binary.

use std::ffi::c_void;
use std::fs::{File, OpenOptions};
use std::path::PathBuf;
use std::ptr::null_mut;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicPtr, Ordering};
use std::time::Duration;

use anyhow::{Result, bail};
use tokio::sync::watch;
use windows_sys::Win32::Foundation::{ERROR_CALL_NOT_IMPLEMENTED, ERROR_SERVICE_SPECIFIC_ERROR, NO_ERROR};
use windows_sys::Win32::System::Services::{
    RegisterServiceCtrlHandlerExW, SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_CONTROL_INTERROGATE,
    SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STATUS,
    SERVICE_STATUS_CURRENT_STATE, SERVICE_STOP_PENDING, SERVICE_STOPPED, SERVICE_TABLE_ENTRYW,
    SERVICE_WIN32_OWN_PROCESS, SetServiceStatus, StartServiceCtrlDispatcherW,
};

use crate::collect::windows::wide;
use crate::config::{self, Config};

pub const NAME: &str = "vespera-agent";
const LOG_MAX: u64 = 10 << 20;

static CONFIG: Mutex<Option<Config>> = Mutex::new(None);
static STATUS_HANDLE: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static RUNNING: AtomicBool = AtomicBool::new(false);

/// True once the service control manager runs us.
pub fn is_service() -> bool {
    RUNNING.load(Ordering::Relaxed)
}

pub fn env_file() -> PathBuf {
    config::default_state_dir().join("agent.env")
}

/// Put the settings from [`env_file`] into the environment. Called first
/// thing in `main`, while the process is still single-threaded.
pub fn load_env_file() {
    let Ok(s) = std::fs::read_to_string(env_file()) else { return };
    for (k, v) in config::parse_env_file(&s) {
        // SAFETY: no other thread exists yet.
        unsafe { std::env::set_var(k, v) };
    }
}

/// `agent.log` in the state directory, rotated once to `agent.log.1` at 10 MiB.
pub fn log_file() -> Option<File> {
    let dir = config::default_state_dir();
    std::fs::create_dir_all(&dir).ok()?;
    let path = dir.join("agent.log");
    if std::fs::metadata(&path).is_ok_and(|m| m.len() > LOG_MAX) {
        let _ = std::fs::rename(&path, dir.join("agent.log.1"));
    }
    OpenOptions::new().create(true).append(true).open(path).ok()
}

/// Hand the process to the service control manager; returns when the service stops.
pub fn run(cfg: Config) -> Result<()> {
    *CONFIG.lock().unwrap() = Some(cfg);
    let mut name = wide(NAME);
    let table = [
        SERVICE_TABLE_ENTRYW { lpServiceName: name.as_mut_ptr(), lpServiceProc: Some(service_main) },
        SERVICE_TABLE_ENTRYW { lpServiceName: null_mut(), lpServiceProc: None },
    ];
    // SAFETY: a NULL-terminated table whose name outlives the call.
    if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
        bail!(
            "--service must be started by the Windows service manager ({}); run without it in a console",
            std::io::Error::last_os_error()
        );
    }
    Ok(())
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
    let (stop_tx, stop_rx) = watch::channel(false);
    // Lives for the rest of the process: the handler may run until the end.
    let ctx = Box::into_raw(Box::new(stop_tx));
    let name = wide(NAME);
    // SAFETY: NUL-terminated name; `ctx` stays valid forever.
    let handle = unsafe { RegisterServiceCtrlHandlerExW(name.as_ptr(), Some(handler), ctx as *const c_void) };
    if handle.is_null() {
        tracing::error!("cannot register service handler: {}", std::io::Error::last_os_error());
        return;
    }
    STATUS_HANDLE.store(handle, Ordering::SeqCst);
    set_status(SERVICE_START_PENDING, NO_ERROR);
    RUNNING.store(true, Ordering::Relaxed);

    let Some(cfg) = CONFIG.lock().unwrap().take() else { return };
    let result = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
        Ok(rt) => {
            set_status(SERVICE_RUNNING, NO_ERROR);
            let mut stop_rx = stop_rx;
            let r = rt.block_on(crate::run(cfg, async move {
                let _ = stop_rx.wait_for(|stop| *stop).await;
            }));
            // Do not let a blocking call still in flight (an ICMP echo) hold
            // the service in "stopping".
            rt.shutdown_timeout(Duration::from_secs(5));
            r
        }
        Err(e) => Err(e.into()),
    };
    match result {
        Ok(()) => set_status(SERVICE_STOPPED, NO_ERROR),
        Err(e) => {
            tracing::error!("agent stopped: {e:#}");
            set_status(SERVICE_STOPPED, ERROR_SERVICE_SPECIFIC_ERROR);
        }
    }
}

unsafe extern "system" fn handler(control: u32, _event: u32, _data: *mut c_void, ctx: *mut c_void) -> u32 {
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            set_status(SERVICE_STOP_PENDING, NO_ERROR);
            // SAFETY: `ctx` is the leaked sender from service_main.
            let tx = unsafe { &*(ctx as *const watch::Sender<bool>) };
            tx.send_replace(true);
            NO_ERROR
        }
        SERVICE_CONTROL_INTERROGATE => NO_ERROR,
        _ => ERROR_CALL_NOT_IMPLEMENTED,
    }
}

fn set_status(state: SERVICE_STATUS_CURRENT_STATE, exit_code: u32) {
    let handle = STATUS_HANDLE.load(Ordering::SeqCst);
    if handle.is_null() {
        return;
    }
    let pending = state == SERVICE_START_PENDING || state == SERVICE_STOP_PENDING;
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: if state == SERVICE_RUNNING { SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN } else { 0 },
        dwWin32ExitCode: exit_code,
        dwServiceSpecificExitCode: u32::from(exit_code == ERROR_SERVICE_SPECIFIC_ERROR),
        dwCheckPoint: 0,
        dwWaitHint: if pending { 15_000 } else { 0 },
    };
    // SAFETY: handle from RegisterServiceCtrlHandlerExW, valid status struct.
    unsafe { SetServiceStatus(handle, &status) };
}

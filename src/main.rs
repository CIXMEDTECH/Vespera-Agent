#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

mod collect;
mod config;
mod conn;
mod net;
mod ping;
#[cfg(windows)]
mod service;
mod ssh;
mod update;

use std::future::Future;
use std::path::PathBuf;

use anyhow::Result;
use clap::Parser;
use tokio::sync::{mpsc, watch};

use crate::collect::{Collector, Filters};
use crate::config::Config;

#[cfg(not(windows))]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

pub const VERSION: &str = env!("VESPERA_AGENT_VERSION");

fn main() -> Result<()> {
    update::init();
    // A service gets its settings from the file install.ps1 wrote, not from a
    // shell; load it before the arguments are parsed so env defaults apply.
    #[cfg(windows)]
    let as_service = std::env::args_os().skip(1).any(|a| a == "--service");
    #[cfg(windows)]
    if as_service {
        service::load_env_file();
    }
    let cfg = Config::parse();
    let level = cfg.log.parse().unwrap_or(tracing::Level::INFO);
    let fmt = tracing_subscriber::fmt().with_max_level(level).with_target(false);
    #[cfg(windows)]
    let fmt = fmt.with_ansi(false);
    #[cfg(windows)]
    if as_service && let Some(file) = service::log_file() {
        fmt.with_writer(std::sync::Mutex::new(file)).init();
    } else {
        fmt.init();
    }
    #[cfg(not(windows))]
    fmt.init();
    tracing::info!("vespera-agent {VERSION} ({}, {})", env!("VESPERA_GIT_SHA"), std::env::consts::OS);

    #[cfg(windows)]
    if cfg.service {
        return service::run(cfg);
    }
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    rt.block_on(run(cfg, shutdown_signal()))
}

fn prepare_state_dir(dir: &PathBuf) -> PathBuf {
    if std::fs::create_dir_all(dir).is_ok() {
        return dir.clone();
    }
    let fallback = std::env::temp_dir().join("vespera-agent");
    tracing::warn!("cannot create state dir {}, using {}", dir.display(), fallback.display());
    let _ = std::fs::create_dir_all(&fallback);
    fallback
}

/// Run the agent until `shutdown` resolves.
pub async fn run(mut cfg: Config, shutdown: impl Future<Output = ()>) -> Result<()> {
    cfg.state_dir = prepare_state_dir(&cfg.state_dir);
    let collector = Collector::new(Filters::from_config(&cfg))?;

    // Public IP detection, refreshed periodically.
    let (ip_tx, ips) = watch::channel((None, None));
    let ip_opts = collect::ip::Options {
        skip_v4: cfg.ipv4.is_some(),
        skip_v6: cfg.ipv6.is_some(),
        from_nic: cfg.ip_from_nic,
        filters: Filters::from_config(&cfg),
    };
    if !cfg.no_ip_lookup && !(ip_opts.skip_v4 && ip_opts.skip_v6) {
        tokio::spawn(collect::ip::run(ip_opts, ip_tx));
    }

    let (tasks_tx, tasks_rx) = watch::channel(Vec::new());
    let (ping_tx, ping_rx) = mpsc::channel(1024);
    let icmp = ping::Icmp::new();
    tokio::spawn(ping::run(tasks_rx, ping_tx, icmp.clone()));

    let (fail_tx, fail_rx) = mpsc::channel(64);
    let ssh = if cfg.disable_ssh { None } else { ssh::spawn(&cfg.ssh_source, &cfg.state_dir, fail_tx) };

    let (upgrade_tx, upgrade_rx) = mpsc::channel(4);
    let (probe_tx, probe_rx) = mpsc::channel(16);
    let agent = conn::Agent {
        cfg,
        collector,
        ips,
        tasks_tx,
        ping_rx,
        ssh,
        fail_rx,
        upgrade_tx,
        upgrade_rx,
        upgrading: false,
        icmp,
        probe_tx,
        probe_rx,
    };
    tokio::select! {
        _ = agent.run() => {}
        _ = shutdown => tracing::info!("shutting down"),
    }
    Ok(())
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut term = signal(SignalKind::terminate()).expect("signal handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(windows)]
    {
        use tokio::signal::windows::{ctrl_break, ctrl_close, ctrl_shutdown};
        let (mut brk, mut close, mut shut) = (
            ctrl_break().expect("signal handler"),
            ctrl_close().expect("signal handler"),
            ctrl_shutdown().expect("signal handler"),
        );
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = brk.recv() => {}
            _ = close.recv() => {}
            _ = shut.recv() => {}
        }
    }
    #[cfg(not(any(unix, windows)))]
    let _ = tokio::signal::ctrl_c().await;
}

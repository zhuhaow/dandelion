//! Desktop host for a single JS configuration. Platform policy lives here.
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
use linux as platform;
#[cfg(not(target_os = "linux"))]
mod platform;

use anyhow::{ensure, Context, Result};
use clap::Parser;
use dandelion_client::run_until_shutdown;
use dandelion_js::Config;
use std::{path::PathBuf, rc::Rc, time::Duration};
use tokio::{signal, time::sleep};
use tracing::{info, warn};

#[derive(Parser)]
#[command(version, about = "Run a Dandelion JavaScript client configuration")]
struct Args {
    #[arg(short, long, default_value = "config.mjs")]
    config: PathBuf,
    /// Check JavaScript module syntax without running the script or accessing the network.
    #[arg(long)]
    check: bool,
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let args = Args::parse();
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .init();
    let source = std::fs::read_to_string(args.config).context("reading JS configuration")?;
    if args.check {
        Config::check_syntax(&source).await?;
        println!("JavaScript syntax is valid");
        return Ok(());
    }
    tokio::select! {
        result = run(&source) => result,
        result = stop_signal() => result,
    }
}

async fn stop_signal() -> Result<()> {
    #[cfg(unix)]
    {
        use signal::unix::{signal, SignalKind};
        let mut terminate = signal(SignalKind::terminate())?;
        tokio::select! {
            _ = terminate.recv() => return Ok(()),
            result = signal::ctrl_c() => result?,
        }
    }
    #[cfg(not(unix))]
    signal::ctrl_c().await?;
    Ok(())
}

async fn run(source: &str) -> Result<()> {
    let mut host = platform::Host::default();
    let mut restarting = false;
    loop {
        if restarting {
            host.wait_until_online().await;
        }
        let system = match host.system_resolver() {
            Ok(resolver) => Some(Rc::new(resolver)),
            Err(error) => {
                info!(%error, "system DNS unavailable, use dns.udp for explicit DNS");
                None
            }
        };
        let config = match Config::load(source, system).await {
            Ok(config) => config,
            // DHCP and upstream DNS may still be settling after a change.
            Err(error) if restarting => {
                warn!(%error, "setup failed after network change, retrying in 3s");
                sleep(Duration::from_secs(3)).await;
                continue;
            }
            Err(error) => return Err(error),
        };
        ensure!(
            config.tun.is_some() || !config.proxies.is_empty(),
            "no inbounds configured"
        );
        let mut proxies = Vec::new();
        for proxy in config.proxies {
            proxies.push(proxy.bind().await.context("binding local proxy")?);
        }
        let tun = host
            .prepare(config.tun, config.try_monitor_network_change)
            .await?;

        restarting = false;
        info!("client running");
        run_until_shutdown(config.routing, tun, proxies, async {
            host.wait_for_change().await;
            restarting = true;
        })
        .await?;
        if !restarting {
            return Ok(());
        }
        info!("network changed, restarting client");
    }
}

//! Desktop host for a single JS configuration. Platform policy lives here.
#[cfg_attr(target_os = "linux", path = "linux/mod.rs")]
#[cfg_attr(target_os = "macos", path = "macos/mod.rs")]
#[cfg_attr(windows, path = "windows/mod.rs")]
mod platform;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
mod tun;

use anyhow::{ensure, Context, Result};
use clap::Parser;
use dandelion_client::{
    resolver::{Resolver, ResolverConfig},
    routing::Routing,
    run_until_shutdown, ProxyInbound, TunInbound,
};
use dandelion_js::{Config, JsRouter, ResourceManager};
use std::{
    net::{Ipv4Addr, Ipv6Addr},
    path::PathBuf,
    rc::Rc,
    time::Duration,
};
use tokio::{signal, time::sleep};
use tracing::{info, warn};

#[derive(Parser)]
#[command(
    version = option_env!("DANDELION_VERSION")
        .filter(|v| !v.is_empty())
        .unwrap_or(env!("CARGO_PKG_VERSION")),
    about = "Run a Dandelion JavaScript client configuration"
)]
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
    let source = std::fs::read_to_string(&args.config).context("reading JS configuration")?;
    if args.check {
        Config::check_syntax(&source).await?;
        println!("JavaScript syntax is valid");
        return Ok(());
    }
    // Resolve local files relative to the script, including after a restart.
    if let Some(dir) = args
        .config
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
    {
        std::env::set_current_dir(dir).context("entering JS configuration directory")?;
    }
    run(&source).await
}

#[cfg(windows)]
fn cache_dir() -> Option<PathBuf> {
    std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join("Dandelion/Cache"))
}

#[cfg(not(windows))]
fn cache_dir() -> Option<PathBuf> {
    // sudo can preserve the invoking user's HOME and XDG_CACHE_HOME.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    // SAFETY: geteuid has no preconditions.
    let root = unsafe { libc::geteuid() == 0 };
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let root = false;
    cache_dir_for(root, std::env::home_dir(), |key| {
        std::env::var_os(key).map(PathBuf::from)
    })
}

#[cfg(not(windows))]
fn cache_dir_for(
    root: bool,
    home: Option<PathBuf>,
    env: impl Fn(&str) -> Option<PathBuf>,
) -> Option<PathBuf> {
    let home = home.filter(|dir| dir.is_absolute());
    if cfg!(target_os = "macos") {
        let base = if root {
            PathBuf::from("/var/root")
        } else {
            home?
        };
        return Some(base.join("Library/Caches/Dandelion"));
    }

    let absolute = |key| env(key).filter(|dir| dir.is_absolute());
    // snapd also provides a per-user directory when running as root.
    if let Some(common) = absolute("SNAP_USER_COMMON").or_else(|| absolute("SNAP_COMMON")) {
        return Some(common.join("cache"));
    }
    if root {
        return Some("/var/cache/dandelion".into());
    }
    let base = absolute("XDG_CACHE_HOME").or_else(|| home.map(|dir| dir.join(".cache")))?;
    Some(base.join("dandelion"))
}

async fn stop_signal() -> Result<()> {
    #[cfg(any(unix, windows))]
    {
        #[cfg(unix)]
        let mut terminate = signal::unix::signal(signal::unix::SignalKind::terminate())?;
        #[cfg(windows)]
        let mut terminate = signal::windows::ctrl_break()?;
        tokio::select! {
            _ = terminate.recv() => return Ok(()),
            result = signal::ctrl_c() => result?,
        }
    }
    #[cfg(not(any(unix, windows)))]
    signal::ctrl_c().await?;
    Ok(())
}

type TunDns = (Ipv4Addr, Ipv6Addr);

fn check_dns(system: &ResolverConfig, (v4, v6): TunDns) -> Result<()> {
    for server in &system.servers {
        let ip = server.ip().to_canonical();
        ensure!(
            ip != v4 && ip != v6,
            "system DNS points to TUN DNS {ip}, restore the system's upstream DNS"
        );
    }
    Ok(())
}

async fn load_config(
    source: &str,
    mut snapshot: Option<ResolverConfig>,
    previous: Option<TunDns>,
) -> Result<Config> {
    // Setup itself can resolve a gateway. Never give it a stale TUN address.
    if let (Some(system), Some(old)) = (&snapshot, previous) {
        if let Err(error) = check_dns(system, old) {
            warn!(%error, "ignoring stale system DNS snapshot");
            snapshot = None;
        }
    }
    let resolver = snapshot
        .clone()
        .map(Resolver::new)
        .transpose()?
        .map(Rc::new);
    let config = Config::load(source, resolver, cache_dir().as_deref()).await?;
    // The script chooses the new prefixes, including on first startup.
    if let (true, Some(system), Some(tun)) = (config.used_system_dns, &snapshot, &config.tun) {
        check_dns(system, tun.fake_ip.dns_addresses())?;
    }
    Ok(config)
}

struct Client {
    routing: Routing<JsRouter>,
    resources: ResourceManager,
    proxies: Vec<ProxyInbound>,
    tun: Option<TunInbound>,
    tun_dns: Option<TunDns>,
}

async fn startup(
    host: &mut platform::Host,
    source: &str,
    previous: Option<TunDns>,
) -> Result<Client> {
    let system = host
        .system_dns()
        .inspect_err(|error| {
            info!(%error, "system DNS unavailable, use dns.udp for explicit DNS");
        })
        .ok();
    let config = load_config(source, system, previous).await?;
    ensure!(
        config.tun.is_some() || !config.proxies.is_empty(),
        "no inbounds configured"
    );
    let mut proxies = Vec::new();
    for proxy in config.proxies {
        proxies.push(proxy.bind().await.context("binding local proxy")?);
    }
    // Prepare the TUN last so a failed bind never changes system DNS.
    let tun_dns = config.tun.as_ref().map(|tun| tun.fake_ip.dns_addresses());
    let tun = host
        .prepare(config.tun, config.try_monitor_network_change)
        .await?;
    Ok(Client {
        routing: config.routing,
        resources: config.resources,
        proxies,
        tun,
        tun_dns,
    })
}

async fn restart(host: &mut platform::Host, source: &str, previous: Option<TunDns>) -> Client {
    loop {
        host.wait_until_online().await;
        match startup(host, source, previous).await {
            Ok(client) => return client,
            Err(error) => {
                warn!(error = %format_args!("{error:#}"), "restart failed, retrying in 3s")
            }
        }
        sleep(Duration::from_secs(3)).await;
    }
}

async fn run(source: &str) -> Result<()> {
    let mut host = platform::Host::default();
    let stop = stop_signal();
    tokio::pin!(stop);
    let mut client = tokio::select! {
        biased;
        result = &mut stop => return result,
        client = startup(&mut host, source, None) => client?,
    };
    loop {
        let mut network_changed = false;
        let mut stopped = Ok(());
        info!("client running");
        let result = run_until_shutdown(client.routing, client.tun, client.proxies, async {
            tokio::select! {
                biased;
                result = &mut stop => stopped = result,
                result = client.resources.run() => stopped = result,
                () = host.wait_for_change() => network_changed = true,
            }
            #[cfg(not(windows))]
            host.shutdown().await;
        })
        .await;
        // Windows retains the adapter until the SDK has stopped polling it.
        #[cfg(windows)]
        host.shutdown().await;
        result?;
        if !network_changed {
            return stopped;
        }
        info!("network changed, restarting client");
        client = tokio::select! {
            biased;
            result = &mut stop => return result,
            client = restart(&mut host, source, client.tun_dns) => client,
        };
    }
}

#[cfg(test)]
mod tests;

mod config;

use anyhow::{Context, Result};
use clap::Parser;
use dandelion_core::transport::{h2::H2Server, h3::H3Server};
use dandelion_gateway::{
    reverse_proxy::ReverseProxy, GatewayHandler, GatewayTls, HickoryDnsResolver, TlsConfig,
};
use futures_util::{stream::FuturesUnordered, FutureExt, StreamExt};
use std::{path::PathBuf, sync::Arc};
use tokio::signal;

#[derive(Parser)]
#[command(
    version = option_env!("DANDELION_GATEWAY_VERSION")
        .filter(|v| !v.is_empty())
        .unwrap_or(env!("CARGO_PKG_VERSION")),
    about = "Dandelion HTTP/2 and HTTP/3 gateway"
)]
struct Args {
    /// Path to the gateway TOML file
    #[arg(short, long, default_value = "gateway.toml")]
    config: PathBuf,
    /// Validate configuration and manual TLS files without starting the gateway
    #[arg(long)]
    check: bool,
}

fn main() -> Result<()> {
    let args = Args::parse();
    let config = config::load(&args.config)?;
    if args.check {
        config.tls.check()?;
        println!("{} is valid", args.config.display());
        return Ok(());
    }

    tracing_subscriber::fmt()
        .with_max_level(config.log_level)
        .with_writer(std::io::stderr)
        .init();
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(run(config))
}

async fn run(config: config::Config) -> Result<()> {
    let acme = matches!(config.tls, TlsConfig::Acme { .. });
    let tls = GatewayTls::new(config.tls)?;
    let handler = Arc::new(GatewayHandler::new(Arc::new(
        HickoryDnsResolver::from_system_conf()?,
    )));
    let mut h2 = H2Server::bind(
        config.listen,
        tls.h2_server_config(),
        config.auth.clone(),
        Default::default(),
    )
    .await
    .with_context(|| format!("cannot bind TCP {}", config.listen))?;
    if !config.reverse_proxy.is_empty() {
        h2 = h2.with_http_handler(ReverseProxy::new(config.reverse_proxy)?);
    }
    let addr = h2.local_addr()?;
    let h3 = H3Server::bind(
        addr,
        tls.h3_server_config(),
        config.auth,
        Default::default(),
    )
    .with_context(|| format!("cannot bind UDP {addr}"))?;

    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let shutdown = stopped.map(|_| ()).shared();
    let mut services = FuturesUnordered::new();
    services.push(
        h2.serve_with_shutdown(handler.clone(), shutdown.clone())
            .map(|result| ("HTTP/2", result))
            .boxed_local(),
    );
    services.push(
        h3.serve_with_shutdown(handler, shutdown.clone())
            .map(|result| ("HTTP/3", result))
            .boxed_local(),
    );
    if acme {
        services.push(
            tls.run_maintenance(shutdown)
                .map(|()| ("ACME", Ok(())))
                .boxed_local(),
        );
    }
    tracing::info!(%addr, "gateway listening on TCP and UDP");
    let mut outcome = tokio::select! {
        result = shutdown_signal() => result.context("shutdown signal failed"),
        Some((name, result)) = services.next() => match result {
            Ok(()) => Err(anyhow::anyhow!("{name} stopped unexpectedly")),
            Err(err) => Err(err).context(format!("{name} failed")),
        }
    };
    tracing::info!("shutting down gateway");
    let _ = stop.send(());
    while let Some((name, result)) = services.next().await {
        if let Err(err) = result {
            tracing::error!(name, %err, "shutdown failed");
            outcome = outcome.and(Err(err).context(format!("{name} shutdown failed")));
        }
    }
    outcome
}

async fn shutdown_signal() -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use signal::unix::{signal, SignalKind};
        let mut term = signal(SignalKind::terminate())?;
        tokio::select! {
            result = signal::ctrl_c() => result,
            _ = term.recv() => Ok(()),
        }
    }
    #[cfg(not(unix))]
    signal::ctrl_c().await
}

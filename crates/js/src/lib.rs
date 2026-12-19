//! JavaScript configuration for a single Dandelion client on a Tokio LocalSet.
//! See the crate README for the script API and the host's startup sequence.

mod api;
mod geoip;
mod ip_list;
mod resource;
mod runtime;
mod setup;

pub use resource::ResourceManager;

use anyhow::{Context, Result};
use api::Choice;
use dandelion_client::{
    fake_ip::FakeIpStore,
    outbound::OutboundId,
    resolver::Resolver,
    routing::{Route, Router, Routing},
    ProxyInbound, TunDevice, TunInbound,
};
use rquickjs::{promise::MaybePromise, Exception, Function, Module, Persistent, Value};
use runtime::Runtime;
use setup::Setup;
use std::{io, net::SocketAddr, path::Path, rc::Rc};
use tokio::{net::TcpListener, time::timeout};

/// The host owns device creation and listener binding. No inbound is live yet.
pub struct Config {
    /// Setup obtained the host resolver via dns.system() or a default.
    pub used_system_dns: bool,
    /// Ask the host to rebuild the client on network changes when supported.
    pub try_monitor_network_change: bool,
    pub routing: Routing<JsRouter>,
    /// Drive alongside the client to refresh remote data.
    pub resources: ResourceManager,
    pub tun: Option<TunConfig>,
    pub proxies: Vec<ProxyConfig>,
}

impl Config {
    /// Compile the module without executing top-level code or calling setup.
    pub async fn check_syntax(source: &str) -> Result<()> {
        Runtime::new()
            .await?
            .execute(async |ctx| Module::declare(ctx, "config.mjs", source).map(|_| ()))
            .await
            .context("checking JavaScript syntax")
    }

    /// Evaluate one ES module before changing system DNS. Pass a resolver snapshot
    /// from the host. With `None`, setup fails if it requests system DNS
    /// explicitly or through a default resolver.
    /// Local files use the process working directory. Only automatic downloads
    /// require a host-provided cache directory.
    pub async fn load(
        source: &str,
        system: Option<Rc<Resolver>>,
        cache_dir: Option<&Path>,
    ) -> Result<Self> {
        let deadline = tokio::time::Instant::now() + runtime::TIMEOUT;
        let runtime = Runtime::new().await?;
        let (handler, try_monitor_network_change, mut setup) = tokio::time::timeout_at(
            deadline,
            runtime.execute(async |ctx| {
                let (module, ready) = Module::declare(ctx.clone(), "config.mjs", source)?.eval()?;
                ready.into_future::<()>().await?;
                let init = module
                    .get::<_, Value>("default")?
                    .into_function()
                    .ok_or_else(|| {
                        Exception::throw_type(&ctx, "expected a default export function")
                    })?;
                let result: MaybePromise = init.call((api::create(&ctx, system)?,))?;
                let (handler, monitor) = api::setup_result(result.into_future().await?)?;
                let setup = ctx
                    .remove_userdata::<Setup>()?
                    .expect("setup was installed");
                Ok((Persistent::save(&ctx, handler), monitor, setup))
            }),
        )
        .await
        .context("configuration timed out during setup")?
        .context("JavaScript setup failed")?;

        let (outbounds, ids) = tokio::time::timeout_at(deadline, setup.build_outbounds())
            .await
            .context("configuration timed out during gateway resolution")??;

        let mut resources = ResourceManager::default();
        let outbounds = Rc::new(outbounds);
        resources
            .prepare(setup.databases.into_inner(), cache_dir, &outbounds, &ids)
            .await?;
        resources
            .prepare(setup.ip_lists.into_inner(), cache_dir, &outbounds, &ids)
            .await?;
        let router = JsRouter {
            handler,
            runtime,
            ids,
        };
        Ok(Self {
            used_system_dns: setup.used_system_dns.get(),
            try_monitor_network_change,
            routing: Routing::new(router, outbounds),
            resources,
            tun: setup.tun.into_inner(),
            proxies: setup.proxies.into_inner(),
        })
    }
}

pub struct JsRouter {
    // Persistent values must be dropped before their runtime.
    handler: Persistent<Function<'static>>,
    runtime: Runtime,
    ids: Vec<OutboundId>,
}

impl Router for JsRouter {
    type Error = io::Error;

    async fn route(&self, host: &str) -> io::Result<Route> {
        let route = self.runtime.execute(async |ctx| {
            let handler = self.handler.clone().restore(&ctx)?;
            let result: MaybePromise = handler.call((host,))?;
            let value = result.into_future::<Value>().await?;
            let choice = value
                .as_object()
                .and_then(|o| o.as_class::<Choice>())
                .ok_or_else(|| {
                    Exception::throw_type(&ctx, "route must return an outbound or reject")
                })?;
            let index = choice.borrow().index;
            Ok(match index {
                Some(i) => Route::Via(self.ids[i]),
                None => Route::Reject,
            })
        });
        timeout(runtime::TIMEOUT, route)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "JavaScript route timed out"))?
    }
}

/// Read the addresses and routes from this exact store before attaching a device.
/// The default IPv6 prefix is generated once per store.
pub struct TunConfig {
    /// Ask the host to configure DNS on this interface when supported.
    pub try_setup_dns: bool,
    pub fake_ip: FakeIpStore<OutboundId>,
    pub mtu: usize,
    pub fake_ttl: u32,
    resolver: Rc<Resolver>,
}

impl TunConfig {
    pub fn attach(self, device: impl TunDevice + 'static) -> TunInbound {
        let mut tun = TunInbound::new(device, self.fake_ip, self.resolver);
        tun.stack.mtu = self.mtu;
        tun.fake_ttl = self.fake_ttl;
        tun
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProxyConfig {
    Http(SocketAddr),
    Socks5(SocketAddr),
}

impl ProxyConfig {
    pub async fn bind(self) -> io::Result<ProxyInbound> {
        Ok(match self {
            Self::Http(addr) => ProxyInbound::http(TcpListener::bind(addr).await?),
            Self::Socks5(addr) => ProxyInbound::socks5(TcpListener::bind(addr).await?),
        })
    }
}

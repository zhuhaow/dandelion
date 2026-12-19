//! Registration order gives JS its handles. Resolve gateways after setup, then
//! translate those handles into IDs from the client's immutable outbound table.
use crate::{ProxyConfig, TunConfig};
use anyhow::{Context, Result};
use dandelion_client::{
    gateway::{GatewayClient, GatewayConfig, TransportMode},
    outbound::{Direct, Outbound, OutboundId, Outbounds},
    resolver::Resolver,
};
use dandelion_core::{auth::ClientAuth, transport::tls::ring_provider};
use rquickjs::JsLifetime;
use rustls::{pki_types::ServerName, ClientConfig};
use rustls_platform_verifier::BuilderVerifierExt;
use std::{
    cell::{Cell, OnceCell, RefCell},
    net::IpAddr,
    rc::Rc,
    sync::Arc,
};

pub(super) fn client_tls() -> Result<Arc<ClientConfig>> {
    Ok(Arc::new(
        ClientConfig::builder_with_provider(ring_provider())
            .with_safe_default_protocol_versions()?
            .with_platform_verifier()?
            .with_no_client_auth(),
    ))
}

#[derive(Default, JsLifetime)]
pub(super) struct Setup {
    system: Option<Rc<Resolver>>,
    pub used_system_dns: Cell<bool>,
    outbounds: RefCell<Vec<Registration>>,
    pub databases: RefCell<Vec<crate::resource::Registration<crate::geoip::Provider>>>,
    pub ip_lists: RefCell<Vec<crate::resource::Registration<crate::ip_list::Provider>>>,
    pub tun: OnceCell<TunConfig>,
    pub proxies: RefCell<Vec<ProxyConfig>>,
}

pub(super) enum Registration {
    Direct(Direct),
    Gateway(Gateway),
}

impl Setup {
    pub fn new(system: Option<Rc<Resolver>>) -> Self {
        Self {
            system,
            ..Self::default()
        }
    }

    pub fn system(&self) -> Result<Rc<Resolver>> {
        let resolver = self.system.clone().context(
            "system DNS unavailable, configure a resolver with dns.udp({ servers: [...] })",
        )?;
        self.used_system_dns.set(true);
        Ok(resolver)
    }

    pub fn register(&self, outbound: Registration) -> usize {
        let mut entries = self.outbounds.borrow_mut();
        let index = entries.len();
        entries.push(outbound);
        index
    }

    pub async fn build_outbounds(&mut self) -> Result<(Outbounds, Vec<OutboundId>)> {
        let mut table = Outbounds::new();
        let mut ids = Vec::new();
        let mut tls = None;
        for entry in self.outbounds.take() {
            let outbound = match entry {
                Registration::Direct(direct) => Outbound::Direct(direct),
                Registration::Gateway(gateway) => {
                    let config = match &tls {
                        Some(config) => config,
                        None => tls.insert(client_tls()?),
                    };
                    Outbound::Gateway(gateway.build(self, config.clone()).await?)
                }
            };
            ids.push(table.add(outbound));
        }
        Ok((table, ids))
    }
}

pub(super) struct Gateway {
    pub name: ServerName<'static>,
    pub port: u16,
    pub auth: ClientAuth,
    pub mode: TransportMode,
    pub resolver: Option<Rc<Resolver>>,
}

impl Gateway {
    async fn build(self, setup: &Setup, tls: Arc<ClientConfig>) -> Result<GatewayClient> {
        let ip = match &self.name {
            ServerName::IpAddress(ip) => IpAddr::from(*ip),
            ServerName::DnsName(host) => {
                let resolver = match self.resolver {
                    Some(r) => r,
                    None => setup.system()?,
                };
                resolver
                    .lookup_ip(host.as_ref())
                    .await
                    .with_context(|| format!("resolving gateway {}", host.as_ref()))?
                    .into_iter()
                    .find(usable_ip)
                    .context("gateway has no usable addresses")?
            }
            _ => anyhow::bail!("unsupported gateway server name"),
        };
        anyhow::ensure!(usable_ip(&ip), "invalid gateway IP address");
        let mut config = GatewayConfig::new((ip, self.port).into(), self.name, tls, self.auth);
        config.mode = self.mode;
        Ok(GatewayClient::new(config))
    }
}

fn usable_ip(ip: &IpAddr) -> bool {
    let ip = ip.to_canonical();
    !ip.is_unspecified() && !ip.is_multicast() && ip != std::net::Ipv4Addr::BROADCAST
}

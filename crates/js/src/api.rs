//! Native functions for the single setup call. Handles captured by route
//! remain usable after the registration table is removed.
use crate::{
    ip_list::Networks,
    resource::{self, Handle, Resource, Source},
    setup::{Gateway, Registration, Setup},
    ProxyConfig, TunConfig,
};
use dandelion_client::{
    fake_ip::{FakeIpConfig, FakeIpStore},
    gateway::TransportMode,
    ip_stack::StackConfig,
    outbound::Direct,
    resolver::{Resolver, ResolverConfig},
};
use dandelion_core::auth::ClientAuth;
use rquickjs::{
    class::Trace,
    prelude::{Exhaustive, Func, Opt},
    runtime::UserDataGuard,
    Class, Ctx, Exception, FromJs, Function, JsLifetime, Object, Result, Value,
};
use rustls::pki_types::ServerName;
use std::{
    cell::RefCell,
    net::{IpAddr, SocketAddr},
    rc::Rc,
    time::Duration,
};

fn setup<'a>(ctx: &'a Ctx<'_>) -> Result<UserDataGuard<'a, Setup>> {
    ctx.userdata::<Setup>()
        .ok_or_else(|| Exception::throw_type(ctx, "registration is only available during setup"))
}

#[derive(Trace, JsLifetime)]
#[rquickjs::class]
pub(super) struct Choice {
    pub index: Option<usize>,
}

#[derive(Trace, JsLifetime)]
#[rquickjs::class]
struct JsResolver {
    #[qjs(skip_trace)]
    inner: Rc<Resolver>,
}

#[rquickjs::methods]
impl JsResolver {
    async fn lookup(&self, ctx: Ctx<'_>, host: String, _end: Exhaustive) -> Result<Vec<String>> {
        let ips = self
            .inner
            .lookup_ip(&host)
            .await
            .map_err(|e| Exception::throw_message(&ctx, &e.to_string()))?;
        Ok(ips.into_iter().map(|ip| ip.to_string()).collect())
    }
}

pub(super) fn create<'js>(ctx: &Ctx<'js>, system: Option<Rc<Resolver>>) -> Result<Object<'js>> {
    ctx.store_userdata(Setup::new(system))?;
    let dns = Object::new(ctx.clone())?;
    dns.set("system", Func::from(system_dns))?;
    dns.set("udp", Func::from(udp_dns))?;

    let inbound = Object::new(ctx.clone())?;
    inbound.set("tun", Func::from(tun))?;
    inbound.set(
        "http",
        Func::from(|ctx: Ctx, address: String, _: Exhaustive| {
            proxy(ctx, address, ProxyConfig::Http)
        }),
    )?;
    inbound.set(
        "socks5",
        Func::from(|ctx: Ctx, address: String, _: Exhaustive| {
            proxy(ctx, address, ProxyConfig::Socks5)
        }),
    )?;

    let outbound = Object::new(ctx.clone())?;
    outbound.set("direct", Func::from(direct))?;
    outbound.set("gateway", Func::from(gateway))?;

    let geoip = Object::new(ctx.clone())?;
    geoip.set("country", Func::from(country))?;
    geoip.set("open", Func::from(open_geoip))?;

    let ip_list = Object::new(ctx.clone())?;
    ip_list.set("open", Func::from(open_ip_list))?;
    ip_list.set("download", Func::from(download_ip_list))?;

    let api = Object::new(ctx.clone())?;
    api.set("ipList", ip_list)?;
    api.set("cidr", Func::from(cidr))?;
    api.set("geoip", geoip)?;
    api.set("dns", dns)?;
    api.set("inbound", inbound)?;
    api.set("outbound", outbound)?;
    api.set("reject", Choice { index: None })?;
    Ok(api)
}

pub(super) fn setup_result<'js>(options: Object<'js>) -> Result<(Function<'js>, bool)> {
    check_keys(&options, &["route", "tryMonitorNetworkChange"])?;
    Ok((
        options.get("route")?,
        optional::<bool>(&options, "tryMonitorNetworkChange")?.unwrap_or(false),
    ))
}

fn system_resolver(state: &Setup, ctx: &Ctx) -> Result<Rc<Resolver>> {
    state
        .system()
        .map_err(|e| Exception::throw_message(ctx, &e.to_string()))
}

fn system_dns(ctx: Ctx, _: Exhaustive) -> Result<JsResolver> {
    let state = setup(&ctx)?;
    let inner = system_resolver(&state, &ctx)?;
    Ok(JsResolver { inner })
}

fn udp_dns(ctx: Ctx, options: Object, _: Exhaustive) -> Result<JsResolver> {
    setup(&ctx)?;
    check_keys(&options, &["servers"])?;
    let servers = options
        .get::<_, Vec<String>>("servers")?
        .into_iter()
        .map(|s| {
            s.parse::<SocketAddr>()
                .or_else(|_| s.parse::<IpAddr>().map(|ip| SocketAddr::new(ip, 53)))
                .map_err(|_| {
                    Exception::throw_type(&ctx, "expected a DNS server IP or socket address")
                })
        })
        .collect::<Result<_>>()?;
    let inner = Resolver::new(ResolverConfig { servers })
        .map_err(|e| Exception::throw_message(&ctx, &e.to_string()))?;
    Ok(JsResolver {
        inner: Rc::new(inner),
    })
}

#[derive(Trace, JsLifetime)]
#[rquickjs::class]
struct Cidr {
    #[qjs(skip_trace)]
    networks: Handle<Networks>,
}

#[rquickjs::methods]
impl Cidr {
    fn contains(&self, ctx: Ctx<'_>, host: String, _end: Exhaustive) -> Result<bool> {
        let current = self.networks.borrow();
        let nets = current
            .as_ref()
            .ok_or_else(|| Exception::throw_message(&ctx, "IP list unavailable during setup"))?;
        Ok(host.parse::<IpAddr>().is_ok_and(|ip| nets.contains(ip)))
    }
}

fn cidr<'js>(ctx: Ctx<'js>, value: Value<'js>, _: Exhaustive) -> Result<Cidr> {
    setup(&ctx)?;
    let mut networks = Networks::default();
    let mut add = |entry: Value<'js>, index: Option<usize>| {
        let invalid = || match index {
            Some(i) => Exception::throw_type(&ctx, &format!("invalid IP or CIDR at index {i}")),
            None => Exception::throw_type(&ctx, "invalid IP or CIDR"),
        };
        let text = entry.as_string().ok_or_else(invalid)?.to_string()?;
        networks.push(&text).ok_or_else(invalid)
    };
    if let Some(entries) = value.as_array() {
        for (index, entry) in entries.iter::<Value>().enumerate() {
            add(entry?, Some(index))?;
        }
    } else {
        add(value, None)?;
    }
    let networks = networks
        .finish()
        .ok_or_else(|| Exception::throw_type(&ctx, "expected at least one IP or CIDR"))?;
    Ok(Cidr {
        networks: Rc::new(RefCell::new(Some(networks))),
    })
}

fn open_ip_list(ctx: Ctx, file: String, _: Exhaustive) -> Result<Cidr> {
    let state = setup(&ctx)?;
    if file.is_empty() || file.contains('\0') {
        return Err(Exception::throw_type(&ctx, "expected an IP list path"));
    }
    let networks = register_resource(&state.ip_lists, Source::Local(file));
    Ok(Cidr { networks })
}

fn download_ip_list(ctx: Ctx, options: Object, _: Exhaustive) -> Result<Cidr> {
    let state = setup(&ctx)?;
    check_keys(&options, &["url", "via", "updateInterval"])?;
    let provider = crate::ip_list::Provider::new(&options.get::<_, String>("url")?)
        .map_err(|_| Exception::throw_type(&ctx, "expected an HTTPS IP list URL on port 443"))?;
    let networks = register_download(&options, &state.ip_lists, provider)?;
    Ok(Cidr { networks })
}

#[derive(Trace, JsLifetime)]
#[rquickjs::class]
struct Country {
    #[qjs(skip_trace)]
    database: crate::geoip::Database,
}

#[rquickjs::methods]
impl Country {
    fn lookup(&self, ctx: Ctx<'_>, ip: String, _end: Exhaustive) -> Result<Option<String>> {
        let ip = ip
            .parse::<IpAddr>()
            .map_err(|_| Exception::throw_type(&ctx, "expected an IP address"))?;
        self.database
            .lookup(ip.to_canonical())
            .map_err(|e| Exception::throw_message(&ctx, &e.to_string()))
    }
}

fn register_resource<R: Resource>(
    entries: &RefCell<Vec<resource::Registration<R>>>,
    source: Source<R>,
) -> Handle<R::Data> {
    let current = Handle::default();
    entries.borrow_mut().push(resource::Registration {
        current: current.clone(),
        source,
    });
    current
}

fn open_geoip(ctx: Ctx, file: String, _: Exhaustive) -> Result<Country> {
    let state = setup(&ctx)?;
    if !file.ends_with(".mmdb") || file.contains('\0') {
        return Err(Exception::throw_type(&ctx, "expected an MMDB path"));
    }
    let current = register_resource(&state.databases, Source::Local(file));
    Ok(Country {
        database: crate::geoip::Database(current),
    })
}

fn country(ctx: Ctx, options: Object, _: Exhaustive) -> Result<Country> {
    use crate::geoip::Provider;
    let state = setup(&ctx)?;
    let provider = match options.get::<_, String>("provider")?.as_str() {
        "db-ip" => {
            check_keys(&options, &["provider", "via", "updateInterval"])?;
            Provider::DbIp
        }
        "maxmind" => {
            check_keys(
                &options,
                &[
                    "provider",
                    "via",
                    "accountId",
                    "licenseKey",
                    "updateInterval",
                ],
            )?;
            let account: String = options.get("accountId")?;
            let key: String = options.get("licenseKey")?;
            if account.is_empty()
                || !account.bytes().all(|b| b.is_ascii_digit())
                || key.trim().is_empty()
            {
                return Err(Exception::throw_type(&ctx, "invalid MaxMind credentials"));
            }
            Provider::MaxMind { account, key }
        }
        _ => {
            return Err(Exception::throw_type(
                &ctx,
                "expected provider db-ip or maxmind",
            ))
        }
    };
    let current = register_download(&options, &state.databases, provider)?;
    Ok(Country {
        database: crate::geoip::Database(current),
    })
}

fn register_download<R: Resource>(
    options: &Object,
    entries: &RefCell<Vec<resource::Registration<R>>>,
    provider: R,
) -> Result<Handle<R::Data>> {
    let ctx = options.ctx();
    let via = options
        .get::<_, Class<Choice>>("via")?
        .borrow()
        .index
        .ok_or_else(|| Exception::throw_type(ctx, "expected a download outbound"))?;
    let seconds = number(options, "updateInterval", 7 * 86400)?;
    if seconds == 0 {
        return Err(Exception::throw_range(
            ctx,
            "updateInterval must be positive",
        ));
    }
    let interval = Duration::from_secs(seconds.into());
    if entries.borrow().iter().any(|entry| {
        matches!(&entry.source,
            Source::Download {provider: other, ..} if other.filename() == provider.filename()
        )
    }) {
        return Err(Exception::throw_type(
            ctx,
            "reuse the existing resource handle",
        ));
    }
    Ok(register_resource(
        entries,
        Source::Download {
            provider,
            via,
            interval,
        },
    ))
}

fn resolver(options: &Object) -> Result<Option<Rc<Resolver>>> {
    Ok(optional::<Class<JsResolver>>(options, "resolver")?.map(|r| r.borrow().inner.clone()))
}

fn default_resolver(state: &Setup, options: &Object) -> Result<Rc<Resolver>> {
    match resolver(options)? {
        Some(r) => Ok(r),
        None => system_resolver(state, options.ctx()),
    }
}

fn direct<'js>(ctx: Ctx<'js>, options: Opt<Value<'js>>, _: Exhaustive) -> Result<Choice> {
    let state = setup(&ctx)?;
    let options = options_or_empty(ctx.clone(), options)?;
    check_keys(&options, &["resolver"])?;
    let resolver = default_resolver(&state, &options)?;
    let index = state.register(Registration::Direct(Direct { resolver }));
    Ok(Choice { index: Some(index) })
}

fn gateway(ctx: Ctx, options: Object, _: Exhaustive) -> Result<Choice> {
    let state = setup(&ctx)?;
    check_keys(
        &options,
        &[
            "host",
            "port",
            "token",
            "pathPrefix",
            "transport",
            "resolver",
        ],
    )?;
    let name = ServerName::try_from(options.get::<_, String>("host")?)
        .map_err(|_| Exception::throw_type(&ctx, "invalid gateway host"))?;
    let port = number(&options, "port", 443)?;
    if !(1..=65535).contains(&port) {
        return Err(Exception::throw_range(&ctx, "invalid gateway port"));
    }
    let mode = match optional::<String>(&options, "transport")?.as_deref() {
        None | Some("auto") => TransportMode::Auto,
        Some("quic") => TransportMode::Quic,
        Some("h2") => TransportMode::H2,
        _ => {
            return Err(Exception::throw_type(
                &ctx,
                "expected transport auto, quic or h2",
            ))
        }
    };
    let prefix = optional::<String>(&options, "pathPrefix")?.unwrap_or_default();
    let auth = ClientAuth::new(&prefix, &options.get::<_, String>("token")?)
        .map_err(|e| Exception::throw_type(&ctx, &e.to_string()))?;
    let gateway = Gateway {
        name,
        port: port as u16,
        auth,
        mode,
        resolver: resolver(&options)?,
    };
    let index = state.register(Registration::Gateway(gateway));
    Ok(Choice { index: Some(index) })
}

fn proxy(ctx: Ctx, address: String, kind: fn(SocketAddr) -> ProxyConfig) -> Result<()> {
    let state = setup(&ctx)?;
    let addr = address
        .parse()
        .map_err(|_| Exception::throw_type(&ctx, "invalid proxy listen address"))?;
    state.proxies.borrow_mut().push(kind(addr));
    Ok(())
}

fn tun<'js>(ctx: Ctx<'js>, options: Opt<Value<'js>>, _: Exhaustive) -> Result<()> {
    let state = setup(&ctx)?;
    if state.tun.get().is_some() {
        return Err(Exception::throw_type(&ctx, "only one TUN is allowed"));
    }
    let options = options_or_empty(ctx.clone(), options)?;
    check_keys(&options, &["resolver", "mtu", "fakeIp", "trySetupDNS"])?;
    let try_setup_dns = optional::<bool>(&options, "trySetupDNS")?.unwrap_or(false);
    let mtu = number(&options, "mtu", StackConfig::default().mtu as u32)? as usize;
    if !(1280..=65535).contains(&mtu) {
        return Err(Exception::throw_range(&ctx, "invalid TUN MTU"));
    }
    let mut config = FakeIpConfig::default();
    let mut fake_ttl = 60;
    if let Some(pool) = optional::<Object>(&options, "fakeIp")? {
        check_keys(&pool, &["ipv4", "ipv6", "capacity", "ttl"])?;
        if let Some(net) = optional::<String>(&pool, "ipv4")? {
            config.ipv4 = net
                .parse()
                .map_err(|_| Exception::throw_type(&ctx, "invalid fake IPv4 network"))?;
        }
        if let Some(net) = optional::<String>(&pool, "ipv6")? {
            config.ipv6 = Some(
                net.parse()
                    .map_err(|_| Exception::throw_type(&ctx, "invalid fake IPv6 network"))?,
            );
        }
        config.capacity = number(&pool, "capacity", config.capacity as u32)? as usize;
        fake_ttl = number(&pool, "ttl", fake_ttl)?;
    }
    let resolver = default_resolver(&state, &options)?;
    let fake_ip =
        FakeIpStore::new(config).map_err(|e| Exception::throw_range(&ctx, &e.to_string()))?;
    state
        .tun
        .set(TunConfig {
            try_setup_dns,
            fake_ip,
            mtu,
            fake_ttl,
            resolver,
        })
        .map_err(|_| Exception::throw_type(&ctx, "only one TUN is allowed"))
}

fn options_or_empty<'js>(ctx: Ctx<'js>, options: Opt<Value<'js>>) -> Result<Object<'js>> {
    match options.0 {
        Some(v) if !v.is_undefined() => Object::from_js(&ctx, v),
        _ => Object::new(ctx),
    }
}

// Missing or undefined selects a default. Explicit null is a configuration error.
fn optional<'js, T: FromJs<'js>>(options: &Object<'js>, key: &str) -> Result<Option<T>> {
    let value: Value = options.get(key)?;
    if value.is_undefined() {
        Ok(None)
    } else {
        T::from_js(options.ctx(), value).map(Some)
    }
}

fn check_keys(options: &Object, allowed: &[&str]) -> Result<()> {
    // An opaque handle, Promise or Map can otherwise pass as an empty
    // dictionary, silently selecting system DNS.
    let prototype = options.get_prototype();
    if prototype.is_some() && prototype != Object::new(options.ctx().clone())?.get_prototype() {
        return Err(Exception::throw_type(
            options.ctx(),
            "expected a plain options object",
        ));
    }
    for key in options.keys::<String>() {
        let key = key?;
        if !allowed.contains(&key.as_str()) {
            return Err(Exception::throw_type(
                options.ctx(),
                &format!("unknown option {key}"),
            ));
        }
    }
    Ok(())
}

fn number(options: &Object, key: &str, default: u32) -> Result<u32> {
    match optional::<f64>(options, key)? {
        None => Ok(default),
        Some(n) if n.fract() == 0.0 && (0.0..=u32::MAX as f64).contains(&n) => Ok(n as u32),
        _ => Err(Exception::throw_range(
            options.ctx(),
            &format!("invalid {key}"),
        )),
    }
}

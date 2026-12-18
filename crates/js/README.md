# dandelion-js

[Example configuration](examples/config.mjs) for a single Dandelion client.
Replace the example gateway and token before use. Keep the file private.

## Script contract

Export one default function from a self-contained ES module. The host calls
it once per client instance with `{ dns, inbound, outbound, reject }`. Return
an object `{ route }` or `{ route, tryMonitorNetworkChange: true }`.
The `route(host)` function accepts one normalized host.
Both functions may be synchronous or async. Pass options
as plain objects, for example `outbound.direct({ resolver })`. Missing and
`undefined` options select defaults. Extra arguments and `null` are errors.

- `dns.system()` returns the host's resolver snapshot. All defaults share
  that resolver and TTL cache. If the host provides no snapshot, requesting
  system DNS fails during setup. The JS runtime never reads OS DNS settings.
- `dns.udp({ servers: ["192.0.2.1", "[2001:db8::1]:5353"] })` uses explicit
  DNS servers. The default port is 53. TCP fallback uses the same port.
  `await resolver.lookup(host)` returns IP strings or rejects on failure.
  To run without system DNS, pass this resolver to each direct outbound,
  TUN and gateway with a hostname. A gateway specified by IP needs no DNS.
- `outbound.direct({ resolver })` and `outbound.direct()` register direct
  connections. Multiple direct outbounds may use different resolvers.
- `outbound.gateway({ host, token, port, pathPrefix, transport, resolver })`
  requires only host and token. Defaults are port 443, an empty path prefix,
  transport `"auto"` (also `"quic"` or `"h2"`) and the system resolver.
  After setup, a hostname resolves once to the first usable IP. TLS checks
  the original host against platform trust. The connection opens on demand.
- `inbound.tun()` accepts optional `{ resolver, mtu, fakeIp, trySetupDNS }`. The resolver
  handles upstream TUN DNS queries. The defaults are the system resolver,
  MTU 1500 and `{ ipv4: "198.18.0.0/15", capacity: 32768, ttl: 60 }` with
  a random IPv6 ULA /64. Set `fakeIp.ipv6` to choose a fixed prefix.
- `inbound.http("127.0.0.1:8080")` and `inbound.socks5("[::1]:1080")`
  register unauthenticated listeners. Prefer loopback addresses.

The optional booleans `tryMonitorNetworkChange` and `trySetupDNS` default
to false. They request that the host restart the client on network changes
and configure system DNS for the TUN, respectively. They are exposed as
`Config::try_monitor_network_change` and `TunConfig::try_setup_dns`.
The host decides which requests it can honor and should warn on failure.

Create resolvers, outbounds and inbounds during setup. The routing closure
can keep resolver and outbound handles. Return an outbound handle or the
provided `reject` value. Exceptions, missing returns and other values are
evaluation errors. The client supplies lowercase ASCII domains without a
trailing dot, or IP literals without brackets or ports. Keep decisions stable
across concurrent requests for a host. TUN caches the chosen outbound with
the fake address.

## Embedding

Build targets are desktop and iOS. On macOS, the client uses bindgen and
libclang with the target SDK to generate libresolv bindings for iOS and
macOS. iOS builds also generate QuickJS bindings. When invoking Cargo
outside Xcode for iOS, set `IPHONEOS_DEPLOYMENT_TARGET` to the host app's
deployment target so Rust and the native libraries agree on the minimum version.

Call `dandelion_client::resolver::Resolver::from_system_config()` before
changing DNS. The SDK reads Linux upstreams or uses `libresolv` on macOS and
iOS. It returns an error on unsupported platforms or when no usable server
is available. The snapshot omits split DNS and encrypted DNS settings.

Hosts that need to check upstream addresses before building a resolver can
call `ResolverConfig::from_system()` and pass the result to `Resolver::new`.
On Linux, `dandelion_client::resolver::linux::snapshot()` also provides a
`DnsSource` indicating whether the systemd-resolved stub is absent, listed
alone or mixed with other nameservers. The host owns the restart policy.

1. Call `Config::load(source, system).await` on a Tokio runtime before changing
   DNS. Pass `Some(Rc<Resolver>)` for a platform-provided snapshot, or `None`
   when system DNS is unavailable.
   Ensure DNS servers remain reachable outside the tunnel.
2. Validate the requested inbounds against host capabilities. At most one
   TUN is allowed. For each proxy call `proxy.bind().await`. For a TUN use
   `tun.mtu`, `tun.fake_ip.networks()`, `tun.fake_ip.tun_addresses()` and
   `tun.fake_ip.dns_addresses()` to configure the device, then call
   `tun.attach(device)`. The host owns network setup and teardown.
3. Await `dandelion_client::run_until_shutdown(config.routing, tun, proxies, stop)`
   directly on Tokio with at least one inbound. The client future is `!Send`.
   Pass a `stop` future that resolves to `()` when the host wants to stop.
   Undo any per-link DNS changes inside that future while the TUN is
   still open. The client cancels active transfers and drops its private
   `LocalSet` before returning. The host can then take a new snapshot,
   reload the configuration and rebind the ports.

Use trusted scripts. Each configuration owns a QuickJS runtime with a 16 MiB
heap limit and a 512 KiB stack budget. A 100 ms interrupt budget per poll
guards synchronous loops. Configuration loading, including gateway DNS,
has a 10 s async timeout. Each routing call also has a 10 s timeout.
These are best-effort limits. They do not bound native allocations or provide
process isolation. Ready microtasks run before a call returns. Await any
required I/O in the script. Cancellation stops waiting for a result, and pending
JS work may continue when another call drives the runtime. No module loader,
filesystem API or independent background event loop is provided.

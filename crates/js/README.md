# dandelion-js

[Example configuration](examples/config.mjs) for a single Dandelion client.
Replace the example gateway and token before use. Keep the file private.

## Script contract

Export one default function from a self-contained ES module. The host calls
it once per client instance with `{ cidr, dns, geoip, inbound, ipList, outbound, reject }`. Return
an object with `route` and an optional `tryMonitorNetworkChange` flag.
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
across concurrent requests for a host while rule data is unchanged. TUN
caches the chosen outbound with the fake address. A resource update does
not flush these mappings.

## CIDR

Create a matcher during setup from one string or a nonempty array of
strings. Mix IPv4 and IPv6 addresses and CIDRs. A bare IP matches exactly
one address, equivalent to `/32` or `/128`. Invalid entries fail setup.
Host bits are masked, so `192.0.2.129/25` and `192.0.2.128/25` match the same range.

The matcher stores merged networks in Rust. It releases its reference to the
input array after parsing. Large inline lists still count against QuickJS's
16 MiB heap limit because the module can retain string literals. For large
lists, use [IP lists](#ip-lists) to load the data directly into Rust.

`contains(host)` is synchronous and returns false for domains and other
non-IP strings. IPv4 and IPv6 match separately. To check a domain's addresses,
resolve it explicitly and choose whether any or all addresses must match.

```js
const local = cidr(["127.0.0.0/8", "::1"])
const corporate = cidr("10.0.0.0/8")

async function route(host) {
    if (host === "localhost" || local.contains(host)) return direct
    if (host.endsWith(".corp.example")) {
        const ips = await resolver.lookup(host)
        if (ips.some(ip => corporate.contains(ip))) return direct
    }
    return gateway
}
```

## IP lists

Register a text file with `ipList.open(path)` or a remote list with
`ipList.download({ url, via, updateInterval })`. Both expose the same
synchronous `contains(host)` as `cidr`. File and download handles become
usable after setup. Local files load once per configuration, relative to
the script directory in the CLI.

```js
export default function setup({ ipList, inbound, outbound, reject }) {
    const direct = outbound.direct()
    const local = ipList.open("./data/local.txt")
    const blocked = ipList.download({
        url: "https://lists.example.org/blocked.txt",
        via: direct,
        updateInterval: 86400,
    })
    inbound.http("127.0.0.1:8080")
    return {
        route(host) {
            if (local.contains(host)) return direct
            return blocked.contains(host) ? reject : direct
        },
    }
}
```

Use UTF-8 (with or without a BOM) or UTF-16 LE/BE with a BOM. Separate entries
with whitespace (including spaces, tabs, LF, CRLF and CR), commas or semicolons.
Blank lines are ignored. A `#` starts a comment through the end of the line.

```text
# Mix addresses and networks
127.0.0.1, ::1
10.0.0.0/8    fd00::/8   # internal
192.0.2.1;192.0.2.2
```

Use an HTTPS URL on port 443 without embedded credentials. The selected
outbound handles downloads and absolute HTTPS redirects without calling `route`. Downloads
are limited to 32 MiB. Each distinct URL, including its query string, has a
separate cache file. Register a URL once and reuse the returned matcher.
An empty list or a malformed entry invalidates the whole file. A failed
refresh keeps the previous matcher and cache.

## GeoIP

Register a country database in `setup`. After setup, the client builds the
outbounds, prepares the databases and only then returns the configuration.
The download and each HTTPS redirect use the specified direct or gateway
outbound without calling `route`. A gateway hostname still needs a resolver
at startup.

```js
export default function setup({ dns, inbound, outbound, geoip }) {
    const resolver = dns.system()
    const direct = outbound.direct({ resolver })
    const gateway = outbound.gateway({
        host: "gateway.example.org", token: "replace-me", resolver,
    })
    const country = geoip.country({
        provider: "db-ip", via: gateway, updateInterval: 86400,
    })
    inbound.http("127.0.0.1:8080")

    return {
        async route(host) {
            const ips = await resolver.lookup(host)
            return ips.some(ip => country.lookup(ip) === "CN") ? direct : gateway
        },
    }
}
```

`lookup(ip)` reads `country.iso_code` synchronously from the loaded MMDB.
It returns a two-letter country code or `undefined` for a missing entry.
It throws for invalid IP strings or calls during setup. Use real addresses
from the resolver. The example chooses direct if any address matches.

Choose one source per handle.

- `geoip.country({ provider: "db-ip", via: gateway })` downloads
  [DB-IP Country Lite](https://db-ip.com/db/download/ip-to-country-lite).
  IP geolocation by [DB-IP](https://db-ip.com/), licensed under
  [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Retain attribution
  when using this data.
- `geoip.country({ provider: "maxmind", via: direct, accountId: "12345", licenseKey: "replace-me" })`
  downloads [MaxMind GeoLite2 Country](https://dev.maxmind.com/geoip/geolite2-free-geolocation-data/).
  Supply both credentials as strings. Keep the script private.
- `geoip.open("./data/country.mmdb")` opens a local file. The CLI resolves
  relative paths from the script's directory. Absolute paths work too.
  Manage updates for this file yourself.

Register each download provider once and reuse the handle.
Windows loads the database into memory so updates can replace the file.
Other platforms use memory mapping.
Never edit or truncate a mapped file in place.

## Resource updates

IP lists and GeoIP databases share the same update policy. Set
`updateInterval` in positive whole seconds (default 604800, seven days).
The CLI checks for updates while running. New lookups see a verified
replacement immediately. Existing connections stay open.

Each provider uses one file in the [host cache](../../README.md#client-cli).
Its modification time records the last successful check. The client keeps
the ETag in memory and touches the file on HTTP 304. A restart or a new
download URL may require a full download at the next check.

If the cache opens successfully, the client starts immediately, even when
a check is due. Otherwise the first download must succeed before startup.
The update interval only schedules checks. Failed updates keep the previous
data regardless of age and retry after one hour or the configured interval,
whichever is shorter. Local files opened with `geoip.open` or `ipList.open` are reloaded
only when the configuration is reloaded.

## Embedding

Build targets are desktop and iOS. On macOS, the client uses bindgen and
libclang with the target SDK to generate libresolv bindings for iOS and
macOS. iOS builds also generate QuickJS bindings. When invoking Cargo
outside Xcode for iOS, set `IPHONEOS_DEPLOYMENT_TARGET` to the host app's
deployment target so Rust and the native libraries agree on the minimum version.

Call `dandelion_client::resolver::Resolver::from_system_config()` before
changing DNS. The SDK reads Linux upstreams, uses `libresolv` on macOS and
iOS, and reads DNS from the IPv4 and IPv6 default interfaces using Windows
IP Helper. It returns an error on unsupported platforms or when no usable server
is available. The snapshot omits split DNS and encrypted DNS settings.

Hosts that need to check upstream addresses before building a resolver can
call `ResolverConfig::from_system()` and pass the result to `Resolver::new`.
On Linux, `dandelion_client::resolver::linux::snapshot()` also provides a
`DnsSource` indicating whether the systemd-resolved stub is absent, listed
alone or mixed with other nameservers. The host owns the restart policy.

1. Call `Config::load(source, system, cache_dir).await` on a Tokio runtime before changing
   DNS. Pass `Some(Rc<Resolver>)` for a platform-provided snapshot, or `None`
   when system DNS is unavailable.
   Ensure DNS servers remain reachable outside the tunnel.
   Pass `Some(&cache_dir)` for automatic downloads or `None` to disable them.
   Local files resolve from the process working directory. The SDK never
   changes it. Scripts can open IP lists and MMDB files the host can read.
2. Validate the requested inbounds against host capabilities. At most one
   TUN is allowed. For each proxy call `proxy.bind().await`. For a TUN use
   `tun.mtu`, `tun.fake_ip.networks()`, `tun.fake_ip.tun_addresses()` and
   `tun.fake_ip.dns_addresses()` to configure the device, then call
   `tun.attach(device)`. The host owns network setup and teardown.
3. Await `dandelion_client::run_until_shutdown(config.routing, tun, proxies, stop)`
   directly on Tokio with at least one inbound. The client future is `!Send`.
   Drive `config.resources.run()` alongside the client, e.g. in a
   `tokio::select!` with the host's stop signal. Drop it on shutdown or
   restart. It stays pending when no resources need updates.
   Pass a `stop` future that resolves to `()` when the host wants to stop.
   Undo any per-link DNS changes inside that future while the TUN is
   still open. The client cancels active transfers and drops its private
   `LocalSet` before returning. The host can then take a new snapshot,
   reload the configuration and rebind the ports.

Use trusted scripts. Each configuration owns a QuickJS runtime with a 16 MiB
heap limit and a 512 KiB stack budget. A 100 ms interrupt budget per poll
guards synchronous loops. JS setup and gateway DNS share a 10 s async
timeout. Each resource download has a separate 120 s timeout. Each routing call also has a 10 s timeout.
These are best-effort limits. They do not bound native allocations or provide
process isolation. Ready microtasks run before a call returns. Await any
required I/O in the script. Cancellation stops waiting for a result, and pending
JS work may continue when another call drives the runtime. No module loader,
general filesystem API or independent background event loop is provided.

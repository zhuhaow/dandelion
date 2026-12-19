# Dandelion

Dandelion is a programmable network proxy. Applications embed the Rust client
and can use JavaScript to route traffic directly, through a gateway, or reject
it. The gateway forwards TCP streams and UDP datagrams over HTTP/3 (QUIC) or
HTTP/2 (TLS over TCP).

## Workspace

| Path | Package | Role |
| --- | --- | --- |
| [crates/core](crates/core) | `dandelion-core` | Wire protocol, authentication and shared transports |
| [crates/client](crates/client) | `dandelion-client` | Client SDK with TUN, HTTP and SOCKS5 inbounds, DNS and routing |
| [crates/js](crates/js) | `dandelion-js` | QuickJS bindings for client configuration and routing |
| [apps/client](apps/client) | `dandelion` | Client CLI with HTTP, SOCKS5 and TUN on Linux, macOS and Windows |
| [apps/gateway](apps/gateway) | `dandelion-gateway` | Gateway executable, TLS management and optional reverse proxy |

The [client integration guide](crates/js/README.md) and
[example script](crates/js/examples/config.mjs) describe the host application
interface. The host supplies the TUN device and manages system DNS and network
changes.

## Edge downloads

[Download the edge pre-release](https://github.com/zhuhaow/dandelion/releases/tag/edge)
for Linux (static musl), macOS or Windows. Choose `amd64` for Intel/AMD or
`arm64` for ARM64, including Apple Silicon. The macOS and Windows binaries
are unsigned. Linux hosts need system CA certificates for TLS.

| Archive prefix | Executable | Included example |
| --- | --- | --- |
| `dandelion-<platform>` | `dandelion` | `config.example.mjs` |
| `dandelion-gateway-<platform>` | `dandelion-gateway` | `gateway.example.toml` |

CI updates `edge` in place after the checks and all six platform builds
succeed on `main`. Each archive includes `LICENCE`. Verify your download
against `SHA256SUMS` from the same build. Both executables report the
source commit with `--version` in edge builds.

## Client CLI

Copy the [example](crates/js/examples/config.mjs) to a private file outside
the checkout. Set your gateway host, token and any required `pathPrefix`.
Only run trusted scripts. The example requests a dual-stack TUN and two
loopback proxies. Remove the `inbound.tun(...)` call for proxy-only use.

```sh
cargo build --locked --release -p dandelion
target/release/dandelion --check -c ~/config.mjs
sudo target/release/dandelion -c ~/config.mjs
```

`--check` checks JavaScript module syntax only. Setup, gateway resolution
and platform checks run when the client starts. For proxy-only use on
unprivileged ports, omit `sudo`.

Load [IP lists](crates/js/README.md#ip-lists) with `ipList.open("./data/ips.txt")`
and [country databases](crates/js/README.md#geoip) with
`geoip.open("./data/country.mmdb")`. Absolute paths work too. The CLI changes
its working directory to the script's directory before setup. Only
automatic downloads use the cache, shared across scripts for the same user.
Running the CLI with `sudo` uses root's own cache, even when `sudo` preserves
your home directory.

| Platform | Default cache directory |
| --- | --- |
| Linux | `$XDG_CACHE_HOME/dandelion` or `~/.cache/dandelion` |
| Linux (root) | `/var/cache/dandelion` |
| macOS | `~/Library/Caches/Dandelion` |
| macOS (root) | `/var/root/Library/Caches/Dandelion` |
| Windows | `%LOCALAPPDATA%\Dandelion\Cache` |
| Docker | `/var/cache/dandelion` |
| Snap | `$SNAP_USER_COMMON/cache` (including root), falling back to `$SNAP_COMMON/cache` |

Linux TUN requires `/dev/net/tun` and `CAP_NET_ADMIN`. Linux installs
connected routes for the two Fake IP prefixes. On macOS, run as root
to create a `utun` device. The CLI adds missing IPv4 and IPv6 prefix
routes and checks that both use the new device before registering DNS.

On Windows 10 (version 2004 or later) or Windows 11, extract the full
client ZIP into a trusted directory. Run `.\dandelion.exe -c .\config.mjs`
from an elevated terminal for TUN. The client loads `wintun.dll` only
from beside the executable. The ZIP includes the matching [Wintun
0.14.1](https://www.wintun.net/) DLL and `WINTUN-LICENSE.txt`. For a
source build, copy the DLL for your executable's architecture there yourself.
Proxy-only use and `--check` need neither Wintun nor elevation.
Wintun installs its driver as needed. The CLI checks the connected routes
to both TUN DNS addresses before configuring DNS. Ctrl+C or Ctrl+Break
closes the adapter and leaves the driver installed.

Choose prefixes that do not overlap your networks. The CLI leaves the
default route, firewall and IP forwarding settings alone.

The CLI asks the client SDK for a DNS snapshot before evaluating the
script on each startup or restart. On Linux the SDK reads
non-loopback upstreams from `/etc/resolv.conf`. If that file lists the
systemd-resolved stub at `127.0.0.53`, only the upstreams in
`/run/systemd/resolve/resolv.conf` are eligible. macOS uses `libresolv`.
On Windows the SDK uses IP Helper to find the IPv4 and IPv6 default
interfaces with the lowest combined route and interface metrics. It takes
plain DNS servers from these interfaces, skipping local stubs and scoped
IPv6 addresses. These snapshots do not preserve split or encrypted DNS.
If no snapshot is available, replace `dns.system()` in the example with
`dns.udp({ servers: ["192.0.2.1"] })` using a reachable upstream address.
Avoid local stubs that forward back to the TUN. On restart the CLI withholds
the entire system DNS snapshot if any server matches a previous TUN DNS
address. If setup uses system DNS, the CLI also checks it against the new
TUN DNS addresses before creating the device. Scripts using only explicit
upstreams can restart with system DNS manually pointed at the TUN.

Both optional host features default to off. If a request fails the CLI
warns and continues. Other startup errors cause an immediate exit on
first launch. After a network change, the CLI retries the entire startup
sequence, including listener binding, TUN creation and route checks.
It waits three seconds after each failure until startup succeeds or
the user stops the client.

- `inbound.tun({ trySetupDNS: true })` requests temporary DNS on the TUN.
  On Linux the CLI assumes systemd-resolved handles DNS only when
  `127.0.0.53` is the sole nameserver in `/etc/resolv.conf` and the SDK
  found usable upstream addresses. This heuristic applies even if the
  script uses `dns.udp`. Mixed nameservers disable automatic setup.
  The CLI logs its decision and, when eligible, asks systemd-resolved
  over the system D-Bus to set the TUN's DNS server and routing domain
  `~.`. The CLI calls `RevertLink` before closing the TUN on a normal
  stop or restart. Removing the interface also clears per-link settings.

  On macOS the CLI registers a temporary DNS service with SystemConfiguration
  for all domains. The CLI removes the entry before closing the TUN.
  The temporary entry also expires if the process dies. Existing Wi-Fi
  and Ethernet settings stay intact. Changes can take time to propagate.
  More specific domain resolvers and apps using their own DNS may bypass it.
  To test routing without switching system DNS, leave `trySetupDNS` off
  and query the logged address directly, e.g. `dig @198.18.0.2 example.org`.

  On Windows the CLI sets IPv4 and IPv6 DNS on the Wintun adapter and
  gives it interface metric 1. Windows can still query other adapters.
  The CLI clears its DNS settings before closing Wintun on stop or restart.
  It leaves the DNS settings of physical adapters unchanged.

  If setup is skipped or fails, use either logged TUN DNS address manually
  while the interface is running and restore the previous settings on exit.
  Applications that bypass this DNS can bypass domain routing.
- `return { route, tryMonitorNetworkChange: true }` requests automatic
  restarts. On Linux the CLI listens for kernel notifications through
  rtnetlink and compares the lowest-metric non-source-specific IPv4 and
  IPv6 defaults in the main table, their gateways and stable addresses.
  On macOS it watches the primary services, interfaces, routers, IPv4
  addresses and IPv6 /64 prefixes via SystemConfiguration. On Windows,
  IP Helper notifications trigger a comparison of the default interfaces,
  next hops, IPv4 addresses and IPv6 /64 prefixes. All three platforms
  coalesce notifications for one second. DNS-only changes and
  policy routing are outside this check. On a change, active connections
  close and the CLI reruns the original script with fresh DNS and Fake IP
  state. If both default routes disappear it waits for one to return.
  Applications may still cache old addresses between runs.

### Docker

For proxy-only use, remove `inbound.tun(...)` from the example and bind HTTP
and SOCKS5 to `0.0.0.0:8080` and `0.0.0.0:1080` inside the container. Publish
the ports on host loopback and keep the container on a trusted network.
If Docker only provides a loopback DNS stub, set a reachable upstream with
`dns.udp`. The image runs as UID 65532 by default. To read a private config
as its owner, run this as a non-root user.

```sh
docker run --rm --user "$(id -u):$(id -g)" \
  -v "$HOME/config.mjs:/etc/dandelion/config.mjs:ro" \
  -p 127.0.0.1:8080:8080/tcp -p 127.0.0.1:1080:1080/tcp \
  ghcr.io/zhuhaow/dandelion:edge
```

The default image user can download IP lists and GeoIP data without a mount. To keep
downloads across container replacements or run downloads with a custom
`--user`, create a directory writable by that user and add
`-v "$HOME/.cache/dandelion:/var/cache/dandelion"` before the image name.
For local files, mount the directory containing `config.mjs`, lists and databases
read-only at `/etc/dandelion` in place of the single-file mount.

For a TUN in the container's network namespace, keep `inbound.tun(...)`
and replace the user option with `--user 0:0 --cap-add NET_ADMIN --device /dev/net/tun`.
This leaves host routing and DNS unchanged.

### Snap

On a fresh install, the service is disabled and the install hook copies
the JS example to a private file.

```sh
sudo snap install dandelion --edge
```

Refreshing from the legacy Rune snap stops the old service. The install
hook only runs on first install. After refreshing, copy the JS example
if you haven't created `config.mjs` yet.

```sh
config=/var/snap/dandelion/common/config.mjs
if [ ! -e "$config" ]; then
  sudo install -m 600 /snap/dandelion/current/config.example.mjs "$config"
fi
```

For both installation paths, edit the script before starting the service.
Only use trusted scripts because the service runs as root. For proxy-only
use, remove the TUN call and skip the `network-control` connection.

```sh
sudoedit /var/snap/dandelion/common/config.mjs
sudo dandelion --check -c /var/snap/dandelion/common/config.mjs
sudo snap connect dandelion:network-control
sudo snap start --enable dandelion.client
```

If snapd blocks the systemd-resolved D-Bus calls, `trySetupDNS` logs a
warning and the client keeps running. Check `sudo snap logs -f dandelion.client`
for the TUN DNS addresses to use manually while the client is running.

## Gateway

### Build from source

Run these commands from the repository root with stable Rust. On macOS,
building the client also requires Xcode and libclang.

```sh
cargo build --locked --release -p dandelion-gateway
```

### Configuration

Copy the [example configuration](apps/gateway/gateway.example.toml) to a private
file. Set a unique token for each user and configure ACME or a certificate and
private key. Relative paths resolve from the configuration file's directory.
For a downloaded archive, use the extracted executable in the commands below.

```sh
target/release/dandelion-gateway --check -c /path/to/gateway.toml
target/release/dandelion-gateway -c /path/to/gateway.toml
```

The optional reverse proxy serves HTTP/1.1, HTTP/2 and WebSocket requests
on the gateway's TCP listener. HTTP/3 is reserved for Dandelion.

### Docker

`ghcr.io/zhuhaow/dandelion-gateway:edge` contains the same Linux binary as
the corresponding `amd64` or `arm64` release archive. The image runs as UID
65532 by default. Run the following commands from the repository root as a
non-root user. The container will use your UID and GID to read private files
and write ACME state outside the checkout.

```sh
example="$PWD/apps/gateway/gateway.example.toml"
mkdir -p "$HOME/.dandelion/config" "$HOME/.dandelion/data"
cd "$HOME/.dandelion"
if [ ! -e config/gateway.toml ]; then
  install -m 600 "$example" config/gateway.toml
fi
```

Edit `config/gateway.toml` to set your user tokens and domain. Change the
top-level `listen` to `"0.0.0.0:8443"` and set `cache_dir` under `[tls]` to
`"/var/lib/dandelion/acme"`. Keep `data/` across container upgrades. Public
TCP port 443 must reach the gateway for ACME validation. QUIC uses UDP 443.

```sh
docker run -d --name dandelion-gateway --restart unless-stopped \
  --user "$(id -u):$(id -g)" \
  -p 443:8443/tcp -p 443:8443/udp \
  -v "$PWD/config:/etc/dandelion:ro" \
  -v "$PWD/data:/var/lib/dandelion" \
  ghcr.io/zhuhaow/dandelion-gateway:edge
```

For manual TLS, put the certificate and key in `config/`, use relative paths
in the manual `[tls]` section and omit the `data/` mount.

### Snap

Install the `edge` channel on an amd64 or arm64 Linux host with snapd.
For a private listing, first run `sudo snap login` with an account that has
access. The first install creates a private configuration file and leaves
the service disabled. Set a token and TLS domain before starting it.

```sh
sudo snap install dandelion-gateway --edge
sudoedit /var/snap/dandelion-gateway/common/gateway.toml
sudo dandelion-gateway --check
sudo snap start --enable dandelion-gateway
```

The gateway listens directly on TCP and UDP port 443 by default. Both the
Snap command and service use `/var/snap/dandelion-gateway/common/gateway.toml`
without a separate `-c` argument. This directory also holds the default ACME
cache across revisions. For manual TLS, put the certificate and key there,
restrict the private key to mode `0600` and use relative paths.
Snap updates restart the service and interrupt active connections.
After a rollback, check `snap services dandelion-gateway` and run the start
command again if the service is disabled.

```sh
sudo snap restart dandelion-gateway  # apply configuration changes
sudo snap logs -f dandelion-gateway
```

## Development

```sh
cargo fmt --all -- --check
cargo clippy --workspace --locked --all-targets --all-features -- -D warnings
cargo test --workspace --locked -- --include-ignored
```

To package snaps, put the amd64 and arm64 Linux musl archives for the
selected app in `dist/`. Run with `snap` and `squashfs-tools` installed.

```sh
GITHUB_SHA=$(git rev-parse HEAD) bash .github/scripts/build-snap.sh client
GITHUB_SHA=$(git rev-parse HEAD) bash .github/scripts/build-snap.sh gateway
```

CI repackages the same static binaries for Docker and Snap after checks
and builds pass on `main`. Each snap has a separate Actions secret.
If a secret is missing, CI skips only that snap's upload.

| Snap | Actions secret |
| --- | --- |
| `dandelion` | `CLIENT_SNAPCRAFT_STORE_CREDENTIALS` |
| `dandelion-gateway` | `SNAPCRAFT_STORE_CREDENTIALS` |

For a registered snap, use [Snapcraft export-login](https://ubuntu.com/docs/snapcraft/9/reference/commands/export-login/)
and the authenticated GitHub CLI to create or rotate the secret. Use the
matching name and secret from the table. The credential covers all channels
for this snap. CI publishes only to `edge`.

```sh
(
  set -e
  dir=$(mktemp -d)
  trap 'rm -f "$dir/login" && rmdir "$dir"' EXIT
  snapcraft export-login "$dir/login" --snaps=dandelion \
    --acls=package_access,package_push,package_release
  gh secret set CLIENT_SNAPCRAFT_STORE_CREDENTIALS < "$dir/login"
)
```

The previous Rune-based client and its packaging are archived on
[`legacy/rune`](https://github.com/zhuhaow/dandelion/tree/legacy/rune).

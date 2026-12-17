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
| [apps/gateway](apps/gateway) | `dandelion-gateway` | Gateway executable, TLS management and optional reverse proxy |

The [client integration guide](crates/js/README.md) and
[example script](crates/js/examples/config.mjs) describe the host application
interface. The host supplies the TUN device and manages system DNS and network
changes.

## Gateway

[Download the edge pre-release](https://github.com/zhuhaow/dandelion/releases/tag/edge)
for Linux (static musl), macOS or Windows. Choose `amd64` for Intel/AMD or
`arm64` for ARM64, including Apple Silicon. Each archive contains the executable,
`gateway.example.toml` and `LICENCE`. Linux hosts need system CA certificates
for ACME and HTTPS upstreams. The macOS and Windows downloads are unsigned.

CI updates `edge` in place after the checks and all six builds succeed on
`main`. Verify your download against `SHA256SUMS` from the same build.
Run `dandelion-gateway --version` to see the source commit in an edge build.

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

## Development

```sh
cargo fmt --all -- --check
cargo clippy --workspace --locked --all-targets --all-features -- -D warnings
cargo test --workspace --locked -- --include-ignored
```

The previous Rune-based client and its packaging are archived on
[`legacy/rune`](https://github.com/zhuhaow/dandelion/tree/legacy/rune).

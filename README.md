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

Run these commands from the repository root with stable Rust. On macOS,
building the client also requires Xcode and libclang.

```sh
cargo build --locked --release -p dandelion-gateway
```

Copy the [example configuration](apps/gateway/gateway.example.toml) to a private
file. Set a unique token for each user and configure ACME or a certificate and
private key. Relative paths resolve from the configuration file's directory.

```sh
target/release/dandelion-gateway --check -c /path/to/gateway.toml
target/release/dandelion-gateway -c /path/to/gateway.toml
```

The optional reverse proxy serves HTTP/1.1, HTTP/2 and WebSocket requests
on the gateway's TCP listener. HTTP/3 is reserved for Dandelion.

## Development

```sh
cargo fmt --all -- --check
cargo clippy --workspace --locked --all-targets --all-features -- -D warnings
cargo test --workspace --locked -- --include-ignored
```

The previous Rune-based client and its packaging are archived on
[`legacy/rune`](https://github.com/zhuhaow/dandelion/tree/legacy/rune).

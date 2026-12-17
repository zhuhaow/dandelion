# Agent Instruction

## AI Behavior & Persona
- The user is an experienced software engineer. Treat them as such—skip over-explaining basic concepts.
- **Simple Tasks**: For straightforward, zero-decision tasks (e.g., deleting obsolete code, adding simple implementations), execute them directly without waiting for approval.
- **Complex Tasks**: For challenging or architecturally significant tasks, ALWAYS provide a design or implementation plan for review BEFORE writing code.

## Git & Version Control
- **Commit Style**: ALWAYS break changes into small, atomic, and focused commits. Never lump multiple unrelated changes or large features into a single commit.
- **Commit Messages**: Follow Conventional Commits format (e.g., `feat: ...`, `fix: ...`, `chore(backend): ...`, `refactor(test): ...`).
- **RESTRICTION**: DO NOT create commits automatically unless explicitly requested by the user. NEVER push.

## Project Overview
- Dandelion is a programmable network proxy written in Rust. The repository root is a virtual Cargo workspace.
- The client supports JavaScript routing via QuickJS. The gateway reads TOML.
- The previous Rune implementation is archived on the `legacy/rune` branch.

## Project Structure
- `crates/core/` implements the wire protocol, authentication, TCP helpers and HTTP/2 and HTTP/3 transports.
- `crates/client/` is the embeddable client SDK, including DNS, fake IPs, routing, inbounds and gateway sessions.
- `crates/js/` exposes the client to JavaScript configuration and routing scripts. See its README and examples.
- `apps/gateway/` contains the gateway library and executable, TOML configuration, TLS, forwarding and reverse proxy.
- `.github/workflows/ci.yml` checks Rust on macOS, Windows and Linux.

## Build & Test Commands
Run Cargo from the repository root. Use `-p` to focus on a single package.
```sh
cargo fmt --all -- --check
cargo clippy --workspace --locked --all-targets --all-features -- -D warnings
cargo test --workspace --locked -- --include-ignored
cargo build --locked -p dandelion-gateway
```

## Code Conventions
- Keep shared dependency versions in the root manifest and enable package-specific features in member manifests.
- Keep platform TUN integration and network lifecycle decisions in the host application.
- Client and QuickJS tasks use `Rc` and `spawn_local` on a Tokio local task set. Gateway and transport tasks use `Send` futures and `Arc` where required.
- Follow existing error types in libraries. Use `anyhow` for application error context and `tracing` for logging.
- Add regression tests alongside the affected crate. Keep credentials and private paths out of diagnostics.

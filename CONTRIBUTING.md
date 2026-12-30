# Contributing to portctl

Use stable Rust. From the repository root, run the same checks as CI.

```sh
cargo fmt --all -- --check
cargo clippy --locked -- -D warnings
cargo test --locked
cargo build --release --locked
```

## Testing local state

Use a disposable home and config directory for CLI experiments. Set
`PORTCTL_CONFIG_DIR`, `PORTCTL_REGISTRY_DIR` and `PORTCTL_TUNNEL_CONFIG`
inside the fixture. Default paths can import a legacy registry from the home
directory. Do not use a personal registry for concurrency tests.

Use simulated process and tunnel commands for failure cases. Never send a
signal to an unrelated listener or change live DNS during a test.

## Project layout

- `src/main.rs` defines the commands. Keep script output separate from diagnostics.
- `src/registry.rs` and `src/allocator.rs` manage state and port selection.
- `src/detector.rs` resolves a project name. `src/runner.rs` passes the port to a child.
- `src/probe.rs`, `src/killer.rs` and `src/doctor.rs` inspect the local system.
- `src/tunnel.rs` manages optional Cloudflare routes.

Include a regression test with behavior changes. Update the CLI reference,
[website](website/README.md) and [changelog](CHANGELOG.md) when commands change.

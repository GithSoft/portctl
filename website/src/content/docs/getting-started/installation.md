---
title: Installation
description: Install a release or build the CLI from a checkout.
---

## npm

With Node.js 22.15 or newer, install the CLI globally or run it once with npx.

```sh
npm install -g @githsoft/portctl
npx @githsoft/portctl --version
```

Keep the `@githsoft/` scope. The unscoped package belongs to another project.
The package bundles the four release binaries and works with `--ignore-scripts`.
It supports macOS on Apple Silicon and Intel, Linux x86-64 with glibc and
Windows x86-64.

## Standalone binary

Choose the archive for your machine from [GitHub Releases](https://github.com/GithSoft/portctl/releases/latest).
Releases include macOS on Apple Silicon and Intel, Linux x86-64 with glibc
and Windows x86-64. Compare the archive's SHA-256 with the matching
`.sha256` file, extract it and place the executable on your `PATH`.

## Build the current source

Use a current stable Rust toolchain.

```sh
git clone https://github.com/GithSoft/portctl.git
cd portctl
cargo install --path . --locked
```

## Check the installed binary

```sh
portctl --version
portctl --help
```

The v2.1.0 release lacks `wait`, `rename` and `delete`. Use the help output
to see which commands are available. See the [quickstart](/getting-started/quickstart/)
for a local test.

## Optional tools

- Git provides a fallback project name from the origin URL.
- Listener details and process termination use `lsof`. Some platforms lack it.
- Public routes require a configured [Cloudflare Tunnel](/guides/cloudflare-tunnel/).

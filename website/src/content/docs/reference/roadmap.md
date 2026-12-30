---
title: Roadmap
description: Local port management, Git worktrees, service groups and integrations.
---

Use [release notes](https://github.com/GithSoft/portctl/releases) to check which features your installation supports.

## 2.2 · Local ports

[v2.2.0](https://github.com/GithSoft/portctl/releases/tag/v2.2.0) added TCP and HTTP
readiness checks, rename and delete, and JSON output for common commands.
Concurrent assignments share a registry lock. Invalid state and failed writes
return errors. The CLI refuses to stop an ambiguous listener.

## 2.3 · Git worktrees

The [worktree milestone](https://github.com/GithSoft/portctl/issues/28) ships
with 2.4. Linked checkouts get separate ports. Switching branches in place
keeps the mapping. Use `--shared` to access the primary mapping.
Preview stale entries with `portctl worktree cleanup` before applying changes.
Cleanup never stops a process.

## 2.4 · Service groups

Declare a [group of services](https://github.com/GithSoft/portctl/issues/29)
in `portctl.toml`. Start the group, inspect assigned ports and restart one
service without moving the others. Keep logs and process state local.

## Integrations

- Cloudflare Tunnel checks cover command order, restart failures and retries
  with simulated macOS launchd and Linux systemd commands.
- [MCP evaluation](https://github.com/GithSoft/portctl/issues/30) · Use the CLI
  with structured output for now. Revisit a local adapter when a client needs
  scoped access without a shell.

Hosted dashboards, additional tunnel providers and an HTTPS proxy are outside
the current plan.

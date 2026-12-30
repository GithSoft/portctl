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

## 2.3 & 2.4 · Git worktrees and service groups (shipped)

[v2.4.0](https://github.com/GithSoft/portctl/releases/tag/v2.4.0) shipped both
milestones together:

- **Git worktrees ([#28](https://github.com/GithSoft/portctl/issues/28)):**
  Linked checkouts get separate ports (`<name>@wt-<id>`). Switching branches in
  place keeps the mapping. Use `--shared` to access the primary mapping.
  Preview stale entries with `portctl worktree cleanup` before applying changes.
  Cleanup never stops a process.
- **Service groups ([#29](https://github.com/GithSoft/portctl/issues/29)):**
  Declare a group of services in `portctl.toml`. Start the group, inspect
  assigned ports, read bounded logs, and restart one service without moving
  the others. Keep logs and process state local.

## Integrations

- Cloudflare Tunnel checks cover command order, restart failures and retries
  with simulated macOS launchd and Linux systemd commands.
- **MCP evaluation ([#30](https://github.com/GithSoft/portctl/issues/30)):**
  Decision recorded in `docs/mcp-decision.md` — keep the CLI with structured
  `--json` output for now and revisit a local adapter only if a non-shell
  client needs scoped access.

Hosted dashboards, additional tunnel providers and an HTTPS proxy are outside
the current plan.

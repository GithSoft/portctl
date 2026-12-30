---
title: Roadmap
description: Release checks and plans for worktrees and multi-service projects.
---

The goal is to run several local projects on one machine with predictable TCP ports.
A developer should be able to stop a server, restart it tomorrow and use the same
address. Scripts should be able to look up that address and wait for a response.

## 2.2 · Local port management

[v2.2.0](https://github.com/GithSoft/portctl/releases/tag/v2.2.0) includes
`wait`, `rename` and `delete`. The same binaries ship in
[`@githsoft/portctl`](https://www.npmjs.com/package/@githsoft/portctl).
Release checks cover the following behavior.

- Start 20 concurrent assignments for distinct names in an empty registry.
  All 20 mappings must survive with distinct ports. Repeating one name must reuse its port.
- Preserve unreadable or malformed state and report failed writes.
- Identify listeners by address and process. Refuse an ambiguous stop.
- Report failures during tunnel setup and explain what may already have changed.
- Cover machine-readable output and the quickstart with repeatable checks.

## 2.3 · Separate worktrees

Give a [linked Git worktree](https://github.com/GithSoft/portctl/issues/28)
its own assignment while preserving the primary checkout's
existing port. Keep the assignment stable across branch switches in the same worktree.
Preview stale entries before removing them. Never stop a process during cleanup.

## 2.4 · Multiple services per project

Design an optional [`portctl.toml`](https://github.com/GithSoft/portctl/issues/29)
for service names, preferred ports and environment
variable names. A checkout should be able to request a web port and an API port
together. If either fails, preserve the previous group. Keep machine-specific state
out of version control.

## Later · Integrations

Test the Cloudflare workflow across supported service managers. Consider an
[MCP adapter](https://github.com/GithSoft/portctl/issues/30) if users need
capabilities beyond shell commands and structured output.
A hosted dashboard, additional tunnel providers and an HTTPS proxy are outside
the current plan.

These milestones describe intended scope. Check `portctl --help` and the
[release notes](https://github.com/GithSoft/portctl/releases) for shipped behavior.

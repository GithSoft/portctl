# Changelog

## [2.4.0] - 2026-12-31

### Added

- Isolate linked Git worktrees automatically using Git metadata (`<name>@wt-<id>`
  keys and deterministic port namespaces) with `--shared`, `--worktree-offset`,
  `--range`, `portctl worktree info`, and conservative `portctl worktree cleanup`
  (preview by default; `--apply` removes only verified stale entries and never
  stops processes).
- Manage multiple local services from an explicit `portctl.toml` manifest with
  `portctl project assign`, `start`, `stop`, `restart`, `status`, `ports`, and
  `logs`, including upfront manifest validation, atomic group port allocation
  with rollback on launch failure, OS process identity verification on stop,
  and protected bounded local logs.
- Recorded the MCP evaluation decision in `docs/mcp-decision.md` (keep the CLI
  with structured `--json` output as the agent interface and defer a separate
  MCP adapter).

### Changed

- Expanded Cloudflare Tunnel test coverage for command order, restart failures,
  and simulated macOS `launchd` and Linux `systemd` service manager commands.
- Kept primary Git checkouts, non-Git directories, and existing single-service
  commands backward compatible.

## [2.2.0] - 2026-12-30

### Added

- Wait for TCP or HTTP readiness with `portctl wait`.
- Rename a registration without changing its port, or remove it with `delete`.
- Read structured output from `get`, `assign` and `check` with `--json`.

### Changed

- Serialize concurrent allocations and reject conflicting fixed-port requests.
- Report malformed registry data and failed writes during updates.
- Show multiple listeners and refuse to stop an ambiguous target.
- Return a failing exit status when a child exits by signal or a tunnel operation fails.
- Prevent deletion of exposed mappings until their routes have been removed.
- Use a shared registry lock. Stop earlier portctl writers before upgrading.
- Require archive checksum verification in the shell and PowerShell installers.
- Verify that the Unix binary runs before installation and restore the previous
  binary if the installed copy fails to start.
- Reject symlinked tunnel configurations. Updating a system configuration
  requires permission to replace the file in its directory.
- Stop `assign --domain` if the assignment changes before tunnel setup.

## [2.1.0] - 2026-10-25

- Added `kill`, `doctor`, `unexpose` and shell completions.
- Introduced advisory file locks and the tunnel provider interface.

## [2.0.0] - 2026-10-25

- Rewrote the CLI in Rust with a local JSON registry and atomic file replacement.
- Added project detection, port assignment, socket checks and child process execution.
- Added integration with locally managed Cloudflare tunnels.

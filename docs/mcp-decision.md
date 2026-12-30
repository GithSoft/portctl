# Agent access to local ports

Decision for [#30](https://github.com/GithSoft/portctl/issues/30) · Keep the CLI as the agent interface. Defer an MCP adapter.

An agent with shell access can run these commands in its checkout.

| Task | Command |
| --- | --- |
| Identify the checkout and effective name | `portctl worktree info --json` |
| Allocate or reuse a port | `portctl assign api --json` |
| Look up the assignment without allocating | `portctl get api --json` |
| Check a service before running tests | `portctl wait api -m http --path /health -t 20 --json` |
| Inspect a group of services | `portctl project status --json` |
| Look up assigned ports for a manifest project | `portctl project ports --json` |

Services declared in `portctl.toml` are registered under `<project>:<service>`
(for example `demo:api`), so single-service commands such as `portctl wait demo:api`
or `portctl get demo:api` can target them directly.

An assignment records a number. Only a listening process holds the socket.
Keep the mapping across restarts. Ask before deleting it, stopping a process,
running code from a manifest or exposing a service.

The gap is a client that allows local tools but forbids shell execution.
The current issue tracker has no concrete workflow that requires such a client.
Reopen the decision with a client name, a reproducible task and its permission
constraints.

If needed, prototype a separate local stdio adapter with read-only lookup and
status for a user-selected checkout. Return service names, ports and state.
Exclude environment values, logs, paths, process arguments and tunnel credentials.
Reject requests outside the chosen checkout and treat project files as untrusted.
Test scope isolation, malformed input, redaction and CLI version mismatches.

The adapter would need its own installation instructions, client configuration,
protocol compatibility checks and a supported CLI version range. Keep those
costs outside the core binary until a client needs them.

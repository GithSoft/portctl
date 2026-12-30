---
title: Scripting and agents
description: Use the CLI from shell scripts, CI jobs and coding agents.
---

Use the same CLI from a terminal or an agent with shell access. There is
no built-in MCP server. Check `portctl <command> --help` for supported flags.

## Get one port

```sh
set -e
portctl assign api >&2
port=$(portctl get api)
printf 'http://127.0.0.1:%s\n' "$port"
```

Plain `get` prints the port number and fails for an unknown name.
Use `portctl list --json` to read the full registry or `portctl doctor --json`
for diagnostics. Treat the registry as local project data and avoid posting
its contents to public logs.

## Wait before running tests

Start the server separately and run the following from the project directory.

```sh
portctl wait -m http --path /health -t 20 --json && npm test
```

A TCP connection only confirms that a socket accepted a connection.
HTTP mode requires a 2xx or 3xx response. A redirect to a login page
also qualifies, so choose a dedicated readiness endpoint.

Run commands from the target checkout. In 2.4, linked Git worktrees get
separate assignments automatically. Use `portctl worktree info --json`
to check the name before running a script.

Use `portctl project status --json` to inspect a service group. Review
`portctl.toml` before starting it. Keep process termination and public
exposure out of unattended setup scripts.

See [the MCP decision](https://github.com/GithSoft/portctl/blob/main/docs/mcp-decision.md)
for the client requirements that would justify a separate adapter.

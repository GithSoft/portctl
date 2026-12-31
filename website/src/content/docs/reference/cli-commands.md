---
title: CLI reference
description: Look up local ports, run commands, check readiness and manage registrations.
---

Use `portctl --help` to list commands and `portctl <command> --help` for flags.
This page covers v2.4.x. Run `portctl --version` to check your installation.

## Assign and look up ports

| Command | Behavior |
| --- | --- |
| `portctl assign [name]` | Allocate a port or reuse a saved mapping |
| `portctl get [name]` | Print the assigned number, failing if unknown |
| `portctl list [--json]` | List registrations. The text table includes socket status |
| `portctl sync` | Write the merged registry to the local compatibility file |

v2.2.0 adds `--json` to `assign`, `get` and `check`.
Use the exit status to distinguish success from failure. On success, `get`
returns a registration object and `assign` includes an `is_new` flag.
The `check` result includes a `listeners` array.

Without a name, `assign` and `get` use the [current project](/reference/architecture/).
Use `--fixed` with `--scope local` to record a machine service.

```sh
portctl assign api
portctl assign redis --fixed 6379 --scope local --desc "Local cache"
portctl get api
```

The `--domain` option on `assign` attempts public exposure. Leave it out
for local development.

## Run a server

```sh
portctl run -- npm start
portctl env -e
portctl env -w
```

`run` starts the command with `PORT` set. The command must read the variable.
`env -e` prints a shell export. `env -w` writes `PORT` in the working directory's
`.env` or `.env.local` when a Next.js configuration is detected.
Both commands can allocate a port on first use.

## Inspect and wait

```sh
portctl check api
portctl check 4001
portctl wait api -t 15
portctl wait api -m http --path /health -t 20 -i 250 --json
```

`check` and `wait` accept a name, a port or the current project by default.
`wait` probes IPv4 loopback. It defaults to TCP, a 30-second timeout
and a 250 ms polling interval. HTTP mode sends GET to `/` unless you set
`--path`. Responses in the 200–399 range count as ready.

See [listener safety](/guides/process-hunter/) before using `portctl kill <target>`.

## Maintain the registry

| Command | Behavior |
| --- | --- |
| `portctl rename old new [--shared] [--json]` | Change the registry key and keep the port |
| `portctl delete name [--shared] [--json]` | Remove the mapping. Alias available as `remove` |
| `portctl worktree info [--shared] [--worktree-offset N] [--range START-END] [--json]` | Show Git worktree identity, effective key, and port namespace |
| `portctl worktree cleanup [--apply] [--json]` | Preview stale linked-worktree entries, or remove verified stale ones with `--apply` |
| `portctl doctor [--json]` | Inspect local state and permissions |
| `portctl doctor --fix` | Attempt permission repairs and refresh the export |
| `portctl completion zsh` | Print a completion script |

`rename` and `delete` apply to project mappings. They leave fixed services
created with `--fixed --scope local` in place. A rename keeps project and
worktree metadata intact, so automatic lookup can still use the old package
name. Removing a mapping leaves processes running. Run `portctl unexpose name`
before deleting a mapping with a tunnel.

## Git worktree isolation

Inside a linked Git worktree, name-based commands automatically scope plain
names as `<name>@wt-<id>` and derive an isolated namespace slot (default offset
`100`, range `4100–4999`, slot size `10`). Primary checkouts and non-Git
directories keep their unscoped names.

| Option / env var | Effect |
| --- | --- |
| `--shared` / `PORTCTL_SHARED=1` | Opt out and resolve the unscoped shared key/range |
| `--worktree-offset <N>` / `PORTCTL_WORKTREE_OFFSET` | Shift the linked-worktree namespace start |
| `--range <START-END>` / `PORTCTL_PORT_RANGE` | Strictly override the allocation range (below `--fixed`) |
| `PORTCTL_WORKTREE_RANGE_SIZE` | Preferred slot size per linked worktree (default `10`) |

```sh
portctl worktree info --json
portctl assign api --worktree-offset 1000
portctl run --shared -- npm start
portctl worktree cleanup          # preview only
portctl worktree cleanup --apply  # remove verified stale entries
```

`worktree cleanup` defaults to a read-only preview. With `--apply`, it locks
the registry, re-evaluates candidates, never stops any process, and keeps
active, live, tunnel-exposed, locked, and unverifiable entries.

## Multi-service projects

Declare a group of local services in `portctl.toml` in the project directory:

```toml
project = "demo"

[services.api]
command = ["node", "server.js"]
cwd = "api"
port_env = "API_PORT"
preferred_port = 4001

[services.web]
command = ["npm", "run", "dev"]
```

| Command | Behavior |
| --- | --- |
| `portctl project assign [services...] [--json]` | Atomically allocate or reuse ports for declared services |
| `portctl project start [services...] [--json]` | Validate manifest, allocate ports, and start foreground services |
| `portctl project stop [services...] [--json]` | Verify OS process identity and stop managed services |
| `portctl project restart [services...] [--json]` | Restart selected services while preserving ports and other services |
| `portctl project status [services...] [--json]` | Read-only inspection of ports, running state, and PIDs |
| `portctl project ports [services...] [--json]` | Read-only map of assigned `service -> port` values |
| `portctl project logs <service> [-n LINES] [--bytes N] [--json]` | Read bounded trailing local logs for one service |

All `project` subcommands accept `-f, --file <path>` and `--shared` (plus
`--worktree-offset` and `--range` on `assign`, `start`, and `restart`).
Invalid manifests fail before any port is allocated or any command executes.
Failed group launches roll back newly started processes and new port mappings.

## Optional public access

`portctl expose api -d api.example.com` adds a route.
`portctl unexpose api` removes the ingress rule. Read the
[Cloudflare guide](/guides/cloudflare-tunnel/) before changing public access.

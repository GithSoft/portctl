---
title: CLI reference
description: Look up local ports, run commands, check readiness and manage registrations.
---

Use `portctl --help` to list commands and `portctl <command> --help` for flags.
This page covers v2.2.0. The v2.1.0 release lacks `wait`,
`rename` and `delete`.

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
| `portctl rename old new [--json]` | Change the registry key and keep the port |
| `portctl delete name [--json]` | Remove the mapping. Alias available as `remove` |
| `portctl doctor [--json]` | Inspect local state and permissions |
| `portctl doctor --fix` | Attempt permission repairs and refresh the export |
| `portctl completion zsh` | Print a completion script |

`rename` and `delete` apply to project mappings. They leave fixed services
created with `--fixed --scope local` in place. A rename keeps project metadata
intact, so automatic lookup can still use the old package name. Removing a
mapping leaves processes running. Run `portctl unexpose name` before deleting
a mapping with a tunnel.

## Optional public access

`portctl expose api -d api.example.com` adds a route.
`portctl unexpose api` removes the ingress rule. Read the
[Cloudflare guide](/guides/cloudflare-tunnel/) before changing public access.

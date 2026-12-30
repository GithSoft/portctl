# portctl

Assign a local TCP port to a project and reuse it on every run.
`portctl` stores the mapping on disk and passes `PORT` to your command.
Local use requires no background service.

## Install

With Node.js 22.15 or newer, install globally or run once with npx.

```sh
npm install -g @githsoft/portctl
npx @githsoft/portctl --version
```

Keep the `@githsoft/` scope. The unscoped npm package belongs to another project.
For a standalone binary, see [GitHub Releases](https://github.com/GithSoft/portctl/releases/latest)
or run `cargo install --path . --locked` from this checkout.

## Try it

From a project directory, start a server with Python 3 and a POSIX shell:

```sh
portctl run -- sh -c 'exec python3 -m http.server "$PORT" --bind 127.0.0.1'
```

In a second terminal, from the same directory:

```sh
portctl get                         # Print the assigned port
portctl check                       # Inspect the listener
curl -I "http://127.0.0.1:$(portctl get)/"
```

Stop the server with Ctrl-C. Run the first command again to reuse the port.
If the application already reads `PORT`, use `portctl run -- npm start` directly.

## Common commands

| Command | Effect |
| --- | --- |
| `portctl assign api` | Allocate a port or reuse the existing mapping |
| `portctl get api` | Print the port or fail if the name is unknown |
| `portctl assign redis -f 6379 -s local` | Record a fixed service on this machine |
| `portctl list --json` | Print the registry as JSON |
| `portctl env -e` | Print a shell export for the current project |
| `portctl worktree info` | Show detected Git worktree identity and port namespace |
| `portctl worktree cleanup` | Preview stale linked-worktree entries (`--apply` to remove) |
| `portctl project start` | Allocate ports and start services declared in `portctl.toml` |
| `portctl project status --json` | Inspect service ports, PIDs, and running state |
| `portctl project stop` | Stop managed project services cleanly |
| `portctl doctor` | Check the registry and local configuration |

Run `portctl --help` to see the commands in your installed version.

## How assignment works

- Automatic allocation searches ports 4000–4999. The default registry lives
  in `~/.config/portctl/registry/`. An assignment does not reserve a socket.
- Linked Git worktrees get separate ports. Switching branches keeps the
  assignment. Pass `--shared` to use the primary checkout's mapping.
- Optional `portctl.toml` manifests declare multi-service projects managed with
  `portctl project`; single-service commands remain unchanged.
- Listener details and process termination depend on `lsof`.
  Inspect the current owner before using `kill`.

[CLI reference](https://portctl.pages.dev/reference/cli-commands/) ·
[Cloudflare Tunnel](docs/cloudflare-tunnel.md) · [Roadmap](docs/ROADMAP.md) ·
[Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md) · [MIT](LICENSE)

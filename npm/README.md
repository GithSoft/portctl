# @githsoft/portctl

Assign a local TCP port to a project and reuse it on every run.
`portctl` stores the mapping on disk and passes `PORT` to your command with no background service required.

This package bundles prebuilt native `portctl` binaries with zero npm dependencies and no install scripts.

## Requirements

- Node.js `>= 22.15.0`
- One of the bundled platforms:

| Platform | Architecture | Binary |
| --- | --- | --- |
| macOS (`darwin`) | `arm64` | `portctl-darwin-arm64` |
| macOS (`darwin`) | `x64` | `portctl-darwin-x86_64` |
| Linux with glibc (`linux`) | `x64` | `portctl-linux-x86_64` |
| Windows (`win32`) | `x64` | `portctl-windows-x86_64.exe` |

## Install

```sh
npm install -g @githsoft/portctl
```

Or run without installing globally:

```sh
npx @githsoft/portctl --help
```

## Quick start

```sh
portctl run -- npm start
portctl get
portctl check
portctl list --json
portctl doctor
```

On Unix, the launcher replaces itself using `process.execve` when available to preserve native signal and exit semantics. On Windows (or when `process.execve` is unavailable), it falls back to direct `child_process.spawn` without a shell.

## Links

- [Repository](https://github.com/GithSoft/portctl)
- [CLI reference](https://portctl.pages.dev/reference/cli-commands/)
- [License (MIT)](https://github.com/GithSoft/portctl/blob/main/LICENSE)

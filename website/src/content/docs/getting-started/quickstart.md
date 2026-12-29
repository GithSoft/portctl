---
title: Run your first server
description: Start a loopback HTTP server and find its port from another terminal.
---

Use a POSIX shell, Python 3 and [portctl](/getting-started/installation/).
Run this example in an empty directory. Python serves files from that directory.

## Start the server

```sh
mkdir portctl-demo
cd portctl-demo
portctl run -- sh -c 'exec python3 -m http.server "$PORT" --bind 127.0.0.1'
```

The inner shell expands `$PORT` after portctl sets it. If your server reads the
environment directly, use a command such as `portctl run -- npm start` instead.

## Look up its address

Open a second terminal in the same directory.

```sh
portctl get
portctl check
curl -I "http://127.0.0.1:$(portctl get)/"
```

Expect a port number, listener details when available and an HTTP 200 response.
Press Ctrl-C in the first terminal and start the server again. The number should
stay the same. If another process has taken it, inspect the owner before acting.

## Wait in a script

Builds after v2.1.0 include a readiness check. Run this while the server is up.

```sh
portctl wait -m http --path / -t 10 --json
```

A successful result includes `"ready":true`. The default TCP mode only checks
whether a connection succeeds. See the [CLI reference](/reference/cli-commands/).

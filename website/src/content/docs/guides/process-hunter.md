---
title: Inspect and stop listeners
description: Check who owns a TCP port before stopping a local process.
---

## Identify the owner

```sh
portctl check 4001
portctl check api
```

A project name resolves to a saved port. The program listening there may
have changed since the assignment was created. Compare the command, PID,
user and listening address with the server you started. Unix process
details require `lsof` and permission to see the listener.

IPv4 and IPv6 listeners can share a port number. If ownership is unclear,
stop the server from its original terminal or service manager.

## Stop a known process

Prefer Ctrl-C in the server terminal. For a verified development process
on port 4001, use `portctl kill 4001`. On Unix the command attempts SIGTERM
before escalating to SIGKILL. The latter can interrupt writes.

Protected ports include SSH, PostgreSQL, Redis and Docker. Avoid `--force`
in scripts. It bypasses safeguards for sensitive targets.

## Remove a mapping

Builds after v2.1.0 support `portctl delete api`. This removes a registration.
It does not stop a server or clean up a public route. You must remove any
[Cloudflare ingress](/guides/cloudflare-tunnel/) before deleting the mapping.

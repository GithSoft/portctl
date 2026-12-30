---
title: Cloudflare Tunnel
description: Publish and remove a route through a configured local tunnel.
---

Local port management works without Cloudflare. Use this optional integration
only when a service should be reachable through a hostname you control.

## Before you start

Set up a [locally managed Cloudflare Tunnel](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/do-more-with-tunnels/local-management/)
and authorize DNS management for your zone. Install `cloudflared` and configure
its system service. Verify that you can restart it. Review access policies
before adding a hostname. A tunnel alone does not limit access to your team.

Keep credentials outside the project. An existing YAML file needs a tunnel ID,
its credentials file and an ingress list with a final catch-all rule.

```yaml
tunnel: YOUR-TUNNEL-ID
credentials-file: /absolute/path/to/tunnel-credentials.json
ingress:
  - service: http_status:404
```

The CLI checks `PORTCTL_TUNNEL_CONFIG`, then `~/.cloudflared/config.yml`,
then `/etc/cloudflared/config.yml`. Back up the selected file and check
which file the service uses. Symbolic links are rejected. Use a regular file. The
CLI needs permission to create a lock file and replace the YAML in its
directory. If a separate system configuration exists, the CLI also needs
permission to replace it safely. For an administrator-managed file, coordinate
updates with the administrator before changing routes. Do not make the
directory world-writable.

## Add a route

Replace the example hostname with one in your zone. Confirm that the intended
HTTP application is listening on the recorded port before exposing it.

```sh
portctl check api
portctl expose api -d api.example.com
```

This operation edits ingress configuration, requests a DNS route and restarts
the service on supported systems. It may require elevated permissions.
`portctl assign api -d api.example.com` also attempts exposure.

Use one hostname per registered service. Remove the old route before changing
the hostname. If multiple rules point to the same local service, review them
manually before retrying. Tunnel management supports canonical applications
and fixed local services. Imported machine-specific allocations require manual
route management.

## Remove a route

```sh
portctl unexpose api
```

Check the active ingress rules after reloading. Review DNS separately and
remove stale records in Cloudflare when appropriate. Removing the local rule
does not delete a DNS record.

## Recover from a partial change

Check the YAML, DNS record, service status and local registry independently.
A saved hostname can indicate a pending change. It does not prove that the
public route works. Keep the registration until cleanup succeeds. The CLI
blocks deletion when tunnel metadata exists to avoid reusing a published port.
An error can occur after an earlier step has succeeded. Validate the active
configuration with `cloudflared tunnel ingress validate` before retrying.
Restore the backed-up file if necessary and verify the hostname from a client.

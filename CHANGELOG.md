# Changelog

Format: [Keep a Changelog](https://keepachangelog.com). Versions: [SemVer](https://semver.org).

## [0.9.0] - 2026-12-15

### Upgrading

- With `compose.yaml`, set `WEB_BIND_IP` in `.env` to your host's address. Without it, the
  console is only reachable from the host itself. `compose.portainer.yaml` already used it.

### Added

- Local DNS records (A, AAAA, CNAME) read from Pi-hole v6, linked to addresses, machines
  and applications. Optional: set `PIHOLE_URL` and `PIHOLE_PASSWORD`.
- DNS audit: names pointing to an address missing from the IPAM, broken aliases, names
  without a known role, names not queried for 30 days, applications whose URL has no record.
- "Stacks without an application" queue, on the dashboard, in the API and in MCP.

### Changed

- Shorter README.

### Removed

- The one-time migration script from versions before 0.4.

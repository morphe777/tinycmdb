# Changelog

Format: [Keep a Changelog](https://keepachangelog.com). Versions: [SemVer](https://semver.org).

## [0.10.1] - 2026-12-16

### Fixed

- Measuring DNS usage could freeze Pi-hole, and so the whole network, for minutes: it
  searched the on-disk query history once per name. It now makes two light in-memory calls
  every 6 hours. `Last_query` is therefore accurate to 24 hours.

## [0.10.0] - 2026-12-16

### Added

- *Administration → Pi-hole*: address, application password and TLS check. Values saved
  there replace the `PIHOLE_*` variables and apply without a restart. The password is never
  shown again, but it is stored in the database, and so in its backups.
- Fixable CVEs: `CVE_critical_fixable` and `CVE_high_fixable` on each image, next to the
  unchanged totals, in the console, the API and MCP. Filled in by the next Trivy scan.

### Changed

- The `cve` queue only lists images with a fixable critical CVE, most affected first.
- The collector log on the *État* screen shows the Pi-hole result.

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

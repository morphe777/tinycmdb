# Changelog

Format: [Keep a Changelog](https://keepachangelog.com). Versions: [SemVer](https://semver.org).

## [0.13.1] - 2026-12-23

### Changed

- The Doc field (applications, processors, components) accepts links of any protocol, such as
  `obsidian://`, `smb://`, `ftp://` or `sftp://`, not only `http://` and `https://`. Protocols a
  browser would execute (`javascript:`, `data:`…) are still refused.

## [0.13.0] - 2026-12-16

### Added

- Administration, Lists and Fields: an "arrange" mode to reorder rows by drag and drop (mouse, touch or
  arrow keys), with an alphabetical sort. The whole order is saved at once.
- Application record: link an application to machines (VM, LXC, physical server) while editing
  it, as was already possible from the machine.
- Sorting a table by a column is remembered by the browser, page by page. A third click on the
  column restores the original order.

### Removed

- Administration, Lists and Fields: the up and down arrows, replaced by the "arrange" mode.

### Fixed

- Administration, Lists and Fields: labels were unreadable on narrow screens.
- Help bubbles in the Links card of an application overflowed.

## [0.12.0] - 2026-12-16

### Added

- Containers with their own IP address (macvlan, ipvlan): the address is collected, added to
  the IPAM and linked to the container, and so are its DNS names. A container address counts as
  its own when it belongs to a declared VLAN; no change is needed on the socket proxy.
- Such a container puts its host in its VLAN: it is listed among the host's interfaces, and
  counts in the "machines in several VLANs" queue.

### Changed

- Queue `apps-sans-dns` ignores applications served by a container with its own address.

## [0.11.0] - 2026-12-16

### Upgrading

- Links that used to be inferred from application URLs are converted once into regular links.
  From now on, linking a DNS name to an application is always a manual choice.
- `Hostname` and `FQDN` now only come from the A/AAAA records read from Pi-hole. Without
  Pi-hole, they stay empty.
- A Docker host with a single known address keeps it: it is written to `Docker_IP`, since its
  other addresses will now show up too.

### Added

- Network interfaces of every Proxmox machine: VLAN, MAC, bridge, addresses, and a `Usage`
  field to fill in. All IPv4 addresses are collected, not just the first one. Also available
  in the API and MCP as `interface`.
- "Machines in several VLANs" queue. A machine leaves it once every interface has a usage, and
  comes back when a new interface appears.
- "IP addresses without a machine" and "IP addresses without a hostname" queues.
- DNS names can be linked from the application page as well as from the DNS page.
- *Administration → Domaine*: the local domain, used to compute FQDNs. Defaults to
  `DNS_SUFFIX`.

### Changed

- Queue `dns-sans-lien` is replaced by `dns-sans-application`: CNAME records linked to no
  application. An A record without an application is no longer reported.
- Queue `apps-sans-dns` now lists applications with neither a linked DNS name nor a directly
  linked machine that has an address.

### Removed

- `applications_directes` in the API response for a DNS record: same as `applications`.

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

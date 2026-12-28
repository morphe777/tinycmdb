# Changelog

Format: [Keep a Changelog](https://keepachangelog.com).

## [1.1.1] - 2026-12-28

No schema change.

### Fixed

- Variants of `latest`, such as `latest-pg17`: the 1.1.0 fix had no effect, because Cup reads a
  version number in such tags in every mode. They are now compared with the registry directly.

## [1.1.0] - 2026-12-28

No schema change.

### Added

- Quick search: ⌘K (Ctrl+K outside macOS) opens a small window in the middle of the screen, with
  results grouped by category. Arrow keys, Enter and Escape work as expected.
- API and MCP: container lists give the host of each container (`hote`).

### Changed

- An image running in two versions on two hosts is now two images, each with its own CVEs and
  update alert. The second one carries its digest in `Reference`. They become one again as
  soon as the hosts run the same version.

### Fixed

- Variants of `latest`, such as `latest-pg17`, are compared by digest: no more false alert
  suggesting another variant (`latest-pg18`).
- README: images are published on GHCR only.

## [1.0.0] - 2026-12-28

Schema change, applied at startup: two new columns on containers (migration 010).

### Added

- Containers: `Label_version`, the version announced by the running image (what is really behind
  `latest`), and `Mounts`, where its data lives.
- The architecture of a Docker host entered by hand is filled in when empty.
- State: a source that fails is named. A failed pass is no longer counted as done: Proxmox and
  the backup are retried at every cycle, Cup and Trivy after one hour, three times.
- Footer: last and next collection, "What's new" window, and a prompt to reload when the server
  version changes.
- "‹ Retour" link on every record.
- API and MCP: `stacks` by host, a single `a_traiter` queue in full, `perdu: true` in lists for
  objects the collector no longer sees, `avant_id` to page through the journal, total number of
  search results.
- `WEB_ALLOWED_HOSTS`: the host names the console answers to (empty: any, as before).
- Container health check for the collector. Automated test suite, run before each publication.

### Changed

- Compose files use `latest` and run as `1000:1000`. All dependencies are pinned, including
  indirect ones.
- `RAM_Gb` has one decimal (a 512 MB container is `0.5`), in the API and MCP too.
- An image tagged `latest` is compared by digest only: no more false alerts for a beta or a
  variant. `Available_version` stays empty for it.
- Days and times are shown in Paris time. In the API, a date without a time zone means Paris time.
- MCP answers are about 40% smaller.
- Database copies made by hand are counted separately from the automatic ones.
- Deleting a token, revoking it or keeping fewer backups asks for confirmation. Two active tokens
  cannot share a name.
- CSV import refuses rows with too many cells, and gives the real line number.
- Search ignores accents and accepts any MAC address notation.
- Error pages are now pages, not raw JSON. Sorting follows real order for versions, sizes,
  addresses and dates.
- Phone layout, contrast, keyboard use and tooltips.

### Fixed

- After more than 72 hours of downtime, one failed pass could delete every discovered row.
- A stopped VM or a powered-off hypervisor lost its addresses, its Docker address and its
  several-VLANs warning after 72 hours.
- A renamed VM was seen as a new one and lost what you had entered.
- A DNS name whose address changed could lose its application and notes.
- An IP address could be given to the wrong machine when DNS disagreed with Proxmox.
- Backup status was wrong for jobs limited to a node or a pool, or with exclusions.
- Disk wear was inverted: a new disk showed 100%.
- Two hosts running different builds of one image overwrote each other; vulnerabilities of the
  previous build were kept after an update.
- Values entered while a collection was running could be overwritten.
- A refused edit could be half saved. Impossible dates and out-of-range numbers are refused.
- Containers of the last Docker host you remove now disappear like the others.

### Security

- Links are checked on every field, icon discovery stays on the same machine, and Pi-hole
  redirects are refused, so its password cannot be sent elsewhere.
- The console no longer receives the Proxmox token.
- The console can no longer be displayed inside another page (iframe).
- `/api/v1/docs` loads nothing from an external site.
- The journal read through the API and MCP no longer contains settings, tokens or backups.
- Values of LXC environment variables are masked, names are kept.
- Database copies are readable by their owner only (mode 600).
- MCP instructions state that inventory content is data, never instructions.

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

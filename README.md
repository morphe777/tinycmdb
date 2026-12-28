<img src="docs/logo.svg" width="72" align="left" alt="">

# TinyCMDB

**A homelab inventory that knows who owns every field.** It discovers Proxmox and
Docker, scans your images, and gives people and AI agents one place to read the result.

<br clear="left">

![Dashboard: exposure, action queues and hypervisor capacity](docs/dashboard.png)

Homelab inventories decay because a script overwrites what you typed and you never
notice. TinyCMDB marks each field as *automatic* or *manual*, and only lets you edit the
ones the collector will never rewrite.

## What it does

- **Discovers** Proxmox hypervisors, VMs and LXC containers, their hardware, and the
  containers on each Docker host.
- **Scans images** with [Trivy](https://github.com/aquasecurity/trivy) (vulnerabilities)
  and [Cup](https://github.com/sergi0g/cup) (available updates).
- **Links everything**: hypervisor → guest → container → image → CVE, plus IP addresses,
  VLANs, DNS names and your own applications.
- **Shows the gaps**: containers without a stack, stacks without an application, nodes
  without an IP address, IP addresses without a machine or a hostname, guests without a
  backup.
- **Flags machines in several VLANs**, which can bypass your firewall, until you state what
  each network interface is for.
- **Keeps an IPAM**, with an occupancy grid for each /24, including containers that have their
  own IP address (macvlan, ipvlan).
- **Audits your local DNS** (Pi-hole v6): names pointing to unknown addresses, broken
  aliases, names nobody uses.
- **Serves other tools** through a REST API and an MCP server, protected by tokens.
- **Stands alone**: one SQLite file, backed up daily. No external database.

**It observes, it does not act.** Nothing here can restart or change your
infrastructure. It is built for a few hundred rows, not for an enterprise: no ticketing,
no approval workflow, no multi-tenancy.

The interface and code comments are in French.

<details>
<summary>More screenshots (invented data)</summary>

![Infrastructure: guests by hypervisor](docs/infrastructure.png)

![A VLAN and its occupancy grid](docs/vlan.png)

</details>

## Install

You need Docker with Compose v2, a **local** directory for the database (SQLite is not
safe over SMB or NFS), and at least one source: Proxmox VE or a Docker host.

**1. Prepare your sources**

*Proxmox*: create a read-only token. `--privsep 0` matters: without it the API returns
empty lists and no error.

```bash
pveum user add cmdb@pve --comment "TinyCMDB collector"
pveum acl modify / --users cmdb@pve --roles PVEAuditor
pveum user token add cmdb@pve collector --privsep 0
```

*Docker*: on **each** Docker host, set your management address in
`socket-proxy.compose.yaml`, then start this read-only socket proxy:

```bash
docker compose -f socket-proxy.compose.yaml up -d
```

*Pi-hole v6* (optional): create an **application password** in its settings. Leave
`webserver.api.app_sudo` off, so that Pi-hole refuses any configuration change from it.

**2. Configure**

```bash
git clone https://github.com/morphe777/tinycmdb.git
cd tinycmdb
cp .env.example .env && chmod 600 .env
mkdir -p data && sudo chown 1000:1000 data    # the container runs as UID 1000
```

In `.env`, set `PROXMOX_URL` and `PROXMOX_TOKEN`, and/or `DOCKER_HOSTS`, then `WEB_BIND_IP`
to your host's own address. Pi-hole is set up later, in *Administration → Pi-hole*. The file
explains every variable. Scans are off by default: enable them with `TRIVY_ENABLED` and
`CUP_ENABLED`.

> [!WARNING]
> The console has no login. Never publish it on `0.0.0.0`: keep it on a management
> network, or behind a reverse proxy that controls access. Set `WEB_ALLOWED_HOSTS` to the
> name you open it with, so that no other website can reach it through your browser.

**3. Start**

```bash
docker compose up -d
docker compose logs -f collector
```

The console is on port 8080. The first pass takes a few minutes if Trivy is enabled: it
downloads a database of about 1 GB.

### With Portainer

Paste `compose.portainer.yaml` into *Stacks → Add stack → Web editor*. Set
`TINYCMDB_DATA` (an absolute path owned by UID 1000), `WEB_BIND_IP` and your sources in
the *Environment variables* panel.

### Adding Docker hosts

Give a node the `Docker` role in the console. The collector then finds its socket proxy
at the node's `Docker_IP`, else at its only known address, else by name. If you use
`DOCKER_HOSTS` instead, each name must match the node's name in the console.

## How it works

| Origin | Meaning |
|---|---|
| **Auto** | Rewritten by the collector on every pass. Not editable. |
| **Enriched** | Computed by the collector, even on a row you created. Not editable. |
| **Manual** | Yours. The collector never touches it. |

- **Rows you create are protected.** The collector never deletes them. Apart from *enriched*
  fields, it only fills in the architecture of a Docker host, when you left it empty.
- **What disappears is deleted** after 72 hours (`RETIRE_GRACE_HOURS`). The *État*
  screen shows what is about to go, and the journal keeps a full copy of deleted rows.
- **A stack is a Docker Compose project**, detected automatically. **An application is
  your own grouping** of stacks and machines, always entered by hand.
- **The journal** records every edit, and the changes the collector sees between two passes.

Select options, custom fields, CSV import and export, backups, Pi-hole and tokens are managed in
*Administration*.

## API and MCP

| | Address | For |
|---|---|---|
| REST API | `/api/v1/` (documentation at `/api/v1/docs`) | scripts, applications |
| MCP server | `/mcp` | AI agents |

Create a token in *Administration → Jetons*. A read token reads everything; a write token
can also edit manual fields and create rows. No token can delete.

```bash
curl -H "Authorization: Bearer tcmdb_…" "https://cmdb.example/api/v1/noeud?q=pve"

claude mcp add --transport http tinycmdb https://cmdb.example/mcp \
  --header "Authorization: Bearer tcmdb_…"
```

Agents should start with the `guide` tool: it explains the data model and what they may
change.

## Backup and restore

A verified copy of the database is written to `data/backups/` every 24 hours, and the
last 14 are kept. Copies you make by hand are counted separately. Include that directory in
your host's backups. To restore one:

```bash
docker compose stop
cd data
mkdir before-restore && mv tinycmdb.db* before-restore/    # -wal and -shm go with their file
cp backups/<the-copy-you-want>.db tinycmdb.db
sudo chown 1000:1000 tinycmdb.db
cd .. && docker compose start
```

## Updating

Images are published for `amd64` and `arm64` on `ghcr.io/morphe777/tinycmdb`. The
compose files follow `latest`. Read the [changelog](CHANGELOG.md), take a backup
(*Administration → Sauvegardes*), since schema changes are applied at startup, then:

```bash
docker compose pull && docker compose up -d
```

To go back, replace `latest` with the previous version number, and restore the backup you took
if the changelog mentions a schema change.

## Development

```bash
cp compose.override.yaml.example compose.override.yaml    # mounts ./app read-only
docker compose up -d --build
docker compose restart web                                # after a change
```

Run the tests, with invented data and no network access:

```bash
python -m venv .venv && .venv/bin/pip install -r requirements-dev.txt
.venv/bin/python -m playwright install chromium           # optional: browser tests
.venv/bin/ruff check app tests && .venv/bin/mypy app      # both run before each publication
.venv/bin/python -m pytest tests
```

| Path | Role |
|---|---|
| `app/collector/` | Discovery; one file per source in `sources/` |
| `app/cmdb/` | Data model, SQLite storage, migrations |
| `app/web/` | Console, API and MCP server |
| `app/web/schema.py` | Who owns each field; update it when the collector changes |
| `tests/` | Test suite, browser included, run before every image is published |

## About

Designed by a human who runs the homelab, and mostly written by Claude, an AI. Released
under the [MIT license](LICENSE).

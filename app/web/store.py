"""Instantané complet de la CMDB en mémoire, et le graphe qui va avec.

Les tables sont lues d'un coup depuis SQLite (`cmdb.depot`), dans une forme
commune — les liens reviennent sous forme `[{"id": 12, "value": "docker-01"}]` — et le
graphe est reconstruit ici, une fois, pour tout le monde. Plutôt que d'écrire une requête
par écran, chaque écran lit le même graphe : il tient en mémoire sans effort.

C'est possible parce que le parc tient dans quelques centaines de lignes — et ce plafond
n'est pas une limite subie, c'est l'objectif du projet : avoir ce qu'il faut et pas plus.
Si cet instantané devenait lourd, ce serait le symptôme à traiter, pas le code.

Rien n'est écrit depuis ce module : il ne connaît que `lire_tout`.
"""

import ipaddress
import logging
import re
import threading
import time
import unicodedata
from datetime import UTC, datetime
from urllib.parse import quote

import signaux
from cmdb import domaine, pihole, sauvegarde
from cmdb.depot import CLE_CONTENEURS, CLE_REPRISE, PARIS, Depot

from . import schema
from .favicons import FaviconResolver, origin_of

logger = logging.getLogger("cmdb.web.store")


class BaseIndisponible(Exception):
    """Aucun instantané disponible : la base est illisible et rien n'a pu être chargé.

    Distincte d'un rechargement en échec : tant qu'un instantané existe, même daté, la
    console continue de servir et affiche son âge. Ce n'est qu'au démarrage à froid, sans
    rien en mémoire, qu'il n'y a réellement rien à montrer.
    """

# Préfixe d'URL par type d'objet. En français, et distinct du nom de table : `/ipam` est la
# vue d'ensemble des VLAN, une adresse vit sous `/ip/{id}` — sans quoi les deux routes se
# marcheraient dessus.
URL_PREFIX = {
    "node": "noeud",
    "container": "conteneur",
    "image": "image",
    "ipam": "ip",
    "vlan": "vlan",
    "application": "application",
    "cpu": "cpu",
    "composant": "composant",
    "dns": "dns",
    "interface": "interface",
}

# Types d'adresse qui ne désignent pas une machine : ni l'absence de machine, ni l'absence de
# nom n'y sont une anomalie. Une plage DHCP se déclare à l'adresse, pas une par une.
IP_SANS_MACHINE = ("gateway", "vip", "broadcast", "dhcp-pool")

# Jours sans requête au-delà desquels un nom DNS est dit inutilisé (décision du 2026-12-15).
DNS_INUTILISE_JOURS = 30

# Domaines de l'écran Infrastructure, dans l'ordre d'affichage. Adossés à Node.Type, qui
# est le seul axe que le schéma fournit déjà — pas à un classement parallèle qu'il faudrait
# tenir à jour à la main en plus du reste.
VIRTUAL_TYPES = ("VM", "LXC")

# Un équipement n'apparaît que dans un seul groupe : le classement par rôle, essayé un
# temps, dispersait les serveurs physiques dans autant de catégories qu'ils portaient de
# fonctions. Le rôle reste affiché en étiquette sur chaque ligne, et reste filtrable par la
# recherche — ce qui couvre le besoin sans éclater la liste.
DOMAINS = [
    ("Physical", "Serveurs physiques"),
    ("Appliance", "Appliances réseau"),
    ("Device", "Postes et périphériques"),
    ("Camera", "Caméras"),
    ("IoT", "Objets connectés"),
]


# Teintes des listes déroulantes. Les couleurs sont nommées ("blue", "dark-red",
# "light-green"…) ; on n'en retient que la
# famille, et une seule valeur par famille, choisie assez médiane pour rester lisible sur
# fond clair comme sur fond sombre. La déclinaison claire/foncée est ignorée : à l'échelle d'une étiquette de douze pixels, elle
# ne distingue rien et casse le contraste d'un des deux thèmes.
_TEINTES = {
    "blue": "#4a8fe0", "cyan": "#3aa5a5", "green": "#2f9e68", "yellow": "#c9a227",
    "orange": "#d08a2e", "red": "#e0665a", "brown": "#a6784f", "purple": "#a67fd0",
    "pink": "#d97ba8", "gray": "#8a9694", "grey": "#8a9694",
}


def _teinte(couleur):
    if not couleur:
        return None
    for famille, valeur in _TEINTES.items():
        if famille in couleur:
            return valeur
    return None


# --------------------------------------------------------------------------- accès bruts

def _sel(row, field):
    """Un single_select revient en {"id", "value", "color"}, pas en chaîne."""
    value = row.get(field)
    return value.get("value") if isinstance(value, dict) else value


def _multi(row, field):
    return [v.get("value") for v in (row.get(field) or []) if isinstance(v, dict)]


def _links(row, field):
    return [v for v in (row.get(field) or []) if isinstance(v, dict) and "id" in v]


def _num(row, field):
    """Un nombre, qu'il arrive en entier ou en chaîne ("0", "63"). Trier des chaînes donnerait un ordre alphabétique — 9 après 63."""
    value = row.get(field)
    if value in (None, ""):
        return None
    try:
        n = float(value)
        return int(n) if n == int(n) else n
    except (TypeError, ValueError, OverflowError):
        return None


def _dt(row, field):
    value = row.get(field)
    if not value:
        return None
    text = value.replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        try:
            parsed = datetime.strptime(value, "%Y-%m-%d")
        except ValueError:
            return None
    if parsed.tzinfo is None:  # un jour seul (Last_scan) : celui de Paris
        parsed = parsed.replace(tzinfo=PARIS)
    return parsed


# --------------------------------------------------------------------------- objets

class Obj:
    """Une ligne plus ses relations résolues. Volontairement mince : les gabarits lisent
    les champs par leur nom exact (cmdb/modele.py), ce qui évite une couche de renommage à
    maintenir en parallèle."""

    def __init__(self, kind, row, name_field):
        self.kind = kind
        self.row = row
        self.id = row["id"]
        self.name = row.get(name_field) or f"#{row['id']}"
        self.source = _sel(row, "Source")

    # -- accès champs
    def get(self, field):
        return self.row.get(field)

    def sel(self, field):
        return _sel(self.row, field)

    def multi(self, field):
        return _multi(self.row, field)

    def sel_couleur(self, field):
        """Couleur choisie pour cette option, traduite en teinte affichable."""
        value = self.row.get(field)
        return _teinte(value.get("color")) if isinstance(value, dict) else None

    def multi_colore(self, field):
        """Options multiples avec leur teinte : [(libellé, teinte), ...]."""
        return [(v.get("value"), _teinte(v.get("color")))
                for v in (self.row.get(field) or []) if isinstance(v, dict)]

    def num(self, field):
        return _num(self.row, field)

    def dt(self, field):
        return _dt(self.row, field)

    def origin(self, field):
        return schema.origin(self.kind, field, self.source)

    @property
    def is_manual(self):
        return (self.source or "").lower() == "manual"

    @property
    def url(self):
        return f"/{URL_PREFIX[self.kind]}/{self.id}"

    def __repr__(self):
        return f"<{self.kind} {self.name}>"


class Stack:
    """Un projet Docker Compose, reconstitué à partir de `Container.Stack`.

    La stack n'a pas de table à elle : le collecteur rapporte le libellé du projet Compose
    sur chaque conteneur, comme un fait technique, et le regroupement se fait ici. C'est
    suffisant, et ça évite une table de plus à tenir à jour pour une information qui est
    déjà portée par les conteneurs eux-mêmes.

    La clé inclut l'hôte : trois conteneurs peuvent porter le même nom sur trois machines
    (`docker-socket-proxy`), et ce sont leurs stacks qui les distinguent — une par hôte
    inventorié.
    """

    kind = "stack"

    def __init__(self, name, host, containers):
        self.name = name
        self.host = host
        self.containers = sorted(containers, key=lambda c: c.name.lower())
        self.key = f"{host.name if host else '?'}/{name}"
        self.url = "/stack/" + quote(self.key, safe="")
        self.images = sorted(
            {c.image.id: c.image for c in self.containers if c.image}.values(),
            key=lambda i: (-(i.num("CVE_critical") or 0), i.name.lower()),
        )
        self.apps = list({a.id: a for c in self.containers for a in c.apps}.values())
        self.cve_critical = sum(i.num("CVE_critical") or 0 for i in self.images)
        self.cve_high = sum(i.num("CVE_high") or 0 for i in self.images)
        self.updates = sum(1 for i in self.images if i.get("Update_available"))
        self.compose_path = next(
            (c.get("Compose_path") for c in self.containers if c.get("Compose_path")), None)
        self.running = sum(1 for c in self.containers if c.sel("Status") == "Running")

    @property
    def etat(self):
        """Une stack va bien quand tous ses conteneurs vont bien.

        C'est la définition utile : un projet Compose se déploie et se perd d'un bloc, un
        seul service à terre suffit à rendre l'ensemble inopérant. Pas de demi-mesure.
        """
        if any(getattr(c, "perdu", False) for c in self.containers):
            return "perdu"
        if not self.containers:
            return None
        return "ok" if self.running == len(self.containers) else "ko"

    @property
    def is_manual(self):
        return False

    def __repr__(self):
        return f"<stack {self.key}>"


# --------------------------------------------------------------------------- instantané

# Ce qu'une recherche affiche ou rend au plus ; le nombre total est toujours donné.
MAX_RESULTATS = 60


class Snapshot:
    def __init__(self, cfg, rows_by_kind, fetched_at, options=None, perso=None,
                 parametres=None):
        self.cfg = cfg
        self.fetched_at = fetched_at
        # Définition des listes, {(table, champ): [option, ...]} dans l'ordre réglé dans
        # l'administration ; et champs personnalisés, {table: [champ, ...]}.
        self.options = options or {}
        self.perso = perso or {}
        self.parametres = parametres or {}

        lignes = lambda kind: rows_by_kind.get(kind, [])
        self.nodes = [Obj("node", r, "Name") for r in lignes("node")]
        self.containers = [Obj("container", r, "Name") for r in lignes("container")]
        self.images = [Obj("image", r, "Reference") for r in lignes("image")]
        self.ips = [Obj("ipam", r, "Address") for r in lignes("ipam")]
        self.vlans = [Obj("vlan", r, "name") for r in lignes("vlan")]
        self.apps = [Obj("application", r, "Name") for r in lignes("application")]
        self.cpus = [Obj("cpu", r, "Name") for r in lignes("cpu")]
        self.composants = [Obj("composant", r, "Name") for r in lignes("composant")]
        self.dns = [Obj("dns", r, "Name") for r in lignes("dns")]
        self.interfaces = [Obj("interface", r, "Name") for r in lignes("interface")]
        for i in self.images:  # empreinte raccourcie, comme Docker ; `Reference` la garde entière
            i.name = re.sub(r"(@sha256:[0-9a-f]{12})[0-9a-f]+$", r"\1", i.name)
        self.domaine = domaine.en_vigueur(self.parametres.get(domaine.CLE))
        for c in self.composants:
            # Un composant saisi sans nom reste désignable : par son modèle, sinon sa clé.
            if not c.get("Name"):
                c.name = c.get("Model") or c.get("UID") or c.name

        self.by_kind = {
            "node": {o.id: o for o in self.nodes},
            "container": {o.id: o for o in self.containers},
            "image": {o.id: o for o in self.images},
            "ipam": {o.id: o for o in self.ips},
            "vlan": {o.id: o for o in self.vlans},
            "application": {o.id: o for o in self.apps},
            "cpu": {o.id: o for o in self.cpus},
            "composant": {o.id: o for o in self.composants},
            "dns": {o.id: o for o in self.dns},
            "interface": {o.id: o for o in self.interfaces},
        }

        self._link_graph()
        self._marquer_perdus()
        self._lier_conteneurs()
        self._lier_dns()
        self._sort()
        self._lier_interfaces()
        self.queues = _build_queues(self)

    # -- résolution des liens ------------------------------------------------
    def _resolve(self, kind, row, field):
        index = self.by_kind[kind]
        return [index[link["id"]] for link in _links(row, field) if link["id"] in index]

    def _link_graph(self):
        for node in self.nodes:
            node.parents = self._resolve("node", node.row, "Parent_host")
            node.parent = node.parents[0] if node.parents else None
            node.children = []
            node.containers = []
            node.ips = []
            node.apps = self._resolve("application", node.row, "Application")
            cpus = self._resolve("cpu", node.row, "CPU")
            node.cpu = cpus[0] if cpus else None
            node.composants = []
            node.devices = []
        for node in self.nodes:
            if node.parent:
                node.parent.children.append(node)

        for cpu in self.cpus:
            cpu.nodes = [n for n in self.nodes if n.cpu is cpu]
        for comp in self.composants:
            hotes = self._resolve("node", comp.row, "Host")
            comp.host = hotes[0] if hotes else None
            cibles = self._resolve("node", comp.row, "Assigned_to")
            comp.assigned = cibles[0] if cibles else None
            if comp.host:
                comp.host.composants.append(comp)
            if comp.assigned:
                comp.assigned.devices.append(comp)

        for image in self.images:
            image.containers = []

        for container in self.containers:
            hosts = self._resolve("node", container.row, "Host")
            container.host = hosts[0] if hosts else None
            images = self._resolve("image", container.row, "Image")
            container.image = images[0] if images else None
            container.apps = self._resolve("application", container.row, "Application - Stack")
            container.app = container.apps[0] if container.apps else None
            if container.host:
                container.host.containers.append(container)
            if container.image:
                container.image.containers.append(container)

        for ip in self.ips:
            nodes = self._resolve("node", ip.row, "Node")
            ip.node = nodes[0] if nodes else None
            vlans = self._resolve("vlan", ip.row, "VLAN")
            ip.vlan = vlans[0] if vlans else None
            if ip.node:
                ip.node.ips.append(ip)
        for node in self.nodes:
            adresses = self._resolve("ipam", node.row, "Docker_IP")
            node.docker_ip = adresses[0] if adresses else None

        for vlan in self.vlans:
            vlan.ips = [ip for ip in self.ips if ip.vlan is vlan]
            vlan.network = _parse_network(vlan.get("subnet"))

        # Applications d'un nœud : celles qui lui sont liées à la main, plus celles portées
        # par les conteneurs qu'il héberge. Sans le second terme, la fiche d'un hôte Docker
        # n'affiche aucune application alors qu'il en fait tourner une dizaine — le lien
        # existe, il passe simplement par les conteneurs.
        for node in self.nodes:
            indirectes = {a.id: a for c in node.containers for a in c.apps}
            directes = {a.id: a for a in node.apps}
            node.apps_directes = list(directes.values())
            node.apps = sorted({**indirectes, **directes}.values(),
                               key=lambda a: a.name.lower())

        # Stacks : regroupement des conteneurs par projet Compose, par hôte.
        par_stack = {}
        for container in self.containers:
            nom = (container.get("Stack") or "").strip()
            container.stack = None
            if nom:
                par_stack.setdefault((container.host.id if container.host else None, nom),
                                     []).append(container)
        self.stacks = sorted(
            (Stack(nom, membres[0].host, membres) for (_, nom), membres in par_stack.items()),
            key=lambda s: s.name.lower())
        self.stacks_by_key = {s.key: s for s in self.stacks}
        for stack in self.stacks:
            for container in stack.containers:
                container.stack = stack

        for app in self.apps:
            app.containers = self._resolve("container", app.row, "Containers")
            app.vms = self._resolve("node", app.row, "VM")
            # Un hôte concerné est soit lié directement, soit l'hôte d'un de ses conteneurs.
            hosts = {n.id: n for n in app.vms}
            for container in app.containers:
                if container.host:
                    hosts.setdefault(container.host.id, container.host)
            app.hosts = sorted(hosts.values(), key=lambda n: n.name.lower())
            app.images = sorted(
                {c.image.id: c.image for c in app.containers if c.image}.values(),
                key=lambda i: (-(i.num("CVE_critical") or 0), i.name.lower()),
            )
            app.cve_critical = sum(i.num("CVE_critical") or 0 for i in app.images)
            app.cve_high = sum(i.num("CVE_high") or 0 for i in app.images)
            app.updates = sum(1 for i in app.images if i.get("Update_available"))
            app.favicon_candidats = _favicon_candidats(app.get("URL") or app.get("URL 2"))
            app.favicon = app.favicon_candidats[0] if app.favicon_candidats else None
            app.initiale = (app.name or "?").strip()[:1].upper()
            # Stacks de l'application : c'est ce qui distingue trois conteneurs portant le
            # même nom sur trois hôtes différents.
            app.stacks = sorted({c.stack.key: c.stack for c in app.containers if c.stack}.values(),
                                key=lambda s: s.name.lower())
            app.hors_stack = [c for c in app.containers if not c.stack]

    def _lier_conteneurs(self):
        """Adresse -> conteneur, pour ceux qui ont la leur sur le réseau local. Un conteneur
        recréé ailleurs laisse derrière lui une ligne perdue : elle ne compte que si aucune
        autre ne porte l'adresse."""
        par_adresse = {}
        for c in self.containers:
            c.ips, c.dns = [], []
            for adresse in (c.get("Addresses") or "").split(","):
                par_adresse.setdefault(_ip_to_int(adresse), []).append(c)
        par_adresse.pop(None, None)
        for ip in self.ips:
            porteurs = par_adresse.get(_ip_to_int(ip.get("Address")), [])
            ip.conteneurs = [c for c in porteurs if not c.perdu] or porteurs
            for c in ip.conteneurs:
                c.ips.append(ip)

    def _lier_dns(self):
        """DNS -> adresse -> machine, et le nom de chaque adresse.

        L'adresse se déduit de la valeur (au bout des alias pour un CNAME), la machine de
        l'adresse. L'application, elle, est une saisie : une URL ne dit pas toujours le nom
        du service. Après `_marquer_perdus` : ce que Pi-hole ne montre plus n'est plus une
        anomalie à traiter.
        """
        ips = {}
        for ip in self.ips:
            ip.dns = []
            ips[_ip_to_int(ip.get("Address"))] = ip
        ips.pop(None, None)
        for obj in self.nodes + self.apps:
            obj.dns = []
        par_nom = {}
        for d in self.dns:
            d.alias = []
            par_nom.setdefault(d.name, []).append(d)

        def arrivee(d, vus):
            """Les enregistrements A/AAAA auxquels mène celui-ci, au bout des CNAME."""
            if d.sel("Type") != "CNAME":
                return [d]
            if d.id in vus:
                return []  # deux alias qui se renvoient l'un à l'autre
            return [f for c in _dns_pour(par_nom, d.get("Target")) for f in arrivee(c, vus | {d.id})]

        for d in self.dns:
            d.cibles = _dns_pour(par_nom, d.get("Target")) if d.sel("Type") == "CNAME" else []
            for cible in d.cibles:
                if not d.perdu:
                    cible.alias.append(d)
            finaux = arrivee(d, frozenset())
            d.adresses = sorted({f.get("Target") for f in finaux if f.get("Target")})
            d.ips = [ips[a] for a in map(_ip_to_int, d.adresses) if a in ips]
            d.conteneurs = list({c.id: c for ip in d.ips for c in ip.conteneurs}.values())
            machines = [ip.node for ip in d.ips] + [c.host for c in d.conteneurs]
            d.nodes = list({n.id: n for n in machines if n}.values())
            d.apps = self._resolve("application", d.row, "Application")
            for obj in d.ips + d.nodes + d.conteneurs + d.apps:
                obj.dns.append(d)
            d.constats = [] if d.perdu else _constats_dns(d)

        # Le nom d'hôte d'une adresse : ses enregistrements A et AAAA, et rien d'autre. Un
        # joker ne nomme personne. Posé dans la ligne pour se lire comme les autres champs.
        self.noms_par_adresse = {}
        for d in self.dns:
            if d.sel("Type") != "CNAME" and not d.perdu and "*" not in d.name:
                self.noms_par_adresse.setdefault(_ip_to_int(d.get("Target")), set()).add(
                    domaine.noms(d.name, self.domaine))
        self.noms_par_adresse.pop(None, None)
        for ip in self.ips:
            ip.noms = self._noms(ip.get("Address"))
            ip.row["Hostname"] = ", ".join(dict.fromkeys(court for court, _ in ip.noms)) or None
            ip.row["FQDN"] = ", ".join(dict.fromkeys(c for _, c in ip.noms if c)) or None

    def _noms(self, adresse):
        return sorted(self.noms_par_adresse.get(_ip_to_int(adresse), ()),
                      key=lambda n: (n[0], n[1] or ""))

    def _vlans_de(self, adresse):
        valeur = _ip_to_int(adresse)
        if valeur is None:
            return []
        adresse = ipaddress.ip_address(valeur)
        return [v for v in self.vlans if v.network is not None and adresse in v.network][:1]

    def _lier_interfaces(self):
        """Les pattes réseau de chaque machine (`node.pattes`) et les VLAN où elle est présente.

        Une patte est une interface relevée sur Proxmox ou, pour une adresse qu'aucune
        interface ne porte, l'adresse elle-même : hors Proxmox, on ne connaît rien d'autre.
        C'est l'objet dont elle vient qui porte l'usage.

        L'adresse propre d'un conteneur est une patte de son hôte : c'est par lui qu'elle est
        dans ce VLAN.

        Une carte sans étiquette ni adresse compte pour un VLAN à part : sur un pont qui
        connaît les VLAN, elle les reçoit tous.
        """
        par_tag = {str(v.num("vlan_id")): v for v in self.vlans if v.num("vlan_id") is not None}
        for node in self.nodes:
            node.interfaces = []
        for ip in self.ips:
            ip.interfaces = []
        for i in self.interfaces:
            cibles = self._resolve("node", i.row, "Node")
            i.node = cibles[0] if cibles else None
            i.adresses = [a.strip() for a in (i.get("Addresses") or "").split(",") if a.strip()]
            i.ips = []
            i.vlans = []
            if i.node:
                i.name = f"{i.node.name} · {i.get('Name')}"
                i.node.interfaces.append(i)
        self.interfaces.sort(key=lambda o: o.name.lower())
        relevees = {a for i in self.interfaces if not i.perdu for a in i.adresses}

        for node in self.nodes:
            node.interfaces.sort(key=lambda i: _ordre_naturel(i.get("Name")))
            actives = [i for i in node.interfaces if not i.perdu]
            libres = []
            for ip in node.ips:
                if ip.perdu:
                    continue
                mac = (ip.get("MAC") or "").upper()
                porteuses = ([i for i in actives if ip.name in i.adresses]
                             or [i for i in actives if mac and i.get("MAC") == mac][:1])
                for i in porteuses:
                    i.ips.append(ip)
                    ip.interfaces.append(i)
                if not porteuses:
                    libres.append(ip)

            node.pattes = []
            for i in actives:
                adresses = i.adresses or [ip.name for ip in i.ips]
                tags = _tags(i.get("Tag"))
                if tags:
                    vlans = [_vlan(par_tag.get(t), f"VLAN {t}") for t in tags]
                else:
                    vlans = [_vlan(v) for a in adresses for v in self._vlans_de(a)]
                if not vlans and not adresses:
                    vlans = [_vlan(None, f"non étiqueté ({i.get('Bridge') or 'sans pont'})")]
                i.vlans = list({v["cle"]: v for v in vlans}.values())
                node.pattes.append(self._patte(i, i.get("Name"), i.vlans, adresses, i.ips))
            # Une adresse déjà portée par une interface y a son usage : une seconde patte ne
            # pourrait pas recevoir le sien, et la machine ne sortirait jamais de la file.
            portees = {ip.id: (ip, c) for c in node.containers if not c.perdu
                       for ip in c.ips if not ip.perdu and ip.name not in relevees}
            for ip, c in portees.values():
                vlans = [_vlan(ip.vlan)] if ip.vlan else []
                node.pattes.append({**self._patte(ip, c.name, vlans, [ip.name], [ip]),
                                    "conteneur": c})
            for ip in libres:
                if ip.id in portees:
                    continue
                vlans = [_vlan(ip.vlan)] if ip.vlan else []
                node.pattes.append(self._patte(ip, None, vlans, [ip.name], [ip]))
            node.vlans = list({v["cle"]: v for p in node.pattes for v in p["vlans"]}.values())
            node.multi_vlan = len(node.vlans) > 1
            node.pattes_sans_usage = [p for p in node.pattes if not p["usage"]]

    def _patte(self, objet, nom, vlans, adresses, ips):
        return {"objet": objet, "nom": nom, "conteneur": None,
                "appareil": objet.get("Device"), "vlans": vlans,
                "mac": objet.get("MAC"), "adresses": adresses, "ips": ips,
                "noms": list(dict.fromkeys(c for a in adresses for c, _ in self._noms(a))),
                "usage": (objet.get("Usage") or "").strip() or None}

    def _sort(self):
        key = lambda o: o.name.lower()
        self.nodes.sort(key=key)
        self.containers.sort(key=key)
        self.apps.sort(key=key)
        # Une image qu'aucun conteneur n'utilise ne tourne nulle part. Ce n'est ni une
        # exposition — personne ne l'exécute — ni une saisie à protéger : le seul champ
        # manuel de cette table est `Notes`, et il sert peu. Sa ligne ne survit au délai de
        # grâce que pour épargner à Trivy une analyse de cinq à quinze minutes si elle
        # revient. C'est un cache, et un cache ne s'affiche pas.
        #
        # L'afficher remplirait la page Sécurité de CVE qui ne concernent plus personne.
        #
        # Elles restent dans `by_kind`, donc leur fiche reste atteignable par son adresse.
        # Simplement, plus rien n'y mène et plus rien ne les compte.
        self.images_hors_service = [i for i in self.images if not i.containers]
        self.images = [i for i in self.images if i.containers]

        self.images.sort(key=lambda i: (-(i.num("CVE_critical") or 0),
                                        -(i.num("CVE_high") or 0), i.name.lower()))
        self.ips.sort(key=_ordre_ip)
        self.vlans.sort(key=lambda v: v.num("vlan_id") or 0)
        # Les listes par VLAN et par nœud sont tirées de `self.ips` au moment des liens,
        # donc avant ce tri : sans les reprendre ici, elles gardaient l'ordre d'insertion
        # en base (.2, .11, .7, .18…).
        for vlan in self.vlans:
            vlan.ips.sort(key=_ordre_ip)
        self.cpus.sort(key=key)
        self.composants.sort(key=_ordre_composant)
        self.dns.sort(key=key)
        for obj in self.nodes + self.ips + self.containers + self.apps:
            obj.dns.sort(key=key)
        for node in self.nodes:
            # Par nom : on cherche « docker-01 » dans la liste, pas le vmid 101.
            node.children.sort(key=lambda n: n.name.lower())
            node.ips.sort(key=_ordre_ip)
            node.containers.sort(key=key)
            node.composants.sort(key=_ordre_composant)
            node.devices.sort(key=_ordre_composant)

    def _marquer_perdus(self):
        """Marque les assets que le collecteur ne revoit plus.

        Sans ça, un conteneur supprimé de son hôte continue d'afficher « Running » jusqu'à
        sa suppression effective, parfois trois jours plus tard : le collecteur ne met pas
        à jour ce qu'il ne voit plus, il se contente de ne plus toucher la ligne. La
        console affiche donc son dernier état connu — qui est faux.

        Le repère est le même que pour les assets en sursis : le retard sur les autres
        assets de la même table, et non l'âge absolu. Un collecteur à l'arrêt ne fait
        disparaître personne.
        """
        for population in (self.nodes, self.containers, self.images, self.ips, self.composants,
                           self.dns, self.interfaces):
            for obj in population:
                obj.perdu = False
            autos = [o for o in population if not o.is_manual and o.dt("Last_seen")]
            if not autos:
                continue
            reference = self._dernier_passage(population, autos)
            for obj in autos:
                retard = (reference - obj.dt("Last_seen")).total_seconds() / 3600.0
                obj.perdu = retard > 1.5

    def _dernier_passage(self, population, autos):
        """Le dernier passage du collecteur sur cette table. Conteneurs et images sont relus à
        chaque cycle : la date de cette passe suffit, même quand plus aucun hôte Docker ne
        répond. Pas celle de la fin du cycle, que Trivy peut repousser de plusieurs heures."""
        vus = [o.dt("Last_seen") for o in autos]
        cycle = self.parametres.get(CLE_CONTENEURS)
        if cycle and (population is self.containers or population is self.images):
            vus.append(datetime.fromisoformat(cycle))
        return max(vus)

    # -- vues dérivées -------------------------------------------------------
    @property
    def roots(self):
        """Racines de l'arbre : tout ce qui existe physiquement. Ce ne sont pas seulement
        les hyperviseurs — la moitié du parc (appliances, caméras, IoT) n'a pas de parent
        et n'en aura jamais."""
        return [n for n in self.nodes if not n.parent]

    @property
    def hypervisors(self):
        return [n for n in self.roots if n.children]

    @property
    def physical(self):
        """Tout ce qui existe matériellement, hyperviseurs compris.

        La séparation de l'écran Infrastructure est virtuel / physique, pas « a un parent
        ou non » : un hyperviseur reste une machine réelle, à ce titre il figure dans le
        parc physique au même titre qu'un NAS, même s'il apparaît aussi comme racine de
        l'arbre de virtualisation.
        """
        return [n for n in self.nodes if n.sel("Type") not in VIRTUAL_TYPES]

    @property
    def physical_groups(self):
        """Le parc physique réparti par type, chaque équipement dans un seul groupe."""
        groups = []
        physical = self.physical
        for type_name, label in DOMAINS:
            nodes = [n for n in physical if n.sel("Type") == type_name]
            if nodes:
                groups.append({"key": type_name, "label": label, "nodes": nodes})
        connus = {t for t, _ in DOMAINS}
        autres = [n for n in physical if n.sel("Type") not in connus]
        if autres:
            groups.append({"key": "autre", "label": "Autres", "nodes": autres})
        return groups

    @property
    def totals(self):
        """Cumuls du tableau de bord. Comptés par image et non par conteneur : une image
        partagée par trois conteneurs ne se corrige qu'une fois."""
        return {
            "cve_critical": sum(i.num("CVE_critical") or 0 for i in self.images),
            "cve_high": sum(i.num("CVE_high") or 0 for i in self.images),
            "cve_critical_fixable": sum(i.num("CVE_critical_fixable") or 0 for i in self.images),
            "cve_high_fixable": sum(i.num("CVE_high_fixable") or 0 for i in self.images),
            "scanned": sum(1 for i in self.images if i.get("Last_scan")),
            "images": len(self.images),
            "updates": sum(1 for i in self.images if i.get("Update_available")),
        }

    @property
    def park(self):
        """Répartition du parc par type, avec la part automatique et manuelle. C'est la
        vue qui dit le plus de choses en une ligne : la moitié des nœuds ne vient pas de
        Proxmox et ne peut donc être tenue à jour que par toi."""
        groups = {}
        for node in self.nodes:
            groups.setdefault(node.sel("Type") or "(sans type)", []).append(node)
        out = []
        for type_name, members in groups.items():
            auto = sum(1 for n in members if not n.is_manual)
            roles = sorted({r for n in members for r in n.multi("Roles")})
            out.append({
                "type": type_name,
                "count": len(members),
                "auto": auto,
                "manual": len(members) - auto,
                "auto_pct": round(100 * auto / len(members)),
                "roles": roles,
            })
        out.sort(key=lambda g: -g["count"])
        return out

    @property
    def top_cve(self):
        """Les images qui concentrent le plus de vulnérabilités critiques.

        Un total global ne dit pas par où commencer. Cette liste, oui : la correction de
        quelques images fait tomber l'essentiel du compte.
        """
        classees = [i for i in self.images if (i.num("CVE_critical") or 0) > 0][:8]
        maximum = max((i.num("CVE_critical") or 0) for i in classees) if classees else 1
        return [{"image": i,
                 "critical": i.num("CVE_critical") or 0,
                 "high": i.num("CVE_high") or 0,
                 "pct": round(100 * (i.num("CVE_critical") or 0) / maximum)}
                for i in classees]

    @property
    def hosts_load(self):
        """Conteneurs par hôte Docker, pour situer la concentration du parc."""
        par_hote = {}
        for container in self.containers:
            if container.host:
                par_hote.setdefault(container.host.id, {"host": container.host,
                                                        "total": 0, "running": 0})
                par_hote[container.host.id]["total"] += 1
                if container.sel("Status") == "Running":
                    par_hote[container.host.id]["running"] += 1
        lignes = sorted(par_hote.values(), key=lambda e: -e["total"])
        maximum = max((e["total"] for e in lignes), default=1)
        for entree in lignes:
            entree["pct"] = round(100 * entree["total"] / maximum)
            entree["pct_running"] = round(100 * entree["running"] / maximum)
        return lignes

    @property
    def hypervisor_capacity(self):
        """Ressources allouées aux invités, rapportées à celles de l'hyperviseur.

        Le sur-engagement processeur est normal et souhaitable — les cœurs se partagent.
        Le sur-engagement mémoire ne l'est pas : la RAM ne se partage pas, et une machine
        qui en promet plus qu'elle n'en a tombe le jour où les invités la réclament
        ensemble. D'où deux barres distinctes, et un seuil d'alerte sur la seconde
        seulement.

        Seuls les invités démarrés sont comptés : une VM arrêtée ne consomme rien, mais
        elle redeviendra une promesse au prochain démarrage — d'où le rappel du total.
        """
        out = []
        for hv in self.hypervisors:
            cpu = hv.cpu
            sockets = hv.num("Sockets") or 1
            coeurs = (cpu.num("Cores") * sockets) if cpu and cpu.num("Cores") else None
            demarres = [g for g in hv.children if g.sel("Status") == "Running"]
            vcpu_hv = hv.num("vCPU") or 0
            ram_hv = hv.num("RAM_Gb") or 0
            vcpu = sum(g.num("vCPU") or 0 for g in demarres)
            ram = round(sum(g.num("RAM_Gb") or 0 for g in demarres), 1)
            vcpu_total = sum(g.num("vCPU") or 0 for g in hv.children)
            ram_total = round(sum(g.num("RAM_Gb") or 0 for g in hv.children), 1)
            out.append({
                "host": hv,
                "vcpu": vcpu, "vcpu_capacite": vcpu_hv, "vcpu_total": vcpu_total,
                "vcpu_pct": round(100 * vcpu / vcpu_hv) if vcpu_hv else 0,
                "ram": ram, "ram_capacite": ram_hv, "ram_total": ram_total,
                "ram_pct": round(100 * ram / ram_hv) if ram_hv else 0,
                "demarres": len(demarres), "invites": len(hv.children),
                "cpu": cpu, "coeurs": coeurs, "sockets": sockets,
                # Ce qui est engagé par cœur physique : le chiffre qui dit si l'hôte est
                # chargé, là où le rapport aux threads flatte de moitié.
                "vcpu_par_coeur": round(vcpu / coeurs, 2) if coeurs else None,
                "disques_go": sum(c.num("Capacity_Gb") or 0 for c in hv.composants
                                  if c.sel("Category") == "Disk"),
            })
        return out

    def get(self, kind, obj_id):
        return self.by_kind.get(kind, {}).get(obj_id)

    def queue(self, key):
        for q in self.queues:
            if q["key"] == key:
                return q
        return None

    # -- fraîcheur / sursis --------------------------------------------------
    def expiring(self):
        """Lignes automatiques que le collecteur ne revoit plus, et qui seront donc
        réellement supprimées. Le seul écran qui rende la suppression automatique
        confortable : elle se voit venir.

        Une ligne est en sursis quand elle est en retard *sur les autres lignes de sa
        table*, pas quand elle est simplement ancienne. La nuance est tout : si le
        collecteur est arrêté depuis douze heures, tout est ancien et rien n'est menacé —
        il reverra tout à son redémarrage. Comparer à l'horloge ferait clignoter toutes
        les lignes à chaque interruption, et cette alerte ne voudrait plus rien dire.
        """
        now = datetime.now(UTC)
        # Le délai ne court pas pendant un arrêt du collecteur (stockage.py:demarrer).
        reprise = self.parametres.get(CLE_REPRISE)
        reprise = datetime.fromisoformat(reprise) if reprise else None
        out = []
        for population in (self.nodes, self.containers, self.images, self.ips, self.composants,
                           self.dns, self.interfaces):
            autos = [o for o in population if not o.is_manual and o.dt("Last_seen")]
            if not autos:
                continue
            reference = self._dernier_passage(population, autos)
            for obj in autos:
                seen = obj.dt("Last_seen")
                retard = (reference - seen).total_seconds() / 3600.0
                if retard < 1.5:
                    continue  # vue au même passage que les autres, à la marge près
                age = (now - max(seen, reprise or seen)).total_seconds() / 3600.0
                out.append({
                    "obj": obj,
                    "age_hours": age,
                    "retard_hours": retard,
                    "remaining_hours": self.cfg.RETIRE_GRACE_HOURS - age,
                    "seen": seen,
                })
        out.sort(key=lambda e: e["remaining_hours"])
        return out

    def sources_state(self):
        """Dernière écriture observée par source, lue dans le champ Last_seen le plus récent de chaque population, ce qui est
        exactement ce qu'on veut savoir (« ces données datent de quand ? »)."""
        now = datetime.now(UTC)

        def latest(objs):
            seen = [o.dt("Last_seen") for o in objs if o.dt("Last_seen")]
            return max(seen) if seen else None

        rows = [
            {"name": "Proxmox → Nœuds", "seen": latest([n for n in self.nodes if not n.is_manual]),
             "count": sum(1 for n in self.nodes if not n.is_manual),
             "cadence": self.cfg.INTERVAL_NODES, "cle": "proxmox-noeuds",
             "ou_regarder": "PROXMOX_URL et le token API du collecteur "
                            "(il doit être créé avec --privsep 0)"},
            {"name": "Proxmox → IPAM", "seen": latest([i for i in self.ips if not i.is_manual]),
             "count": sum(1 for i in self.ips if not i.is_manual),
             "cadence": self.cfg.INTERVAL_NODES, "cle": "proxmox-ipam",
             "ou_regarder": "même source que les nœuds : si eux passent et pas l'IPAM, "
                            "regarder les VLAN déclarés dans l'IPAM"},
        ]
        by_host = {}
        for container in self.containers:
            host = container.host.name if container.host else "(hôte inconnu)"
            by_host.setdefault(host, []).append(container)
        for host in sorted(by_host):
            membres = by_host[host]
            perdus = sum(1 for c in membres if c.perdu)
            rows.append({
                "name": f"Docker → {host}", "seen": latest(membres), "count": len(membres),
                "cadence": self.cfg.INTERVAL_CONTAINERS, "cle": f"docker-{host}",
                # Le diagnostic le plus utile qu'on puisse produire sans sortir de la base :
                # tous les conteneurs d'un hôte muets en même temps, ce n'est pas une
                # coïncidence, c'est l'hôte qu'on ne joint plus.
                "ou_regarder": (f"les {perdus} conteneurs de cet hôte sont muets en même temps : "
                                f"le socket-proxy de {host} est probablement injoignable "
                                f"(port 2375), ou l'hôte est éteint")
                               if perdus == len(membres) and perdus
                               else f"le socket-proxy de {host}, port 2375",
            })

        if self.dns:
            rows.append({"name": "Pi-hole → DNS", "seen": latest(self.dns),
                         "count": len(self.dns), "cadence": self.cfg.INTERVAL_NODES,
                         "cle": "pihole",
                         "ou_regarder": "Administration → Pi-hole, et le journal du "
                                        "collecteur : il y dit ce que Pi-hole a répondu"})
        rows.append({"name": "Docker → Images", "seen": latest(self.images),
                     "count": len(self.images), "cadence": self.cfg.INTERVAL_CONTAINERS,
                     "cle": "images",
                     "ou_regarder": "la passe Docker : les images sont écrites avec les conteneurs"})
        # Trivy est la seule passe à horodater son propre travail (Images.Last_scan). Cup
        # n'écrit que le résultat : sa date de dernier passage n'existe nulle part, on ne
        # peut donc pas l'afficher sans l'inventer.
        scans = [i.dt("Last_scan") for i in self.images if i.dt("Last_scan")]
        rows.append({"name": "Trivy → CVE", "seen": max(scans) if scans else None,
                     "count": len(scans), "cadence": self.cfg.INTERVAL_TRIVY, "cle": "trivy",
                     "ou_regarder": "TRIVY_ENABLED, et le volume /cache qui doit appartenir "
                                    "à l'UID 1000 — sans lui, chaque passage retélécharge "
                                    "un giga-octet de base de vulnérabilités"})

        for row in rows:
            row["age_hours"] = (now - row["seen"]).total_seconds() / 3600.0 if row["seen"] else None
            row["verdict"] = _verdict_fraicheur(row["age_hours"], row["cadence"])
        return rows

    # -- recherche -----------------------------------------------------------
    def controls(self, erreur_rechargement=None):
        """État des composants de la CMDB elle-même, et non de chaque collecte.

        La question posée par cet écran est « est-ce que mon dispositif d'inventaire
        fonctionne », pas « quand telle table a-t-elle été écrite pour la dernière fois ».
        Les composants sont donc les pièces du montage : le collecteur, la base, cette
        console, les socket-proxies, et les deux outils qu'il appelle.

        Une subtilité qui évite un écran de fausses alertes : **quand le collecteur est
        arrêté, l'état des socket-proxies est indéterminé, pas mauvais.** Personne ne les
        interroge, donc personne ne peut dire s'ils répondraient. Les afficher en défaut
        ferait clignoter cinq composants pour une seule panne, et masquerait la vraie.
        """
        composants = []
        now = datetime.now(UTC)

        # -- Collecteur : déduit de l'écriture la plus récente, toutes tables confondues.
        ecritures = [o.dt("Last_seen")
                     for pop in (self.nodes, self.containers, self.images, self.ips)
                     for o in pop if not o.is_manual and o.dt("Last_seen")]
        derniere = max(ecritures) if ecritures else None
        age = (now - derniere).total_seconds() / 3600.0 if derniere else None
        verdict_collecteur = _verdict_fraicheur(age, self.cfg.INTERVAL_CONTAINERS)
        composants.append({
            "cle": "collecteur", "label": "Collecteur",
            "verdict": verdict_collecteur,
            "valeur": "arrêté" if verdict_collecteur == "ko" else (
                "en retard" if verdict_collecteur == "warn" else "actif"),
            "depuis": _depuis(age),
            "probleme": (f"aucune écriture depuis {_depuis(age)}, alors qu'une passe est "
                         f"attendue toutes les {_duree(self.cfg.INTERVAL_CONTAINERS / 3600)}")
                        if verdict_collecteur != "ok" else None,
        })

        composants.append({
            "cle": "base", "label": "Base SQLite",
            "verdict": "warn" if erreur_rechargement else "ok",
            "valeur": "illisible" if erreur_rechargement else "disponible",
            "depuis": self.fetched_at and f"relue {_depuis((now - self.fetched_at).total_seconds() / 3600.0)}",
            "probleme": f"dernière lecture en échec : {erreur_rechargement}"
                        if erreur_rechargement else None,
        })

        # -- Sauvegarde : l'âge de la copie la plus récente, rapporté à l'intervalle réglé.
        intervalle = int(self.parametres.get("sauvegarde_intervalle_heures") or 24)
        copie = sauvegarde.derniere(self.cfg.BACKUP_DIR)
        age_copie = (now - copie["date"]).total_seconds() / 3600.0 if copie else None
        if intervalle <= 0:
            verdict_copie, probleme_copie = "warn", "sauvegardes désactivées dans l'administration"
        elif copie is None:
            verdict_copie, probleme_copie = "ko", (f"aucune copie dans {self.cfg.BACKUP_DIR} : "
                                                   "le collecteur tourne-t-il, et le dossier "
                                                   "appartient-il à l'UID 1000 ?")
        elif age_copie > 2 * intervalle:
            verdict_copie, probleme_copie = "warn", (f"dernière copie il y a {_depuis(age_copie)}, "
                                                     f"pour une copie toutes les {intervalle} h")
        else:
            verdict_copie, probleme_copie = "ok", None
        composants.append({
            "cle": "sauvegarde", "label": "Sauvegarde",
            "verdict": verdict_copie,
            "valeur": copie["nom"] if copie else "aucune",
            "depuis": _depuis(age_copie) if copie else None,
            "probleme": probleme_copie,
        })

        composants.append({
            "cle": "console", "label": "Console web",
            "verdict": "ok", "valeur": "en ligne",
            "depuis": "relit la base à chaque écriture", "probleme": None,
        })

        # -- Socket-proxies : un par hôte Docker inventorié.
        par_hote = {}
        for container in self.containers:
            if container.host:
                par_hote.setdefault(container.host.name, []).append(container)
        for hote in sorted(par_hote):
            membres = par_hote[hote]
            vus = [c.dt("Last_seen") for c in membres if c.dt("Last_seen")]
            age_hote = (now - max(vus)).total_seconds() / 3600.0 if vus else None
            if verdict_collecteur == "ko":
                verdict, valeur, probleme = "inconnu", "non interrogé", None
            else:
                verdict = _verdict_fraicheur(age_hote, self.cfg.INTERVAL_CONTAINERS)
                valeur = "répond" if verdict == "ok" else "muet"
                probleme = (f"les {len(membres)} conteneurs de {hote} ne sont plus remontés "
                            f"depuis {_depuis(age_hote)}") if verdict != "ok" else None
            composants.append({
                "cle": f"proxy-{hote}", "label": f"socket-proxy {hote}",
                "verdict": verdict, "valeur": valeur,
                "depuis": f"{len(membres)} conteneurs", "probleme": probleme,
            })

        # -- Cup : aucun horodatage propre, son état n'est pas mesurable.
        composants.append({
            "cle": "cup", "label": "Cup",
            "verdict": "inconnu" if verdict_collecteur == "ko" else "ok",
            "valeur": f"{self.totals['updates']} MAJ détectées",
            "depuis": "sans horodatage", "probleme": None,
        })

        scans = [i.dt("Last_scan") for i in self.images if i.dt("Last_scan")]
        age_trivy = (now - max(scans)).total_seconds() / 3600.0 if scans else None
        verdict_trivy = _verdict_fraicheur(age_trivy, self.cfg.INTERVAL_TRIVY)
        composants.append({
            "cle": "trivy", "label": "Trivy",
            "verdict": verdict_trivy,
            "valeur": f"{len(scans)} / {len(self.images)} images",
            "depuis": _depuis(age_trivy),
            "probleme": (f"dernière analyse il y a {_depuis(age_trivy)}, pour une cadence "
                         f"de {_duree(self.cfg.INTERVAL_TRIVY / 3600)}")
                        if verdict_trivy != "ok" else None,
        })

        # Ce que le collecteur dit avoir raté, plus sûr que toute déduction : un échec d'il y
        # a dix minutes n'a encore vieilli aucune date.
        noms = {"proxmox": "Proxmox", "pihole": "Pi-hole"}
        for cle, echec in (signaux.lire().get("echecs") or {}).items():
            composant = next((c for c in composants if c["cle"] == cle), None)
            if composant is None:
                composant = {"cle": cle, "label": noms.get(cle, cle), "verdict": "ok"}
                composants.append(composant)
            composant.update(
                verdict="ko" if composant["verdict"] == "ko" else "warn", valeur="en échec",
                depuis=_depuis((now.timestamp() - echec["depuis"]) / 3600.0), probleme=echec["texte"])
        return composants

    def search(self, query):
        """Tous les objets qui contiennent `query`, sans égard aux accents ni à la façon
        d'écrire une adresse MAC. À l'appelant de borner ce qu'il rend (`MAX_RESULTATS`)."""
        query = _sans_accent((query or "").strip())
        if len(query) < 2:
            return []
        hexa = re.sub(r"[-:.]", "", query)
        mac = None
        if re.fullmatch(r"[0-9a-f]{12}", hexa) or re.fullmatch(r"([0-9a-f]{2}[-:])+[0-9a-f]{2}", query):
            mac = ":".join(re.findall("..", hexa))
        results = []
        for obj, extras in self._search_index():
            haystack = _sans_accent(" ".join(x for x in extras if x))
            if query in haystack or (mac and mac in haystack):
                results.append(obj)
        results.sort(key=lambda o: (not _sans_accent(o.name).startswith(query), o.name.lower()))
        return results

    def _search_index(self):
        for node in self.nodes:
            yield node, [node.name, node.get("OS"), node.sel("Type"), str(node.get("vmid") or ""),
                         " ".join(node.multi("Roles")), node.get("notes"),
                         node.cpu.name if node.cpu else "", node.get("Motherboard"),
                         node.sel("Arch"), node.get("CPU_type")]
        for cpu in self.cpus:
            yield cpu, [cpu.name, cpu.sel("Vendor"), cpu.get("Generation"), cpu.get("iGPU")]
        for comp in self.composants:
            yield comp, [comp.name, comp.get("Model"), comp.get("Vendor"), comp.get("Chipset"),
                         comp.get("Reference"), comp.get("Serial"), comp.sel("Category"),
                         comp.get("Address"), comp.host.name if comp.host else ""]
        for container in self.containers:
            yield container, [container.name, container.get("Service"), container.get("Stack"),
                              container.get("Ports"), container.get("Compose_path"),
                              container.get("Addresses"), container.get("Mounts"),
                              container.image.name if container.image else ""]
        for image in self.images:
            yield image, [image.name, image.get("Repository"), image.get("Registry"),
                          image.get("Tag"), image.get("Digest_local"), image.get("Available_version")]
        for ip in self.ips:
            yield ip, [ip.name, ip.get("MAC"), ip.get("Hostname"), ip.get("FQDN"), ip.get("Vendor"),
                       ip.get("Usage")]
        for d in self.dns:
            yield d, [d.name, d.get("Target"), " ".join(d.adresses), d.get("Notes")]
        for i in self.interfaces:
            yield i, [i.name, i.get("Device"), i.get("MAC"), i.get("Addresses"), i.get("Usage")]
        for app in self.apps:
            yield app, [app.name, " ".join(app.multi("Capability")), app.get("URL"), app.get("Notes")]
        for vlan in self.vlans:
            yield vlan, [vlan.name, vlan.get("subnet"), str(vlan.get("vlan_id") or ""),
                         vlan.sel("zone"), vlan.get("gateway")]
        for stack in self.stacks:
            yield stack, [stack.name, stack.compose_path,
                          stack.host.name if stack.host else ""]


# --------------------------------------------------------------------------- files d'attente

def _q(key, label, hint, severity, objets, unit):
    # Clé "objets" et non "items" : dans un gabarit Jinja, `file.items` résout la méthode
    # du dictionnaire, pas la valeur — l'erreur est silencieuse jusqu'à l'affichage.
    return {"key": key, "label": label, "hint": hint, "severity": severity,
            "objets": objets, "count": len(objets), "unit": unit}


def _build_queues(snap):
    """Ce qui demande une action, du plus coûteux à ignorer au moins coûteux.

    Une file vide n'est pas retirée de la liste : voir « 0 » est une information, et
    faire disparaître la ligne ferait douter de sa présence au prochain problème.
    """
    # Les seules corrigeables : une faille sans correctif publié n'attend aucun geste, et n'a
    # donc rien à faire dans une file d'action. Elle reste comptée dans les totaux.
    images_crit = sorted((i for i in snap.images if (i.num("CVE_critical_fixable") or 0) > 0),
                         key=lambda i: (-i.num("CVE_critical_fixable"), i.name.lower()))
    images_update = [i for i in snap.images if i.get("Update_available")]
    never_scanned = [i for i in snap.images if not i.get("Last_scan")]

    guests = [n for n in snap.nodes if n.sel("Type") in ("VM", "LXC")]
    stopped = [n for n in guests if n.sel("Status") == "Stopped"]
    no_backup = [n for n in guests if not n.get("Backup")]

    containers_down = [c for c in snap.containers if c.sel("Status") in ("Exited", "Restarting")]
    containers_no_app = [c for c in snap.containers if not c.apps]
    stacks_no_app = [s for s in snap.stacks if not s.apps]
    containers_standalone = [c for c in snap.containers if c.sel("Type") == "Container"]

    ip_to_check = [i for i in snap.ips if i.sel("Status") == "To check"]
    nodes_no_ip = [n for n in snap.nodes if not n.ips]
    dns = lambda constat: [d for d in snap.dns if constat in d.constats]
    # Ce qui doit mener à une machine, et porter un nom.
    ip_de_machine = [i for i in snap.ips if not i.perdu and i.sel("Status") != "Free"
                     and (i.sel("Type") or "").lower() not in IP_SANS_MACHINE
                     and not (i.vlan and i.name == (i.vlan.get("gateway") or "").strip())]
    ip_sans_noeud = [i for i in ip_de_machine if not i.node and not i.conteneurs]
    # Sans aucun enregistrement relevé (pas de Pi-hole), l'absence de nom ne veut rien dire.
    ip_sans_nom = [i for i in ip_de_machine if not i.noms] if snap.dns else []
    multi_vlan = [n for n in snap.nodes if n.multi_vlan and n.pattes_sans_usage]
    # Une application posée directement sur une machine, ou servie par un conteneur qui a sa
    # propre adresse, est jointe par celle-ci.
    apps_sans_acces = [a for a in snap.apps if not any(not d.perdu for d in a.dns)
                       and not any(x.ips for x in a.vms + a.containers)]
    apps_empty = [a for a in snap.apps if not a.containers and not a.vms]

    return [
        _q("cve", "Images portant au moins une CVE critique corrigeable",
           "un correctif est publié pour le paquet en cause : mettre à jour l'image",
           "crit", images_crit, "images"),
        _q("containers-down", "Conteneurs arrêtés ou en redémarrage permanent",
           "un redémarrage en boucle est une panne, pas un état",
           "crit", containers_down, "conteneurs"),
        _q("multi-vlan", "Machines présentes dans plusieurs VLAN",
           "elles peuvent contourner le pare-feu : dire l'usage de chaque interface, ou la retirer",
           "crit", multi_vlan, "machines"),
        _q("updates", "Images avec une version plus récente disponible",
           "remontée par Cup depuis le registre d'origine",
           "warn", images_update, "images"),
        _q("no-backup", "Guests Proxmox hors de toute sauvegarde",
           "calculé sur les VM et LXC uniquement — les équipements manuels n'ont pas cette information",
           "warn", no_backup, "guests"),
        _q("stopped", "VM et LXC arrêtés",
           "gabarits assumés, ou candidats au ménage",
           "warn", stopped, "guests"),
        _q("ip-check", "Adresses IP marquées « à vérifier »",
           "vues ni par Proxmox ni au ping, ou marquées à la main",
           "warn", ip_to_check, "adresses"),
        _q("dns-ip-inconnue", "DNS vers une adresse absente de l'IPAM",
           "la machine a disparu, ou son adresse reste à saisir dans l'IPAM",
           "warn", dns("dns-ip-inconnue"), "noms"),
        _q("dns-cible-inconnue", "CNAME sans cible connue",
           "l'alias vise un nom qui n'existe pas dans les DNS locaux",
           "warn", dns("dns-cible-inconnue"), "noms"),
        _q("ip-sans-noeud", "Adresses IP sans machine",
           "hors passerelles, VIP, broadcast, plages DHCP et adresses libres",
           "warn", ip_sans_noeud, "adresses"),
        _q("dns-sans-application", "CNAME sans application",
           "un alias existe pour un service : dire lequel",
           "warn", dns("dns-sans-application"), "noms"),
        _q("apps-sans-dns", "Applications sans nom DNS ni adresse IP",
           "aucun nom DNS lié, ni machine liée directement, ni conteneur à adresse propre",
           "warn", apps_sans_acces, "applications"),
        _q("ip-sans-dns", "Adresses IP sans nom d'hôte",
           "aucun enregistrement A ne mène à cette adresse",
           "info", ip_sans_nom, "adresses"),
        _q("dns-inutilise", f"DNS sans requête depuis {DNS_INUTILISE_JOURS} jours",
           "candidats au ménage dans Pi-hole, après vérification",
           "info", dns("dns-inutilise"), "noms"),
        _q("stacks-no-app", "Stacks sans application associée",
           "sans application, ni criticité ni consigne : rien ne dit ce qu'on casse en les arrêtant",
           "info", stacks_no_app, "stacks"),
        _q("containers-no-app", "Conteneurs rattachés à aucune application",
           "le lien est manuel : sans lui, impossible de savoir ce qu'une CVE menace vraiment",
           "info", containers_no_app, "conteneurs"),
        _q("standalone", "Conteneurs sans stack, lancés hors de tout docker compose",
           "rien ne les redéploie à l'identique en cas de perte de l'hôte",
           "info", containers_standalone, "conteneurs"),
        _q("nodes-no-ip", "Nœuds sans aucune adresse IP connue",
           "présents à l'inventaire, injoignables depuis la CMDB",
           "info", nodes_no_ip, "nœuds"),
        _q("never-scanned", "Images jamais analysées par Trivy",
           "aucune information CVE, ni bonne ni mauvaise",
           "info", never_scanned, "images"),
        _q("apps-empty", "Applications sans aucune ressource rattachée",
           "sans ressource, une application n'a plus lieu d'exister",
           "info", apps_empty, "applications"),
    ]


# --------------------------------------------------------------------------- DNS

def _dns_pour(par_nom, nom):
    """Enregistrements qui répondent pour ce nom : le sien, sinon le joker le plus proche."""
    nom = (nom or "").lower()
    if nom in par_nom:
        return par_nom[nom]
    while "." in nom:
        nom = nom.split(".", 1)[1]
        if f"*.{nom}" in par_nom:
            return par_nom[f"*.{nom}"]
    return []


def dns_jours_sans_requete(d):
    """Jours écoulés sans requête, au moment de la dernière mesure ; None si non mesuré.

    Compté jusqu'à la dernière mesure et non jusqu'à maintenant : une mesure en panne ne
    doit pas faire passer tous les noms pour inutilisés.
    """
    mesure, debut = d.dt("Last_check"), d.dt("Observed_since")
    if not mesure or not debut:
        return None
    return (mesure - max(debut, d.dt("Last_query") or debut)).total_seconds() / 86400


def _constats_dns(d):
    """Ce qui cloche sur un enregistrement : les clés des files où il figure."""
    constats = []
    if d.sel("Type") == "CNAME":
        # Un alias vers une adresse inconnue n'est pas compté deux fois : c'est
        # l'enregistrement visé qui est à corriger.
        if not d.adresses:
            constats.append("dns-cible-inconnue")
    elif not d.ips:
        constats.append("dns-ip-inconnue")
    jours = dns_jours_sans_requete(d)
    if jours is not None and jours >= DNS_INUTILISE_JOURS:
        constats.append("dns-inutilise")
    # Un alias existe pour un service ; un enregistrement A peut ne nommer qu'une machine.
    if d.sel("Type") == "CNAME" and not d.apps:
        constats.append("dns-sans-application")
    return constats


# --------------------------------------------------------------------------- utilitaires réseau

# Emplacements conventionnels, essayés dans l'ordre par le navigateur quand la découverte
# côté serveur n'a rien donné.
_CHEMINS_ICONE = ("/favicon.ico", "/apple-touch-icon.png", "/favicon.png", "/favicon.svg")


# Ordre d'affichage des composants : ce qui structure une machine d'abord (cartes, puis
# disques), les périphériques USB ensuite.
_ORDRE_CATEGORIES = ("GPU", "Accelerator", "Network", "Wireless", "Storage controller", "Disk",
                     "USB controller", "USB device", "Other")


def _tags(texte):
    """Numéros de VLAN d'une carte : « 20 », ou « 10;20-22 » pour une carte qui en reçoit
    plusieurs."""
    numeros = []
    for morceau in (texte or "").split(";"):
        bornes = [b.strip() for b in morceau.split("-")]
        if not all(b.isdigit() for b in bornes):
            continue
        debut, fin = int(bornes[0]), min(int(bornes[-1]), 4094)
        numeros += [str(n) for n in range(debut, fin + 1)]
    return numeros


def _vlan(vlan, libelle=None):
    """Un VLAN du référentiel ; à défaut, ce qu'on sait dire de lui."""
    return {"cle": vlan.id if vlan else libelle, "nom": vlan.name if vlan else libelle,
            "vlan": vlan}


def _ordre_naturel(texte):
    return [(0, int(m), "") if m.isdigit() else (1, 0, m)
            for m in re.split(r"(\d+)", (texte or "").lower()) if m]


def _ordre_ip(ip):
    return ip.num("IP_int") or _ip_to_int(ip.get("Address")) or 0


def _ordre_composant(c):
    cat = c.sel("Category")
    rang = _ORDRE_CATEGORIES.index(cat) if cat in _ORDRE_CATEGORIES else len(_ORDRE_CATEGORIES)
    return (rang, c.get("Address") or "", c.name.lower())


def _verdict_fraicheur(age_heures, cadence_secondes):
    """Une date n'est un problème que rapportée à ce qu'on attendait.

    « Il y a quatre heures » est parfaitement normal pour Trivy, qui passe une fois par
    jour, et franchement inquiétant pour les conteneurs, attendus tous les quarts d'heure.
    Le verdict est donc toujours relatif à la cadence configurée, jamais à l'horloge.

    Deux passages manqués restent du bruit : un redémarrage, une coupure réseau. Au-delà
    de dix, ce n'est plus un aléa.
    """
    if age_heures is None:
        return "ko"
    attendu = max(cadence_secondes, 60) / 3600.0
    if age_heures <= attendu * 2:
        return "ok"
    if age_heures <= attendu * 10:
        return "warn"
    return "ko"


def _favicon_candidats(url):
    """Liste d'URL d'icône à essayer, de la plus probable à la moins probable.

    C'est le NAVIGATEUR qui les essaie, une par une, en repli sur l'échec de la
    précédente (voir macros.html). Ce n'est pas qu'un détail d'implémentation : le poste
    qui affiche la page a des droits que ce service n'a pas. Un reverse proxy filtrant
    par IP source répond 403 à la console et sert la vraie page au navigateur — dans ce
    cas la découverte échoue, mais l'icône s'affiche quand même.

    Une application sans icône, ou injoignable, retombe sur son initiale.
    """
    origine = origin_of(url)
    if not origine:
        return []
    return [origine + chemin for chemin in _CHEMINS_ICONE]


def _sans_accent(texte):
    return "".join(c for c in unicodedata.normalize("NFKD", texte.lower())
                   if not unicodedata.combining(c))


def _depuis(heures):
    if heures is None:
        return "jamais"
    heures = max(heures, 0)
    if heures < 1.5:
        return f"{int(heures * 60)} min"
    if heures < 48:
        return f"{heures:.0f} h"
    return f"{heures / 24:.0f} j"


def _duree(heures):
    if heures < 1:
        return f"{int(heures * 60)} min"
    if heures < 48:
        return f"{heures:.0f} h"
    return f"{heures / 24:.0f} j"


def _lister_sursis(sursis):
    """Nomme les assets concernés plutôt que de renvoyer à un tableau : savoir quoi
    chercher vaut mieux que savoir où chercher."""
    noms = [e["obj"].name for e in sursis[:4]]
    reste = len(sursis) - len(noms)
    texte = ", ".join(noms)
    return texte + (f" et {reste} autres" if reste > 0 else "")


def _parse_network(subnet):
    if not subnet:
        return None
    try:
        return ipaddress.ip_network(subnet.strip(), strict=False)
    except ValueError:
        logger.warning("Sous-réseau VLAN illisible : %r", subnet)
        return None


def _ip_to_int(address):
    if not address:
        return None
    try:
        return int(ipaddress.ip_address(address.strip()))
    except ValueError:
        return None


def vlan_grid(vlan):
    """Grille des 256 adresses d'un /24. Les autres préfixes renvoient None : dessiner
    2^16 cases n'aiderait personne, et un /30 en grille n'a pas de sens non plus."""
    network = vlan.network
    if network is None or network.version != 4 or network.prefixlen != 24:
        return None
    by_host = {}
    for ip in vlan.ips:
        value = _ip_to_int(ip.get("Address"))
        if value is not None and ipaddress.ip_address(value) in network:
            by_host[value - int(network.network_address)] = ip
    gateway = _ip_to_int(vlan.get("gateway"))
    gateway_host = (gateway - int(network.network_address)) if gateway is not None else None

    cells = []
    for host in range(256):
        ip = by_host.get(host)
        if ip is not None:
            state = "manual" if ip.is_manual else "auto"
            if ip.sel("Status") == "To check":
                state = "check"
            elif ip.sel("Status") == "Reserved":
                state = "reserved"
        elif host in (0, 255):
            state = "network"
        elif host == gateway_host:
            state = "gateway"
        else:
            state = "free"
        cells.append({"host": host, "address": f"{network.network_address + host}",
                      "ip": ip, "state": state})
    return cells


# --------------------------------------------------------------------------- cache

class Store:
    """Un instantané partagé, reconstruit dès que la base a changé — et seulement alors.

    Il n'y a plus de durée de vie : `PRAGMA data_version` dit, pour le prix d'une requête
    de quelques microsecondes, si quelqu'un a écrit depuis la dernière lecture — le
    collecteur, un autre thread de la console, l'API. Tant que rien n'a bougé, toutes les
    pages servent le même graphe ; dès que quelque chose a bougé, la page suivante le voit.

    Un verrou suffit : la relecture complète prend quelques dizaines de millisecondes, et
    deux requêtes simultanées doivent attendre la même plutôt qu'en lancer deux.
    """

    def __init__(self, cfg, depot=None):
        self.cfg = cfg
        self.depot = depot or Depot(cfg.DB_PATH, paresseux=True)
        self.favicons = FaviconResolver(enabled=cfg.FAVICON_DISCOVERY)
        self._lock = threading.Lock()
        self._snapshot = None
        self._version = None
        self._generation_icones = -1
        self._loaded_at = 0.0
        self.derniere_erreur = None

    def get(self, force=False):
        with self._lock:
            try:
                version = self.depot.version_donnees()
            except Exception:
                logger.debug("Version de la base illisible, relecture complète", exc_info=True)
                version = None
            if self._snapshot is not None and not force and version is not None \
                    and version == self._version:
                if self.favicons.generation != self._generation_icones:
                    self._poser_icones(self._snapshot)
                return self._snapshot
            try:
                self._snapshot = self._load()
                self._version = version
                self._loaded_at = time.time()
                self.derniere_erreur = None
            except Exception as exc:
                if self._snapshot is None:
                    # Aucun instantané, même périmé : il n'y a rien à montrer. Cette
                    # exception dédiée permet d'afficher une page qui désigne la vraie
                    # cause — la base — plutôt qu'une trace d'erreur.
                    raise BaseIndisponible(str(exc)) from exc
                self.derniere_erreur = str(exc) or exc.__class__.__name__
                logger.exception("Relecture impossible, instantané précédent conservé")
            return self._snapshot

    def _poser_icones(self, snapshot):
        self._generation_icones = self.favicons.generation
        self.favicons.apply(snapshot.apps)

    def _load(self):
        started = time.time()
        rows, options, perso = self.depot.lire_tout()
        # Sans le mot de passe de Pi-hole : l'instantané sert toutes les pages et l'API.
        parametres = {r["cle"]: r["valeur"] for r in
                      self.depot.conn.execute("SELECT cle, valeur FROM parametre WHERE cle != ?",
                                              (pihole.CLE_SECRET,))}
        snapshot = Snapshot(self.cfg, rows, datetime.now(UTC),
                            options=options, perso=perso, parametres=parametres)
        # Depuis le cache seulement : une découverte en cours se poursuit en arrière-plan,
        # une application éteinte ne retarde rien.
        self._poser_icones(snapshot)
        logger.debug("Instantané relu en %.3fs : %s", time.time() - started,
                     ", ".join(f"{len(v)} {k}" for k, v in rows.items())
                     + f", {len(snapshot.stacks)} stacks")
        return snapshot

    @property
    def age_seconds(self):
        return time.time() - self._loaded_at if self._snapshot else None

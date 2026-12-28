"""Socle des tests : une base jetable par test, une horloge fixée, aucun réseau.

Un nom porte l'identifiant de la règle qu'il protège (`test_d12_…`) quand elle en a un. Toutes les valeurs sont inventées : `example.test`, 198.18.0.0/15.

Lancer, depuis la racine du dépôt : `.venv/bin/python -m pytest tests -p no:cacheprovider`

- `TINYCMDB_APP` : autre emplacement du code (par défaut, `app/` à côté de `tests/`) ;
- `TINYCMDB_TEST_DATE` : autre instant fixe, pour rejouer la suite à une date piège.
"""

import contextlib
import importlib
import io
import json
import os
import socket
import subprocess
import sys
from datetime import datetime, timedelta
from html.parser import HTMLParser
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import parse_qsl, urlencode, urlsplit

import pytest

sys.dont_write_bytecode = True
APP = Path(os.environ.get("TINYCMDB_APP") or Path(__file__).resolve().parents[1] / "app").resolve()
if not (APP / "cmdb").is_dir():
    raise pytest.UsageError(f"code introuvable dans {APP} : renseigner TINYCMDB_APP")
sys.path.insert(0, str(APP))

# Rien de l'environnement du poste ne doit atteindre les tests, surtout pas une vraie source.
for _nom in list(os.environ):
    if _nom.startswith(("PIHOLE_", "PROXMOX_", "DOCKER_", "DNS_SUFFIX", "SIGNAL_DIR", "INTERVAL_",
                        "RETIRE_", "CUP_", "TRIVY_", "WEB_")) or _nom in (
                            "TINYCMDB_DB", "TINYCMDB_BACKUP_DIR", "RUN_ONCE"):
        del os.environ[_nom]
os.environ["LOG_LEVEL"] = "WARNING"

import requests
import urllib3

INSTANT = datetime.fromisoformat(os.environ.get("TINYCMDB_TEST_DATE", "2026-03-10T12:00:00+00:00"))


# ------------------------------------------------------------------ horloge

class Horloge:
    """L'instant que voit l'application. `avancer(hours=73)` le déplace."""

    def __init__(self, instant):
        self.instant = instant

    def avancer(self, **duree):
        self.instant += timedelta(**duree)
        return self.instant

    def iso(self, **avant):
        return (self.instant - timedelta(**avant)).isoformat()


@pytest.fixture
def horloge(monkeypatch):
    h = Horloge(INSTANT)

    class DateFixe(datetime):
        @classmethod
        def now(cls, tz=None):
            return h.instant.astimezone(tz) if tz else h.instant.astimezone().replace(tzinfo=None)

    def poser():
        """Remplace `datetime` dans les modules de l'application déjà chargés."""
        for module in list(sys.modules.values()):
            fichier = getattr(module, "__file__", None) or ""
            if fichier.startswith(str(APP)) and getattr(module, "datetime", None) is datetime:
                monkeypatch.setattr(module, "datetime", DateFixe)

    h.poser = poser
    poser()
    return h


# ------------------------------------------------------------------ réseau

class FauxReseau:
    """Ce que `requests` atteint : des services en mémoire, désignés par `http://hôte[:port]`.
    Une adresse absente ne répond pas. Un service rend (statut, corps[, en-têtes]). `requetes` garde tout ce qui a été demandé."""

    def __init__(self):
        self.services = {}
        self.requetes = []

    def envoyer(self, requete):
        u = urlsplit(requete.url)
        self.requetes.append((requete.method, requete.url))
        service = self.services.get(f"{u.scheme}://{u.netloc}")
        if service is None:
            raise requests.ConnectionError(f"{u.netloc} ne répond pas")
        statut, corps, *entetes = service(requete.method, u.path, dict(parse_qsl(u.query)))
        reponse = requests.Response()
        reponse.status_code = statut
        reponse.url, reponse.request = requete.url, requete
        reponse.headers.update(*entetes)
        if isinstance(corps, str):  # une page web, lue au fil de l'eau
            reponse.raw = urllib3.HTTPResponse(io.BytesIO(corps.encode("utf-8")), preload_content=False)
        else:
            reponse._content = json.dumps(corps).encode("utf-8")
        return reponse


@pytest.fixture(autouse=True)
def reseau(monkeypatch):
    """Coupe tout accès réel, et rend le faux réseau. `pytest.fail` et non une exception
    ordinaire : le collecteur rattrape celles-ci, l'appel interdit passerait inaperçu."""
    faux = FauxReseau()
    monkeypatch.setattr(requests.adapters.HTTPAdapter, "send",
                        lambda self, requete, **_: faux.envoyer(requete))

    def interdit(*args, **_):
        pytest.fail(f"accès extérieur interdit dans un test : {args}")

    monkeypatch.setattr(socket, "getaddrinfo", interdit)
    monkeypatch.setattr(socket, "gethostbyname", interdit)
    monkeypatch.setattr(subprocess, "run", interdit)
    return faux


class FauxPihole:
    """Un Pi-hole v6 : les deux listes, les noms demandés, le début de la fenêtre."""

    def __init__(self, horloge, hotes=(), cnames=(), demandes=("autre.example.test",)):
        self.horloge = horloge
        self.hotes, self.cnames, self.demandes = list(hotes), list(cnames), list(demandes)
        self.fenetre_heures = 24

    def __call__(self, methode, chemin, params):
        if chemin == "/api/auth":
            return 200, {"session": {"valid": True, "sid": "session-de-test"}}
        if chemin == "/api/config/dns/hosts":
            return 200, {"config": {"dns": {"hosts": self.hotes}}}
        if chemin == "/api/config/dns/cnameRecords":
            return 200, {"config": {"dns": {"cnameRecords": self.cnames}}}
        if chemin == "/api/stats/top_domains":
            return 200, {"domains": [{"domain": d, "count": 1} for d in self.demandes],
                         "total_queries": len(self.demandes)}
        if chemin == "/api/queries":
            debut = self.horloge.instant - timedelta(hours=self.fenetre_heures)
            return 200, {"queries": [], "earliest_timestamp": debut.timestamp()}
        return 404, {}


class FauxDocker:
    """Un socket-proxy : `conteneurs` = {nom: {"image", "reseaux": {réseau: ip}, "etat",
    "empreinte": lettre du digest de l'image qui tourne, "demandee": image demandée si
    l'étiquette a bougé depuis}}."""

    def __init__(self, **conteneurs):
        self.conteneurs = conteneurs
        self.arch = None

    def __call__(self, methode, chemin, params):
        if chemin == "/version" and self.arch:
            return 200, {"Arch": self.arch}
        if chemin == "/containers/json":
            return 200, [{
                "Id": nom, "Names": c.get("noms", [f"/{nom}"]), "State": c.get("etat", "running"),
                "ImageID": f"id-{nom}",
                "Image": c.get("image", "demo/outil:1.0"), "Labels": c.get("labels") or {},
                "NetworkSettings": {"Networks": {
                    r: {"IPAddress": ip, "MacAddress": "02:00:00:00:99:01"}
                    for r, ip in (c.get("reseaux") or {}).items()}},
            } for nom, c in self.conteneurs.items()]
        if chemin.startswith("/containers/"):
            c = self.conteneurs[chemin.split("/")[2]]
            return 200, {"HostConfig": {"RestartPolicy": {"Name": "always"}},
                         "Mounts": c.get("montages") or [],
                         "Config": {"Image": c.get("demandee") or c.get("image", "demo/outil:1.0")}}
        if chemin.startswith("/images/"):
            c = self.conteneurs.get(chemin.split("/")[2].removeprefix("id-"), {})
            return 200, {"RepoDigests": ["demo/outil@sha256:" + c.get("empreinte", "a") * 64],
                         "Config": {"Labels": c.get("labels_image") or {}}}
        return 404, {}


# ------------------------------------------------------------------ base et collecteur

@pytest.fixture
def depot(tmp_path, horloge):
    from cmdb.depot import Depot
    d = Depot(tmp_path / "essai.db")
    horloge.poser()
    yield d
    d._cx.fermer()
    d._veille.close()


@pytest.fixture
def collecteur(depot, horloge, reseau, monkeypatch):
    """Les passes du collecteur sur la base jetable, avec de fausses sources."""
    from collector import main, netcheck
    from collector.stockage import Stockage
    horloge.poser()
    monkeypatch.setattr(netcheck, "is_alive", lambda ip, timeout=1: False)
    cfg = SimpleNamespace(
        TABLE_NODE="node", TABLE_CONTAINER="container", TABLE_IMAGES="image", TABLE_VLAN="vlan",
        TABLE_IPAM="ipam", TABLE_INTERFACE="interface", PROXMOX_URL="http://pve.example.test",
        DOCKER_HOSTS={}, DNS_SUFFIX=".example.test", DOCKER_SOCKET_PROXY_PORT=2375,
        RETIRE_GRACE_HOURS=72, PIHOLES=[], PIHOLE_VERIFY_TLS=True)
    stockage = Stockage(depot)

    def proxmox(*machines):
        """Passes Nœud, Interface et IPAM. Chaque machine vient de `machine()`. Sans
        argument, Proxmox ne montre rien ; `None`, il ne répond pas."""
        def collect(_cfg):
            if machines == (None,):
                raise requests.ConnectionError("Proxmox éteint")
            return [dict(m) for m in machines]
        monkeypatch.setattr(main.proxmox_source, "collect", collect)
        cache, reseaux = main.run_node_pass(stockage, cfg)
        reseaux = reseaux or {}
        tenues = main.run_interface_pass(stockage, cfg, cache, reseaux)
        main.run_ipam_pass(stockage, cfg, cache, reseaux, tenues or ())

    def docker(**services):
        """Passe Docker ; `services` = {nœud: FauxDocker, ou None s'il est éteint}."""
        cfg.DOCKER_HOSTS = {n: f"http://{n}.example.test:2375" for n in services}
        for nom, service in services.items():
            reseau.services[cfg.DOCKER_HOSTS[nom]] = service
        return main.run_container_pass(stockage, cfg, stockage.build_cache("node", "Name"))

    def dns(*piholes, usage=True):
        """Passe DNS sur ces Pi-hole ; `None` : celui-là ne répond pas."""
        cfg.PIHOLES = [(f"http://pihole{n}.example.test", "secret-invente")
                       for n in range(len(piholes))]
        for (url, _), pihole in zip(cfg.PIHOLES, piholes):
            reseau.services[url] = pihole
        return main.run_dns_pass(stockage, cfg, mesurer_usage=usage)

    return SimpleNamespace(main=main, cfg=cfg, stockage=stockage, proxmox=proxmox, docker=docker,
                           dns=dns)


def machine(nom, vmid, cartes, vues=None, type_="VM"):
    """Un invité tel que `sources/proxmox.py` le rend. `cartes` : {"net0": "virtio=…"} ;
    `vues` : {interface: (mac, [ip])}, ce que l'agent en rapporte."""
    from collector.sources import proxmox
    from collector.sources import reseau as lecture
    rapport = None if vues is None else [
        {"name": n, "hardware-address": mac,
         "ip-addresses": [{"ip-address": ip, "ip-address-type": "ipv4"} for ip in ips]}
        for n, (mac, ips) in vues.items()]
    interfaces = lecture.interfaces(vmid, cartes, rapport, type_par_defaut="DHCP-reservation")
    return {"name": nom, "type": type_, "parent_name": None, "cpu": None, "running": True,
            "fields": {"Type": type_, "vmid": vmid, "Status": "Running", "vCPU": 2},
            "interfaces": interfaces, "adresses": proxmox._adresses(interfaces)}


@pytest.fixture
def vlans(depot):
    """Deux VLAN inventés : Serveurs (20) et DMZ (40)."""
    return {nom: depot.creer("vlan", {"name": nom, "vlan_id": n, "subnet": f"198.18.{n}.0/24",
                                      "gateway": f"198.18.{n}.1"})["id"]
            for nom, n in (("Serveurs", 20), ("DMZ", 40))}


@pytest.fixture
def instantane(depot, horloge):
    """Le graphe tel que la console le lit, relu à chaque appel."""
    from web import store
    horloge.poser()
    cfg = SimpleNamespace(DB_PATH=depot.chemin, BACKUP_DIR="/nonexistent", RETIRE_GRACE_HOURS=72,
                          INTERVAL_CONTAINERS=900, INTERVAL_NODES=3600, INTERVAL_TRIVY=86400,
                          FAVICON_DISCOVERY=False)
    magasin = store.Store(cfg, depot)
    return lambda: magasin.get(force=True)


# ------------------------------------------------------------------ console, API, MCP

class Formulaire(HTMLParser):
    """Ce qu'un navigateur enverrait du formulaire `action` d'une page : tous ses champs,
    avec leur valeur affichée, vides compris."""

    def __init__(self, page, action):
        super().__init__()
        self.action, self.dedans, self.trouve = action, False, False
        self.champs, self.liste, self.zone = [], None, None
        self.feed(page)

    def handle_starttag(self, balise, attributs):
        a = dict(attributs)
        if balise == "form":
            self.dedans = a.get("action") == self.action
            self.trouve |= self.dedans
        nom = a.get("name")
        if balise == "option" and self.liste and (self.liste[1] is None or "selected" in a):
            self.liste[1] = a.get("value", "")
        if not self.dedans or not nom or "disabled" in a:
            return
        if balise == "input" and (a.get("type") not in ("checkbox", "radio") or "checked" in a):
            self.champs.append((nom, a.get("value", "")))
        elif balise == "select":
            self.liste = [nom, None]
        elif balise == "textarea":
            self.zone = [nom, ""]

    def handle_data(self, texte):
        if self.zone:
            self.zone[1] += texte

    def handle_endtag(self, balise):
        if balise == "form":
            self.dedans = False
        elif balise == "select" and self.liste:
            self.champs.append((self.liste[0], self.liste[1] or ""))
            self.liste = None
        elif balise == "textarea" and self.zone:
            self.champs.append(tuple(self.zone))
            self.zone = None


class Console:
    def __init__(self, main, client, chemin):
        self.main, self.client, self.chemin = main, client, chemin
        self.depot = main.data.depot
        self._jetons = {}

    def entetes(self, droits):
        """En-têtes d'un jeton « lecture » ou « ecriture » ; None : sans jeton."""
        if droits is None:
            return {}
        if droits not in self._jetons:
            self._jetons[droits] = self.depot.creer_jeton(f"essai-{droits}", droits, None, "test")[1]
        return {"Authorization": f"Bearer {self._jetons[droits]}"}

    def api(self, methode, chemin, droits="ecriture", **kw):
        return self.client.request(methode, f"/api/v1{chemin}", headers=self.entetes(droits), **kw)

    def soumettre(self, page, action, _html=None, **saisie):
        """Ouvre la page (ou reprend `_html`, déjà ouverte), remplit les champs de `saisie` et
        envoie le formulaire entier."""
        f = Formulaire(_html or self.client.get(page).text, action)
        assert f.trouve, f"formulaire {action} absent de {page}"
        paires = [(n, saisie.get(n.removeprefix("champ."), v) if n.startswith("champ.") else v)
                  for n, v in f.champs]
        return self.client.post(action, content=urlencode(paires),
                                headers={"content-type": "application/x-www-form-urlencoded"})

    def rpc(self, methode, params=None, droits="ecriture"):
        return self.client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": methode,
                                              "params": params or {}},
                                headers={**self.entetes(droits),
                                         "Accept": "application/json, text/event-stream"})

    def mcp(self, outil, droits="ecriture", **arguments):
        """(refusé ?, contenu) d'un appel d'outil."""
        r = self.rpc("tools/call", {"name": outil, "arguments": arguments}, droits)
        assert r.status_code == 200, r.text
        resultat = r.json()["result"]
        contenu = resultat["content"][0]["text"] if resultat.get("content") else ""
        with contextlib.suppress(ValueError):  # un refus, ou le guide : du texte
            contenu = json.loads(contenu)
        return bool(resultat.get("isError")), contenu


@pytest.fixture
def console(tmp_path, horloge, monkeypatch):
    """La console entière sur une base vide. `web.main` lit sa configuration à l'import : il
    est rechargé pour chaque test."""
    from fastapi.testclient import TestClient

    import signaux
    chemin = tmp_path / "console.db"
    monkeypatch.setenv("TINYCMDB_DB", str(chemin))
    monkeypatch.setenv("WEB_FAVICON_DISCOVERY", "false")
    monkeypatch.setattr(signaux, "DOSSIER", str(tmp_path / "signal"))

    def oublier():
        for nom in [m for m in sys.modules if m == "web" or m.startswith("web.")]:
            del sys.modules[nom]

    oublier()
    main = importlib.import_module("web.main")
    horloge.poser()
    with TestClient(main.app, follow_redirects=False) as client:
        yield Console(main, client, chemin)
    oublier()


def remplir(depot, iso):
    """Une ligne au moins de chaque table, liées entre elles. Rend {type: identifiant}."""
    c = lambda kind, **champs: depot.creer(kind, champs, creer_options=True)["id"]
    ids = {}
    ids["vlan"] = c("vlan", name="Serveurs", vlan_id=20, subnet="198.18.20.0/24",
                    gateway="198.18.20.1")
    c("vlan", name="DMZ", vlan_id=40, subnet="198.18.40.0/24")
    ids["application"] = c("application", Name="Appli démo", URL="https://demo.example.test",
                           Doc="obsidian://open?vault=demo")
    ids["cpu"] = c("cpu", Name="Processeur démo", Cores=4)
    hote = c("node", Name="hyper-demo", Type="Physical", Status="Running", Source="Auto",
             CPU=[ids["cpu"]], Roles=["Hypervisor"], vCPU=8, RAM_Gb=32, Last_seen=iso)
    ids["node"] = c("node", Name="vm-demo", Type="VM", Status="Running", Source="Auto", vmid=101,
                    Parent_host=[hote], Roles=["Docker"], Last_seen=iso)
    ids["image"] = c("image", Reference="demo/outil:1.0", CVE_critical=3, CVE_critical_fixable=1,
                     Last_seen=iso)
    ids["container"] = c("container", UID="vm-demo/outil", Name="outil", Host=[ids["node"]],
                         Image=[ids["image"]], Stack="pile", Status="Running", Last_seen=iso,
                         **{"Application - Stack": [ids["application"]]})
    ids["ipam"] = c("ipam", Address="198.18.20.11", Node=[ids["node"]], VLAN=[ids["vlan"]],
                    Status="Used", Source="Auto", Last_seen=iso)
    ids["composant"] = c("composant", UID="disk/DEMO1", Name="Disque démo", Category="Disk",
                         Host=[hote], Source="Auto", Last_seen=iso)
    ids["dns"] = c("dns", UID="A/vm-demo.example.test/198.18.20.11", Name="vm-demo.example.test",
                   Type="A", Target="198.18.20.11", Last_seen=iso)
    ids["interface"] = c("interface", UID="101/net0/02:00:00:00:00:01", Name="net0",
                         Node=[ids["node"]], MAC="02:00:00:00:00:01", Tag="20",
                         Addresses="198.18.20.11", Last_seen=iso)
    return ids


@pytest.fixture
def console_remplie(console, horloge):
    console.ids = remplir(console.depot, horloge.iso())
    return console

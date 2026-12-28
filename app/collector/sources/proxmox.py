"""Source Proxmox VE -> table Node (+ IP/MAC exposés à main.py pour la passe IPAM).

Ne fait qu'une chose : interroger l'API Proxmox et renvoyer des dicts normalisés.
Aucun accès à la base ici (l'orchestration et la réconciliation vivent dans main.py
et stockage.py) : ajouter une source ne doit jamais dupliquer cette logique.
"""

import logging
import re
import socket

import requests

from . import materiel, reseau

logger = logging.getLogger("cmdb.proxmox")

# Privilège manquant le plus probable, par appel : dit dans l'avertissement plutôt que
# laissé à deviner devant un 403.
_DROITS = {"network": "Sys.Audit", "pci": "Sys.Audit (Sys.Modify sur les versions de Proxmox antérieures à 8)",
           "disks": "Sys.Audit", "usb": "Sys.Audit", "status": "Sys.Audit",
           "mapping": "Mapping.Audit"}

_GUEST_TYPE_MAP = {"qemu": "VM", "lxc": "LXC"}


def collect(cfg):
    """Renvoie une liste de dicts : {"name", "type", "parent_name", "fields", "adresses",
    "interfaces"}.

    Un hyperviseur porte en plus `cpu` (de quoi amorcer sa ligne du référentiel des
    processeurs), `components` et `hardware_ok` (voir `_collect_hardware`).

    `fields` ne contient que ce que Proxmox possède réellement (règle 3) : jamais
    `criticality` (manuel). `os`, `guest_agent` et `backup` en font désormais partie (choix
    explicite : la valeur "manuel" du prompt d'origine était jugée excessive pour ces trois
    champs, l'objectif étant justement d'avoir une vue automatique de l'OS/agent/couverture
    backup en place — pas quelque chose que l'utilisateur va saisir à la main).

    `adresses` et `interfaces` ne sont pas des champs Node : ce sont des données de passage
    pour que main.py alimente les tables IPAM et Interface. `interfaces` vaut None quand
    Proxmox n'a pas répondu : inconnues, et non disparues.
    """
    session = requests.Session()
    session.headers.update({"Authorization": f"PVEAPIToken={cfg.PROXMOX_TOKEN}"})
    session.verify = cfg.PROXMOX_VERIFY_TLS

    resp = session.get(f"{cfg.PROXMOX_URL}/api2/json/nodes", timeout=15)
    resp.raise_for_status()
    hypervisors = resp.json()["data"]

    resp = session.get(f"{cfg.PROXMOX_URL}/api2/json/cluster/resources", params={"type": "vm"}, timeout=15)
    resp.raise_for_status()
    guests = resp.json()["data"]

    if not hypervisors and not guests:
        logger.warning(
            "Proxmox a répondu 200 mais sans aucune donnée (ni nœud, ni VM/LXC). Cause la plus "
            "fréquente : le token API a été créé sans --privsep 0. Avec la séparation de "
            "privilèges activée, le token n'hérite d'aucun droit et l'API renvoie une liste "
            "vide sans erreur explicite. Voir README.md."
        )

    backup_coverage = _load_backup_coverage(session, cfg)

    nodes = []
    # Par hyperviseur : son architecture et son niveau x86-64, dont héritent ses invités
    # (un LXC partage le processeur de l'hôte, une VM en `host` aussi).
    hotes = {}

    for hv in hypervisors:
        fields = {
            "Type": "Physical",
            "Status": "Running" if hv.get("status") == "online" else "Stopped",
            "vCPU": hv.get("maxcpu"),
            "RAM_Gb": _bytes_to_gb(hv.get("maxmem"), 1),
            "Disk_Gb": _bytes_to_gb(hv.get("maxdisk")),
            "Roles": ["Hypervisor"],
        }
        cpu = None
        statut = _get(session, cfg, f"nodes/{hv['node']}/status", "status") \
            if hv.get("status") == "online" else None
        if statut:
            cpuinfo = statut.get("cpuinfo") or {}
            noyau = statut.get("current-kernel") or {}
            arch = materiel.arch(noyau.get("machine")) or (
                "amd64" if "x86_64" in (statut.get("kversion") or "") else None)
            niveau = materiel.niveau_x86(cpuinfo.get("flags"))
            fields.update({
                "OS": materiel.version_pve(statut.get("pveversion")),
                "Kernel": noyau.get("release") or _kversion(statut.get("kversion")),
                "Arch": arch,
                "Sockets": cpuinfo.get("sockets"),
                "CPU_level": niveau,
                "Machine": materiel.demarrage(statut.get("boot-info")),
            })
            cpu = materiel.amorce_cpu(cpuinfo, noyau.get("machine") or (
                "x86_64" if arch == "amd64" else None))
            hotes[hv["node"]] = {"arch": arch, "niveau": niveau}
        reseaux = _get(session, cfg, f"nodes/{hv['node']}/network", "network") \
            if hv.get("status") == "online" else None
        interfaces = reseau.interfaces_hote(hv["node"], reseaux) if reseaux is not None else None
        nodes.append({
            "name": hv["node"],
            "type": "Physical",
            "parent_name": None,
            "fields": fields,
            "cpu": cpu,
            "online": hv.get("status") == "online",
            "adresses": _adresses(interfaces),
            "interfaces": interfaces,
        })

    pools = {g.get("pool") for g in guests}
    for g in guests:
        guest_type = _GUEST_TYPE_MAP.get(g.get("type"))
        if not guest_type:
            continue

        node, vmid = g.get("node"), g.get("vmid")
        status = "running" if g.get("status") == "running" else "stopped"

        if guest_type == "LXC":
            probe = _probe_lxc(session, cfg, node, vmid)
        else:
            probe = _probe_vm(session, cfg, node, vmid, running=(status == "running"))

        fields = {
            "Type": guest_type,
            "vmid": vmid,
            "Status": "Running" if status == "running" else "Stopped",
            "vCPU": g.get("maxcpu"),
            "RAM_Gb": _bytes_to_gb(g.get("maxmem"), 1),
            "Disk_Gb": _bytes_to_gb(g.get("maxdisk")),
        }
        config = probe.get("config")
        hote = hotes.get(node, {})
        if config is not None:
            fields["Config"] = materiel.config_texte(config)
            fields["Arch"] = materiel.arch(config.get("arch")) or hote.get("arch")
            if guest_type == "VM":
                texte, modele = materiel.type_cpu(config)
                fields["CPU_type"] = texte
                fields["CPU_level"] = materiel.niveau_type(modele, hote.get("niveau"))
                fields["Machine"] = materiel.machine_vm(config)
            else:
                fields["CPU_level"] = hote.get("niveau")
        if probe.get("os"):
            fields["OS"] = probe["os"]
        if guest_type == "VM" and probe.get("guest_agent") is not None:
            fields["Guest_agent"] = probe["guest_agent"]

        is_backed_up = _is_backed_up(g, backup_coverage, pools)
        if is_backed_up is not None:
            fields["Backup"] = is_backed_up

        name = g.get("name") or f"vmid-{vmid}"
        interfaces = probe["interfaces"]
        adresses = _adresses(interfaces)
        if not any(a["declaree"] for a in adresses):
            # repli : la plupart du temps le nom Proxmox == le nom DNS. Moins fiable qu'une
            # lecture directe (LXC interfaces / Guest Agent), donc utilisé en dernier recours.
            dns_ip = _resolve_dns(name, cfg.DNS_SUFFIX)
            if dns_ip:
                premiere = (interfaces or [{}])[0]
                adresses.append({"ip": dns_ip, "mac": premiere.get("mac"), "declaree": True,
                                 "observee": False,
                                 "ip_type": premiere.get("ip_type") if guest_type == "LXC" else None})
                logger.debug("%s : IP trouvée par repli DNS (%s)", name, dns_ip)

        nodes.append({
            "name": name,
            "type": guest_type,
            "parent_name": node,
            "fields": fields,
            "adresses": adresses,
            "interfaces": interfaces,
            "parent": node,
            "running": status == "running",
            "passthrough": materiel.passthrough(config) if guest_type == "VM" else None,
        })

    _collect_hardware(session, cfg, nodes)
    return nodes


def _get(session, cfg, chemin, famille, timeout=15):
    """Un appel en lecture, ou None. Un refus de droits est signalé avec le privilège qui
    manque : c'est le seul cas qui demande une action, et la seule chose à savoir."""
    try:
        resp = session.get(f"{cfg.PROXMOX_URL}/api2/json/{chemin}", timeout=timeout)
        if resp.status_code == 403:
            logger.warning("Proxmox refuse %s (403) : le jeton du collecteur n'a pas le "
                           "privilège %s. Ce matériel n'est pas relevé, ce qui était connu "
                           "est conservé.", chemin, _DROITS.get(famille, "Sys.Audit"))
            return None
        resp.raise_for_status()
        return resp.json().get("data")
    except (requests.RequestException, ValueError):
        logger.warning("Proxmox : %s indisponible, ce matériel n'est pas relevé ce passage", chemin)
        return None


def _kversion(kversion):
    """`Linux 6.8.12-4-pve #1 SMP …` -> `6.8.12-4-pve`."""
    parties = (kversion or "").split()
    return parties[1] if len(parties) > 1 else None


def _correspondances(session, cfg, besoins):
    """Résout les `mapping=` des invités : {(type, id): [(nœud, chemin), …]}."""
    sortie = {}
    for famille in {f for f, _ in besoins}:
        for m in _get(session, cfg, f"cluster/mapping/{famille}", "mapping") or []:
            for entree in m.get("map") or []:
                e = materiel.lire_correspondance(entree)
                chemin = e.get("path") or e.get("id")
                if e.get("node") and chemin:
                    sortie.setdefault((famille, m.get("id")), []).append((e["node"], chemin))
    return sortie


def _collect_hardware(session, cfg, nodes):
    """Cartes PCIe, disques et périphériques USB de chaque hyperviseur en ligne, et la VM
    qui reçoit chacun d'eux.

    Pose sur chaque hyperviseur `components` (la liste) et `hardware_ok` (par famille,
    l'appel a-t-il répondu). Une famille muette ne doit rien faire disparaître : sans ce
    second terme, un jeton privé de Sys.Audit effacerait tout le matériel au bout du délai
    de grâce.
    """
    invites = [n for n in nodes if n["type"] != "Physical"]
    besoins = [c for n in invites if n.get("passthrough") for c in n["passthrough"][2]]
    correspondances = _correspondances(session, cfg, besoins) if besoins else {}

    # Ce que reçoit chaque VM, par hyperviseur : {hôte: {emplacement: [(démarrée, nom)]}}.
    pci_passes, usb_passes = {}, {}
    for g in invites:
        if not g.get("passthrough"):
            continue
        pci, usb, maps = g["passthrough"]
        for famille, ident in maps:
            for noeud, chemin in correspondances.get((famille, ident), []):
                if noeud != g["parent"]:
                    continue
                if famille == "pci":
                    pci |= {materiel.emplacement_pci(c) for c in chemin.split(";")} - {None}
                else:
                    usb.add(chemin.lower())
        for e in pci:
            pci_passes.setdefault(g["parent"], {}).setdefault(e, []).append((g["running"], g["name"]))
        for spec in usb:
            usb_passes.setdefault(g["parent"], {}).setdefault(spec, []).append((g["running"], g["name"]))

    def destinataire(candidats):
        # Un même périphérique peut figurer dans plusieurs VM, une seule le tient à la
        # fois : celle qui tourne, sinon la première déclarée.
        if not candidats:
            return None
        return sorted(candidats, key=lambda c: not c[0])[0][1]

    for hv in nodes:
        if hv["type"] != "Physical":
            continue
        hv["components"], hv["hardware_ok"] = [], {}
        if not hv.get("online"):
            hv["hardware_ok"] = {"pci": False, "disks": False, "usb": False}
            continue
        nom = hv["name"]
        passes_pci = pci_passes.get(nom, {})
        passes_usb = usb_passes.get(nom, {})

        pci = _get(session, cfg, f"nodes/{nom}/hardware/pci", "pci")
        hv["hardware_ok"]["pci"] = pci is not None
        for c in materiel.composants_pci(nom, pci, set(passes_pci)):
            c["assigned_to"] = destinataire(passes_pci.get(c["slot"]))
            hv["components"].append(c)

        disques = _get(session, cfg, f"nodes/{nom}/disks/list", "disks", timeout=30)
        hv["hardware_ok"]["disks"] = disques is not None
        for c in materiel.composants_disques(nom, disques):
            c["assigned_to"] = None
            hv["components"].append(c)

        usb = _get(session, cfg, f"nodes/{nom}/hardware/usb", "usb")
        hv["hardware_ok"]["usb"] = usb is not None
        for c in materiel.composants_usb(nom, usb):
            candidats = [x for spec in c["usb"] for x in passes_usb.get(spec, [])]
            c["assigned_to"] = destinataire(candidats)
            hv["components"].append(c)


def _load_backup_coverage(session, cfg):
    """Jobs vzdump actifs (/cluster/backup) : la liste est réputée complète, donc un vmid
    absent de tous les jobs veut dire "non sauvegardé" — une information positive, pas une
    inconnue (contrairement à `os` sans agent). Renvoie None si l'appel échoue (on ne sait
    vraiment rien, mieux vaut ne pas toucher au champ plutôt que d'écrire un faux `false`)."""
    try:
        resp = session.get(f"{cfg.PROXMOX_URL}/api2/json/cluster/backup", timeout=10)
        resp.raise_for_status()
        jobs = resp.json().get("data", [])
    except requests.RequestException:
        logger.warning("Jobs de backup Proxmox indisponibles, champ 'backup' non touché ce passage")
        return None

    return _jobs_actifs(jobs)


def _jobs_actifs(jobs):
    return [j for j in jobs if str(j.get("enabled", "1")) in ("1", "true", "True")]


def _parse_vmid_list(raw):
    return {int(x) for x in re.split(r"[\s,;]+", str(raw or "")) if x.isdecimal()}


def _is_backed_up(invite, jobs, pools_visibles):
    """Même règle que vzdump (PVE::VZDump::get_included_guests) : chaque job se juge à part,
    et un seul suffit. Un pool que le jeton n'a pas le droit de voir laisse la réponse
    inconnue."""
    if jobs is None:
        return None
    inconnu = False
    for job in jobs:
        if job.get("node") and job["node"] != invite.get("node"):
            continue
        if job.get("pool"):
            couvert = invite.get("pool") == job["pool"]
            inconnu |= job["pool"] not in pools_visibles
        elif job.get("vmid"):
            couvert = invite["vmid"] in _parse_vmid_list(job["vmid"])
        else:
            couvert = (str(job.get("all", "0")) == "1"
                       and invite["vmid"] not in _parse_vmid_list(job.get("exclude")))
        if couvert:
            return True
    return None if inconnu else False


def _probe_lxc(session, cfg, node, vmid):
    """Interfaces en live via /lxc/{vmid}/interfaces (marche même en DHCP, pas d'agent requis) ;
    OS via `ostype`, un champ de config Proxmox natif, toujours disponible. Le type d'adresse
    vient de la déclaration de chaque carte : ip=<CIDR> -> static, ip=dhcp -> dhcp-reservation
    (convention de l'infra : le DHCP y est toujours une réservation par MAC, jamais un pool)."""
    result = {"os": None, "config": None, "interfaces": None}

    try:
        resp = session.get(f"{cfg.PROXMOX_URL}/api2/json/nodes/{node}/lxc/{vmid}/config", timeout=10)
        resp.raise_for_status()
        result["config"] = resp.json().get("data", {}) or {}
        result["os"] = result["config"].get("ostype")
    except requests.RequestException:
        logger.debug("Config LXC indisponible pour vmid %s", vmid)

    vues = None
    try:
        resp = session.get(f"{cfg.PROXMOX_URL}/api2/json/nodes/{node}/lxc/{vmid}/interfaces", timeout=10)
        resp.raise_for_status()
        # Un LXC éteint répond parfois 200 sans rien : ce n'est pas « aucune adresse ».
        vues = resp.json().get("data") or None
    except requests.RequestException:
        logger.debug("Interfaces LXC indisponibles pour vmid %s", vmid)

    if result["config"] is not None:
        result["interfaces"] = reseau.interfaces(vmid, result["config"], vues)
    return result


def _probe_vm(session, cfg, node, vmid, running):
    """Cartes et MAC toujours dispo (config, pas d'agent). OS et IP nécessitent le QEMU Guest
    Agent, et seulement si la VM tourne — sinon l'appel échoue de toute façon, ce qui ne dirait
    rien sur la présence réelle de l'agent (`guest_agent` resterait donc inconnu, pas False).
    """
    result = {"os": None, "guest_agent": None, "config": None, "interfaces": None}

    try:
        resp = session.get(f"{cfg.PROXMOX_URL}/api2/json/nodes/{node}/qemu/{vmid}/config", timeout=10)
        resp.raise_for_status()
        result["config"] = resp.json().get("data", {}) or {}
    except requests.RequestException:
        logger.debug("Config VM indisponible pour vmid %s", vmid)

    vues = _agent(session, cfg, node, vmid, result) if running else None
    if result["config"] is not None:
        # Proxmox ne déclare jamais l'IP d'une VM (contrairement à une carte LXC) : on ne
        # sait que ce que l'agent rapporte à l'instant T, jamais si c'est "static" côté
        # invité. Convention de l'infra : toujours une réservation DHCP par MAC.
        result["interfaces"] = reseau.interfaces(vmid, result["config"], vues,
                                                 type_par_defaut="DHCP-reservation")
    return result


def _agent(session, cfg, node, vmid, result):
    """Pose OS et présence de l'agent dans `result` ; renvoie ses interfaces, ou None."""
    try:
        resp = session.get(
            f"{cfg.PROXMOX_URL}/api2/json/nodes/{node}/qemu/{vmid}/agent/get-osinfo", timeout=10
        )
        resp.raise_for_status()
        osinfo = resp.json().get("data", {}).get("result", {})
        result["os"] = osinfo.get("pretty-name") or osinfo.get("name")
        result["guest_agent"] = True
    except requests.RequestException:
        result["guest_agent"] = False
        return None

    try:
        resp = session.get(
            f"{cfg.PROXMOX_URL}/api2/json/nodes/{node}/qemu/{vmid}/agent/network-get-interfaces", timeout=10
        )
        resp.raise_for_status()
        return resp.json().get("data", {}).get("result") or None
    except requests.RequestException:
        logger.debug("network-get-interfaces indisponible pour vmid %s", vmid)
        return None


def _resolve_dns(name, dns_suffix):
    """Repli quand rien n'a été trouvé côté Proxmox : le nom Proxmox est souvent identique
    au nom DNS. Moins fiable qu'une lecture directe (pas de garantie que ce soit la même
    machine), donc seulement utilisé en dernier recours. Renvoie l'adresse, ou None."""
    try:
        return socket.gethostbyname(f"{name}{dns_suffix}")
    except OSError:
        return None


def _adresses(interfaces):
    """Les adresses des interfaces d'une machine, pour l'IPAM."""
    return [{"ip": ip, "mac": i["mac"], "ip_type": i["ip_type"], "declaree": i["declaree"],
             "observee": True}
            for i in interfaces or [] for ip in i["adresses"] or []]


def _bytes_to_gb(value, decimales=0):
    """Arrondi à l'entier, ou au dixième pour la mémoire."""
    if value is None:
        return None
    n = round(value / (1024 ** 3), decimales)
    return int(n) if n == int(n) else n

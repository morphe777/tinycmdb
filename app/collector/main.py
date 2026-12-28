"""Ordonnancement : les passes de collecte à des périodes distinctes, et la sauvegarde
de la base, dans une boucle du programme (pas de cron dans le conteneur, pas de
`docker run --rm` depuis l'hôte).
"""

import ipaddress
import logging
import re
import signal
import sys
import time
from collections import deque
from datetime import UTC, datetime

import requests
import urllib3

import signaux
import version
from cmdb import domaine as reglage_domaine
from cmdb import pihole as reglages_pihole
from cmdb import sauvegarde
from cmdb.depot import CLE_CONTENEURS, PARIS, BaseInaccessible, Depot, ip_entier

from . import config, netcheck, oui
from .sources import cup as cup_source
from .sources import docker as docker_source
from .sources import materiel
from .sources import pihole as pihole_source
from .sources import proxmox as proxmox_source
from .sources import registre as registre_source
from .sources import trivy as trivy_source
from .stockage import Stockage

logger = logging.getLogger("cmdb.main")


def _drop_none(fields):
    return {k: v for k, v in fields.items() if v is not None}


def _multiselect_values(row, field):
    """Un multiple_select revient comme une liste d'objets {id, value, color} —
    extrait juste les valeurs, casse d'origine préservée (nécessaire pour la fusion/écriture)."""
    return {opt.get("value") for opt in (row.get(field) or [])}


def _has_role(row, role_name):
    """Comparaison insensible à la casse : le libellé d'une option est éditable
    (ex. 'hypervisor' renommé en 'Hypervisor'), la détection d'un rôle ne doit pas en dépendre —
    contrairement à _multiselect_values, dont le résultat sert à réécrire `Roles` et doit donc
    garder la casse exacte."""
    target = role_name.lower()
    return any((v or "").lower() == target for v in _multiselect_values(row, "Roles"))


def run_node_pass(client, cfg):
    """Proxmox -> Node. Toujours appelée : même sans Proxmox, on a besoin du cache
    Node à jour pour résoudre les hôtes de la passe Docker.

    Renvoie (node_cache, reseaux) : le second, {nom: {"adresses", "interfaces"}}, sert aux
    passes Interface et IPAM juste après (ce ne sont pas des champs Node). None : Proxmox n'a
    pas répondu, la passe est à refaire.
    """
    reseaux = {}
    if not cfg.PROXMOX_URL:
        return client.build_cache(cfg.TABLE_NODE, "Name"), reseaux

    try:
        nodes = proxmox_source.collect(cfg)
    except Exception:
        # une source en échec n'arrête pas le collecteur (règle 8), mais ne bloque plus non
        # plus la suppression : `seen` reste vide, l'âge s'accumule normalement sur chaque
        # ligne. Une panne Proxmox de quelques minutes ne fait rien (délai de grâce) ; une
        # panne qui dure vraiment finit par être traitée comme une disparition, assumé.
        logger.exception("Passe Proxmox en échec, on continue sans elle")
        nodes, reseaux = [], None

    # Après la collecte, qui dure : un rôle posé pendant ce temps serait effacé.
    node_cache = client.build_cache(cfg.TABLE_NODE, "Name")
    seen = set()
    # hyperviseurs d'abord : parent_host doit être résolvable pour les invités (règle 2)
    hypervisors = [n for n in nodes if n["type"] == "Physical"]
    guests = [n for n in nodes if n["type"] != "Physical"]
    cpu_cache = {name.lower(): row for name, row in client.build_cache("cpu", "Name").items()}

    for n in hypervisors + guests:
        try:
            fields = _drop_none(dict(n["fields"]))
            if n.get("cpu"):
                cpu_row = _ensure_cpu(client, cpu_cache, n["cpu"])
                if cpu_row:
                    fields["CPU"] = [cpu_row["id"]]
            parent_name = n["parent_name"]
            if parent_name:
                # insensible à la casse : un hyperviseur peut avoir été renommé à la main
                # depuis la console ("pve-01" -> "PVE-01") sans que le nom réel côté Proxmox (le
                # hostname Linux, non modifiable) ne suive.
                parent_match = _ci_node_index(node_cache).get(parent_name.lower())
                parent_row = parent_match[1] if parent_match else None
                fields["Parent_host"] = [parent_row["id"]] if parent_row else []
                if not parent_row:
                    logger.warning("%s : hyperviseur parent '%s' introuvable dans Node", n["name"], parent_name)

            # résout le nom déjà stocké (insensible à la casse) pour ne pas dupliquer une
            # ligne simplement renommée à la main plutôt que de mettre à jour la bonne.
            self_match = _ci_node_index(node_cache).get(n["name"].lower())
            if not self_match and n["type"] != "Physical":
                ancien = _nom_precedent(client, node_cache, n, seen | {x["name"] for x in nodes})
                if ancien:
                    logger.info("~ machine renommée : %s -> %s", ancien, n["name"])
                    fields["Name"] = n["name"]
                    self_match = (n["name"], node_cache.pop(ancien))
                    node_cache[n["name"]] = self_match[1]
                    # Le nom de l'hôte entre dans la clé de ses conteneurs.
                    conteneurs = client.build_cache("container", "UID")
                    for uid, c in conteneurs.items():
                        if not uid.startswith(f"{ancien}/"):
                            continue
                        nouveau = n["name"] + uid.removeprefix(ancien)
                        if nouveau in conteneurs:  # déjà vu sous le nouveau nom : l'ancienne s'éteint
                            client.reporter_saisies("container", c, conteneurs[nouveau], SAISIES_CONTENEUR)
                        else:
                            client.update_row("container", c["id"], {"UID": nouveau}, avant=c)
            canonical_name, existing_row = self_match if self_match else (n["name"], None)

            if n["type"] == "Physical":
                # Proxmox ne possède que l'option "Hypervisor" dans `Roles` : les autres tags
                # (Docker, Database, ...) sont posés à la main depuis la console. `Roles` étant
                # une liste multiple, l'écriture remplace la liste entière — il faut donc
                # fusionner avec l'existant plutôt qu'écraser, sous peine d'effacer un tag manuel.
                existing_roles = _multiselect_values(existing_row, "Roles") if existing_row else set()
                fields.pop("Roles", None)
                if "hypervisor" not in {r.lower() for r in existing_roles}:
                    fields["Roles"] = sorted(existing_roles | {"Hypervisor"})

            client.upsert(
                node_cache, cfg.TABLE_NODE, "Name", canonical_name, fields,
                manual_gate_field="Source", last_seen_field="Last_seen",
            )
            seen.add(canonical_name)

            reseaux[canonical_name] = {"adresses": n["adresses"], "interfaces": n["interfaces"]}
        except Exception:
            # une ligne en échec (ex. valeur refusée par la base) ne doit pas bloquer les autres
            logger.exception("Écriture Node '%s' en échec, passage au suivant", n["name"])

    client.delete_missing(
        node_cache, cfg.TABLE_NODE, seen, cfg.RETIRE_GRACE_HOURS,
        last_seen_field="Last_seen", manual_gate_field="Source",
    )
    run_component_pass(client, cfg, node_cache, hypervisors)
    return node_cache, reseaux


def _nom_precedent(client, node_cache, n, presents):
    """Le nom que portait cette machine avant d'être renommée dans Proxmox, ou None. Même
    vmid ET une carte réseau commune : un vmid se réattribue, une adresse MAC non."""
    macs = _macs(n["fields"].get("Config"))
    trouves = [nom for nom, row in node_cache.items()
               if nom not in presents and row.get("vmid") == n["fields"].get("vmid")
               and macs & _macs(row.get("Config"))
               and (client._select_value(row, "Source") or "").lower() != "manual"]
    return trouves[0] if len(trouves) == 1 else None


def _macs(config):
    return {m.upper() for m in re.findall(r"\b(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}\b", config or "")}


def _ensure_cpu(client, cpu_cache, seed):
    """La ligne du référentiel pour ce modèle de processeur, créée s'il est inconnu.

    Le collecteur ne fait qu'amorcer : ce que la machine dit d'elle-même (cœurs, threads,
    fréquence de base lue dans le nom, niveau x86-64), à la création seulement. La ligne
    appartient ensuite à la saisie — c'est là qu'on complète une fois pour toutes ce qui
    ne se mesure pas (turbo, TDP, cache, iGPU) — et n'est jamais supprimée : un modèle qui
    n'équipe plus rien reste une information.
    """
    cle = seed["Name"].lower()
    if cle in cpu_cache:
        return cpu_cache[cle]
    try:
        row = client.create_row("cpu", seed)
    except Exception:
        logger.exception("Création du processeur '%s' en échec", seed["Name"])
        return None
    cpu_cache[cle] = row
    logger.info("+ cpu créé : %s", seed["Name"])
    return row


def run_component_pass(client, cfg, node_cache, hypervisors):
    """Proxmox (PCI, disques, USB) -> Composant. Après Node : l'hôte et la VM qui reçoit
    un périphérique doivent être résolvables.

    Ce que Proxmox devine (nom, catégorie, marque, modèle) n'est posé qu'à la création :
    c'est une proposition, que la saisie corrige et que le passage suivant ne défait pas.

    Une famille qu'un hyperviseur n'a pas pu lister (droits, hôte éteint) garde ses lignes
    telles quelles : ne pas voir n'est pas constater une absence.

    Une carte PCI qu'on déplace change de clé (`hôte/pci/emplacement`). Plutôt que d'en
    créer une nouvelle et de laisser l'ancienne s'éteindre avec tout ce qui y avait été
    saisi, la passe reprend la ligne d'une carte de même identité (`PCI_id`) qui vient de
    disparaître — d'un autre hôte ou d'un autre emplacement. Les nouvelles cartes sont donc
    écrites en dernier, une fois connu tout ce que les hyperviseurs ont montré.
    """
    cache = client.build_cache("composant", "UID")
    ci_nodes = _ci_node_index(node_cache)
    seen = set()
    nouvelles = []

    def ecrire(comp, fields):
        try:
            client.upsert(
                cache, "composant", "UID", comp["uid"], fields,
                manual_gate_field="Source", auto_label="Auto", last_seen_field="Last_seen",
                create_only_fields=_drop_none(dict(comp.get("seed") or {})),
            )
            seen.add(comp["uid"])
        except Exception:
            logger.exception("Écriture composant '%s' en échec, composant suivant", comp.get("uid"))

    for hv in hypervisors:
        match = ci_nodes.get(hv["name"].lower())
        host_row = match[1] if match else None
        for comp in hv.get("components") or []:
            fields = _drop_none(dict(comp["fields"]))
            fields["Host"] = [host_row["id"]] if host_row else []
            cible = ci_nodes.get((comp.get("assigned_to") or "").lower())
            fields["Assigned_to"] = [cible[1]["id"]] if cible else []
            if comp["uid"] not in cache and fields.get("PCI_id"):
                nouvelles.append((comp, fields))
                continue
            ecrire(comp, fields)

        muettes = {f for f, ok in (hv.get("hardware_ok") or {}).items() if not ok}
        if muettes and host_row:
            tenus = {uid: row for uid, row in cache.items()
                     if host_row["id"] in {lien.get("id") for lien in row.get("Host") or []}
                     and materiel.famille_uid(uid) in muettes and uid not in seen}
            client.conserver("composant", tenus.values())
            seen |= tenus.keys()

    for comp, fields in nouvelles:
        ancienne = _carte_deplacee(client, cache, seen, fields["PCI_id"])
        if ancienne is not None:
            uid_avant, row = ancienne
            # La ligne change de clé : elle est réindexée sous la nouvelle, et `UID` part
            # avec le reste des champs — le journal note le déplacement (UID, Host).
            del cache[uid_avant]
            cache[comp["uid"]] = row
            fields = {**fields, "UID": comp["uid"]}
            logger.info("~ composant déplacé : %s -> %s (%s)", uid_avant, comp["uid"],
                        row.get("Name") or fields["PCI_id"])
        ecrire(comp, fields)

    client.delete_missing(
        cache, "composant", seen, cfg.RETIRE_GRACE_HOURS,
        last_seen_field="Last_seen", manual_gate_field="Source",
    )


def _carte_deplacee(client, cache, seen, pci_id):
    """(uid, ligne) de la carte de même identité que le collecteur ne voit plus nulle
    part, ou None.

    Une seule candidate, sinon rien : deux cartes identiques disparues en même temps ne
    disent pas laquelle est arrivée ici, et rattacher les saisies de l'une à l'autre serait
    pire que de recommencer. Une ligne manuelle n'est jamais reprise — le collecteur n'y
    touche pas. Une carte d'un hôte éteint est comptée comme vue (famille muette), elle
    n'est donc pas candidate : elle n'a pas disparu, on ne la voit simplement pas.
    """
    candidates = [
        (uid, row) for uid, row in cache.items()
        if uid not in seen and materiel.famille_uid(uid) == "pci"
        and row.get("PCI_id") == pci_id
        and (client._select_value(row, "Source") or "").lower() != "manual"
    ]
    return candidates[0] if len(candidates) == 1 else None


def _load_vlan_networks(client, table_vlan):
    """Lecture seule : les VLAN sont une référence maintenue à la main depuis la console."""
    networks = []
    for row in client.fetch_all(table_vlan):
        subnet = row.get("subnet")
        if not subnet:
            continue
        try:
            networks.append((ipaddress.ip_network(subnet, strict=False), row["id"]))
        except ValueError:
            logger.warning("VLAN '%s' : subnet illisible ('%s')", row.get("name"), subnet)
    return networks


def _match_vlan(ip, networks):
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    for network, row_id in networks:
        if addr in network:
            return row_id
    return None


# Les noms de champs IPAM sont ceux du modèle (cmdb/modele.py). Un champ inconnu y est refusé
# avec une erreur, ligne par ligne, plutôt que de disparaître en silence.
def run_interface_pass(client, cfg, node_cache, reseaux):
    """Proxmox -> Interface : les cartes réseau de chaque machine. Après Node (le lien doit se
    résoudre), avant l'IPAM pour la lisibilité du journal seulement.

    Une machine dont Proxmox n'a pas donné la configuration garde ses interfaces : leur usage
    est une saisie, et ne pas voir n'est pas constater une absence.

    Renvoie les adresses des interfaces présentes : l'IPAM garde celles d'une VM arrêtée."""
    if not cfg.TABLE_INTERFACE:
        return set()
    cache = client.build_cache(cfg.TABLE_INTERFACE, "UID")
    seen = set()
    for name, donnees in reseaux.items():
        node_row = node_cache.get(name)
        if not node_row:
            continue
        if donnees["interfaces"] is None:
            tenues = {uid: row for uid, row in cache.items()
                      if any(lien["id"] == node_row["id"] for lien in row.get("Node") or [])}
            client.conserver(cfg.TABLE_INTERFACE, tenues.values())
            seen |= tenues.keys()
            continue
        for i in donnees["interfaces"]:
            # Une valeur retirée de la configuration (pont, VLAN) s'efface ; des adresses
            # inconnues (machine éteinte, agent absent) ne touchent pas aux dernières vues.
            fields = {**i["fields"], "Node": [node_row["id"]]}
            if i["adresses"] is not None:
                fields["Addresses"] = ", ".join(i["adresses"])
            elif fields["Device"] is None:
                del fields["Device"]
            try:
                client.upsert(cache, cfg.TABLE_INTERFACE, "UID", i["uid"], fields,
                              last_seen_field="Last_seen")
                seen.add(i["uid"])
            except Exception:
                logger.exception("Écriture interface '%s' (%s) en échec, suivante", i["uid"], name)
    client.delete_missing(cache, cfg.TABLE_INTERFACE, seen, cfg.RETIRE_GRACE_HOURS,
                          last_seen_field="Last_seen")
    return {ip for uid in seen for ip in _adresses_texte(cache[uid].get("Addresses"))}


def run_ipam_pass(client, cfg, node_cache, reseaux, tenues=()):
    """Proxmox (IP/MAC) -> IPAM. Toujours après Node (règle 2 : `IPAM.Node` doit pouvoir
    résoudre vers une ligne Node déjà en cache). Ne s'exécute qu'aux passages Proxmox : pas
    de sens à la reconstruire à chaque passe conteneurs, l'IP ne vient que de là.

    Tourne même si `reseaux` est vide (ex. panne Proxmox) : la suppression de ce qui
    n'est plus vu doit quand même s'évaluer, sinon une panne prolongée ne serait jamais
    traitée comme une disparition (voir run_node_pass).

    Les noms d'une adresse ne s'écrivent pas ici : ils se déduisent des enregistrements DNS."""
    if not cfg.TABLE_IPAM:
        return

    networks = _load_vlan_networks(client, cfg.TABLE_VLAN)
    ipam_cache = client.build_cache(cfg.TABLE_IPAM, "Address")
    seen_addresses = set()

    # Les adresses observées d'abord : une adresse devinée par le DNS ne la prend jamais à la
    # machine qui la porte (un service arrêté dont le nom mène au proxy, par exemple).
    for name, data in sorted(((n, a) for n, d in reseaux.items() for a in d["adresses"]),
                             key=lambda x: not x[1]["observee"]):
        ip = data["ip"]
        if ip in seen_addresses:
            # Une adresse flottante (VIP) visible sur deux machines : la première la garde,
            # sans quoi son nœud changerait deux fois par passage.
            logger.info("IPAM %s : aussi portée par %s, rattachement inchangé", ip, name)
            continue
        node_row = node_cache.get(name)
        vlan_id = _match_vlan(ip, networks)
        if vlan_id is None:
            if not data["declaree"]:
                continue  # tunnel ou réseau interne à la machine : pas une adresse du réseau
            logger.warning(
                "IPAM %s (%s) : aucun VLAN correspondant parmi les %d subnets connus, ligne créée sans vlan",
                ip, name, len(networks),
            )

        if data["observee"] or data["ip_type"]:
            # confirmation directe par Proxmox (agent/LXC/config) : le signal le plus fort possible
            status = "Used"
        elif netcheck.is_alive(ip):
            # pas de confirmation Proxmox, mais l'IP répond au ping : probablement toujours là,
            # sans garantie totale (un hôte peut bloquer l'ICMP sans être inutilisé)
            status = "Reserved"
        else:
            # ni Proxmox ni ping : dérive possible dans le temps (le nom DNS existe encore mais
            # plus personne ne répond), à vérifier à la main plutôt que de trancher à sa place
            status = "To check"

        fields = _drop_none({
            "Node": [node_row["id"]] if node_row else [],
            "MAC": data["mac"],
            "VLAN": [vlan_id] if vlan_id else [],
            # "Free" reste toujours manuel : le collecteur ne scanne jamais une plage entière,
            # il ne voit que ce qui est assigné à un guest qu'il connaît déjà.
            "Status": status,
            "Type": data["ip_type"],
            # forme entière de l'adresse : tri/filtrage numérique correct
            # ("192.0.2.9" < "192.0.2.10" trie mal en texte)
            "IP_int": ip_entier(ip),
            "Vendor": oui.lookup(data["mac"]),
        })
        try:
            client.upsert(
                ipam_cache, cfg.TABLE_IPAM, "Address", ip, fields,
                manual_gate_field="Source", auto_label="Auto", last_seen_field="Last_seen",
            )
            seen_addresses.add(ip)
        except Exception:
            logger.exception("Écriture IPAM '%s' (%s) en échec, IP suivante", ip, name)

    # Une VM arrêtée ne dit plus son adresse, mais son interface la porte toujours : la
    # supprimer emporterait ses notes et le choix de `Docker_IP`.
    gardees = {ip: ipam_cache[ip] for ip in set(tenues) - seen_addresses
               if ip in ipam_cache and ipam_cache[ip].get("Node")
               and (client._select_value(ipam_cache[ip], "Source") or "").lower() != "manual"}
    client.conserver(cfg.TABLE_IPAM, gardees.values())
    seen_addresses |= gardees.keys()

    # Les adresses propres des conteneurs sont tenues par la passe Docker : elles vivent aussi
    # longtemps que le conteneur qui les porte.
    for row in client.fetch_all("container"):
        seen_addresses.update(_adresses_texte(row.get("Addresses")))

    client.delete_missing(
        ipam_cache, cfg.TABLE_IPAM, seen_addresses, cfg.RETIRE_GRACE_HOURS,
        last_seen_field="Last_seen", manual_gate_field="Source",
    )

    _enrich_manual_ipam(client, cfg, networks)


def _ecrire_ips_conteneur(client, cfg, ipam_cache, networks, occupees, conteneur, reseaux):
    """Adresses propres d'un conteneur -> IPAM. Sans nœud : c'est le conteneur qui la porte,
    et la console fait le lien par l'adresse. `reseaux` : ce que Docker vient d'en dire ; un
    conteneur arrêté garde ses dernières adresses connues, qui restent les siennes."""
    details = {r["ip"]: r for r in reseaux or []}
    for ip in _adresses_texte(conteneur.get("Addresses")):
        if ip in occupees:
            continue  # déjà donnée par Proxmox à une machine
        vu = details.get(ip, {})
        vlan_id = _match_vlan(ip, networks)
        client.upsert(
            ipam_cache, cfg.TABLE_IPAM, "Address", ip, _drop_none({
                "Node": [], "MAC": vu.get("mac"), "VLAN": [vlan_id] if vlan_id else [],
                "Status": "Used", "Type": "Static" if vu.get("fixe") else None,
                "IP_int": ip_entier(ip), "Vendor": oui.lookup(vu.get("mac")),
            }),
            manual_gate_field="Source", auto_label="Auto", last_seen_field="Last_seen",
        )


def _adresses_texte(texte):
    return [a.strip() for a in (texte or "").split(",") if a.strip()]


def _enrich_manual_ipam(client, cfg, networks):
    """Lignes IPAM `Source = Manual` : recalcule VLAN/Vendor/IP_int/Last_seen à partir de la
    seule Address/MAC déjà saisies à la main. Ce sont des faits déductibles de l'adresse
    elle-même (VLAN par subnet, Vendor par OUI...), pas des corrections métier —
    contrairement à Type/Status/Notes, jamais touchés ici.

    Ne dépend d'aucune source (Proxmox/Docker) : l'IP d'un équipement hors Proxmox n'est
    jamais détectée par ailleurs, donc sans cette passe une ligne manuelle resterait figée
    pour toujours après création.
    """
    for row in client.fetch_all(cfg.TABLE_IPAM):
        source = client._select_value(row, "Source")
        if (source or "").lower() != "manual":
            continue
        address = row.get("Address")
        if not address:
            continue

        vlan_id = _match_vlan(address, networks)
        if vlan_id is None:
            logger.warning(
                "IPAM (manuel) %s : aucun VLAN correspondant parmi les %d subnets connus",
                address, len(networks),
            )

        fields = _drop_none({
            "VLAN": [vlan_id] if vlan_id else [],
            "Vendor": oui.lookup(row.get("MAC")),
            "IP_int": ip_entier(address),
        })
        fields["Last_seen"] = datetime.now(UTC).isoformat()

        try:
            client.update_row(cfg.TABLE_IPAM, row["id"], fields, avant=row)
            logger.debug("~ IPAM (manuel) enrichi : %s", address)
        except Exception:
            logger.exception("Enrichissement IPAM manuel '%s' en échec", address)


def run_dns_pass(client, cfg, mesurer_usage, noter=lambda texte, echec=None: None):
    """Pi-hole -> DNS. Indépendante des autres passes : les liens vers l'IPAM et les
    machines se calculent à la lecture.

    Renvoie vrai si l'usage a été mesuré sur tous les Pi-hole : sinon l'appelant réessaie
    au passage suivant plutôt que d'attendre un jour.

    Un Pi-hole qui ne répond pas suspend les suppressions : ses enregistrements portent des
    saisies (applications, notes), et ne pas voir n'est pas constater une absence.

    `noter` porte le résultat au journal affiché par la console : c'est là que regarde celui
    qui vient de saisir l'adresse et le mot de passe.
    """
    if not cfg.PIHOLES:
        return False
    trouves, listes, usages, complet, mesure = {}, [], [], True, mesurer_usage
    for rang, (url, mot_de_passe) in enumerate(cfg.PIHOLES, 1):
        try:
            with pihole_source.Client(url, mot_de_passe, cfg.PIHOLE_VERIFY_TLS) as pihole:
                siens = pihole_source.collect(pihole)
                trouves.update({e["uid"]: e for e in siens})
                listes.append({e["uid"] for e in siens})
                logger.info("Pi-hole %s : %d enregistrements locaux", url, len(siens))
                noter(f"Pi-hole {url} : {len(siens)} enregistrements locaux")
        except Exception as exc:
            noter(f"Pi-hole en échec — {exc}", echec=f"Pi-hole {rang} sur {len(cfg.PIHOLES)} en échec")
            logger.exception("Pi-hole %s en échec, on continue sans lui", url)
            complet = mesure = False

    if mesure:
        noms = sorted({e["name"] for e in trouves.values()})
        for url, mot_de_passe in cfg.PIHOLES:
            try:
                with pihole_source.Client(url, mot_de_passe, cfg.PIHOLE_VERIFY_TLS) as pihole:
                    usages.append(pihole_source.usage(pihole, noms))
            except Exception:
                # Une mesure partielle ferait passer pour inutilisé un nom demandé à l'autre
                # Pi-hole : tout ou rien.
                logger.exception("Usage DNS : Pi-hole %s en échec, mesure reportée", url)
                mesure = False

    cache = client.build_cache("dns", "UID")
    premier_import = not cache
    maintenant = datetime.now(UTC)
    seen = set()

    def ecrire(e, extra=None):
        existante = cache.get(e["uid"])
        fields = {**(extra or {}), "Name": e["name"], "Type": e["type"], "Target": e["target"], "TTL": e["ttl"]}
        if mesure:
            fields.update(_usage_dns(existante, [u[e["name"]] for u in usages], maintenant,
                                     nouveau=existante is None and not premier_import))
        try:
            client.upsert(cache, "dns", "UID", e["uid"], fields, last_seen_field="Last_seen")
            seen.add(e["uid"])
        except Exception:
            logger.exception("Écriture DNS '%s' en échec, enregistrement suivant", e["uid"])

    def devenue(e):
        """La clé de la ligne dont `e` prend la suite : même nom, autre adresse. Une seule
        candidate, sinon rien ne dit laquelle est devenue celle-ci."""
        memes = [uid for uid, row in cache.items() if row.get("Name") == e["name"]]
        disparues = [uid for uid in memes if uid not in trouves] if complet else []
        if disparues:
            return disparues[0] if len(disparues) == 1 else None
        # L'adresse change sur un Pi-hole avant l'autre, ou pendant que l'autre est éteint.
        # Servies ensemble par le même, ce sont deux adresses du nom, pas un remplacement.
        ailleurs = [uid for uid in memes if not any({uid, e["uid"]} <= l for l in listes)]
        return ailleurs[0] if len(ailleurs) == 1 else None

    nouveaux = [e for uid, e in trouves.items() if uid not in cache]
    for uid, e in trouves.items():
        if uid in cache:
            ecrire(e)
    for e in nouveaux:
        # Un nom qui change d'adresse change de clé. Sa ligne est reprise, avec ses
        # applications et ses notes.
        rivaux = [n for n in nouveaux if n["name"] == e["name"]]
        ancienne = devenue(e) if len(rivaux) == 1 else None
        if ancienne is None:
            ecrire(e)
            continue
        if ancienne in trouves or not complet:
            # Un Pi-hole la sert encore, ou n'a pas pu le dire : elle reste, avec ses saisies, et
            # la nouvelle en reçoit une copie. Si elle a vraiment disparu, elle part en 72 h.
            source = cache[ancienne]
            ecrire(e)
            if e["uid"] in seen:
                client.reporter_saisies("dns", source, cache[e["uid"]], ("Application", "Notes"))
            continue
        cache[e["uid"]] = cache.pop(ancienne)
        logger.info("~ dns : %s -> %s", ancienne, e["uid"])
        ecrire(e, {"UID": e["uid"]})

    if trouves and not complet:
        # Un Pi-hole sur deux a répondu : les noms de l'autre sont tenus. Aucun n'a répondu :
        # rien n'est touché, et la page État voit la source vieillir.
        client.conserver("dns", [row for uid, row in cache.items() if uid not in seen])
    if complet:
        client.delete_missing(cache, "dns", seen, cfg.RETIRE_GRACE_HOURS, last_seen_field="Last_seen")
    return mesure


def _usage_dns(existante, mesures, maintenant, nouveau):
    """Dernière requête connue, et la période sur laquelle on l'a cherchée.

    La dernière requête ne recule jamais : Pi-hole purge son historique, la CMDB non.

    Chaque mesure ne voit que les dernières 24 heures. Si la précédente est plus ancienne
    (collecteur arrêté), un nom a pu servir entre les deux sans qu'on le sache : la période
    observée repart de zéro, plutôt que de le déclarer inutilisé à tort.
    """
    existante = existante or {}
    vues = [vue.isoformat() for vue, _ in mesures if vue]
    if existante.get("Last_query"):
        vues.append(existante["Last_query"])
    fields = {"Last_check": maintenant.isoformat()}
    if vues:
        fields["Last_query"] = max(vues, key=datetime.fromisoformat)
    debut = max(debut for _, debut in mesures)
    precedente = existante.get("Last_check")
    trou = precedente and datetime.fromisoformat(precedente) < debut
    if trou or not existante.get("Observed_since"):
        # Un enregistrement apparu entre deux passages n'est observé que depuis maintenant :
        # l'historique qui précède ne pouvait pas le contenir.
        depuis = maintenant if nouveau else debut
        fields["Observed_since"] = depuis.isoformat()
    return fields


def _ci_node_index(node_cache):
    """Index insensible à la casse : DNS ne différencie pas 'Docker-01' de 'docker-01', la
    comparaison de noms d'hôtes ne devrait donc pas en dépendre non plus."""
    return {name.lower(): (name, row) for name, row in node_cache.items()}


def _resolve_docker_targets(cfg, node_cache, ipam_rows=()):
    """Liste des hôtes Docker à scanner : DOCKER_HOSTS (explicite, prioritaire) fusionné
    avec tout Node dont `roles` contient "docker" (tag posé à la main depuis la console).

    Pour un hôte découvert, l'adresse du socket-proxy vient de l'IPAM plutôt que du nom :
    le nom d'un nœud dans la CMDB n'est pas forcément un nom DNS (une machine saisie à la
    main porte le nom qu'on lui a donné). Dans l'ordre :

    1. `Docker_IP`, l'adresse choisie parmi celles du nœud — une machine présente sur
       plusieurs VLAN n'expose le proxy que sur celui de management ;
    2. la seule adresse du nœud, s'il n'en a qu'une : il n'y a rien à choisir ;
    3. à défaut, le nom : http://{Node.name}{SUFFIX}:{PORT}, l'ancienne convention.

    Renvoie {nom: (url, provenance)} ; la provenance part au journal, pour qu'un hôte
    injoignable dise tout de suite quelle adresse a été tentée et pourquoi celle-là.
    """
    targets = {name: (url, "DOCKER_HOSTS") for name, url in cfg.DOCKER_HOSTS.items()}
    seen_lower = {name.lower() for name in targets}

    adresses = {}
    for row in ipam_rows:
        for lien in row.get("Node") or []:
            adresses.setdefault(lien["id"], []).append(row["Address"])

    for name, row in node_cache.items():
        if name.lower() in seen_lower or not _has_role(row, "docker"):
            continue
        siennes = sorted(adresses.get(row["id"], []))
        choisie = [lien.get("value") for lien in (row.get("Docker_IP") or [])]
        if choisie and choisie[0] in siennes:
            hote, provenance = _hote_url(choisie[0]), "Docker_IP"
        elif len(siennes) == 1:
            if choisie:
                logger.warning("Hôte Docker '%s' : Docker_IP (%s) n'est plus une adresse du nœud, "
                               "ignorée", name, choisie[0])
            hote, provenance = _hote_url(siennes[0]), "seule adresse IPAM du nœud"
        else:
            if choisie:
                logger.warning("Hôte Docker '%s' : Docker_IP (%s) n'est plus une adresse du nœud, "
                               "ignorée", name, choisie[0])
            hote = f"{name}{cfg.DNS_SUFFIX}"
            provenance = (f"nom du nœud : {len(siennes)} adresses IPAM, aucune choisie dans Docker_IP"
                          if siennes else "nom du nœud : aucune adresse IPAM")
        targets[name] = (f"http://{hote}:{cfg.DOCKER_SOCKET_PROXY_PORT}", provenance)
    return targets


def _hote_url(adresse):
    """Une adresse IPv6 se met entre crochets dans une URL, sinon le port s'y confond."""
    return f"[{adresse}]" if ":" in adresse else adresse


# Champs manuels d'un conteneur, voir web/schema.py.
SAISIES_CONTENEUR = ("Application - Stack", "Notes")


def _completer_arch(client, cfg, host_row, host_url):
    """`Arch` d'un hôte Docker saisi à la main, que Proxmox ne peut pas renseigner. Seule
    écriture du collecteur sur un nœud manuel, et seulement si le champ est vide — relu juste
    avant, une saisie a pu arriver depuis le début du cycle."""
    if not host_row or host_row.get("Arch") or client._select_value(host_row, "Source") != "Manual":
        return
    arch = docker_source.architecture(host_url)
    ligne = client.depot.ligne(cfg.TABLE_NODE, host_row["id"]) if arch else None
    if ligne and not ligne.get("Arch"):
        client.update_row(cfg.TABLE_NODE, ligne["id"], {"Arch": arch}, avant=ligne)


def run_container_pass(client, cfg, node_cache):
    """Docker -> Images, Container (règle 2). `Application` n'est plus touchée : 100%
    manuelle, un projet Compose est un fait sur le conteneur (`Container.Stack`), pas une
    Application au sens métier.

    Renvoie `cup_targets` ({clé de l'image: {"mode", "reference", "hotes", "perimee"}}) pour
    run_cup_pass juste après : c'est ici qu'on sait, pour chaque image, sur quels hôtes (donc
    quels socket-proxies) elle tourne — inutile de le redemander à part.

    Tous les hôtes sont lus avant la première écriture : savoir en combien de versions tourne une
    image demande de les avoir tous vus.
    """
    cup_targets = {}
    docker_targets = _resolve_docker_targets(cfg, node_cache, client.fetch_all("ipam"))
    image_cache = client.build_cache(cfg.TABLE_IMAGES, "Reference")
    container_cache = client.build_cache(cfg.TABLE_CONTAINER, "UID")

    networks = _load_vlan_networks(client, cfg.TABLE_VLAN)
    ipam_cache = client.build_cache(cfg.TABLE_IPAM, "Address")
    # Celles d'une interface qui n'est plus vue (VM supprimée) sont libres sans attendre la
    # fin du délai de grâce. Même marge que la console (store.py:_marquer_perdus).
    cartes = [(datetime.fromisoformat(r["Last_seen"]), r) for r in client.fetch_all("interface")
              if r.get("Last_seen")]
    derniere = max((vue for vue, _ in cartes), default=None)
    occupees = {ip for vue, row in cartes if (derniere - vue).total_seconds() <= 1.5 * 3600
                for ip in _adresses_texte(row.get("Addresses"))}
    ci_nodes = _ci_node_index(node_cache)
    seen_containers = set()
    seen_images = set()
    unresolved_hosts = set()
    lus, muets = [], set()

    for host_name, (host_url, provenance) in docker_targets.items():
        logger.info("Hôte Docker '%s' : %s (%s)", host_name, host_url, provenance)
        match = ci_nodes.get(host_name.lower())
        canonical_name, host_row = match if match else (host_name, None)
        if not host_row:
            unresolved_hosts.add(host_name)

        try:
            containers = docker_source.collect(host_url, cfg)
        except (requests.ConnectionError, requests.Timeout) as exc:
            # Un hôte éteint l'est à chaque cycle : une ligne, pas cent.
            logger.warning("Hôte Docker '%s' injoignable à %s, passage ignoré : %s", host_name,
                           host_url, exc)
            muets.add(canonical_name)
            continue
        except Exception:
            # une source en échec n'arrête pas le collecteur (règle 8), mais ne bloque plus la
            # suppression : ce host n'alimente simplement pas `seen_*` ce passage, l'âge de ses
            # lignes s'accumule normalement (voir run_node_pass pour le raisonnement complet).
            logger.exception("Hôte Docker '%s' : lecture en échec à %s, passage ignoré", host_name, host_url)
            muets.add(canonical_name)
            continue
        lus.append((host_name, host_url, canonical_name, host_row, containers))
        try:
            _completer_arch(client, cfg, host_row, host_url)
        except Exception:
            logger.exception("Architecture de '%s' non écrite", host_name)

    cles, champs_images = _versions(lus, muets, image_cache, container_cache)

    for host_name, host_url, canonical_name, host_row, containers in lus:
        for c in containers:
            try:
                # nom canonique (Node.name) pour la clé, pas la casse locale de DOCKER_HOSTS :
                # évite deux préfixes différents pour le même hôte selon d'où vient la config
                uid = f"{canonical_name}/{c['name']}"
                cle_image = _cle_image(c, uid, cles, image_cache, container_cache)
                if cle_image not in seen_images:
                    champs = {**c["image_fields"], **champs_images.get(cle_image, {})}
                    client.upsert(image_cache, cfg.TABLE_IMAGES, "Reference", cle_image, champs,
                                  last_seen_field="Last_seen")
                    seen_images.add(cle_image)
                image_row = image_cache[cle_image]
                cible = cup_targets.setdefault(cle_image, {
                    "mode": c["cup_mode"], "reference": c["cup_reference"], "hotes": [], "perimee": False})
                cible["perimee"] |= c["perimee"]
                if host_url not in cible["hotes"]:
                    cible["hotes"].append(host_url)

                container_fields = dict(c["fields"])
                container_fields["Host"] = [host_row["id"]] if host_row else []
                container_fields["Image"] = [image_row["id"]]
                if c["reseaux"] is not None:
                    # Dans un VLAN du référentiel : le conteneur est présent sur le réseau
                    # local. Les autres adresses sont internes à Docker.
                    container_fields["Addresses"] = ", ".join(sorted(
                        r["ip"] for r in c["reseaux"] if _match_vlan(r["ip"], networks)))
                # `Application` n'est jamais touchée ici : lien 100% manuel désormais.
                container_row, _ = client.upsert(
                    container_cache, cfg.TABLE_CONTAINER, "UID", uid, container_fields,
                    last_seen_field="Last_seen",
                )
                seen_containers.add(uid)
                _ecrire_ips_conteneur(client, cfg, ipam_cache, networks, occupees, container_row,
                                      c["reseaux"])
            except Exception:
                # un conteneur en échec (ex. valeur refusée par la base) ne doit pas
                # empêcher les autres d'être traités, ni faire planter tout le collecteur
                logger.exception("Écriture conteneur '%s' (%s) en échec, conteneur suivant", c["name"], host_name)

    if unresolved_hosts:
        logger.warning(
            "Nom(s) DOCKER_HOSTS sans Node correspondant (vérifier l'orthographe exacte vs "
            "Node.name ; un hôte découvert via le tag 'docker' ne peut pas produire ce cas) : "
            "%s -> leurs conteneurs ont un champ 'host' vide",
            ", ".join(sorted(unresolved_hosts)),
        )

    # Container/Images n'ont pas de champ Source : rien n'y est jamais manuel par design
    # (Container est du pur factuel Docker ; Images, un miroir de ce que les conteneurs
    # référencent). Application n'est plus touchée du tout par le collecteur.
    client.delete_missing(container_cache, cfg.TABLE_CONTAINER, seen_containers, cfg.RETIRE_GRACE_HOURS)
    client.delete_missing(image_cache, cfg.TABLE_IMAGES, seen_images, cfg.RETIRE_GRACE_HOURS)
    client.horodater(CLE_CONTENEURS)
    return cup_targets


# Ce qu'une image garde de sa version, et qui n'a plus de sens quand celle-ci change (D61).
_MESURES = ("CVE_critical", "CVE_high", "CVE_critical_fixable", "CVE_high_fixable", "Last_scan")


def _versions(lus, muets, image_cache, container_cache):
    """Une ligne par version déployée : une même référence peut tourner en deux versions sur deux
    hôtes. Renvoie ({(référence, empreinte): clé de sa ligne}, {clé: champs à écrire}).

    La première garde la référence pour clé, les autres y ajoutent leur empreinte. Elle garde
    aussi sa version tant qu'un hôte la porte encore, ou qu'un hôte porteur n'a pas pu être lu :
    rien ne va et vient au gré de l'ordre de lecture ou d'un hôte éteint. Quand sa version
    disparaît, elle prend la nouvelle ; ses compteurs de CVE sont vidés (vides, ils disent « pas
    encore mesuré »), ou repris si cette version était déjà suivie."""
    vues = {}
    for *_, containers in lus:
        for c in containers:
            if c["image_fields"].get("Digest_local"):
                vues.setdefault(c["image_reference"], {})[c["image_fields"]["Digest_local"]] = None
    incertaines = {lien["id"] for uid, row in container_cache.items()
                   if uid.rsplit("/", 1)[0] in muets for lien in row.get("Image") or []}
    cles, champs = {}, {}
    for reference, empreintes in vues.items():
        ligne = image_cache.get(reference) or {}
        connue = ligne.get("Digest_local")
        if connue and (connue in empreintes or ligne["id"] in incertaines):
            principale = connue
            champs[reference] = {"Digest_local": connue}
        else:
            # De préférence une version sans ligne : les autres gardent la leur.
            principale = next((e for e in empreintes if f"{reference}@{e}" not in image_cache),
                              next(iter(empreintes)))
            champs[reference] = {"Digest_local": principale}
            suivie = image_cache.get(f"{reference}@{principale}")
            if connue or suivie:
                champs[reference] |= {nom: (suivie or {}).get(nom) for nom in _MESURES}
            if suivie and suivie.get("Notes") and not ligne.get("Notes"):
                champs[reference]["Notes"] = suivie["Notes"]
        for empreinte in empreintes:
            # Une référence qui fixe déjà son empreinte (`outil@sha256:…`) n'a qu'une version.
            seule = empreinte == principale or "@" in reference
            cles[reference, empreinte] = reference if seule else f"{reference}@{empreinte}"
    return cles, champs


def _cle_image(c, uid, cles, image_cache, container_cache):
    """La clé de l'image qui tourne dans ce conteneur. Si Docker n'a pas su la détailler à ce
    passage, le conteneur garde celle qu'il avait."""
    reference = c["image_reference"]
    empreinte = c["image_fields"].get("Digest_local")
    if not empreinte and "Label_version" not in c["fields"]:
        liees = {lien["id"] for lien in (container_cache.get(uid) or {}).get("Image") or []}
        for cle, ligne in image_cache.items():
            if ligne["id"] in liees and cle.startswith(f"{reference}@"):
                return cle
    return cles.get((reference, empreinte), reference)


def run_cup_pass(client, cfg, cup_targets):
    """Images -> Cup (sous-processus) -> Images (Available_version, Update_available).

    `cup_targets` vient de run_container_pass (règle 2 : Images doit déjà être en cache,
    donc après la passe conteneurs). Deux lots distincts (voir sources/cup.py) :
    - "version" : un seul appel `-s none` pour toutes ces références d'un coup (rapide,
      aucun accès Docker, marche pour un tag versionné).
    - "digest" : un appel par hôte, `-s tcp://<host>:<port>` vers SON socket-proxy en
      lecture seule — seul moyen de vérifier un `latest`. Une même version présente sur
      plusieurs hôtes est à mettre à jour dès que l'un d'eux la dit en retard.

    Une variante de `latest` ("registre", ex. `latest-pg17`) n'est pas confiée à Cup : son
    empreinte est lue dans le registre et comparée à celle qui tourne.

    Deux versions d'une même image partagent la référence donnée à Cup, pas la réponse : chacune
    est jugée sur ses propres hôtes.

    Ce qu'on pense être une "version" n'en est pas toujours une pour Cup (tags comme
    "ihm-latest" ou un hash de build) : plutôt que de deviner parfaitement à l'avance,
    tout ce qui est rejeté en mode rapide est retenté en comparaison par empreinte, sur
    l'hôte où l'image tourne.

    Renvoie faux si Cup n'a rendu aucune réponse.
    """
    if not cfg.CUP_ENABLED or not cup_targets:
        return True

    version_mode = {}  # cup_reference -> clés des images concernées
    digest_mode_by_host = {}  # host_url -> {cup_reference: clés des images concernées}

    def par_empreinte(cle, cup_reference):
        for hote in cup_targets[cle]["hotes"]:
            digest_mode_by_host.setdefault(hote, {}).setdefault(cup_reference, []).append(cle)

    variantes = {}  # référence -> clés des images concernées
    for cle, info in cup_targets.items():
        if info["mode"] == "version":
            version_mode.setdefault(info["reference"], []).append(cle)
        elif info["mode"] == "registre":
            variantes.setdefault(info["reference"], []).append(cle)
        else:
            par_empreinte(cle, info["reference"])

    all_results = {}  # clé de l'image -> fields

    if version_mode:
        try:
            raw, rejected = cup_source.collect(version_mode.keys())
            for cup_reference, fields in raw.items():
                for cle in version_mode.get(cup_reference, ()):
                    all_results[cle] = dict(fields)
            for cup_reference in rejected:
                # repli : Cup n'a pas su interpréter ce tag comme une version -> on retente
                # par empreinte, sur les hôtes réels de l'image.
                for cle in version_mode.get(cup_reference, ()):
                    par_empreinte(cle, docker_source.nom_familier(cup_reference))
        except Exception:
            # règle 8 : une source en échec n'arrête pas le collecteur
            logger.exception("Passe Cup (version) en échec, on continue sans elle")

    for host_url, mapping in digest_mode_by_host.items():
        socket_addr = host_url.replace("http://", "tcp://").replace("https://", "tcp://")
        try:
            raw, rejected = cup_source.collect(mapping.keys(), socket=socket_addr)
            for cup_reference, fields in raw.items():
                for cle in mapping.get(cup_reference, ()):
                    if not all_results.get(cle, {}).get("update_available"):
                        all_results[cle] = dict(fields)
            if rejected:
                logger.debug("Cup (empreinte, %s) : références non vérifiables : %s", host_url, rejected)
            oubliees = sorted(mapping.keys() - raw.keys() - set(rejected))
            if oubliees:
                logger.warning("Cup (empreinte, %s) : aucune réponse pour %s", host_url, ", ".join(oubliees))
        except Exception:
            logger.exception("Passe Cup (empreinte, %s) en échec, hôte suivant", host_url)

    repondu = bool(all_results) or not (version_mode or digest_mode_by_host)

    rows = client.fetch_all(cfg.TABLE_IMAGES)
    image_cache = {r["Reference"]: r for r in rows if r.get("Reference")}

    for reference, cles in variantes.items():
        try:
            publiee = registre_source.empreinte(reference)
        except (requests.RequestException, ValueError) as exc:
            logger.warning("Registre muet pour '%s', mise à jour non vérifiée : %s", reference, exc)
            continue
        for cle in cles:
            locale = (image_cache.get(cle) or {}).get("Digest_local")
            if publiee and locale:
                all_results[cle] = {"update_available": publiee != locale}

    for reference, info in cup_targets.items():
        if info["perimee"]:
            all_results.setdefault(reference, {})["update_available"] = True

    for reference, fields in all_results.items():
        row = image_cache.get(reference)
        if not row:
            continue
        mapped = _drop_none({
            # Vidée quand Cup se prononce sans la nommer (pas de mise à jour, ou comparaison
            # par empreinte) : sans quoi une version annoncée par un passage précédent
            # restait affichée.
            "Available_version": fields.get("available_version") or (
                "" if "update_available" in fields else None),
            "Update_available": fields.get("update_available"),
        })
        if not mapped:
            continue
        try:
            client.update_row(cfg.TABLE_IMAGES, row["id"], mapped, avant=row)
        except Exception:
            logger.exception("Mise à jour Cup de l'image '%s' en échec", reference)
    return repondu


def run_trivy_pass(client, cfg):
    """Images -> Trivy (sous-processus, scan par digest exact) -> Images (CVE_critical,
    CVE_high, leurs parts corrigeables, Last_scan). Indépendante des autres passes, comme
    Cup : lit directement Images, pas besoin d'une passe conteneurs récente. Seules les images avec un
    Digest_local connu sont scannées — sans lui, pas de référence exacte à pointer.

    Renvoie faux si aucune n'a pu l'être."""
    if not cfg.TRIVY_ENABLED:
        return True

    tentees = reussies = 0
    rows = client.fetch_all(cfg.TABLE_IMAGES)
    today = datetime.now(PARIS).date().isoformat()

    for row in rows:
        reference = row.get("Reference")
        digest = row.get("Digest_local")
        if not reference or not digest:
            continue
        tentees += 1
        try:
            repo = docker_source.repo_from_reference(reference)
            result = trivy_source.collect(f"{repo}@{digest}", cfg.TRIVY_CACHE_DIR)
            if result is None:
                continue
            # Pas de journal : les compteurs bougent au gré de la base de
            # vulnérabilités, pas de ce qui tourne (voir stockage.MUETS).
            client.update_row(cfg.TABLE_IMAGES, row["id"], {
                "CVE_critical": result["cve_critical"],
                "CVE_high": result["cve_high"],
                "CVE_critical_fixable": result["cve_critical_fixable"],
                "CVE_high_fixable": result["cve_high_fixable"],
                "Last_scan": today,
            })
            reussies += 1
        except Exception:
            # règle 8 : une image en échec n'arrête pas le collecteur
            logger.exception("Scan Trivy de l'image '%s' en échec, image suivante", reference)
    return reussies > 0 or not tentees


def run_sauvegarde(depot, cfg):
    """Copie de la base si la précédente copie automatique a dépassé l'intervalle réglé dans
    l'administration. Repérée par la date du fichier, et non par une
    horloge du process : un redémarrage du collecteur ne déclenche pas une copie de plus.
    Renvoie vrai si une copie a été écrite, faux si elle n'était pas due ; lève en échec."""
    intervalle = depot.parametre_entier("sauvegarde_intervalle_heures", 24)
    if intervalle <= 0:
        return False
    derniere = next((c for c in sauvegarde.lister(cfg.BACKUP_DIR) if not c["manuelle"]), None)
    if derniere is not None:
        age = (datetime.now(UTC) - derniere["date"]).total_seconds() / 3600
        if age < intervalle:
            return False
    sauvegarde.sauvegarder(cfg.DB_PATH, cfg.BACKUP_DIR,
                           depot.parametre_entier("sauvegarde_conservation", 14))
    return True


def run_purge_journal(depot):
    """Le journal au-delà de sa durée de conservation ; 0 : jamais."""
    jours = min(depot.parametre_entier("journal_conservation_jours", 365), 36500)
    if jours > 0:
        purgees = depot.purger_journal(jours)
        if purgees:
            logger.info("Journal : %d entrées de plus de %d jours supprimées", purgees, jours)


# Découpage du sommeil entre deux cycles. Le collecteur dort jusqu'à quinze minutes ;
# une demande venue de la console ne doit pas attendre la fin de ce sommeil, sans quoi le
# bouton ne vaudrait pas mieux que de patienter. Deux secondes de latence au pire, contre
# un réveil toutes les deux secondes pour rien le reste du temps — un `stat` sur un
# fichier absent, c'est le prix qu'on accepte de payer.
PAS_DE_VEILLE = 2.0


def _dormir(duree):
    fin = time.monotonic() + duree
    while True:
        reste = fin - time.monotonic()
        if reste <= 0:
            return False
        if signaux.en_attente():
            return True
        time.sleep(min(reste, PAS_DE_VEILLE))


def _due(maintenant, derniere, intervalle, essais):
    """Faut-il lancer cette passe ? Après un échec, un nouvel essai par heure, trois fois :
    Trivy peut durer des heures et les registres limitent les appels. Ensuite, sa cadence."""
    attente = min(intervalle, 3600) if 0 < essais <= 3 else intervalle
    return derniere == 0.0 or maintenant - derniere >= attente


def _regler_pihole(depot, cfg):
    """Pose les réglages Pi-hole en vigueur : ceux de l'administration, sinon l'environnement."""
    reglages = reglages_pihole.lire(depot)
    cfg.PIHOLES = reglages_pihole.couples(reglages["url"], reglages["secret"])
    cfg.PIHOLE_VERIFY_TLS = reglages["verify_tls"]


def _regler_domaine(depot, cfg):
    """Le domaine saisi dans l'administration remplace DNS_SUFFIX ; sans saisie, la variable
    sert telle quelle."""
    reglage = reglage_domaine.lire(depot)
    if reglage["administration"]:
        cfg.DNS_SUFFIX = f".{reglage['domaine']}" if reglage["domaine"] else ""


def _setup_logging(level):
    logging.basicConfig(level=level, format="%(asctime)s %(levelname)-8s %(name)s: %(message)s")


def main():
    try:
        cfg = config.load()
    except config.ConfigError as exc:
        sys.exit(f"Configuration refusée : {exc}")
    _setup_logging(cfg.LOG_LEVEL)
    logger.info("TinyCMDB %s", version.libelle(court=False))

    # Sans ça, une vérification TLS désactivée vaut un avertissement de urllib3 PAR REQUÊTE :
    # quelques centaines de lignes par passe, qui noient les seuls messages qui comptent. Le
    # journal devient illisible, donc inutile, donc jamais lu le jour où il dit quelque
    # chose. C'est un choix assumé de la configuration — le répéter n'ajoute rien. Sans
    # condition : celui de Pi-hole peut changer en cours de route, dans l'administration.
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    # Processus 1 du conteneur : sans gestionnaire, le noyau ignore SIGTERM et Docker finit par
    # tuer net, écriture en cours comprise. Une transaction ouverte est annulée au passage.
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    try:
        depot = Depot(cfg.DB_PATH)
    except BaseInaccessible as exc:
        sys.exit(f"Base inaccessible : {exc}")
    client = Stockage(depot)
    logger.info("Base : %s", cfg.DB_PATH)
    if not cfg.RUN_ONCE:  # lancé à intervalles, il est « arrêté » par construction
        client.demarrer(max(1.5, 2 * cfg.INTERVAL_CONTAINERS / 3600))
    # Une première fois avant la boucle : des variables incohérentes font échouer le
    # démarrage, comme le reste de la configuration.
    _regler_pihole(depot, cfg)

    last_node_pass = 0.0
    last_dns_usage = 0.0
    last_cup_pass = 0.0
    last_trivy_pass = 0.0
    passes = {}
    demarre = time.time()
    # Le journal publié à la console. Le collecteur écrit déjà dans le journal du
    # conteneur, que personne n'ouvre : celui-ci est la même chose, à l'écran, pendant que
    # ça tourne. Borné, parce qu'il montre un cycle en cours et non un historique.
    journal = deque(maxlen=signaux.JOURNAL_MAX)
    # Vrai pendant toute la durée d'un cycle réclamé depuis la console, faux pour les
    # passages automatiques. C'est ce qui décide de l'affichage du journal à l'écran : on
    # ouvre un terminal parce qu'on vient de demander quelque chose, pas pour regarder une
    # tâche de fond qui tourne de toute façon toutes les quinze minutes.
    reclame = {"actif": False, "fin": 0.0}

    # Ce qui a échoué au dernier essai, pour la page État : {passe: {texte, depuis, essais}}.
    echecs = {}

    def essais(passe):
        return echecs.get(passe, {}).get("essais", 0)

    def resultat(passe, texte=None):
        """Date la passe si elle a réussi ; sinon retient `texte`, qui dit l'échec."""
        if texte is None:
            echecs.pop(passe, None)
            passes[passe] = time.time()
            return
        echec = echecs.setdefault(passe, {"depuis": time.time(), "essais": 0})
        echec.update(texte=texte, essais=echec["essais"] + 1)

    def etat(en_cours=None, prochain=None, note=None):
        if note:
            journal.append({"t": time.time(), "texte": note})
        signaux.publier(en_cours=en_cours, passes=passes, echecs=echecs, demarre=demarre,
                        prochain=prochain, version=version.VERSION,
                        demandee=reclame["actif"], demandee_fin=reclame["fin"],
                        journal=list(journal))

    etat(en_cours="démarrage", note=f"collecteur démarré — version {version.VERSION}")

    while True:
        cycle_start = time.monotonic()
        # Relevé AVANT la collecte, jamais après : une demande arrivée pendant le cycle
        # porte sur un état que celui-ci a déjà lu, elle doit en déclencher un autre.
        force_inventaire = signaux.consommer("inventaire")
        force_securite = signaux.consommer("securite")
        reclame["actif"] = bool(force_inventaire or force_securite)
        if force_inventaire or force_securite:
            demandees = ", ".join(n for n, v in (("inventaire", force_inventaire),
                                                 ("sécurité", force_securite)) if v)
            logger.info("Collecte demandée depuis la console (%s)", demandees)
            etat(en_cours="démarrage", note=f"collecte demandée depuis la console : {demandees}")

        try:
            _regler_pihole(depot, cfg)
        except Exception:
            logger.exception("Réglages Pi-hole illisibles, les précédents sont conservés")
        _regler_domaine(depot, cfg)

        # Proxmox en échec se réessaie à chaque cycle ; Pi-hole, lui, garde sa cadence.
        due_for_dns = force_inventaire or _due(cycle_start, last_node_pass, cfg.INTERVAL_NODES, 0)
        due_for_nodes = due_for_dns or essais("proxmox") > 0
        # Cup suit les deux demandes : il ne coûte qu'un appel pour tout le parc, et
        # « ma mise à jour a-t-elle été prise en compte » est la question qu'on se pose en
        # relançant une collecte. La faire attendre Trivy n'aurait servi personne.
        due_for_cup = (force_inventaire or force_securite
                       or _due(cycle_start, last_cup_pass, cfg.INTERVAL_CUP, essais("cup")))
        due_for_trivy = (force_securite
                         or _due(cycle_start, last_trivy_pass, cfg.INTERVAL_TRIVY, essais("trivy")))

        if due_for_nodes:
            logger.info("--- passe nodes/VMs ---")
            etat(en_cours="nœuds et machines virtuelles", note="nœuds et machines virtuelles…")
            node_cache, reseaux = run_node_pass(client, cfg)
            resultat("proxmox", None if reseaux is not None else
                     "Proxmox en échec : l'inventaire des machines n'est plus à jour. Nouvel "
                     "essai à chaque cycle ; le journal du conteneur dit pourquoi.")
            etat(en_cours="nœuds et machines virtuelles",
                 note="Proxmox en échec — nouvel essai au prochain cycle" if reseaux is None
                 else f"{len(node_cache)} nœuds inventoriés")
            reseaux = reseaux or {}
            logger.info("--- passe IPAM ---")
            etat(en_cours="adresses IP", note="adresses IP…")
            tenues = run_interface_pass(client, cfg, node_cache, reseaux)
            run_ipam_pass(client, cfg, node_cache, reseaux, tenues)
            passes["ipam"] = time.time()
            if cfg.PIHOLES and due_for_dns:
                logger.info("--- passe DNS ---")
                etat(en_cours="enregistrements DNS", note="enregistrements DNS…")
                pannes = []

                def noter(texte, echec=None, pannes=pannes):
                    etat(en_cours="enregistrements DNS", note=texte)
                    if echec:
                        pannes.append(echec)  # lu aussi par l'API : pas d'adresse de Pi-hole

                if run_dns_pass(client, cfg, mesurer_usage=last_dns_usage == 0.0 or (
                        cycle_start - last_dns_usage) >= cfg.INTERVAL_DNS_USAGE, noter=noter):
                    last_dns_usage = cycle_start
                resultat("pihole", " ; ".join(pannes) or None)
            elif not cfg.PIHOLES:
                echecs.pop("pihole", None)
            if due_for_dns:
                last_node_pass = cycle_start
        else:
            node_cache = client.build_cache(cfg.TABLE_NODE, "Name")

        logger.info("--- passe conteneurs ---")
        etat(en_cours="conteneurs", note="conteneurs et images…")
        cup_targets = run_container_pass(client, cfg, node_cache)
        client.horodater()  # avant Cup et Trivy, qui peuvent prendre des heures
        passes["conteneurs"] = time.time()
        etat(en_cours="conteneurs", note=f"{len(cup_targets)} images distinctes en service")

        if due_for_cup:
            logger.info("--- passe Cup ---")
            etat(en_cours="versions disponibles", note="comparaison des versions publiées…")
            cup_ok = run_cup_pass(client, cfg, cup_targets)
            resultat("cup", None if cup_ok else "Cup n'a donné aucune réponse : les mises à jour "
                     "affichées datent du passage précédent.")
            last_cup_pass = cycle_start

        if due_for_trivy:
            logger.info("--- passe Trivy ---")
            etat(en_cours="vulnérabilités des images",
                 note="analyse des vulnérabilités, image par image…")
            trivy_ok = run_trivy_pass(client, cfg)
            resultat("trivy", None if trivy_ok else "Trivy n'a pu analyser aucune image : les CVE "
                     "affichées datent du passage précédent.")
            last_trivy_pass = cycle_start
            etat(en_cours="vulnérabilités des images",
                 note="analyse terminée" if trivy_ok else "analyse en échec")

        try:
            faite = run_sauvegarde(depot, cfg)
        except Exception as exc:
            # Règle 8 : une sauvegarde en échec n'arrête pas la collecte. Elle se réessaie à
            # chaque cycle et se voit sur la page État.
            logger.exception("Sauvegarde de la base en échec (dossier %s)", cfg.BACKUP_DIR)
            resultat("sauvegarde", f"Sauvegarde en échec : {exc}")
            etat(note=f"sauvegarde en échec — {exc}")
        else:
            echecs.pop("sauvegarde", None)
            if faite:
                passes["sauvegarde"] = time.time()
                etat(note="base sauvegardée")
        try:
            run_purge_journal(depot)
        except Exception:
            logger.exception("Purge du journal en échec")

        client.horodater()
        if cfg.RUN_ONCE:
            logger.info("RUN_ONCE=true : une seule passe effectuée, sortie")
            etat()
            break

        elapsed = time.monotonic() - cycle_start
        attente = max(cfg.INTERVAL_CONTAINERS - elapsed, 1)
        # La fin du cycle réclamé est horodatée plutôt que simplement effacée : la
        # console garde le journal quelques secondes de plus, sans quoi la dernière ligne —
        # celle qui annonce la durée — disparaîtrait dans l'instant où elle est écrite.
        if reclame["actif"]:
            reclame["fin"] = time.time()
        reclame["actif"] = False
        etat(prochain=time.time() + attente,
             note=f"cycle terminé en {elapsed:.0f} s — prochain dans {attente / 60:.0f} min")
        if _dormir(attente):
            logger.info("Sommeil écourté : une collecte est demandée")


if __name__ == "__main__":
    main()

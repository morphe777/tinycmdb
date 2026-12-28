"""Cartes réseau d'une machine Proxmox : ce que sa configuration déclare, rapproché de ce
que le système invité en voit. Aucun appel réseau ici (voir proxmox.py).

Une carte se lit des deux côtés : la configuration dit le pont et le VLAN, même machine
éteinte ; l'invité dit les adresses réelles. L'adresse MAC fait le lien.
"""

import re

_CARTE = re.compile(r"net\d+")
_MAC = re.compile(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}", re.IGNORECASE)

# Réseaux internes des moteurs de conteneurs : ils ne sortent pas de la machine.
_INTERNES = re.compile(r"(lo\d*|docker.*|br-[0-9a-f]{6,}|veth.*|cni.*|flannel.*|cali.*|podman.*|"
                       r"virbr.*|lxcbr.*|lxdbr.*|fwbr.*|fwpr.*|fwln.*|tap.*)")
_MAC_DOCKER = "02:42:"

# Une patte de VLAN montée dans l'invité (`eth0.20`, `vlan20`) partage l'adresse MAC de sa
# carte, mais c'est une présence de plus dans un autre VLAN : elle a sa propre ligne.
_SOUS_INTERFACE = re.compile(r".+\.\d+|vlan\d+", re.IGNORECASE)


def _mac(texte):
    return (texte or "").strip().upper() or None


def lire_carte(nom, texte):
    """`virtio=AA:…,bridge=vmbr0,tag=20` (VM) ou `name=eth0,hwaddr=AA:…,ip=dhcp` (LXC)."""
    options = dict(p.split("=", 1) for p in str(texte or "").split(",") if "=" in p)
    mac = options.get("hwaddr") or next((v for v in options.values() if _MAC.fullmatch(v)), None)
    declaree = options.get("ip") or ""
    tags = [t for t in (options.get("tag"), options.get("trunks")) if t]
    return {
        "nom": nom,
        "appareil": options.get("name"),
        "mac": _mac(mac),
        "pont": options.get("bridge"),
        "tag": ";".join(tags) or None,
        "ip": declaree.split("/")[0] if "/" in declaree else None,
        "ip_type": {"": None, "dhcp": "DHCP-reservation"}.get(
            declaree, "Static" if "/" in declaree else None),
    }


def ipv4(adresses):
    """Les IPv4 utiles d'une interface, hors lien local. Le type s'écrit « inet » pour un
    LXC et « ipv4 » pour l'agent invité d'une VM."""
    return [e["ip-address"] for e in adresses or []
            if e.get("ip-address-type") in ("inet", "ipv4") and e.get("ip-address")
            and not e["ip-address"].startswith(("169.254.", "127."))]


def interfaces(vmid, config, vues, type_par_defaut=None):
    """Les interfaces d'un invité : [{"uid", "fields", "adresses", "ip_type", "mac", "declaree"}].

    `vues` : ce que l'invité rapporte (`name`, `hardware-address`, `ip-addresses`), ou None
    s'il n'a pas répondu — machine éteinte, agent absent. Les adresses sont alors celles de
    la configuration, sinon None : inconnues, et non absentes.
    `type_par_defaut` : type d'adresse quand la configuration ne le dit pas (VM).
    """
    cartes = [lire_carte(cle, config[cle]) for cle in
              sorted((c for c in config if _CARTE.fullmatch(c)), key=lambda c: int(c[3:]))]
    par_mac = {c["mac"]: c for c in cartes if c["mac"]}
    for c in cartes:
        c["adresses"] = [] if vues is not None else ([c["ip"]] if c["ip"] else None)
    autres = []
    for vue in vues or []:
        nom, mac = vue.get("name") or "?", _mac(vue.get("hardware-address"))
        adresses = ipv4(vue.get("ip-addresses"))
        carte = par_mac.get(mac)
        if carte and not _SOUS_INTERFACE.fullmatch(nom):
            carte["appareil"] = carte["appareil"] or nom
            carte["adresses"] += [a for a in adresses if a not in carte["adresses"]]
        elif adresses and not _INTERNES.fullmatch(nom) and not (mac or "").startswith(_MAC_DOCKER):
            autres.append({"nom": nom, "appareil": nom, "mac": mac, "pont": None, "tag": None,
                           "ip_type": None, "adresses": adresses, "sur_carte": carte is not None})
    sortie = []
    for c in cartes + autres:
        sortie.append({
            # L'adresse MAC dans la clé : une carte remplacée, ou un vmid réattribué, est une
            # autre interface, dont l'usage reste à dire.
            "uid": f"{vmid}/{c['nom']}/{c['mac'] or '-'}",
            "adresses": c["adresses"],
            "ip_type": c["ip_type"] or type_par_defaut,
            "mac": c["mac"],
            "declaree": c.get("sur_carte", True),
            "fields": {"Name": c["nom"], "Device": c["appareil"], "MAC": c["mac"],
                       "Bridge": c["pont"], "Tag": c["tag"]},
        })
    return sortie


def interfaces_hote(hote, reseaux):
    """Les interfaces d'un hyperviseur qui portent une adresse. Ses ports et ses ponts sans
    adresse ne font que transporter les VLAN des invités : il n'y est pas présent."""
    sortie = []
    for r in reseaux or []:
        nom, adresse = r.get("iface"), (r.get("address") or "").split("/")[0]
        if not nom or not adresse:
            continue
        suffixe = re.fullmatch(r".+\.(\d+)|vlan(\d+)", nom)
        tag = r.get("vlan-id") or (suffixe and (suffixe[1] or suffixe[2]))
        sortie.append({
            "uid": f"{hote}/{nom}", "adresses": [adresse], "mac": None, "declaree": True,
            "ip_type": "DHCP-reservation" if r.get("method") == "dhcp" else "Static",
            "fields": {"Name": nom, "Device": nom, "MAC": None, "Bridge": None,
                       "Tag": str(tag) if tag else None},
        })
    return sortie

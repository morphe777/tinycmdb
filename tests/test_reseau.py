"""IPAM, interfaces et alerte multi-VLAN : collector/main.py, web/store.py."""

import pytest

from conftest import FauxDocker, FauxPihole, machine

MAC1, MAC2 = "02:00:00:00:00:01", "02:00:00:00:00:02"
DEUX_CARTES = {"net0": f"virtio={MAC1},bridge=vmbr0,tag=20", "net1": f"virtio={MAC2},bridge=vmbr0,tag=40"}


def alerte(instantane):
    return [n.name for n in instantane().queue("multi-vlan")["objets"]]


def test_adresse_relevee_rangee_dans_son_vlan(depot, collecteur, vlans):
    collecteur.proxmox(machine("vm-a", 101, DEUX_CARTES, {"eth0": (MAC1, ["198.18.20.11"])}))
    [ip] = depot.lignes("ipam")
    assert (ip["Address"], ip["VLAN"][0]["id"], ip["Node"][0]["value"], ip["Status"]["value"]) \
        == ("198.18.20.11", vlans["Serveurs"], "vm-a", "Used")


def test_d40_multi_vlan_alerte_puis_fermee_par_l_usage(depot, collecteur, vlans, instantane):
    collecteur.proxmox(machine("vm-a", 101, DEUX_CARTES))
    assert alerte(instantane) == ["vm-a"]
    premiere, seconde = depot.lignes("interface")
    depot.modifier("interface", premiere["id"], {"Usage": "service"})
    assert alerte(instantane) == ["vm-a"]
    depot.modifier("interface", seconde["id"], {"Usage": "administration"})
    assert alerte(instantane) == []
    assert instantane().nodes[0].multi_vlan is True  # la marque sur la fiche reste


def test_d40_nouvelle_carte_rouvre_l_alerte(depot, collecteur, vlans, instantane):
    collecteur.proxmox(machine("vm-a", 101, DEUX_CARTES))
    for i in depot.lignes("interface"):
        depot.modifier("interface", i["id"], {"Usage": "justifié"})
    collecteur.proxmox(machine("vm-a", 101, {**DEUX_CARTES, "net1": "virtio=02:00:00:00:00:77,bridge=vmbr0,tag=40"}))
    assert alerte(instantane) == ["vm-a"]


def test_d40_aucune_exclusion_de_role(depot, collecteur, vlans, instantane):
    collecteur.proxmox({**machine("pare-feu", 101, DEUX_CARTES), "type": "Physical",
                        "fields": {"Type": "Physical"}})
    assert alerte(instantane) == ["pare-feu"]


def test_d41_carte_sans_tag_ni_adresse_compte_a_part(collecteur, vlans, instantane):
    collecteur.proxmox(machine("vm-a", 101, {"net0": f"virtio={MAC1},bridge=vmbr0,tag=20",
                                             "net1": f"virtio={MAC2},bridge=vmbr0"}))
    assert [v["nom"] for v in instantane().nodes[0].vlans] == ["Serveurs", "non étiqueté (vmbr0)"]
    assert alerte(instantane) == ["vm-a"]


def test_d42_usage_porte_par_l_adresse_sans_interface(depot, vlans, instantane):
    nas = depot.creer("node", {"Name": "nas-demo", "Source": "Manual"})["id"]
    for ip, vlan in (("198.18.20.5", "Serveurs"), ("198.18.40.5", "DMZ")):
        depot.creer("ipam", {"Address": ip, "Node": [nas], "VLAN": [vlans[vlan]], "Source": "Manual"})
    assert alerte(instantane) == ["nas-demo"]
    for ip in depot.lignes("ipam"):
        depot.modifier("ipam", ip["id"], {"Usage": "stockage"})
    assert alerte(instantane) == []


def test_d42_reseaux_internes_et_tunnels_hors_ipam(depot, collecteur, vlans):
    collecteur.proxmox(machine("vm-a", 101, {"net0": f"virtio={MAC1},bridge=vmbr0,tag=20"}, {
        "eth0": (MAC1, ["198.18.20.11"]), "docker0": ("02:42:00:00:00:01", ["172.17.0.1"]),
        "wg0": (None, ["100.64.0.2"])}))
    assert [ip["Address"] for ip in depot.lignes("ipam")] == ["198.18.20.11"]


def test_interface_inconnue_n_est_pas_disparue(depot, collecteur, vlans, horloge):
    """Proxmox n'a pas donné la configuration : l'usage saisi ne doit pas partir."""
    collecteur.proxmox(machine("vm-a", 101, DEUX_CARTES))
    horloge.avancer(hours=100)
    collecteur.proxmox({**machine("vm-a", 101, {}), "interfaces": None, "adresses": []})
    assert len(depot.lignes("interface")) == 2


@pytest.fixture
def macvlan(collecteur, vlans):
    """Un hôte dans Serveurs, dont un conteneur a sa propre adresse dans la DMZ."""
    collecteur.proxmox(machine("hote1", 101, {"net0": f"virtio={MAC1},bridge=vmbr0,tag=20"},
                               {"eth0": (MAC1, ["198.18.20.11"])}))
    collecteur.docker(hote1=FauxDocker(outil={"reseaux": {"lan": "198.18.40.9", "interne": "172.18.0.2"}}))


def test_d50_adresse_propre_rattachee_au_conteneur(depot, macvlan, instantane):
    snap = instantane()
    ip = next(i for i in snap.ips if i.name == "198.18.40.9")
    assert ip.node is None and [c.name for c in ip.conteneurs] == ["outil"]
    assert ip.vlan.name == "DMZ"
    assert ip.name not in [i.name for i in snap.queue("ip-sans-noeud")["objets"]]


def test_d50_l_hote_compte_dans_le_vlan_du_conteneur(macvlan, instantane):
    assert alerte(instantane) == ["hote1"]


def test_d51_adresse_hors_vlan_declare_non_relevee(depot, macvlan):
    assert "172.18.0.2" not in {ip["Address"] for ip in depot.lignes("ipam")}


def test_d50_adresse_d_un_conteneur_arrete_conservee(depot, collecteur, macvlan, horloge):
    horloge.avancer(hours=100)
    collecteur.docker(hote1=FauxDocker(outil={"etat": "exited", "reseaux": {"lan": ""}}))
    collecteur.proxmox(machine("hote1", 101, {}))
    assert "198.18.40.9" in {ip["Address"] for ip in depot.lignes("ipam")}


def test_d52_adresse_d_une_interface_pas_doublee_par_le_conteneur(depot, collecteur, vlans, instantane):
    collecteur.proxmox(machine("hote1", 101, {"net0": f"virtio={MAC1},bridge=vmbr0,tag=20"},
                               {"eth0": (MAC1, ["198.18.20.11"])}))
    collecteur.docker(hote1=FauxDocker(outil={"reseaux": {"lan": "198.18.20.11"}}))
    [ip] = depot.lignes("ipam")
    assert ip["Node"][0]["value"] == "hote1"
    assert len(instantane().nodes[0].pattes) == 1


def test_d30_nom_d_hote_vient_du_dns_jamais_de_proxmox(depot, collecteur, vlans, instantane, horloge):
    depot.definir_parametre("domaine", "example.test", "test")
    collecteur.proxmox(machine("nom-proxmox", 101, {"net0": f"virtio={MAC1},bridge=vmbr0,tag=20"},
                               {"eth0": (MAC1, ["198.18.20.11"])}))
    assert instantane().ips[0].get("Hostname") is None
    collecteur.dns(FauxPihole(horloge, ["198.18.20.11 nas.example.test"]))
    ip = instantane().ips[0]
    assert (ip.get("Hostname"), ip.get("FQDN")) == ("nas", "nas.example.test")


@pytest.mark.parametrize("champs", [
    {"Type": "Gateway"}, {"Type": "VIP"}, {"Type": "Broadcast"}, {"Type": "DHCP-pool"},
    {"Status": "Free"}, {"Address": "198.18.20.1"}])  # .1 : la passerelle du VLAN
def test_d33_adresses_sans_machine_admises(depot, vlans, instantane, champs):
    depot.creer("ipam", {"Address": "198.18.20.50", "VLAN": [vlans["Serveurs"]], "Source": "Manual",
                         **champs})
    assert instantane().queue("ip-sans-noeud")["count"] == 0


def test_d33_adresse_ordinaire_sans_machine_signalee(depot, vlans, instantane):
    depot.creer("ipam", {"Address": "198.18.20.50", "VLAN": [vlans["Serveurs"]], "Source": "Manual"})
    assert instantane().queue("ip-sans-noeud")["count"] == 1


VUE = {"eth0": (MAC1, ["198.18.20.11"])}
CARTE = {"net0": f"virtio={MAC1},bridge=vmbr0,tag=20"}


def test_d32_vm_arretee_garde_son_adresse_et_ses_saisies(depot, collecteur, vlans, horloge, instantane):
    collecteur.proxmox(machine("vm-a", 101, CARTE, VUE), machine("vm-b", 102, {}))
    [ip] = depot.lignes("ipam")
    depot.modifier("ipam", ip["id"], {"Notes": "à garder"})
    depot.modifier("node", depot.lignes("node")[0]["id"], {"Docker_IP": [ip["id"]]})
    for _ in range(40):  # arrêtée : la configuration reste lue, l'agent ne dit plus rien
        horloge.avancer(hours=2)
        collecteur.proxmox(machine("vm-a", 101, CARTE), machine("vm-b", 102, {}))
    assert [i["Notes"] for i in depot.lignes("ipam")] == ["à garder"]
    assert depot.lignes("node")[0]["Docker_IP"]
    assert instantane().expiring() == []


def test_d60_adresse_d_une_vm_supprimee_part_en_72_h(depot, collecteur, vlans, horloge):
    collecteur.proxmox(machine("vm-a", 101, CARTE, VUE), machine("vm-b", 102, {}))
    horloge.avancer(hours=1)
    collecteur.proxmox(machine("vm-b", 102, {}))
    assert len(depot.lignes("ipam")) == 1
    horloge.avancer(hours=71)
    collecteur.proxmox(machine("vm-b", 102, {}))
    assert depot.lignes("ipam") == [] and depot.lignes("interface") == []


def test_d60_adresse_remplacee_part_en_72_h(depot, collecteur, vlans, horloge):
    collecteur.proxmox(machine("vm-a", 101, CARTE, VUE))
    for _ in range(2):
        horloge.avancer(hours=36)
        collecteur.proxmox(machine("vm-a", 101, CARTE, {"eth0": (MAC1, ["198.18.20.12"])}))
    assert [i["Address"] for i in depot.lignes("ipam")] == ["198.18.20.12"]


def test_d40_marque_multi_vlan_tenue_hyperviseur_eteint(depot, collecteur, vlans, horloge, instantane):
    collecteur.proxmox(machine("vm-a", 101, DEUX_CARTES), machine("vm-b", 102, CARTE))
    horloge.avancer(hours=3)
    muette = {**machine("vm-a", 101, {}), "interfaces": None, "adresses": []}
    collecteur.proxmox(muette, machine("vm-b", 102, CARTE))
    s = instantane()
    assert next(n for n in s.nodes if n.name == "vm-a").multi_vlan is True
    assert s.expiring() == []


def test_d52_adresse_d_une_vm_disparue_se_rattache_au_conteneur(depot, collecteur, vlans, horloge):
    collecteur.proxmox(machine("vm-a", 101, CARTE, VUE), machine("hote", 102, {}))
    horloge.avancer(hours=2)
    collecteur.proxmox(machine("hote", 102, {"net0": f"virtio={MAC2},bridge=vmbr0,tag=40"}))
    collecteur.docker(hote=FauxDocker(outil={"reseaux": {"lan": "198.18.20.11"}}))
    assert depot.lignes("ipam")[0]["Node"] == []


def test_adresse_observee_prime_sur_le_repli_dns(depot, collecteur, vlans):
    """Une VM arrêtée porte le nom d'un service que le DNS envoie au proxy : elle ne prend pas
    l'adresse du proxy, quel que soit l'ordre de lecture."""
    devinee = {"ip": "198.18.20.11", "mac": None, "declaree": True, "observee": False, "ip_type": None}
    arretee = {**machine("app-a", 100, {}), "adresses": [devinee]}
    collecteur.proxmox(arretee, machine("proxy", 101, CARTE, VUE))
    assert depot.lignes("ipam")[0]["Node"][0]["value"] == "proxy"


def test_ipam_ipv6_manuelle_enrichie_sans_erreur(depot, collecteur, vlans, caplog):
    depot.creer("ipam", {"Address": "2001:db8::10", "Source": "Manual"}, creer_options=True)
    collecteur.proxmox(machine("vm-a", 101, CARTE))
    [ligne] = [l for l in depot.lignes("ipam") if ":" in l["Address"]]
    assert ligne["Last_seen"] and ligne["IP_int"] is None
    assert not [r for r in caplog.records if r.levelname == "ERROR"]

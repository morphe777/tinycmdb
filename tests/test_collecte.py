"""Réconciliation : ce que le collecteur écrit, protège et supprime (collector/stockage.py)."""

import pytest

from conftest import FauxDocker, machine

CARTE = {"net0": "virtio=02:00:00:00:00:01,bridge=vmbr0,tag=20"}


def noms(depot, kind="node"):
    return {n["Name"] for n in depot.lignes(kind)}


def test_g4_ligne_manuelle_jamais_reecrite_ni_supprimee(depot, collecteur, horloge):
    ident = depot.creer("node", {"Name": "vm-a", "Source": "Manual", "OS": "saisi"},
                        creer_options=True)["id"]
    collecteur.proxmox({**machine("vm-a", 101, CARTE), "fields": {"OS": "relevé", "vmid": 101}})
    ligne = depot.ligne("node", ident)
    assert (ligne["OS"], ligne["vmid"]) == ("saisi", None)
    horloge.avancer(days=30)
    collecteur.proxmox()
    assert "vm-a" in noms(depot)


def test_g4_champ_manuel_survit_au_passage_du_collecteur(depot, collecteur):
    collecteur.proxmox(machine("vm-a", 101, CARTE))
    ident = depot.lignes("node")[0]["id"]
    depot.modifier("node", ident, {"notes": "à garder", "Criticality": "High"}, creer_options=True)
    collecteur.proxmox(machine("vm-a", 101, CARTE))
    ligne = depot.ligne("node", ident)
    assert (ligne["notes"], ligne["Criticality"]["value"]) == ("à garder", "High")


def test_g4_le_collecteur_n_ecrit_que_des_champs_auto(depot, collecteur, vlans):
    """La déclaration de provenance (web/schema.py) et ce que le collecteur écrit vraiment ne
    doivent pas diverger : un champ dit « manuel » qu'il réécrirait perdrait les saisies."""
    from web import schema
    collecteur.proxmox(machine("vm-a", 101, CARTE, {"eth0": ("02:00:00:00:00:01", ["198.18.20.11"])}))
    collecteur.docker(**{"vm-a": FauxDocker(outil={"reseaux": {"lan": "198.18.40.9"}})})
    ecrits = []
    d_origine = depot.modifier
    depot.modifier = lambda kind, ident, champs, **kw: (
        ecrits.extend((kind, c) for c in champs), d_origine(kind, ident, champs, **kw))[1]
    collecteur.proxmox(machine("vm-a", 101, CARTE, {"eth0": ("02:00:00:00:00:01", ["198.18.20.11"])}))
    collecteur.docker(**{"vm-a": FauxDocker(outil={"reseaux": {"lan": "198.18.40.9"}})})
    assert {k for k, _ in ecrits} >= {"node", "interface", "ipam", "container", "image"}
    manuels = {(k, c) for k, c in ecrits if schema.origin(k, c, "Auto") == schema.MANUEL}
    # `Roles` d'un hyperviseur est fusionné, jamais remplacé : seule exception admise.
    assert manuels - {("node", "Roles")} == set()


def test_d60_grace_de_72_h_avant_suppression(depot, collecteur, horloge):
    collecteur.proxmox(machine("vm-a", 101, CARTE), machine("vm-b", 102, {}))
    horloge.avancer(hours=71, minutes=59)
    collecteur.proxmox(machine("vm-b", 102, {}))
    assert noms(depot) == {"vm-a", "vm-b"}
    horloge.avancer(minutes=1)
    collecteur.proxmox(machine("vm-b", 102, {}))
    assert noms(depot) == {"vm-b"}


def test_d60_ligne_revue_pendant_la_grace_repart_de_zero(depot, collecteur, horloge):
    collecteur.proxmox(machine("vm-a", 101, CARTE))
    horloge.avancer(hours=71)
    collecteur.proxmox(machine("vm-a", 101, CARTE))
    horloge.avancer(hours=71)
    collecteur.proxmox()
    assert noms(depot) == {"vm-a"}


def test_d60_panne_longue_finit_en_disparition(depot, collecteur, horloge):
    collecteur.proxmox(machine("vm-a", 101, CARTE))
    horloge.avancer(hours=71)
    collecteur.proxmox(None)
    assert noms(depot) == {"vm-a"}
    horloge.avancer(hours=2)
    collecteur.proxmox(None)
    assert noms(depot) == set()


def test_d60_marge_de_1_h_30_avant_perdu(depot, collecteur, horloge, instantane):
    collecteur.proxmox(machine("vm-a", 101, {}), machine("vm-b", 102, {}))
    perdus = lambda: {n.name for n in instantane().nodes if n.perdu}
    horloge.avancer(minutes=90)
    collecteur.proxmox(machine("vm-b", 102, {}))
    assert perdus() == set()
    horloge.avancer(minutes=1)
    collecteur.proxmox(machine("vm-b", 102, {}))
    assert perdus() == {"vm-a"}


def test_d60_collecteur_arrete_ne_fait_disparaitre_personne(depot, collecteur, horloge, instantane):
    collecteur.proxmox(machine("vm-a", 101, {}))
    horloge.avancer(days=10)
    assert [n.perdu for n in instantane().nodes] == [False]


def test_suppression_du_collecteur_garde_la_ligne_au_journal(depot, collecteur, horloge):
    collecteur.proxmox(machine("vm-a", 101, CARTE))
    horloge.avancer(hours=73)
    collecteur.proxmox()
    [entree] = [e for e in depot.journal() if e["action"] == "suppression" and e["tab"] == "node"]
    assert entree["acteur"] == "collecteur" and '"Name": "vm-a"' in entree["avant"]


def test_journal_sans_bruit_quand_rien_n_a_change(depot, collecteur, horloge):
    collecteur.proxmox(machine("vm-a", 101, CARTE))
    avant = len(depot.journal())
    horloge.avancer(hours=1)
    collecteur.proxmox(machine("vm-a", 101, CARTE))
    assert len(depot.journal()) == avant


def test_hote_docker_eteint_n_efface_pas_les_autres(depot, collecteur, horloge):
    """L'hôte muet garde ses conteneurs pendant la grâce ; l'autre est tenu à jour."""
    collecteur.docker(hote1=FauxDocker(a={}), hote2=FauxDocker(b={}, c={}))
    horloge.avancer(hours=73)
    collecteur.docker(hote1=FauxDocker(a={}), hote2=FauxDocker(b={}))
    assert noms(depot, "container") == {"a", "b"}
    horloge.avancer(hours=10)
    collecteur.docker(hote1=None, hote2=FauxDocker(b={}))
    assert noms(depot, "container") == {"a", "b"}


def test_g1_sources_interrogees_en_lecture_seule(collecteur, reseau, horloge):
    from conftest import FauxPihole
    collecteur.docker(hote1=FauxDocker(a={}))
    collecteur.dns(FauxPihole(horloge, ["198.18.20.11 vm-a.example.test"]))
    ecritures = {(m, u.split("/api/")[-1]) for m, u in reseau.requetes if m != "GET"}
    # Seule la session Pi-hole s'ouvre et se ferme autrement que par un GET.
    assert ecritures == {("POST", "auth"), ("DELETE", "auth")}


def test_d60_longue_coupure_laisse_72_h_pour_revoir(depot, collecteur, horloge, instantane):
    """Coupure générale de 80 h : un hôte Docker qui redémarre après le collecteur garde ses
    conteneurs, même si le collecteur redémarre encore entre-temps."""
    s = collecteur.stockage
    s.demarrer(1.5)
    collecteur.docker(hote1=FauxDocker(a={}), hote2=FauxDocker(b={}))
    s.horodater()
    horloge.avancer(hours=80)
    s.demarrer(1.5)
    collecteur.docker(hote1=FauxDocker(a={}), hote2=None)
    s.horodater()
    assert noms(depot, "container") == {"a", "b"}
    [sursis] = [e for e in instantane().expiring() if e["obj"].name == "b"]
    assert round(sursis["remaining_hours"]) == 72
    horloge.avancer(minutes=12)
    s.demarrer(1.5)
    collecteur.docker(hote1=FauxDocker(a={}), hote2=None)
    assert noms(depot, "container") == {"a", "b"}
    horloge.avancer(hours=72)
    collecteur.docker(hote1=FauxDocker(a={}), hote2=None)
    assert noms(depot, "container") == {"a"}


def test_d60_redemarrer_ne_rallonge_pas_la_grace(depot, collecteur, horloge):
    """Toutes les sources muettes, collecteur en marche : seul son propre arrêt compte."""
    s = collecteur.stockage
    s.demarrer(1.5)
    collecteur.proxmox(machine("vm-a", 101, CARTE))
    for _ in range(73):
        s.horodater()
        horloge.avancer(hours=1)
        s.demarrer(1.5)
        collecteur.proxmox(None)
    assert noms(depot) == set()


def test_g4_role_ajoute_pendant_la_collecte_garde(depot, collecteur, monkeypatch):
    hote = {**machine("hv1", None, {}, type_="Physical"), "fields": {"Type": "Physical", "Roles": ["Hypervisor"]}}
    collecteur.proxmox(hote)
    ident = depot.lignes("node")[0]["id"]

    def collect(_cfg):
        depot.modifier("node", ident, {"Roles": ["Hypervisor", "Docker"]}, creer_options=True)
        return [dict(hote)]
    monkeypatch.setattr(collecteur.main.proxmox_source, "collect", collect)
    collecteur.main.run_node_pass(collecteur.stockage, collecteur.cfg)
    assert {r["value"] for r in depot.ligne("node", ident)["Roles"]} == {"Hypervisor", "Docker"}


CONF = "net0: virtio=02:00:00:00:00:01,bridge=vmbr0"


def renommable(nom, vmid=101, conf=CONF):
    m = machine(nom, vmid, CARTE)
    return {**m, "fields": {**m["fields"], "Config": conf}}


def test_vm_renommee_dans_proxmox_garde_sa_ligne(depot, collecteur):
    collecteur.proxmox(renommable("vm-a"))
    ident = depot.lignes("node")[0]["id"]
    depot.modifier("node", ident, {"notes": "à garder"})
    collecteur.proxmox(renommable("vm-neuve"))
    assert [(n["id"], n["Name"], n["notes"]) for n in depot.lignes("node")] == [(ident, "vm-neuve", "à garder")]


def test_vmid_reattribue_a_une_autre_machine_donne_une_ligne_neuve(depot, collecteur):
    collecteur.proxmox(renommable("vm-a"))
    collecteur.proxmox(renommable("vm-b", conf="net0: virtio=02:00:00:00:00:99,bridge=vmbr0"))
    assert noms(depot) == {"vm-a", "vm-b"}


def test_g4_ligne_manuelle_jamais_reprise_par_un_renommage(depot, collecteur):
    collecteur.proxmox(renommable("vm-a"))
    depot.modifier("node", depot.lignes("node")[0]["id"], {"Source": "Manual"})
    collecteur.proxmox(renommable("vm-b"))
    assert noms(depot) == {"vm-a", "vm-b"}


def test_hote_docker_renomme_garde_les_rattachements_de_ses_conteneurs(depot, collecteur):
    collecteur.proxmox(renommable("vm-a"))
    collecteur.docker(**{"vm-a": FauxDocker(outil={})})
    app = depot.creer("application", {"Name": "Appli démo"})["id"]
    depot.modifier("container", depot.lignes("container")[0]["id"], {"Application - Stack": [app]})
    collecteur.proxmox(renommable("vm-neuve"))
    collecteur.docker(**{"vm-neuve": FauxDocker(outil={})})
    [c] = depot.lignes("container")
    assert (c["UID"], [a["id"] for a in c["Application - Stack"]]) == ("vm-neuve/outil", [app])


def test_d60_dernier_hote_docker_retire_ses_conteneurs_partent_en_72_h(depot, collecteur, horloge, instantane):
    collecteur.proxmox(machine("vm-a", 101, CARTE))
    collecteur.docker(**{"vm-a": FauxDocker(outil={})})
    horloge.avancer(hours=71)
    collecteur.docker()
    collecteur.stockage.horodater()
    assert noms(depot, "container") == {"outil"}
    assert {e["obj"].name for e in instantane().expiring()} >= {"outil", "demo/outil:1.0"}
    horloge.avancer(hours=1)
    collecteur.docker()
    assert noms(depot, "container") == set() and depot.lignes("image") == []


@pytest.mark.parametrize("annoncee, attendue", [("arm64", "arm64"), ("amd64", "amd64"), ("arm", None), (None, None)])
def test_arch_d_un_hote_docker_saisi_a_la_main(depot, collecteur, annoncee, attendue):
    """`arm` ne dit pas quelle version d'ARM : mieux vaut un champ vide qu'une devinette."""
    ident = depot.creer("node", {"Name": "pi-demo", "Source": "Manual"}, creer_options=True)["id"]
    service = FauxDocker(web={})
    service.arch = annoncee
    for _ in range(2):
        collecteur.docker(**{"pi-demo": service})
        assert (depot.ligne("node", ident)["Arch"] or {}).get("value") == attendue


def test_arch_seulement_si_vide_et_seulement_sur_une_ligne_manuelle(depot, collecteur, reseau):
    saisie = depot.creer("node", {"Name": "pi-demo", "Source": "Manual", "Arch": "riscv64"}, creer_options=True)["id"]
    collecteur.proxmox(machine("vm-a", 101, CARTE))
    services = {"pi-demo": FauxDocker(web={}), "vm-a": FauxDocker(web={})}
    for service in services.values():
        service.arch = "arm64"
    collecteur.docker(**services)
    assert depot.ligne("node", saisie)["Arch"]["value"] == "riscv64"
    assert not [u for _, u in reseau.requetes if u.endswith("/version")]


def test_vm_renommee_dont_le_conteneur_existe_deja_garde_ses_saisies(depot, collecteur, horloge):
    """DOCKER_HOSTS passé au nouveau nom avant que Proxmox ne montre le renommage."""
    collecteur.proxmox(renommable("vm-a"))
    collecteur.docker(**{"vm-a": FauxDocker(outil={})})
    ident = depot.lignes("node")[0]["id"]
    depot.modifier("node", ident, {"notes": "à garder"})
    app = depot.creer("application", {"Name": "Appli démo"})["id"]
    depot.modifier("container", depot.lignes("container")[0]["id"], {"Application - Stack": [app], "Notes": "saisie"})
    collecteur.docker(**{"vm-neuve": FauxDocker(outil={})})
    for _ in range(80):
        horloge.avancer(hours=1)
        collecteur.proxmox(renommable("vm-neuve"))
        collecteur.docker(**{"vm-neuve": FauxDocker(outil={})})
    assert [(n["id"], n["Name"], n["notes"]) for n in depot.lignes("node")] == [(ident, "vm-neuve", "à garder")]
    [c] = depot.lignes("container")
    assert (c["UID"], c["Notes"], [a["id"] for a in c["Application - Stack"]]) == ("vm-neuve/outil", "saisie", [app])


def test_d60_longue_passe_trivy_ou_redemarrage_ne_perd_personne(depot, collecteur, horloge, instantane):
    s = collecteur.stockage
    s.demarrer(1.5)
    collecteur.docker(hote1=FauxDocker(a={}))
    horloge.avancer(hours=3)
    s.horodater()  # fin d'un cycle où Trivy a duré trois heures
    assert not instantane().containers[0].perdu and instantane().expiring() == []
    horloge.avancer(hours=12)
    s.demarrer(1.5)
    assert not instantane().containers[0].perdu


def test_arch_relue_juste_avant_d_ecrire(depot, collecteur):
    """Saisie pendant que Docker répondait : elle reste."""
    ident = depot.creer("node", {"Name": "pi-demo", "Source": "Manual"}, creer_options=True)["id"]
    service = FauxDocker(web={})

    def repondre(methode, chemin, params):
        if chemin == "/version":
            depot.modifier("node", ident, {"Arch": "riscv64"}, creer_options=True)
            return 200, {"Arch": "arm64"}
        return service(methode, chemin, params)
    collecteur.docker(**{"pi-demo": repondre})
    assert depot.ligne("node", ident)["Arch"]["value"] == "riscv64"

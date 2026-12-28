"""Passe DNS (Pi-hole) : collector/main.py:run_dns_pass, sources/pihole.py."""

from urllib.parse import parse_qs, urlsplit

import pytest

from conftest import FauxPihole

A = "198.18.20.11 vm-a.example.test"


def lignes(depot):
    return {d["UID"]: d for d in depot.lignes("dns")}


def annoter(depot, uid, **champs):
    depot.modifier("dns", lignes(depot)[uid]["id"], champs)


def test_d12_pihole_injoignable_ne_supprime_rien(depot, collecteur, horloge):
    collecteur.dns(FauxPihole(horloge, [A]))
    horloge.avancer(days=30)
    collecteur.dns(None)
    assert set(lignes(depot)) == {"A/vm-a.example.test/198.18.20.11"}


def test_d12_un_pihole_sur_deux_muet_suspend_les_suppressions(depot, collecteur, horloge):
    collecteur.dns(FauxPihole(horloge, [A]), FauxPihole(horloge, [A, "198.18.20.12 vm-b.example.test"]))
    horloge.avancer(days=30)
    collecteur.dns(FauxPihole(horloge, [A]), None)
    assert len(lignes(depot)) == 2


def test_d12_reponse_inattendue_n_est_pas_une_liste_vide(depot, collecteur, horloge):
    collecteur.dns(FauxPihole(horloge, [A]))
    horloge.avancer(days=30)
    pihole = FauxPihole(horloge)
    pihole.hotes = {}  # ni erreur ni liste : l'API a changé de forme
    collecteur.dns(pihole)
    assert len(lignes(depot)) == 1


def test_enregistrement_retire_part_apres_la_grace(depot, collecteur, horloge):
    collecteur.dns(FauxPihole(horloge, [A]))
    horloge.avancer(hours=73)
    collecteur.dns(FauxPihole(horloge, []))
    assert lignes(depot) == {}


def test_d13_adresse_changee_garde_la_ligne_et_ses_saisies(depot, collecteur, horloge):
    collecteur.dns(FauxPihole(horloge, [A]))
    app = depot.creer("application", {"Name": "Appli démo"})["id"]
    annoter(depot, "A/vm-a.example.test/198.18.20.11", Notes="à garder", Application=[app])
    avant = lignes(depot)["A/vm-a.example.test/198.18.20.11"]["id"]
    collecteur.dns(FauxPihole(horloge, ["198.18.20.99 vm-a.example.test"]))
    [ligne] = lignes(depot).values()
    assert (ligne["id"], ligne["Target"], ligne["Notes"]) == (avant, "198.18.20.99", "à garder")
    assert [a["id"] for a in ligne["Application"]] == [app]


def test_d13_deux_candidates_aucune_reprise(depot, collecteur, horloge):
    collecteur.dns(FauxPihole(horloge, [A, "198.18.20.12 vm-a.example.test"]))
    annoter(depot, "A/vm-a.example.test/198.18.20.11", Notes="de .11")
    collecteur.dns(FauxPihole(horloge, ["198.18.20.99 vm-a.example.test"]))
    assert len(lignes(depot)) == 3
    assert lignes(depot)["A/vm-a.example.test/198.18.20.99"]["Notes"] is None


def test_d14_usage_mesure_partout_ou_pas_du_tout(depot, collecteur, horloge):
    muet = FauxPihole(horloge, [A], demandes=[])  # rien en mémoire : non mesurable
    assert collecteur.dns(FauxPihole(horloge, [A]), muet) is False
    ligne = lignes(depot)["A/vm-a.example.test/198.18.20.11"]
    assert (ligne["Last_check"], ligne["Observed_since"]) == (None, None)


def test_d14_nom_demande_a_un_seul_pihole_a_servi(depot, collecteur, horloge):
    assert collecteur.dns(FauxPihole(horloge, [A]),
                          FauxPihole(horloge, [A], demandes=["vm-a.example.test"])) is True
    assert lignes(depot)["A/vm-a.example.test/198.18.20.11"]["Last_query"] == horloge.iso()


def test_d18_jamais_l_historique_disque(collecteur, reseau, horloge):
    pihole = FauxPihole(horloge, [A], ["alias.example.test,vm-a.example.test"])
    collecteur.dns(pihole, pihole)
    lues = [urlsplit(u) for m, u in reseau.requetes if m == "GET"]
    assert {u.path for u in lues} == {"/api/config/dns/hosts", "/api/config/dns/cnameRecords",
                                      "/api/stats/top_domains", "/api/queries"}
    assert not [u for u in lues if "disk" in parse_qs(u.query, keep_blank_values=True)]
    assert all(parse_qs(u.query)["length"] == ["1"] for u in lues if u.path == "/api/queries")


def test_d18_trou_de_mesure_remet_l_observation_a_zero(depot, collecteur, horloge):
    uid = "A/vm-a.example.test/198.18.20.11"
    collecteur.dns(FauxPihole(horloge, [A]))
    debut = lignes(depot)[uid]["Observed_since"]
    horloge.avancer(hours=6)
    collecteur.dns(FauxPihole(horloge, [A]))
    assert lignes(depot)[uid]["Observed_since"] == debut
    horloge.avancer(hours=30)
    collecteur.dns(FauxPihole(horloge, [A]))
    assert lignes(depot)[uid]["Observed_since"] == horloge.iso(hours=24)


@pytest.mark.parametrize("jours, signale", [(29.9, False), (30, True)])
def test_d10_inutilise_au_bout_de_30_jours_sans_requete(depot, instantane, horloge, jours, signale):
    depot.creer("dns", {"UID": "A/x/198.18.20.11", "Name": "x.example.test", "Type": "A",
                        "Target": "198.18.20.11", "Last_seen": horloge.iso(),
                        "Observed_since": horloge.iso(days=90), "Last_check": horloge.iso(),
                        "Last_query": horloge.iso(days=jours)})
    assert (instantane().queue("dns-inutilise")["count"] == 1) is signale


def test_d10_compte_jusqu_a_la_mesure_pas_jusqu_a_maintenant(depot, instantane, horloge):
    depot.creer("dns", {"UID": "A/x/198.18.20.11", "Name": "x.example.test", "Type": "A",
                        "Target": "198.18.20.11", "Last_seen": horloge.iso(),
                        "Observed_since": horloge.iso(days=100), "Last_check": horloge.iso(days=80),
                        "Last_query": horloge.iso(days=90)})
    assert instantane().queue("dns-inutilise")["count"] == 0


def test_d15_cname_avec_ttl_et_plusieurs_alias():
    from collector.sources.pihole import lire_cname, lire_hote
    assert [(e["name"], e["target"], e["ttl"]) for e in lire_cname("a.example.test,B.example.test.,cible.example.test,300")] \
        == [("a.example.test", "cible.example.test", 300), ("b.example.test", "cible.example.test", 300)]
    assert lire_hote("pas-une-ip nom") == [] and lire_hote("198.18.20.1") == []


def test_d20_cname_sans_application_est_signale_pas_un_a(depot, collecteur, instantane, horloge):
    collecteur.dns(FauxPihole(horloge, [A], ["alias.example.test,vm-a.example.test"]))
    assert [d.name for d in instantane().queue("dns-sans-application")["objets"]] == ["alias.example.test"]


def test_alias_en_boucle_ne_bloque_pas(depot, collecteur, instantane, horloge):
    collecteur.dns(FauxPihole(horloge, [], ["a.example.test,b.example.test", "b.example.test,a.example.test"]))
    assert instantane().queue("dns-cible-inconnue")["count"] == 2


def test_d12_un_pihole_muet_n_annonce_aucun_sursis(depot, collecteur, horloge, instantane):
    collecteur.dns(FauxPihole(horloge, [A]), FauxPihole(horloge, [A, "198.18.20.12 vm-b.example.test"]))
    horloge.avancer(hours=3)
    collecteur.dns(FauxPihole(horloge, [A]), None)
    assert instantane().expiring() == [] and not [d for d in instantane().dns if d.perdu]


def test_d12_tous_muets_la_page_etat_le_voit(depot, collecteur, horloge, instantane):
    collecteur.dns(FauxPihole(horloge, [A]))
    horloge.avancer(hours=30)
    collecteur.dns(None)
    [source] = [s for s in instantane().sources_state() if s["cle"] == "pihole"]
    assert source["verdict"] != "ok"


V, N = "198.18.20.11 nas.example.test", "198.18.20.99 nas.example.test"


def etapes(collecteur, horloge, *suite):
    """Un passage par heure ; chaque étape donne les listes des deux Pi-hole, None = muet."""
    for etape in suite:
        horloge.avancer(hours=1)
        collecteur.dns(*(None if h is None else FauxPihole(horloge, h) for h in etape))


@pytest.mark.parametrize("pendant", [[([N], [V])], [([N], None)], [([N], None), ([N], [V])]],
                         ids=["l_un_apres_l_autre", "second_eteint", "second_revient_en_retard"])
def test_d13_adresse_changee_sur_un_pihole_avant_l_autre(depot, collecteur, horloge, pendant):
    etapes(collecteur, horloge, ([V], [V]))
    avant = depot.lignes("dns")[0]["id"]
    depot.modifier("dns", avant, {"Notes": "à garder"})
    etapes(collecteur, horloge, *pendant, ([N], [N]))
    horloge.avancer(hours=73)
    etapes(collecteur, horloge, ([N], [N]))
    assert [(d["Target"], d["Notes"]) for d in depot.lignes("dns")] == [("198.18.20.99", "à garder")]


def test_d13_nom_a_deux_adresses_ne_transmet_rien(depot, collecteur, horloge):
    """Deux adresses servies ensemble : rien ne dit que l'une remplace l'autre."""
    etapes(collecteur, horloge, ([V], [V]))
    depot.modifier("dns", depot.lignes("dns")[0]["id"], {"Notes": "de .11"})
    etapes(collecteur, horloge, ([V, N], [V, N]), ([N], [N]))
    assert {d["Target"]: d["Notes"] for d in depot.lignes("dns")} \
        == {"198.18.20.11": "de .11", "198.18.20.99": None}


def saisies(depot):
    return {d["Target"]: d["Notes"] for d in depot.lignes("dns")}


def test_d13_adresse_de_plus_sur_un_seul_pihole(depot, collecteur, horloge):
    """Rien ne dit que l'une remplace l'autre : l'ancienne garde ses saisies, la nouvelle les reçoit."""
    etapes(collecteur, horloge, ([V], []))
    avant = depot.lignes("dns")[0]["id"]
    depot.modifier("dns", avant, {"Notes": "à garder"})
    etapes(collecteur, horloge, ([V], [N]))
    assert saisies(depot) == {"198.18.20.11": "à garder", "198.18.20.99": "à garder"}
    assert depot.ligne("dns", avant)["Target"] == "198.18.20.11"


def test_d12_nom_connu_du_seul_pihole_eteint(depot, collecteur, horloge):
    etapes(collecteur, horloge, ([], [V]))
    depot.modifier("dns", depot.lignes("dns")[0]["id"], {"Notes": "à garder"})
    etapes(collecteur, horloge, ([N], None))
    assert saisies(depot)["198.18.20.11"] == "à garder"

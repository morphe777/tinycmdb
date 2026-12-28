"""Ce que l'API et le MCP rendent en commun : web/exposition.py."""

import json

import pytest


def lister(console, type_, **filtres):
    r = console.api("GET", f"/{type_}", params={"filtres": json.dumps(filtres), "limite": 500})
    assert r.status_code == 200, r.text
    return {o["nom"] for o in r.json()["objets"]}


@pytest.mark.parametrize("attendu, noms", [
    ("!=Docker", {"hyper-demo", "nu"}), ("Docker", {"vm-demo"}), ("!=", {"hyper-demo", "vm-demo"}),
    ("", {"nu"}), (None, {"nu"}), ("!=docker", {"hyper-demo", "nu"})])
def test_filtre_sur_une_liste_a_plusieurs_choix(console_remplie, attendu, noms):
    c = console_remplie
    c.depot.modifier("node", c.ids["node"], {"Roles": ["Docker", "Hypervisor"]})
    c.depot.creer("node", {"Name": "nu"})
    c.main.data.get(force=True)
    assert lister(c, "noeud", Roles=attendu) == noms


# ------------------------------------------------------------------ réponses aux agents

def test_ligne_perdue_signalee_dans_les_resumes(console_remplie, horloge):
    """Seulement quand c'est vrai : un résumé ne porte pas un « non » par ligne."""
    c = console_remplie
    noms = lambda: {o["nom"]: o.get("perdu") for o in c.api("GET", "/noeud").json()["objets"]}
    assert set(noms().values()) == {None}
    ident = c.ids["node"]
    depuis = c.depot.ligne("node", ident)["Last_seen"]
    from datetime import datetime, timedelta
    vieux = (datetime.fromisoformat(depuis) - timedelta(hours=5)).isoformat()
    c.depot.modifier("node", ident, {"Last_seen": vieux})
    autre = c.depot.creer("node", {"Name": "vm-vue", "Source": "Auto", "Last_seen": depuis}, creer_options=True)["id"]
    objets = {o["id"]: o for o in c.api("GET", "/noeud").json()["objets"]}
    assert objets[ident]["perdu"] is True and "perdu" not in objets[autre]
    assert c.api("GET", f"/noeud/{autre}").json()["perdu"] is False


def test_mcp_reponses_compactes_et_guide_envoye_une_fois(console_remplie):
    c = console_remplie
    for outil in ("stacks", "schema", "etat"):
        resultat = c.rpc("tools/call", {"name": outil, "arguments": {}}).json()["result"]
        assert "\n" not in resultat["content"][0]["text"], outil
    guide = c.rpc("tools/call", {"name": "guide", "arguments": {}}).json()["result"]
    assert guide["content"][0]["text"].startswith("# TinyCMDB") and "structuredContent" not in guide


def test_g3_stacks_d_un_hote_et_une_seule_file(console_remplie):
    c = console_remplie
    toutes = c.api("GET", "/stacks").json()
    hote = toutes[0]["hote"]
    assert c.api("GET", f"/stacks?hote={hote.upper()}").json() == [s for s in toutes if s["hote"] == hote]
    assert c.mcp("stacks", hote=hote)[1]["stacks"] == c.api("GET", f"/stacks?hote={hote}").json()
    assert c.api("GET", "/stacks?hote=inconnu").status_code == 404 and c.mcp("stacks", hote="inconnu")[0]
    file = next(f for f in c.api("GET", "/a-traiter").json() if f["nombre"])
    seule = c.api("GET", f"/a-traiter?file={file['cle']}").json()
    assert seule == [file] == c.mcp("a_traiter", file=file["cle"])[1]["files"]
    assert c.api("GET", "/a-traiter?file=inconnue").status_code == 404 and c.mcp("a_traiter", file="inconnue")[0]


def test_journal_identifiant_demesure_refuse(console_remplie):
    c = console_remplie
    for params in ({"avant_id": 10**25}, {"type": "noeud", "id": 10**25}):
        assert c.api("GET", "/journal", params=params).status_code in (400, 422)
        assert c.mcp("journal", **params)[0]


def test_d17_etat_ne_donne_pas_l_adresse_de_pihole(collecteur):
    pannes = []
    from collector import main
    collecteur.dns(None)
    from types import SimpleNamespace
    cfg = SimpleNamespace(PIHOLES=[("http://pihole0.example.test", "secret-invente")], PIHOLE_VERIFY_TLS=True)
    main.run_dns_pass(collecteur.stockage, cfg, False, noter=lambda texte, echec=None: pannes.append(echec))
    assert pannes and not [p for p in pannes if p and "example.test" in p] and any(pannes)


def test_hote_donne_dans_la_liste_des_conteneurs(console_remplie):
    """Quatre conteneurs du même nom sur quatre hôtes : sans l'hôte, il faut ouvrir chaque fiche."""
    c = console_remplie
    hote = c.depot.ligne("node", c.ids["node"])["Name"]
    for objets in (c.mcp("lister", type="conteneur")[1]["objets"], c.api("GET", "/conteneur").json()["objets"],
                   c.mcp("lister", type="conteneur", champs=["Name"])[1]["objets"]):
        assert [o["hote"] for o in objets] == [hote]
    assert "hote" not in c.mcp("lister", type="noeud")[1]["objets"][0]

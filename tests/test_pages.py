"""Toutes les pages répondent, sur base vide et sur base remplie. Les routes sont lues dans
l'application : une page ajoutée est couverte d'office."""

import pytest
from fastapi.routing import APIRoute


def pages(console):
    """Chemins des GET de l'interface sans identifiant d'objet."""
    from web import admin  # noqa: F401  (le routeur d'administration est déjà inclus)
    chemins = set()

    def parcourir(routes, prefixe=""):
        for r in routes:
            if isinstance(r, APIRoute):
                if "GET" in r.methods:
                    chemins.add(prefixe + r.path)
            elif getattr(r, "original_router", None) is not None:
                parcourir(r.original_router.routes, prefixe)
    parcourir(console.main.app.routes)
    return chemins


def test_toutes_les_pages_sur_base_vide(console):
    vues = [p for p in pages(console) if "{" not in p and p != "/api/stacks"]
    assert {"/", "/infra", "/admin", "/admin/journal"} <= set(vues) and len(vues) > 20
    for page in vues:
        assert console.client.get(page).status_code == 200, page
    for q in console.main.data.get().queues:
        assert console.client.get(f"/file/{q['key']}").status_code == 200, q["key"]


def test_toutes_les_pages_sur_base_remplie(console_remplie):
    c = console_remplie
    prefixes = {p: c.ids[k] for p, k in c.main.KIND_PAR_PREFIXE.items()}
    fiches = [f"/{p}/{i}" for p, i in prefixes.items()]
    assert len(fiches) == 10
    autres = [p for p in pages(c) if "{" not in p and p != "/api/stacks"]
    speciales = ["/recherche?q=demo", "/stack/vm-demo%2Fpile", "/stack/vm-demo%2Fpile?edition=1",
                 "/infra?nouveau=1", "/materiel?nouveau=composant", "/securite?tri=scan",
                 "/admin/listes?table=ipam", "/admin/export/noeud.csv"]
    files = [f"/file/{q['key']}" for q in c.main.data.get().queues]
    for page in autres + fiches + [f + "?edition=1" for f in fiches] + speciales + files:
        assert c.client.get(page).status_code == 200, page


def test_objet_absent_404_et_pas_500(console):
    for prefixe in console.main.KIND_PAR_PREFIXE:
        assert console.client.get(f"/{prefixe}/999").status_code == 404, prefixe
    assert console.client.get("/file/inconnue").status_code == 404


def test_s7_un_get_n_ecrit_jamais(console_remplie):
    from test_acces import etat_base
    avant = etat_base(console_remplie)
    for page in pages(console_remplie):
        if "{" not in page and page != "/api/stacks":
            console_remplie.client.get(page)
    assert etat_base(console_remplie) == avant


def test_contenu_saisi_echappe_dans_la_page(console_remplie):
    c = console_remplie
    c.depot.modifier("node", c.ids["node"], {"notes": "<script>alert(1)</script>"})
    for page in (f"/noeud/{c.ids['node']}", f"/noeud/{c.ids['node']}?edition=1", "/admin/journal"):
        assert "<script>alert(1)" not in c.client.get(page).text


def test_base_illisible_503_qui_dit_pourquoi(console, tmp_path):
    """La console démarre sans base et le dit ; /livez reste vert (web/main.py)."""
    console.main.data.depot.chemin = str(tmp_path)  # un dossier : SQLite ne l'ouvre pas
    r = console.client.get("/")
    assert r.status_code == 503 and "text/html" in r.headers["content-type"]
    assert console.client.get("/livez").status_code == 200
    assert console.client.get("/healthz").status_code == 503


def test_csv_exporte_puis_reimporte_sans_changement(console_remplie):
    c = console_remplie
    for prefixe, kind in c.main.KIND_PAR_PREFIXE.items():
        texte = c.client.get(f"/admin/export/{prefixe}.csv").content.decode("utf-8")
        rapport = c.main.admin.traiter_import(c.main.data.get(), c.main.redacteur, kind, texte,
                                              simulation=True)
        assert (rapport["creations"], rapport["modifications"], rapport["refus"]) == (0, 0, 0), kind


def test_formulaire_renvoye_sans_rien_changer_n_enregistre_rien(console_remplie):
    c = console_remplie
    for prefixe, kind in c.main.KIND_PAR_PREFIXE.items():
        fiche = f"/{prefixe}/{c.ids[kind]}"
        r = c.soumettre(f"{fiche}?edition=1", f"/modifier{fiche}")
        assert r.status_code == 303 and "enregistres=0" in r.headers["location"], (fiche, r.text[:200])


# ------------------------------------------------------------------ heure de Paris

@pytest.fixture
def a_paris(monkeypatch):
    """Un processus réglé sur UTC, comme dans le conteneur."""
    import time
    monkeypatch.setenv("TZ", "UTC")
    time.tzset()
    yield
    monkeypatch.undo()
    time.tzset()


@pytest.mark.parametrize("utc, paris", [
    ("2026-12-31T23:30:00+00:00", "01/01/2027 00:30"),
    ("2026-03-29T00:59:00+00:00", "29/03/2026 01:59"),
    ("2026-03-29T01:00:00+00:00", "29/03/2026 03:00")])
def test_heures_affichees_a_paris(console, a_paris, utc, paris):
    from datetime import datetime
    m = console.main
    assert m._fmt_datetime(utc) == m._fmt_datetime(datetime.fromisoformat(utc)) == paris
    assert m._fmt_heure(datetime.fromisoformat(utc).timestamp())[:5] == paris[-5:]


def test_journal_et_jetons_a_l_heure_de_paris(console, a_paris, horloge):
    from datetime import datetime
    horloge.instant = datetime.fromisoformat("2026-12-31T23:30:00+00:00")
    console.depot.creer_jeton("agent-demo", "lecture", 1, "test")
    assert "01/01/2027 00:30:00" in console.client.get("/admin/journal").text
    page = console.client.get("/admin/jetons").text
    assert "01/01/2027" in page and "02/01/2027" in page
    assert "01/01/2027 00:30" in console.client.get("/admin").text


def test_journal_depuis_un_jour_commence_a_minuit_a_paris(console, a_paris, horloge):
    from datetime import datetime
    for instant, nom in (("2026-07-14T21:59:00+00:00", "la veille"), ("2026-07-14T22:01:00+00:00", "le jour")):
        horloge.instant = datetime.fromisoformat(instant)
        console.depot.creer("node", {"Name": nom}, acteur="test")
    r = console.api("GET", "/journal", params={"depuis": "2026-07-15"})
    assert "le jour" in r.text and "la veille" not in r.text
    assert "2026-07-14T22:01" in r.text  # l'API garde l'ISO en UTC
    assert console.api("GET", "/journal", params={"depuis": "0001-01-01"}).status_code == 400


def test_analyse_du_jour_n_a_pas_un_age_negatif(console_remplie, a_paris, horloge):
    from datetime import datetime
    horloge.instant = datetime.fromisoformat("2026-12-31T23:10:00+00:00")
    console_remplie.depot.modifier("image", console_remplie.ids["image"], {"Last_scan": "2027-01-01"})
    [trivy] = [c for c in console_remplie.main.data.get(force=True).controls() if c["cle"] == "trivy"]
    assert trivy["depuis"] == "10 min"


# ------------------------------------------------------------------ messages

@pytest.mark.parametrize("prefixe, page, champs", [
    ("noeud", "/infra", {"Name": "nas-demo"}), ("cpu", "/materiel?nouveau=cpu", {"Name": "Processeur B"}),
    ("application", "/applications", {"Name": "Appli B"}), ("vlan", "/ipam", {"name": "Essai", "vlan_id": "60"}),
    ("ip", None, {"Address": "198.18.20.77"})])
def test_creation_annoncee(console_remplie, prefixe, page, champs):
    c = console_remplie
    r = c.soumettre(page or f"/vlan/{c.ids['vlan']}", f"/creer/{prefixe}", **champs)
    assert r.status_code == 303, r.text[:300]
    suite = c.client.get(r.headers["location"]).text
    assert "Ligne créée" in suite and ">None<" not in suite and "Aucune modification" not in suite


def test_vlan_sans_adresse_ne_felicite_personne(console_remplie):
    c = console_remplie
    vide = next(v["id"] for v in c.depot.lignes("vlan") if v["name"] == "DMZ")
    page = c.client.get(f"/vlan/{vide}").text
    assert "bonne nouvelle" not in page and "Aucune adresse documentée" in page


def test_erreur_en_page_dans_la_console_en_json_dans_l_api(console_remplie):
    c = console_remplie
    for chemin, code in (("/absente", 404), ("/noeud/9999", 404), ("/noeud/abc", 404)):
        r = c.client.get(chemin)
        assert (r.status_code, r.headers["content-type"].split(";")[0]) == (code, "text/html"), chemin
        assert 'class="topbar"' in r.text and "Not Found" not in r.text
    r = c.client.get("/creer/noeud")
    assert r.status_code == 405 and "text/html" in r.headers["content-type"]
    assert r.headers["allow"] == "POST"
    for chemin in ("/api/v1/absente", "/api/v1/noeud/9999"):
        r = c.api("GET", chemin.removeprefix("/api/v1"))
        assert r.status_code == 404 and "detail" in r.json()
    assert "json" in c.client.post("/mcp", json={}).headers["content-type"]


# ------------------------------------------------------------------ recherche

def test_la_recherche_annonce_le_vrai_nombre(console):
    import re
    for n in range(61):
        console.depot.creer("node", {"Name": f"essai-{n:02}"})
    page = console.client.get("/recherche?q=essai").text
    assert re.findall(r"(\d+) résultat", page) == ["61"] and "60 premiers" in page
    refuse, contenu = console.mcp("rechercher", texte="essai")
    assert not refuse and (len(contenu["resultats"]), contenu["total"]) == (60, 61)
    r = console.api("GET", "/recherche", params={"q": "essai"})
    assert (len(r.json()), r.headers["x-total-count"]) == (60, "61")


@pytest.mark.parametrize("texte, trouve", [
    ("camera", "Caméra démo"), ("CAMÉRA", "Caméra démo"), ("02-00-00-00-00-01", "vm-demo · net0"),
    ("020000000001", "vm-demo · net0"), ("0200.0000.0001", "vm-demo · net0"), ("02:00:00:00:00:01", "vm-demo · net0"),
    ("vm-de", "vm-demo")])
def test_recherche_sans_accents_ni_ecriture_des_mac(console_remplie, texte, trouve):
    c = console_remplie
    c.depot.creer("node", {"Name": "Caméra démo"})
    c.main.data.get(force=True)
    assert trouve in {o.name for o in c.main.data.get().search(texte)}


def test_recherche_nomme_le_type_de_chaque_resultat(console_remplie):
    for nom in ("Processeur démo", "Disque démo", "net0"):
        page = console_remplie.client.get("/recherche", params={"q": nom}).text
        assert '<span class="res-type"></span>' not in page, nom


# ------------------------------------------------------------------ journal

def test_journal_se_lit_au_dela_de_la_limite(console):
    for n in range(5):
        console.depot.journaliser("test", f"entrée {n}", kind="node")
    vues, avant = [], None
    while True:
        lot = console.api("GET", "/journal", params={"limite": 2, **({"avant_id": avant} if avant else {})}).json()
        if not lot:
            break
        vues += [e["action"] for e in lot]
        avant = lot[-1]["id"]
    assert [a for a in vues if a.startswith("entrée")] == [f"entrée {n}" for n in range(4, -1, -1)]
    _, contenu = console.mcp("journal", limite=2, avant_id=avant + 2)
    assert all(e["id"] < avant + 2 for e in contenu["entrees"])


# ------------------------------------------------------------------ retour et pied de page

def test_i9_retour_vers_la_liste_sur_chaque_fiche(console_remplie):
    c = console_remplie
    listes = {"node": "/infra", "container": "/stacks", "image": "/securite", "ipam": f"/vlan/{c.ids['vlan']}",
              "vlan": "/ipam", "application": "/applications", "cpu": "/materiel",
              "composant": "/materiel", "dns": "/dns", "interface": f"/noeud/{c.ids['node']}"}
    for prefixe, kind in c.main.KIND_PAR_PREFIXE.items():
        page = c.client.get(f"/{prefixe}/{c.ids[kind]}").text
        assert f'<a class="retour" href="{listes[kind]}">‹ Retour</a>' in page, kind
    stack = c.main.data.get().stacks[0]
    assert '<a class="retour" href="/stacks">' in c.client.get(stack.url).text
    assert '<a class="retour" href="/">' in c.client.get("/file/cve").text


def test_l7_pied_de_page(console_remplie, horloge):
    import os
    c, signaux = console_remplie, console_remplie.main.signaux
    page = c.client.get("/").text
    version = c.main.version.libelle()
    assert f"TinyCMDB {version}</a>" in page and 'href="/nouveautes"' in page
    assert c.client.get("/version").text == version
    os.makedirs(signaux.DOSSIER)
    signaux.publier(echecs={}, prochain=0)
    assert "pied-alerte" not in c.client.get("/").text
    signaux.publier(echecs={"cup": {"texte": "Cup muet", "depuis": 0, "essais": 1}})
    assert 'class="pied-alerte" href="/etat"' in c.client.get("/").text


def test_l7_nouveautes_lues_dans_le_changelog(console, monkeypatch, tmp_path):
    fichier = tmp_path / "CHANGELOG.md"
    fichier.write_text("# Changelog\n\n## [9.9.9] - 2026-12-28\n\n### Fixed\n\n- First `code` line\n"
                       "  continued.\n- <b>Second</b>\n\n## [9.9.8] - 2026-12-01\n\n### Added\n\n- Old\n",
                       encoding="utf-8")
    monkeypatch.setattr(console.main.version, "CHANGELOG", fichier)
    page = console.client.get("/nouveautes").text
    assert "9.9.9" in page and "First <code>code</code> line continued." in page
    assert "&lt;b&gt;Second" in page and "9.9.8" in page
    monkeypatch.setattr(console.main.version, "CHANGELOG", tmp_path / "absent")
    assert console.client.get("/nouveautes").status_code == 200


# ------------------------------------------------------------------ recherche rapide

def test_recherche_rapide_rangee_par_categorie(console_remplie):
    import re
    c = console_remplie
    for n in range(9):
        c.depot.creer("application", {"Name": f"Demo {n}"})
    page = c.client.get("/recherche/rapide", params={"q": "demo"}).text
    titres = re.findall(r'<h3[^>]*>\s*([^<]+?)\s*<', page)
    assert len(titres) == len(set(titres)) >= 2 and "Applications" in titres
    applications = page.split("Applications", 1)[1].split("<h3", 1)[0]
    assert applications.count('role="option"') == 6
    assert 'href="/recherche?q=demo"' in page  # tout voir
    assert "<html" not in page
    assert 'role="option"' not in c.client.get("/recherche/rapide", params={"q": "d"}).text
    assert "Aucune correspondance" in c.client.get("/recherche/rapide", params={"q": "zzzz"}).text

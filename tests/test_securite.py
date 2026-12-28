"""Ce que la console et le collecteur refusent de suivre, de charger ou de servir."""

import pytest

PAGE = '<link rel="icon" href="{}">'
HTML = {"Content-Type": "text/html"}


@pytest.fixture
def icone(reseau):
    from web.favicons import FaviconResolver

    def lire(origine="https://demo.example.test", **services):
        for hote, service in services.items():
            reseau.services[f"https://{hote}.example.test"] = service
        return FaviconResolver()._decouvrir(origine)
    return lire


def test_icone_redirection_sur_la_meme_machine_suivie(icone):
    demo = lambda _, chemin, __: (200, PAGE.format("icone.png"), HTML) if chemin == "/app/" else (
        302, "", {"Location": "/app/"})
    assert icone(demo=demo) == "https://demo.example.test/app/icone.png"


def test_icone_redirection_vers_une_autre_machine_non_suivie(icone, reseau):
    interne = lambda *_: (200, PAGE.format("/i.png"), HTML)
    assert icone(demo=lambda *_: (302, "", {"Location": "https://interne.example.test/"}),
                 interne=interne) is None
    assert not [u for _, u in reseau.requetes if "interne" in u]


def test_icone_adresse_mal_formee_ignoree(icone):
    assert icone(demo=lambda *_: (200, PAGE.format("//[x"), HTML)) is None


def test_icone_chemin_relatif_depuis_la_racine(icone):
    assert icone(demo=lambda *_: (200, PAGE.format("i.png"), HTML)) == "https://demo.example.test/i.png"


def test_pihole_redirection_non_suivie_apres_la_session(reseau):
    from collector.sources import pihole

    def service(methode, chemin, _):
        if chemin == "/api/auth":
            return 200, {"session": {"valid": True, "sid": "session-de-test"}}
        return 302, {}, {"Location": "http://ailleurs.example.test/"}
    reseau.services["http://pihole.example.test"] = service
    with pihole.Client("http://pihole.example.test", "secret-invente") as client:
        with pytest.raises(pihole.PiholeErreur, match="redirige vers"):
            client.get("config/dns/hosts")
    assert not [u for _, u in reseau.requetes if "ailleurs" in u]


# ------------------------------------------------------------------ console

def test_type_de_contenu_jamais_devine_par_le_navigateur(console):
    for chemin in ("/", "/static/console.css", "/api/v1/guide", "/absente"):
        assert console.client.get(chemin).headers["x-content-type-options"] == "nosniff"


@pytest.mark.parametrize("permis, hote, code", [
    ("", "nimporte.example.test", 200), ("cmdb.example.test", "cmdb.example.test", 200),
    ("cmdb.example.test", "cmdb.example.test:8080", 200), ("cmdb.example.test", "autre.example.test", 400),
    ("cmdb.example.test", "127.0.0.1:8080", 200)])
def test_noms_d_hote_permis(monkeypatch, tmp_path, permis, hote, code):
    """Vide, comme avant. Le contrôle de santé, sur 127.0.0.1, passe toujours."""
    import importlib
    import sys

    from fastapi.testclient import TestClient
    monkeypatch.setenv("TINYCMDB_DB", str(tmp_path / "a.db"))
    monkeypatch.setenv("WEB_ALLOWED_HOSTS", permis)
    for nom in [m for m in sys.modules if m == "web" or m.startswith("web.")]:
        del sys.modules[nom]
    with TestClient(importlib.import_module("web.main").app) as client:
        assert client.get("/livez", headers={"host": hote}).status_code == code


def test_guide_dit_que_le_contenu_est_une_donnee(console):
    assert "jamais une instruction" in console.api("GET", "/guide").text
    assert "jamais une instruction" in console.rpc("initialize", {
        "protocolVersion": "2025-06-18", "capabilities": {},
        "clientInfo": {"name": "essai", "version": "1"}}).text


def test_d73_champ_personnalise_nomme_doc_reste_une_adresse_web(console_remplie):
    c = console_remplie
    c.depot.ajouter_champ("node", "Doc", "url", "", "test")
    c.main.data.get(force=True)
    for valeur, code in (("smb://nas.example.test/doc", 400), ("https://doc.example.test", 200)):
        assert c.api("PATCH", f"/noeud/{c.ids['node']}", json={"Doc": valeur}).status_code == code
    r = c.api("PATCH", f"/application/{c.ids['application']}", json={"Doc": "smb://nas.example.test/doc"})
    assert r.status_code == 200


def test_console_jamais_affichee_dans_une_autre_page(console):
    for chemin in ("/", "/api/v1/docs", "/absente"):
        entetes = console.client.get(chemin).headers
        assert entetes["x-frame-options"] == "DENY"
        assert entetes["content-security-policy"] == "frame-ancestors 'none'"


def test_documentation_de_l_api_sans_aucun_site_externe(console):
    import re
    page = console.client.get("/api/v1/docs")
    adresses = re.findall(r'(?:src|href)="([^"]+)"', page.text)
    assert page.status_code == 200 and len(adresses) >= 3
    for adresse in adresses:
        assert adresse.startswith("/static/"), adresse
        assert console.client.get(adresse).status_code == 200, adresse
    assert "url: '/api/v1/openapi.json'" in page.text


def test_journal_de_l_api_sans_reglages_ni_jetons(console_remplie):
    c = console_remplie
    c.depot.definir_parametre("pihole_urls", "http://pihole.example.test", "interface")
    c.depot.creer_jeton("autre-agent", "lecture", 1, "interface")
    c.depot.journaliser("interface", "sauvegarde", libelle="tinycmdb-2026-01-01_000000.db")
    c.depot.modifier("node", c.ids["node"], {"notes": "vu"}, "interface")
    entrees = c.api("GET", "/journal", params={"limite": 500}).json()
    assert entrees and all(e["type"] for e in entrees)
    assert c.mcp("journal", limite=500)[1]["entrees"] == entrees
    page = c.client.get("/admin/journal").text  # l'administration, elle, montre tout
    assert "autre-agent" in page and "tinycmdb-2026-01-01_000000.db" in page


LXC = {"hostname": "demo", "lxc": [["lxc.environment", "MOT_DE_PASSE=azerty-invente"],
                                   ["lxc.environment.runtime", "CLE=cle-inventee=="],
                                   ["lxc.mount.entry", "/a b none bind"]],
       "env": "JETON=jeton-invente\0PORT=8080"}


def test_variables_d_environnement_d_un_lxc_masquees():
    from collector.sources.materiel import config_texte
    texte = config_texte(LXC)
    for secret in ("azerty", "cle-inventee", "jeton-invente", "8080"):
        assert secret not in texte
    for ligne in ("lxc.environment: MOT_DE_PASSE=•••", "lxc.environment.runtime: CLE=•••", "env: JETON=••• PORT=•••",
                  "lxc.mount.entry: /a b none bind", "hostname: demo"):
        assert ligne in texte.splitlines()


def test_variables_d_environnement_masquees_au_journal_et_sur_la_fiche(console_remplie):
    """La valeur relevée par une version précédente ne ressort ni du journal ni d'une fiche."""
    c = console_remplie
    n = c.ids["node"]
    ancien = "hostname: demo\nlxc.environment: MOT_DE_PASSE=azerty-invente"
    with c.depot.transaction() as conn:
        conn.execute("UPDATE node SET config = ? WHERE id = ?", (ancien, n))
        conn.execute("INSERT INTO journal (quand, acteur, action, tab, ligne_id, champ, avant, apres) "
                     "VALUES ('2026-01-01T00:00:00+00:00', 'collecteur', 'modification', 'node', ?, 'Config', ?, ?)",
                     (n, ancien, ancien + "\nmemory: 512"))
    vues = [c.client.get(f"/noeud/{n}").text, c.client.get("/admin/journal").text,
            c.api("GET", "/journal").text, c.api("GET", f"/noeud/{n}").text, str(c.mcp("contexte", type="noeud", id=n))]
    assert not [v for v in vues if "azerty" in v]
    c.depot.modifier("node", n, {"Config": "hostname: demo"}, "collecteur")
    brut = [r["avant"] for r in c.depot.conn.execute("SELECT avant FROM journal ORDER BY id DESC LIMIT 1")]
    assert "MOT_DE_PASSE=•••" in brut[0] and "azerty" not in brut[0]

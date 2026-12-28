"""Qui a le droit de quoi : jetons de l'API et du MCP, et ce qu'aucun des deux ne sait faire.

Les routes et les outils sont lus dans l'application : une route ajoutée est couverte d'office,
et une écriture qui oublierait son contrôle fait échouer ces tests."""

import pytest
from fastapi.routing import APIRoute

# Ouvertes par choix : elles décrivent les routes, pas l'inventaire (web/api.py).
SANS_JETON = {"/openapi.json", "/docs", "/docs/oauth2-redirect"}
VALEURS = {"type": "noeud", "ident": None, "cle": "vm-demo/pile"}
ARGUMENTS = {"type": "noeud", "id": None, "cle": "vm-demo/pile", "texte": "demo",
             "champs": {"notes": "essai"}, "applications": []}


def routes_api(console):
    """(méthode, chemin rempli) de chaque route déclarée."""
    api = next(r.app for r in console.main.app.routes if getattr(r, "path", "") == "/api/v1")
    valeurs = {**VALEURS, "ident": console.ids["node"]}
    sortie = []
    for route in api.routes:
        if route.path in SANS_JETON:
            continue
        assert isinstance(route, APIRoute), f"route non prévue : {route.path}"
        chemin = route.path.replace(":path", "").format(**valeurs)
        sortie += [(m, chemin) for m in sorted(route.methods - {"HEAD"})]
    assert len(sortie) > 15
    return sortie


def outils(console):
    """{nom: (lecture seule ?, arguments requis)} d'après `tools/list`."""
    valeurs = {**ARGUMENTS, "id": console.ids["node"]}
    creation = {**valeurs, "champs": {"Name": "nas-essai"}}
    return {o["name"]: (o["annotations"]["readOnlyHint"],
                        {a: (creation if o["name"] == "creer" else valeurs)[a]
                         for a in o["inputSchema"].get("required", [])})
            for o in console.rpc("tools/list").json()["result"]["tools"]}


def etat_base(console):
    """Tout le contenu de la base, hors la date d'usage des jetons."""
    conn = console.depot.conn
    tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")]
    return {t: [tuple(r) for r in conn.execute(f"SELECT * FROM {t}")] for t in tables if t != "jeton"}


CORPS = {"PATCH": {"notes": "essai"}, "PUT": {"applications": []}, "POST": {"Name": "nas-demo"}}


def requete(console, methode, chemin, droits):
    if methode == "GET":
        return console.api(methode, chemin, droits, params={"q": "demo"} if chemin == "/recherche" else {})
    return console.api(methode, chemin, droits, json=CORPS[methode])


def test_a2_api_sans_jeton_tout_est_refuse(console_remplie):
    for methode, chemin in routes_api(console_remplie):
        assert requete(console_remplie, methode, chemin, None).status_code == 401, (methode, chemin)
    assert console_remplie.client.get("/api/stacks").status_code == 401


def test_a2_api_jeton_lecture_lit_tout_et_n_ecrit_rien(console_remplie):
    console_remplie.entetes("lecture")
    avant = etat_base(console_remplie)
    for methode, chemin in routes_api(console_remplie):
        attendu = 200 if methode == "GET" else 403
        assert requete(console_remplie, methode, chemin, "lecture").status_code == attendu, (methode, chemin)
    assert etat_base(console_remplie) == avant


def test_a2_api_jeton_ecriture_passe_partout(console_remplie):
    for methode, chemin in routes_api(console_remplie):
        code = requete(console_remplie, methode, chemin, "ecriture").status_code
        assert code == (201 if methode == "POST" else 200), (methode, chemin)


def test_a2_jeton_revoque_ou_expire_refuse(console, horloge):
    d = console.depot
    ident, revoque = d.creer_jeton("a", "lecture", None, "test")
    d.revoquer_jeton(ident, "test")
    _, expirant = d.creer_jeton("b", "lecture", 1, "test")
    lire = lambda secret: console.client.get("/api/v1/", headers={"Authorization": f"Bearer {secret}"}).status_code
    assert (lire(revoque), lire(expirant), lire("tcmdb_invente")) == (401, 200, 401)
    horloge.avancer(days=1, seconds=1)
    assert lire(expirant) == 401


def test_a1_jeton_stocke_hache(console):
    _, secret = console.depot.creer_jeton("a", "lecture", None, "test")
    assert not [l for l in console.depot.conn.execute("SELECT * FROM jeton") if secret in map(str, l)]


def test_a2_mcp_sans_jeton_refuse(console):
    assert console.rpc("tools/list", droits=None).status_code == 401


def test_a2_mcp_jeton_lecture_lit_tout_et_n_ecrit_rien(console_remplie):
    c = console_remplie
    liste = outils(c)
    assert len(liste) > 10 and {n for n, (lecture, _) in liste.items() if not lecture}
    c.entetes("lecture")
    avant = etat_base(c)
    for nom, (lecture, arguments) in liste.items():
        refuse, contenu = c.mcp(nom, "lecture", **arguments)
        # `contexte` accepte id ou cle, aucun n'est déclaré requis.
        if nom == "contexte":
            refuse, contenu = c.mcp(nom, "lecture", type="noeud", id=c.ids["node"])
        assert refuse is not lecture, (nom, contenu)
        if not lecture:
            assert "lecture seule" in contenu, (nom, contenu)
    assert etat_base(c) == avant


def test_g2_aucune_suppression_par_l_api_ni_le_mcp(console_remplie):
    """Aucune route ni aucun outil ne supprime, et tout appeler en écriture ne fait
    disparaître aucune ligne."""
    c = console_remplie
    from cmdb import modele
    idents = lambda: {(k, l["id"]) for k in modele.TABLES for l in c.depot.lignes(k)}
    avant = idents()
    assert "DELETE" not in {m for m, _ in routes_api(c)}
    for methode, chemin in routes_api(c):
        requete(c, methode, chemin, "ecriture")
    for nom, (lecture, arguments) in outils(c).items():
        assert not any(mot in nom for mot in ("supprim", "efface", "delete", "remove")), nom
        refuse, contenu = c.mcp(nom, **arguments)
        assert lecture or not refuse, (nom, contenu)  # une écriture refusée ne prouverait rien
    assert avant <= idents()
    assert not [e for e in c.depot.journal(limite=500) if "suppr" in e["action"]]


def test_g3_types_et_guide_communs_a_l_api_et_au_mcp(console_remplie):
    c = console_remplie
    assert c.api("GET", "/guide").text == c.mcp("guide")[1]
    ident = c.ids["node"]
    assert c.api("GET", f"/noeud/{ident}").json() == c.mcp("lire", type="noeud", id=ident)[1]
    assert c.api("GET", f"/contexte/noeud/{ident}").json() == c.mcp("contexte", type="noeud", id=ident)[1]


def test_g3_guide_cite_chaque_outil_et_chaque_type(console):
    guide = console.api("GET", "/guide").text
    noms = [o["name"] for o in console.rpc("tools/list").json()["result"]["tools"] if o["name"] != "guide"]
    assert [n for n in noms + list(console.main.KIND_PAR_PREFIXE) if f"`{n}" not in guide] == []


@pytest.mark.parametrize("entetes, code", [({"origin": "http://pirate.example.test"}, 403),
                                           ({"origin": "http://testserver"}, 303), ({}, 303)])
def test_formulaire_d_un_autre_site_refuse(console_remplie, entetes, code):
    r = console_remplie.client.post(f"/modifier/noeud/{console_remplie.ids['node']}",
                                    data={"soumis": "notes", "champ.notes": "x"}, headers=entetes)
    assert r.status_code == code


def test_i2_suppression_seulement_confirmee(console_remplie):
    c = console_remplie
    url = f"/supprimer/dns/{c.ids['dns']}"
    assert c.client.post(url, data={}).status_code in (400, 415)
    assert c.client.post(url, data={"confirme": "0"}).status_code == 400
    assert c.depot.ligne("dns", c.ids["dns"])
    assert c.client.post(url, data={"confirme": "1"}).status_code == 303
    assert c.depot.ligne("dns", c.ids["dns"]) is None


# Le droit exigé par chaque route de l'API. Une route ajoutée doit s'inscrire ici.
DROITS = {
    ("GET", "/"): "lecture", ("GET", "/guide"): "lecture", ("GET", "/schema"): "lecture",
    ("GET", "/recherche"): "lecture", ("GET", "/a-traiter"): "lecture", ("GET", "/sursis"): "lecture",
    ("GET", "/etat"): "lecture", ("GET", "/journal"): "lecture", ("GET", "/capacite"): "lecture",
    ("GET", "/stacks"): "lecture", ("GET", "/stacks/{cle:path}"): "lecture",
    ("PUT", "/stacks/{cle:path}/applications"): "ecriture",
    ("GET", "/contexte/stack/{cle:path}"): "lecture", ("GET", "/contexte/{type}/{ident}"): "lecture",
    ("GET", "/{type}"): "lecture", ("POST", "/{type}"): "ecriture",
    ("GET", "/{type}/{ident}"): "lecture", ("PATCH", "/{type}/{ident}"): "ecriture",
}


def test_a2_table_des_droits_de_l_api(console_remplie):
    c = console_remplie
    api = next(r.app for r in c.main.app.routes if getattr(r, "path", "") == "/api/v1")
    assert {(m, r.path) for r in api.routes if r.path not in SANS_JETON for m in r.methods - {"HEAD"}} == set(DROITS)
    valeurs = {**VALEURS, "ident": c.ids["node"]}
    for (methode, route), droit in DROITS.items():
        chemin = route.replace(":path", "").format(**valeurs)
        code = requete(c, methode, chemin, "lecture").status_code
        assert (code == 403) == (droit == "ecriture"), (methode, route, code)

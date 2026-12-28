"""Ce qui s'écrit depuis l'interface, l'API et le MCP : web/ecriture.py, web/schema.py."""

import pytest


def modifier(console, type_, champs, droits="ecriture"):
    kind = console.main.KIND_PAR_PREFIXE[type_]
    return console.api("PATCH", f"/{type_}/{console.ids[kind]}", droits, json=champs)


def test_g4_champ_auto_refuse_par_l_api_le_mcp_et_le_formulaire(console_remplie):
    c, ident = console_remplie, console_remplie.ids["node"]
    r = modifier(c, "noeud", {"OS": "autre"})
    assert r.status_code == 400 and "OS" in r.json()["detail"]
    refuse, texte = c.mcp("modifier", type="noeud", id=ident, champs={"OS": "autre"})
    assert refuse and "OS" in texte
    r = c.client.post(f"/modifier/noeud/{ident}", data={"soumis": "OS", "champ.OS": "autre"})
    assert r.status_code == 400
    assert c.depot.ligne("node", ident)["OS"] is None


def test_g4_un_champ_refuse_annule_toute_la_saisie(console_remplie):
    assert modifier(console_remplie, "noeud", {"notes": "x", "OS": "autre"}).status_code == 400
    assert console_remplie.depot.ligne("node", console_remplie.ids["node"])["notes"] is None


def test_g4_ligne_creee_par_l_api_est_manuelle(console):
    r = console.api("POST", "/noeud", json={"Name": "nas-demo", "OS": "saisi"})
    assert r.status_code == 201
    assert r.json()["champs"]["Source"] == "Manual"
    assert "OS" in r.json()["modifiables"]


def test_ecriture_journalisee_au_nom_du_jeton(console_remplie):
    c = console_remplie
    assert modifier(c, "noeud", {"notes": "par l'API"}).status_code == 200
    c.mcp("modifier", type="noeud", id=c.ids["node"], champs={"notes": "par le MCP"})
    mcp, api = c.depot.journal(kind="node", champ="notes")
    assert (api["acteur"], mcp["acteur"]) == ("api:essai-ecriture", "mcp:essai-ecriture")
    assert (mcp["avant"], mcp["apres"]) == ("par l'API", "par le MCP")


@pytest.mark.parametrize("adresse", ["https://wiki.example.test/a", "obsidian://open?vault=demo",
                                     "smb://nas.example.test/doc", "sftp://nas.example.test/a"])
def test_d73_doc_accepte_tout_protocole(console_remplie, adresse):
    for type_ in ("application", "cpu"):
        r = modifier(console_remplie, type_, {"Doc": adresse})
        assert r.status_code == 200 and r.json()["objet"]["champs"]["Doc"] == adresse


@pytest.mark.parametrize("adresse", [
    "javascript://example.test/%0aalert(1)", "JavaScript://x", "vbscript://x", "data://text/html,x",
    "blob://x", "java\tscript://x", "javascript:alert(1)", "pas-une-adresse", "https://",
    "https://wiki.example.test/" + "a" * 255])
def test_d73_doc_refuse_l_executable_et_le_trop_long(console_remplie, adresse):
    assert modifier(console_remplie, "application", {"Doc": adresse}).status_code == 400


@pytest.mark.parametrize("champ", ["URL", "URL 2"])
def test_d73_url_http_seulement(console_remplie, champ):
    assert modifier(console_remplie, "application", {champ: "obsidian://open"}).status_code == 400
    assert modifier(console_remplie, "application", {champ: "https://ok.example.test"}).status_code == 200


def test_d73_champ_personnalise_http_seulement(console_remplie):
    console_remplie.depot.ajouter_champ("application", "Forum", "url", None, "test")
    assert modifier(console_remplie, "application", {"Forum": "smb://nas"}).status_code == 400
    assert modifier(console_remplie, "application", {"Forum": "http://f.example.test"}).status_code == 200


def test_d72_application_et_machine_se_lient_des_deux_cotes(console_remplie):
    c = console_remplie
    app = c.ids["application"]
    assert modifier(c, "noeud", {"Application": [app]}).status_code == 200
    r = c.client.post(f"/modifier/application/{app}", data={"soumis": "machine"})
    assert r.status_code == 303
    assert c.depot.ligne("node", c.ids["node"])["Application"] == []


def test_d17_mot_de_passe_pihole_jamais_montre(console_remplie):
    c = console_remplie
    secret = "secret-tres-invente"
    c.client.post("/admin/pihole", data={"url": "https://pihole.example.test", "secret": secret})
    assert c.depot.parametre("pihole_password") == secret
    pages = [c.client.get(p) for p in ("/admin/pihole", "/admin/journal", "/admin", "/etat")]
    pages += [c.api("GET", "/journal", params={"limite": 500}), c.api("GET", "/etat")]
    assert all(p.status_code == 200 and secret not in p.text for p in pages)


def test_d17_changer_l_adresse_oblige_a_ressaisir_le_mot_de_passe(console):
    from cmdb import pihole
    pihole.enregistrer(console.depot, "https://a.example.test", "secret-invente", False, True, "test")
    with pytest.raises(ValueError):
        pihole.enregistrer(console.depot, "https://pirate.example.test", "", False, True, "test")
    assert pihole.lire(console.depot)["url"] == "https://a.example.test"


def test_d70_ordre_refuse_si_la_liste_a_change(depot):
    from cmdb.depot import ErreurDonnee
    idents = [o["id"] for o in depot.options()[("node", "Status")]]
    depot.ordonner_options("node", "Status", idents[::-1])
    assert [o["id"] for o in depot.options()[("node", "Status")]] == idents[::-1]
    with pytest.raises(ErreurDonnee):
        depot.ordonner_options("node", "Status", idents[1:])


def test_creer_un_composant_depuis_la_console(console):
    r = console.soumettre("/materiel?nouveau=composant", "/creer/composant", Name="Clé Zigbee")
    assert r.status_code == 303


def test_annoter_un_composant_depuis_sa_fiche(console_remplie):
    fiche = f"/composant/{console_remplie.ids['composant']}"
    r = console_remplie.soumettre(f"{fiche}?edition=1", f"/modifier{fiche}", Notes="à garder")
    assert r.status_code == 303


def test_csv_composant_reimporte_sans_refus(console_remplie):
    c = console_remplie
    texte = c.client.get("/admin/export/composant.csv").content.decode("utf-8")
    rapport = c.main.admin.traiter_import(c.main.data.get(), c.main.redacteur, "composant", texte,
                                          simulation=True)
    assert rapport["refus"] == 0


@pytest.mark.parametrize("adresse", ["http://[exemple", "https://ex\u2100mple.test"])
def test_adresse_mal_formee_refusee(console_remplie, adresse):
    r = modifier(console_remplie, "application", {"URL": adresse})
    assert r.status_code == 400 and "mal formée" in r.json()["detail"]


def test_adresse_mal_formee_deja_en_base_ne_bloque_pas_la_console(console_remplie):
    c = console_remplie
    c.depot.modifier("application", c.ids["application"], {"URL": "http://[exemple"})
    for page in ("/", "/applications", f"/application/{c.ids['application']}"):
        assert c.client.get(page).status_code == 200
    assert c.main.data.derniere_erreur is None


def test_s7_formulaire_refuse_n_enregistre_rien_du_tout(console_remplie):
    """Le rattachement et l'usage s'écrivent sur d'autres lignes : un champ refusé les annule."""
    c = console_remplie
    fiche = f"/modifier/application/{c.ids['application']}"
    r = c.client.post(fiche, data={"soumis": ["stack", "URL"], "champ.URL": "pas-une-adresse"})
    assert r.status_code == 400
    assert c.depot.ligne("container", c.ids["container"])["Application - Stack"]
    patte = f"usage.interface.{c.ids['interface']}"
    r = c.client.post(f"/modifier/noeud/{c.ids['node']}",
                      data={patte: "management", "soumis": "notes", "champ.notes": "x" * 60000})
    assert r.status_code == 400
    assert c.depot.ligne("interface", c.ids["interface"])["Usage"] is None


def test_s7_stack_en_panne_au_deuxieme_conteneur_n_en_ecrit_aucun(console_remplie, monkeypatch):
    import sqlite3
    c = console_remplie
    c.depot.creer("container", {"UID": "vm-demo/bis", "Name": "bis", "Host": [c.ids["node"]],
                                "Stack": "pile"})
    vraie, appels = c.depot.modifier, []

    def en_panne(*a, **kw):
        appels.append(a)
        if len(appels) == 2:
            raise sqlite3.OperationalError("disk I/O error")
        return vraie(*a, **kw)

    monkeypatch.setattr(c.depot, "modifier", en_panne)
    autre = c.depot.creer("application", {"Name": "Autre"})["id"]
    c.main.data.get(force=True)
    r = c.api("PUT", "/stacks/vm-demo/pile/applications", json={"applications": [autre]})
    assert r.status_code == 503 and len(appels) == 2
    assert [[a["id"] for a in l["Application - Stack"]] for l in c.depot.lignes("container")] \
        == [[c.ids["application"]], []]


def test_s7_reglages_de_sauvegarde_tous_ou_aucun(console, monkeypatch):
    import sqlite3
    vraie, appels = console.depot.definir_parametre, []

    def en_panne(*a, **kw):
        appels.append(a)
        if len(appels) == 2:
            raise sqlite3.OperationalError("disk I/O error")
        return vraie(*a, **kw)

    monkeypatch.setattr(console.depot, "definir_parametre", en_panne)
    r = console.client.post("/admin/sauvegardes/reglages", data={
        "sauvegarde_intervalle_heures": "7", "sauvegarde_conservation": "8",
        "journal_conservation_jours": "9"})
    assert r.status_code == 303 and "erreur=" in r.headers["location"]
    assert console.depot.parametre("sauvegarde_intervalle_heures") != "7"


def test_formulaire_perime_garde_ce_qu_un_agent_a_ecrit(console_remplie):
    c = console_remplie
    ident, fiche = c.ids["node"], f"/noeud/{c.ids['node']}"
    ouverte = c.client.get(f"{fiche}?edition=1").text
    assert modifier(c, "noeud", {"Criticality": "High", "Roles": ["Docker", "Hypervisor"]}).status_code == 200
    r = c.soumettre(fiche, f"/modifier{fiche}", _html=ouverte, notes="à moi")
    assert r.status_code == 303, r.text[:300]
    ligne = c.depot.ligne("node", ident)
    assert (ligne["Criticality"]["value"], ligne["notes"]) == ("High", "à moi")
    assert {o["value"] for o in ligne["Roles"]} == {"Docker", "Hypervisor"}


def test_formulaire_perime_meme_champ_signale_puis_confirme(console_remplie):
    c = console_remplie
    fiche = f"/noeud/{c.ids['node']}"
    ouverte = c.client.get(f"{fiche}?edition=1").text
    modifier(c, "noeud", {"notes": "de l'agent"})
    r = c.soumettre(fiche, f"/modifier{fiche}", _html=ouverte, notes="à moi")
    assert r.status_code == 400 and "Changé par ailleurs" in r.text
    assert c.depot.ligne("node", c.ids["node"])["notes"] == "de l'agent"
    r = c.soumettre(fiche, f"/modifier{fiche}", _html=r.text)
    assert r.status_code == 303
    assert c.depot.ligne("node", c.ids["node"])["notes"] == "à moi"


def test_formulaire_perime_usage_d_une_interface(console_remplie):
    c = console_remplie
    fiche, patte = f"/noeud/{c.ids['node']}", f"usage.interface.{c.ids['interface']}"
    ouverte = c.client.get(f"{fiche}?edition=1").text
    c.depot.modifier("interface", c.ids["interface"], {"Usage": "de l'agent"})
    c.main.data.get(force=True)
    assert c.soumettre(fiche, f"/modifier{fiche}", _html=ouverte, notes="x").status_code == 303
    assert c.depot.ligne("interface", c.ids["interface"])["Usage"] == "de l'agent"
    r = c.client.post(f"/modifier{fiche}", data={patte: "à moi", f"avant.{patte}": ""})
    assert r.status_code == 400 and 'value="à moi"' in r.text


def test_note_sur_plusieurs_lignes_renvoyee_telle_quelle_n_est_pas_reecrite(console_remplie):
    c = console_remplie
    fiche = f"/noeud/{c.ids['node']}"
    modifier(c, "noeud", {"notes": "ligne 1\nligne 2"})
    avant = len(c.depot.journal(limite=500))
    r = c.client.post(f"/modifier{fiche}", data={"soumis": "notes", "champ.notes": "ligne 1\r\nligne 2"})
    assert "enregistres=0" in r.headers["location"]
    assert len(c.depot.journal(limite=500)) == avant


def test_saisie_gardee_apres_un_refus(console_remplie):
    c = console_remplie
    fiche = f"/application/{c.ids['application']}"
    r = c.soumettre(f"{fiche}?edition=1", f"/modifier{fiche}", URL="pas-une-adresse", Notes="longue note")
    assert r.status_code == 400 and "longue note" in r.text and "pas-une-adresse" in r.text


def test_memoire_decimale_saisie_filtree_exportee_et_additionnee(console_remplie):
    c = console_remplie
    hote = next(n["id"] for n in c.depot.lignes("node") if n["Name"] == "hyper-demo")
    c.depot.modifier("node", c.ids["node"], {"RAM_Gb": 0.5})
    c.depot.creer("node", {"Name": "ct-demo", "Type": "LXC", "Status": "Running", "Parent_host": [hote],
                           "RAM_Gb": 0.2, "Source": "Auto"})
    c.main.data.get(force=True)
    trouves = c.api("GET", "/noeud", params={"filtres": '{"RAM_Gb": "<1"}'}).json()
    assert "vm-demo" in str(trouves) and "hyper-demo" not in str(trouves)
    [hv] = [h for h in c.api("GET", "/capacite").json() if h["nom"] == "hyper-demo"]
    assert (hv["ram_allouee_demarres_go"], hv["ram_libre_go"]) == (0.7, 31.3)
    r = c.api("POST", "/noeud", json={"Name": "pi-demo", "RAM_Gb": "0,5", "Disk_Gb": 32})
    assert (r.json()["champs"]["RAM_Gb"], r.json()["champs"]["Disk_Gb"]) == (0.5, 32)
    fiche = f"/noeud/{r.json()['id']}"
    r = c.soumettre(f"{fiche}?edition=1", f"/modifier{fiche}", RAM_Gb="1.5")
    assert r.status_code == 303 and "1,5" in c.client.get(fiche).text
    texte = c.client.get("/admin/export/noeud.csv").content.decode("utf-8")
    rapport = c.main.admin.traiter_import(c.main.data.get(), c.main.redacteur, "node", texte, simulation=True)
    assert (rapport["modifications"], rapport["refus"]) == (0, 0)


@pytest.mark.parametrize("type_, champs", [
    ("noeud", {"Name": "x", "vCPU": "inf"}), ("noeud", {"Name": "x", "vCPU": 1e30}),
    ("noeud", {"Name": "x", "RAM_Gb": "nan"}), ("noeud", {"Name": "x", "RAM_Gb": "inf"}),
    ("ip", {"Address": "198.18.20.50", "Node": ["1", "2"]})])
def test_valeur_impossible_refusee_sans_erreur_500(console_remplie, type_, champs):
    r = console_remplie.api("POST", f"/{type_}", json=champs)
    assert r.status_code == 400, r.text


def test_date_impossible_refusee(console_remplie):
    c = console_remplie
    c.depot.ajouter_champ("node", "Achat", "date", "", "test")
    c.main.data.get(force=True)
    for valeur, code in (("2026-02-31", 400), ("2026-02-28", 201)):
        r = c.api("POST", "/noeud", json={"Name": f"n-{code}", "Achat": valeur})
        assert r.status_code == code, r.text


def test_adresse_ipv6_acceptee_sans_forme_entiere(console_remplie):
    """La forme entière d'une IPv6 ne tient pas dans une colonne de la base : erreur 503."""
    c = console_remplie
    r = c.api("POST", "/ip", json={"Address": "2001:db8::10", "Node": [c.ids["node"]]})
    assert r.status_code == 201, r.text
    assert r.json()["champs"].get("IP_int") is None
    for page in ("/ipam", f"/vlan/{c.ids['vlan']}", f"/noeud/{c.ids['node']}"):
        assert c.client.get(page).status_code == 200


def test_une_adresse_n_a_qu_une_machine(console_remplie):
    c = console_remplie
    page = f"/ip/{c.ids['ipam']}"
    c.depot.modifier("ipam", c.ids["ipam"], {"Source": "Manual"})
    c.main.data.get(force=True)
    assert 'type="checkbox" name="champ.Node"' not in c.client.get(f"{page}?edition=1").text
    r = c.soumettre(f"{page}?edition=1", f"/modifier{page}", Usage="essai")
    assert r.status_code == 303
    assert c.depot.ligne("ipam", c.ids["ipam"])["Node"][0]["id"] == c.ids["node"]


def test_formulaire_non_utf8_refuse_sans_erreur_500(console):
    r = console.client.post("/creer/noeud", content=b"champ.Name=%ff%fe\xff",
                            headers={"content-type": "application/x-www-form-urlencoded"})
    assert r.status_code == 400


@pytest.mark.parametrize("jours, permis", [("-1", False), ("0", True), ("", True), ("36500", True),
                                           ("36501", False), ("9999999999", False)])
def test_expiration_de_jeton_bornee(depot, jours, permis):
    """Une durée négative donnait un jeton qui n'expirait jamais."""
    from cmdb.depot import ErreurDonnee
    if permis:
        depot.creer_jeton("essai", "lecture", jours, "test")
        assert bool(depot.jetons()[0]["expire"]) == (jours == "36500")
    else:
        with pytest.raises(ErreurDonnee):
            depot.creer_jeton("essai", "lecture", jours, "test")


def test_usage_des_interfaces_au_journal_quand_la_machine_est_supprimee(depot):
    """La base emporte les interfaces avec la machine : leur usage, saisi, se perdait."""
    n = depot.creer("node", {"Name": "vm-demo"})["id"]
    for uid, usage in (("a", "sauvegardes"), ("b", None)):
        depot.creer("interface", {"UID": uid, "Name": uid, "Node": [n], "Usage": usage})
    depot.supprimer("node", n, acteur="interface")
    traces = [e for e in depot.journal() if e["tab"] == "interface" and e["action"] == "suppression"]
    assert len(traces) == 1 and "sauvegardes" in str(traces[0])
    assert depot.lignes("interface") == []


@pytest.mark.parametrize("champs, permis", [
    ({"subnet": "198.18.60.0/33"}, False), ({"subnet": "bureau"}, False), ({"vlan_id": 5000}, False),
    ({"subnet": "198.18.60.0/24", "gateway": "198.18.61.1"}, False), ({"gateway": "bureau"}, False),
    ({"subnet": "198.18.60.0/24", "gateway": "198.18.60.1", "vlan_id": 60}, True), ({}, True)])
def test_vlan_incoherent_refuse(console, champs, permis):
    r = console.api("POST", "/vlan", json={"name": "Essai", **champs})
    assert r.status_code == (201 if permis else 400), r.text


def test_vlan_deja_incoherent_reste_modifiable(console):
    ident = console.depot.creer("vlan", {"name": "Ancien", "subnet": "198.18.60.0/24", "gateway": "bureau"})["id"]
    assert console.api("PATCH", f"/vlan/{ident}", json={"notes": "revu"}).status_code == 200
    assert console.api("PATCH", f"/vlan/{ident}", json={"gateway": "198.18.99.1"}).status_code == 400
    assert console.api("PATCH", f"/vlan/{ident}", json={"gateway": "198.18.60.1"}).status_code == 200


def _fiche_a_deux_pattes(c):
    n, i = c.ids["node"], c.ids["interface"]
    c.depot.creer("interface", {"UID": "101/net1/x", "Name": "net1", "Node": [n], "MAC": "02:00:00:00:00:02",
                                "Tag": "40", "Last_seen": c.depot.ligne("interface", i)["Last_seen"]})
    fiche = f"/noeud/{n}"
    return fiche, c.client.get(f"{fiche}?edition=1").text


def _usages(c):
    return [ligne["Usage"] for ligne in c.depot.lignes("interface")]


def test_s7_usage_change_ailleurs_garde_apres_un_refus_sans_rapport(console_remplie):
    c = console_remplie
    fiche, ouverte = _fiche_a_deux_pattes(c)
    c.depot.modifier("interface", c.ids["interface"], {"Usage": "de l'agent"})
    r = c.soumettre(fiche, f"/modifier{fiche}", _html=ouverte, notes="x" * 5000)
    assert r.status_code == 400
    assert c.soumettre(fiche, f"/modifier{fiche}", _html=r.text, notes="court").status_code == 303
    assert _usages(c)[0] == "de l'agent"


def test_s7_tous_les_usages_en_conflit_sont_nommes(console_remplie):
    c = console_remplie
    fiche, ouverte = _fiche_a_deux_pattes(c)
    for ligne in c.depot.lignes("interface"):
        c.depot.modifier("interface", ligne["id"], {"Usage": "agent"})
    from urllib.parse import urlencode

    from conftest import Formulaire
    champs = [(k, "moi" if k.startswith("usage.") else v) for k, v in Formulaire(ouverte, f"/modifier{fiche}").champs]
    r = c.client.post(f"/modifier{fiche}", content=urlencode(champs),
                      headers={"content-type": "application/x-www-form-urlencoded"})
    import html
    import re
    [annonce] = re.findall(r"Changé par ailleurs[^<]*", html.unescape(r.text))
    assert r.status_code == 400 and "net0" in annonce and "net1" in annonce, annonce


def test_s7_fiche_usage_et_champ_ecrits_ensemble_ou_pas_du_tout(console_remplie):
    c = console_remplie
    fiche, ouverte = _fiche_a_deux_pattes(c)
    cle = f"usage.interface.{c.ids['interface']}"
    from urllib.parse import urlencode

    from conftest import Formulaire
    champs = [(k, "nouveau" if k == cle else "x" * 5000 if k == "champ.notes" else v)
              for k, v in Formulaire(ouverte, f"/modifier{fiche}").champs]
    r = c.client.post(f"/modifier{fiche}", content=urlencode(champs),
                      headers={"content-type": "application/x-www-form-urlencoded"})
    assert r.status_code == 400 and _usages(c) == [None, None]

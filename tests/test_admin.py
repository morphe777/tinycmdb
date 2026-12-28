"""L'administration : confirmations, réglages, champs personnalisés, import CSV."""

import pytest


def poster(console, chemin, **champs):
    return console.client.post(f"/admin{chemin}", data={"_": "", **champs})


# ------------------------------------------------------------------ ce qui ne se défait pas

@pytest.mark.parametrize("geste", ["revoquer", "supprimer"])
def test_i2_jeton_revoque_ou_supprime_apres_confirmation(console, geste):
    ident, _ = console.depot.creer_jeton("agent-demo", "lecture", None, "test")
    if geste == "supprimer":
        console.depot.revoquer_jeton(ident, "test")
    avant = console.depot.jetons()
    assert "erreur=" in poster(console, f"/jetons/{ident}/{geste}").headers["location"]
    assert console.depot.jetons() == avant
    assert "ok=" in poster(console, f"/jetons/{ident}/{geste}", confirme="1").headers["location"]
    assert console.depot.jetons() != avant
    assert 'name="confirme"' in console.client.get("/admin/jetons").text or geste == "supprimer"


def test_i2_moins_de_copies_conservees_demande_confirmation(console, horloge, monkeypatch):
    from cmdb import sauvegarde
    cfg = console.main.cfg
    monkeypatch.setattr(cfg, "BACKUP_DIR", str(console.chemin.parent / "copies"))
    for _ in range(3):
        horloge.avancer(hours=1)
        sauvegarde.sauvegarder(cfg.DB_PATH, cfg.BACKUP_DIR, 14)
    saisie = {"sauvegarde_intervalle_heures": "12", "sauvegarde_conservation": "1",
              "journal_conservation_jours": "365"}
    r = poster(console, "/sauvegardes/reglages", **saisie)
    assert r.status_code == 400 and "2 copies" in r.text and 'name="confirme"' in r.text
    assert 'name="sauvegarde_intervalle_heures" value="12"' in r.text  # la saisie est gardée
    assert len(sauvegarde.lister(cfg.BACKUP_DIR)) == 3
    assert console.depot.parametre_entier("sauvegarde_conservation", 14) == 14
    assert "ok=" in poster(console, "/sauvegardes/reglages", confirme="1", **saisie).headers["location"]
    assert len(sauvegarde.lister(cfg.BACKUP_DIR)) == 1
    # Rien à supprimer : pas de question.
    assert "ok=" in poster(console, "/sauvegardes/reglages", **saisie).headers["location"]


# ------------------------------------------------------------------ champ personnalisé homonyme

def test_champ_personnalise_homonyme_reste_lisible_et_modifiable(console_remplie):
    """Un champ que la CMDB relève depuis une mise à jour, et qui existait déjà sur mesure."""
    c = console_remplie
    d, n = c.depot, c.ids["node"]
    ident = d.ajouter_champ("node", "Provisoire", "texte", "", "test")
    liste = d.ajouter_champ("node", "Provisoire 2", "select", "", "test")
    d.ajouter_option("node", "Provisoire 2", "Atelier", "blue", "test")
    d.modifier("node", n, {"Provisoire": "saisie", "Provisoire 2": "Atelier", "OS": "Debian"})
    with d.transaction() as conn:
        for i, nom in ((ident, "OS"), (liste, "Arch")):
            conn.execute("UPDATE champ_perso SET nom = ? WHERE id = ?", (nom, i))
            conn.execute("UPDATE option SET champ = ? WHERE tab = 'node' AND champ = ?",
                         (nom, "Provisoire 2" if nom == "Arch" else "Provisoire"))
    c.main.data.get(force=True)
    champs = c.api("GET", f"/noeud/{n}").json()["champs"]
    assert (champs["OS"], champs["OS (perso)"], champs["Arch (perso)"]) == ("Debian", "saisie", "Atelier")
    r = c.api("PATCH", f"/noeud/{n}", json={"OS (perso)": "revue", "Arch (perso)": "Atelier"})
    assert r.status_code == 200, r.text
    assert (d.ligne("node", n)["OS"], d.ligne("node", n)["OS (perso)"]) == ("Debian", "revue")
    page = c.client.get("/admin/champs").text
    assert "OS (perso)" in page and "porte le nom d&#39;un champ" in page.replace("'", "&#39;")
    # Le renommer pour de bon suffit : c'est ce que propose la page.
    assert "ok=" in poster(c, f"/champs/{ident}/modifier", nom="Système noté").headers["location"]
    assert d.ligne("node", n)["Système noté"] == "revue"


# ------------------------------------------------------------------ import CSV

def importer(console, texte, table="application", confirmer=False):
    return poster(console, "/import", table=table, csv=texte, **({"confirmer": "1"} if confirmer else {}))


@pytest.mark.parametrize("texte, attendu", [
    ('Name;Notes\nA;"non fermé\nB;x\n', "illisible"),
    ('Name;Notes\nA;"ok"suite\n', "illisible"),
    ("Name;Notes\nA;b;en trop\n", "3 cellules pour 2 colonnes"),
    ("Name;Notes\nA;" + "x" * 140_000 + "\n", "illisible")])
def test_csv_mal_forme_refuse_avec_sa_raison(console, texte, attendu):
    r = importer(console, texte, confirmer=True)
    assert r.status_code == 200 and attendu in r.text
    assert "A" not in {a["Name"] for a in console.depot.lignes("application")}


def test_csv_numero_de_ligne_de_la_source(console):
    from web import admin
    rapport = admin.traiter_import(console.main.data.get(), console.main.redacteur, "application",
                                   'Name;URL\n\nA;https://a.example.test\n"B\nsuite";x\nC;faux\n', True)
    assert [(e["ligne"], e["action"]) for e in rapport["lignes"]] == [
        (3, "création"), (4, "refus"), (6, "refus")]


def test_csv_cellules_vides_en_fin_de_ligne_tolerees(console):
    assert "création" in importer(console, "Name;Notes\nA;b;;;\n").text


def test_csv_lien_vers_un_nom_qui_contient_le_separateur(console_remplie):
    c = console_remplie
    ident = c.depot.creer("node", {"Name": "salle | baie 2", "Type": "Physical"})["id"]
    c.depot.creer("node", {"Name": "invité", "Type": "VM", "Source": "Manual", "Parent_host": [ident]},
                  creer_options=True)
    from web import admin
    snap = c.main.data.get(force=True)
    rapport = admin.traiter_import(snap, c.main.redacteur, "node", admin.exporter_csv(snap, "node"), True)
    assert (rapport["modifications"], rapport["refus"]) == (0, 0)


# ------------------------------------------------------------------ jetons, listes, champs

def test_nom_d_un_jeton_actif_non_reutilisable(console):
    """Le journal désigne un jeton par son nom ; et recharger la page en créait un second."""
    r = poster(console, "/jetons/creer", nom="Agent-demo", droits="lecture")
    assert r.status_code == 200
    assert "erreur=" in poster(console, "/jetons/creer", nom="agent-DEMO", droits="lecture").headers["location"]
    [jeton] = console.depot.jetons()
    console.depot.revoquer_jeton(jeton["id"], "test")
    assert poster(console, "/jetons/creer", nom="Agent-demo", droits="lecture").status_code == 200


def test_saisie_gardee_apres_un_refus(console):
    r = poster(console, "/champs/ajouter", table="node", nom="OS", type="date", aide="Mon aide")
    assert r.status_code == 400 and 'value="OS"' in r.text and 'value="Mon aide"' in r.text
    assert '<option value="date" selected>' in r.text
    console.depot.ajouter_option("node", "Type", "Baie", "blue", "test")
    r = poster(console, "/listes/ajouter", table="node", champ="Type", valeur="baie", couleur="red")
    assert r.status_code == 400 and 'value="baie"' in r.text


def test_nom_d_un_jeton_expire_reutilisable(depot, horloge):
    from cmdb.depot import ErreurDonnee
    depot.creer_jeton("agent", "lecture", 1, "test")
    with pytest.raises(ErreurDonnee):
        depot.creer_jeton("agent", "lecture", 1, "test")
    horloge.avancer(days=2)
    assert depot.creer_jeton("agent", "lecture", 1, "test")

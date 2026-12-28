"""Le fichier de la base : migrations, sauvegarde, restauration."""

import shutil
import sqlite3

import pytest


def version(conn):
    return conn.execute("PRAGMA user_version").fetchone()[0]


def schema(conn):
    return sorted(tuple(r) for r in conn.execute("SELECT type, name, tbl_name FROM sqlite_master"))


def test_g6_migrations_numerotees_sans_trou():
    from cmdb import db
    numeros = [n for n, _ in db.migrations_disponibles()]
    assert numeros == list(range(1, len(numeros) + 1))


def test_g6_migrations_de_0_a_n_puis_sans_effet(tmp_path):
    from cmdb import db
    db.initialiser(tmp_path / "b.db")
    conn = db.connecter(str(tmp_path / "b.db"))
    attendue = db.migrations_disponibles()[-1][0]
    assert version(conn) == attendue
    avant = schema(conn), conn.execute("SELECT count(*) FROM option").fetchone()[0]
    db.migrer(conn)
    assert (schema(conn), conn.execute("SELECT count(*) FROM option").fetchone()[0]) == avant
    assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
    conn.close()


def test_g6_schema_et_modele_d_accord(depot):
    from cmdb import modele
    for t in modele.TABLES.values():
        colonnes = {r["name"] for r in depot.conn.execute(f"PRAGMA table_info({t.sql})")}
        assert {c.colonne for c in t.champs if c.colonne} <= colonnes, t.sql


def test_g6_migration_en_echec_n_applique_rien(tmp_path, monkeypatch):
    from cmdb import db
    conn = db.connecter(str(tmp_path / "b.db"))
    fautive = tmp_path / "001_fautive.sql"
    fautive.write_text("CREATE TABLE a (x);\nCREATE TABLE a (x);\n", encoding="utf-8")
    monkeypatch.setattr(db, "MIGRATIONS", tmp_path)
    with pytest.raises(sqlite3.OperationalError):
        db.migrer(conn)
    assert version(conn) == 0 and schema(conn) == []
    conn.close()


def test_d32_migration_008_fige_l_adresse_unique_d_un_hote_docker(tmp_path, monkeypatch):
    """Rejouée sur une base en version 7 qui contient des données."""
    from cmdb import db
    completes = db.migrations_disponibles()
    monkeypatch.setattr(db, "migrations_disponibles", lambda: completes[:7])
    db.initialiser(tmp_path / "b.db")
    conn = db.connecter(str(tmp_path / "b.db"))
    role = conn.execute("SELECT id FROM option WHERE tab='node' AND champ='Roles' AND "
                        "lower(valeur)='docker'").fetchone()[0]
    for n, adresses in ((1, 1), (2, 2)):
        conn.execute("INSERT INTO node (id, name) VALUES (?, ?)", (n, f"hote{n}"))
        conn.execute("INSERT INTO choix (tab, champ, ligne_id, option_id) VALUES "
                     "('node', 'Roles', ?, ?)", (n, role))
        for a in range(adresses):
            conn.execute("INSERT INTO ipam (address, node_id) VALUES (?, ?)", (f"198.18.{n}.{a + 5}", n))
    monkeypatch.setattr(db, "migrations_disponibles", lambda: completes)
    db.migrer(conn)
    figees = dict(conn.execute("SELECT n.name, i.address FROM node n LEFT JOIN ipam i "
                               "ON i.id = n.docker_ip_id").fetchall())
    assert figees == {"hote1": "198.18.1.5", "hote2": None}
    conn.close()


def test_sauvegarde_puis_restauration(depot, tmp_path, horloge):
    """La marche à suivre écrite en tête de cmdb/sauvegarde.py, de bout en bout."""
    from cmdb import sauvegarde
    from cmdb.depot import Depot
    horloge.poser()
    garde = depot.creer("node", {"Name": "gardé", "notes": "avant la copie"}, acteur="test")["id"]
    copie = sauvegarde.sauvegarder(depot.chemin, tmp_path / "copies", 14)
    depot.supprimer("node", garde, acteur="test")
    depot.creer("node", {"Name": "après la copie"})
    restauree = tmp_path / "restauree.db"
    shutil.copy(copie, restauree)
    relue = Depot(restauree)
    assert [(n["Name"], n["notes"]) for n in relue.lignes("node")] == [("gardé", "avant la copie")]
    assert relue.creer("node", {"Name": "la base restaurée s'écrit"})["id"]
    relue._cx.fermer()
    relue._veille.close()


def test_sauvegarde_rotation_garde_les_plus_recentes(depot, tmp_path, horloge):
    from cmdb import sauvegarde
    horloge.poser()
    (tmp_path / "copies").mkdir()
    (tmp_path / "copies" / "autre.db").write_text("pas une copie")
    noms = []
    for _ in range(4):
        horloge.avancer(hours=1)
        noms.append(sauvegarde.sauvegarder(depot.chemin, tmp_path / "copies", 2).name)
    assert [c["nom"] for c in sauvegarde.lister(tmp_path / "copies")] == noms[:1:-1]
    assert (tmp_path / "copies" / "autre.db").exists()


def test_sauvegarde_nom_arbitraire_refuse(tmp_path):
    from cmdb import sauvegarde
    (tmp_path / "secret.db").write_text("x")
    assert sauvegarde.copie(tmp_path, "secret.db") is None
    assert sauvegarde.copie(tmp_path, "../secret.db") is None


def test_ecriture_en_echec_n_ecrit_rien(depot):
    from cmdb.depot import ErreurDonnee
    depot.creer("node", {"Name": "a"})
    with pytest.raises(ErreurDonnee), depot.transaction():
        depot.creer("node", {"Name": "b"})
        depot.creer("node", {"Name": "a"})
    assert [n["Name"] for n in depot.lignes("node")] == ["a"]


def test_copie_interrompue_seules_les_anciennes_sont_nettoyees(depot, tmp_path):
    """Une copie récente peut être celle que l'autre service est en train d'écrire."""
    import os
    import time

    from cmdb import sauvegarde
    dossier = tmp_path / "copies"
    dossier.mkdir()
    vieille, recente = dossier / "tinycmdb-2026-01-01_000000.db.partiel", dossier / "tinycmdb-2026-01-02_000000.db.partiel"
    for f in (vieille, recente):
        f.write_bytes(b"x")
    os.utime(vieille, (time.time() - 7200,) * 2)
    sauvegarde.sauvegarder(depot.chemin, dossier, 14)
    assert not vieille.exists() and recente.exists()


def test_copies_lisibles_par_leur_seul_proprietaire(depot, tmp_path):
    """La base entière, saisies et réglages compris : pas pour les autres comptes de l'hôte."""
    from cmdb import sauvegarde
    dossier = tmp_path / "copies"
    dossier.mkdir()
    ancienne = dossier / "tinycmdb-2026-01-01_000000.db"
    ancienne.write_bytes(b"x")
    ancienne.chmod(0o644)
    copie = sauvegarde.sauvegarder(depot.chemin, dossier, 14)
    assert [f.stat().st_mode & 0o777 for f in (copie, ancienne)] == [0o600, 0o600]


def test_copies_manuelles_comptees_a_part(depot, tmp_path, horloge):
    """Des copies à la main ne chassent pas les quotidiennes, ni ne repoussent la suivante."""
    from types import SimpleNamespace

    from cmdb import sauvegarde
    from collector import main
    horloge.poser()
    dossier = tmp_path / "copies"
    for manuelle in (False, False, True, True, True):
        sauvegarde.sauvegarder(depot.chemin, dossier, 2, manuelle=manuelle)
        horloge.avancer(hours=1)
    assert [c["manuelle"] for c in sauvegarde.lister(dossier)] == [True, True, False, False]
    assert all(sauvegarde.copie(dossier, c["nom"]) for c in sauvegarde.lister(dossier))
    cfg = SimpleNamespace(DB_PATH=depot.chemin, BACKUP_DIR=dossier)
    horloge.avancer(hours=20)  # la dernière automatique a 24 h, la dernière manuelle 21 h
    assert main.run_sauvegarde(depot, cfg) is True

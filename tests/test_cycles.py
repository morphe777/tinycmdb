"""La boucle du collecteur : cadence, échecs, sauvegarde, arrêt (collector/main.py:main)."""

from types import SimpleNamespace

import pytest

import signaux


class Fin(Exception):
    """Arrête la boucle, qui n'en a pas d'autre moyen."""


@pytest.fixture
def boucle(depot, monkeypatch, tmp_path, horloge):
    """`boucle(cycles, …)` fait tourner le collecteur sur des sources factices et rend
    [(minute, passe), …] : ce qui a été lancé, et quand."""
    from collector import config, main
    monkeypatch.setattr(signaux, "DOSSIER", str(tmp_path))
    monkeypatch.setenv("PROXMOX_URL", "http://pve.example.test")
    monkeypatch.setenv("PROXMOX_TOKEN", "invente")
    monkeypatch.setenv("CUP_ENABLED", "true")
    monkeypatch.setenv("TRIVY_ENABLED", "true")
    monkeypatch.setenv("TINYCMDB_DB", depot.chemin)
    monkeypatch.setenv("TINYCMDB_BACKUP_DIR", str(tmp_path / "copies"))
    cfg = config.load()
    monkeypatch.setattr(main.config, "load", lambda: cfg)
    monkeypatch.setattr(main.signal, "signal", lambda *_: None)
    monkeypatch.setattr(main, "Depot", lambda _: depot)
    temps, lancees = SimpleNamespace(t=1000.0), []
    monkeypatch.setattr(main, "time", SimpleNamespace(
        monotonic=lambda: temps.t, time=lambda: temps.t, sleep=lambda _: None))

    def lancer(cycles, **resultats):
        """`resultats` : ce que rend chaque passe, « ko » pour un échec."""
        reste = SimpleNamespace(n=cycles)

        def dormir(duree):
            reste.n -= 1
            if not reste.n:
                raise Fin
            temps.t += duree
        monkeypatch.setattr(main, "_dormir", dormir)

        def passe(nom, ok, ko):
            def jouer(*a, **kw):
                lancees.append((round((temps.t - 1000) / 60), nom))
                return ko if resultats.get(nom) == "ko" else ok
            return jouer
        monkeypatch.setattr(main, "run_node_pass", passe("proxmox", ({}, {}), ({}, None)))
        monkeypatch.setattr(main, "run_container_pass", lambda *a: {"demo/outil:1.0": {}})
        monkeypatch.setattr(main, "run_cup_pass", passe("cup", True, False))
        monkeypatch.setattr(main, "run_trivy_pass", passe("trivy", True, False))
        with pytest.raises(Fin):
            main.main()
        return [m for m, p in lancees if p == next(iter(resultats), None)] or lancees
    return lancer


def test_s10_proxmox_en_echec_relance_au_cycle_suivant_et_signale(boucle, depot):
    assert boucle(4, proxmox="ko") == [0, 15, 30, 45]
    assert "proxmox" in signaux.lire()["echecs"]


def test_s10_sans_echec_la_cadence_ne_change_pas(boucle):
    lancees = boucle(5)
    assert [m for m, p in lancees if p == "proxmox"] == [0, 60]
    assert [m for m, p in lancees if p == "trivy"] == [0]
    assert signaux.lire()["echecs"] == {}


@pytest.mark.parametrize("passe, reprise", [("cup", 540), ("trivy", 1620)])
def test_s10_passe_en_echec_reessayee_trois_fois_puis_a_sa_cadence(boucle, passe, reprise):
    """Une heure entre deux essais, pas à chaque cycle : Trivy peut durer, et les registres
    limitent le nombre d'appels."""
    assert boucle(120, **{passe: "ko"})[:5] == [0, 60, 120, 180, reprise]
    assert passe in signaux.lire()["echecs"]


def test_s10_echec_montre_par_la_page_etat_et_l_api(console_remplie):
    signaux_ = console_remplie.main.signaux
    import os
    os.makedirs(signaux_.DOSSIER)
    signaux_.publier(echecs={"proxmox": {"texte": "Proxmox en échec", "depuis": 0, "essais": 1}})
    assert "Proxmox en échec" in console_remplie.client.get("/etat").text
    composants = console_remplie.api("GET", "/etat").json()["composants"]
    assert [c["verdict"] for c in composants if c["cle"] == "proxmox"] == ["warn"]


def test_trivy_sans_aucune_image_analysee_est_un_echec(depot, collecteur, monkeypatch):
    depot.creer("image", {"Reference": "demo/outil:1", "Digest_local": "sha256:a"})
    collecteur.cfg.TRIVY_ENABLED, collecteur.cfg.TRIVY_CACHE_DIR = True, ""
    monkeypatch.setattr(collecteur.main.trivy_source, "collect", lambda *a: None)
    assert collecteur.main.run_trivy_pass(collecteur.stockage, collecteur.cfg) is False
    monkeypatch.setattr(collecteur.main.trivy_source, "collect", lambda *a: dict.fromkeys(
        ("cve_critical", "cve_high", "cve_critical_fixable", "cve_high_fixable"), 0))
    assert collecteur.main.run_trivy_pass(collecteur.stockage, collecteur.cfg) is True


def test_sauvegarde_en_echec_signalee_puis_effacee(boucle, depot, monkeypatch, tmp_path):
    from cmdb import sauvegarde
    vraie = sauvegarde.sauvegarder

    def disque_plein(*_):
        raise OSError("plus de place")
    monkeypatch.setattr(sauvegarde, "sauvegarder", disque_plein)
    boucle(1)
    assert "plus de place" in signaux.lire()["echecs"]["sauvegarde"]["texte"]
    monkeypatch.setattr(sauvegarde, "sauvegarder", vraie)
    boucle(1)
    assert signaux.lire()["echecs"] == {}


def test_copie_en_echec_ne_laisse_pas_de_reste(depot, tmp_path, monkeypatch):
    import sqlite3

    from cmdb import db, sauvegarde

    class EnPanne:
        def execute(self, _sql, params):
            open(params[0], "w").close()
            raise sqlite3.OperationalError("database or disk is full")

        def close(self):
            pass
    monkeypatch.setattr(db, "connecter", lambda _: EnPanne())
    with pytest.raises(sqlite3.OperationalError):
        sauvegarde.sauvegarder(depot.chemin, tmp_path / "copies", 3)
    assert list((tmp_path / "copies").iterdir()) == []


def test_journal_purge_meme_sans_sauvegarde_et_sans_planter(boucle, depot, horloge):
    depot.definir_parametre("sauvegarde_intervalle_heures", 0, None)
    depot.journaliser("test", "vieille entrée")
    horloge.avancer(days=400)
    depot.definir_parametre("journal_conservation_jours", 0, None)
    boucle(1)
    assert len(depot.journal()) == 1  # 0 : jamais
    depot.definir_parametre("journal_conservation_jours", 3_000_000, None)
    boucle(1)
    assert len(depot.journal()) == 1
    depot.definir_parametre("journal_conservation_jours", 365, None)
    boucle(1)
    assert depot.journal() == []


def test_duree_de_conservation_absurde_refusee_a_la_saisie(console):
    r = console.client.post("/admin/sauvegardes/reglages", data={
        "sauvegarde_intervalle_heures": "24", "sauvegarde_conservation": "14",
        "journal_conservation_jours": "3000000"})
    assert "erreur=" in r.headers["location"]


def test_hote_docker_injoignable_une_seule_ligne_de_journal(collecteur, caplog):
    collecteur.docker(hote1=None)
    [ligne] = [r for r in caplog.records if "hote1" in r.getMessage() and "injoignable" in r.getMessage()]
    assert ligne.exc_info is None


def test_sigterm_arrete_le_collecteur_proprement(tmp_path):
    import os
    import signal
    import subprocess
    import sys
    import time

    from conftest import APP
    env = {**os.environ, "DOCKER_HOSTS": "hote1=http://127.0.0.1:9", "TINYCMDB_DB": str(tmp_path / "a.db"),
           "SIGNAL_DIR": str(tmp_path)}
    p = subprocess.Popen([sys.executable, "-B", "-m", "collector.main"], cwd=APP, env=env,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(100):
            if (tmp_path / "etat.json").exists():
                break
            time.sleep(0.1)
        time.sleep(0.5)
        p.send_signal(signal.SIGTERM)
        assert p.wait(10) == 0
    finally:
        p.kill()


# ------------------------------------------------------------------ santé et configuration

def test_l2_sonde_du_collecteur(monkeypatch, tmp_path):
    monkeypatch.setattr(signaux, "DOSSIER", str(tmp_path))
    collecteur, console = "python\0-m\0collector.main\0", "uvicorn\0web.main:app\0"
    assert signaux.panne(collecteur, 1000) is None  # rien de publié : volume absent ou démarrage
    signaux.publier(prochain=1)
    maj = signaux.lire()["maj"]
    assert signaux.panne(collecteur, maj + 5 * 3600) is None
    assert "6 h" in signaux.panne(collecteur, maj + 7 * 3600)
    assert signaux.panne(console, maj + 7 * 3600) is None  # la console n'en répond pas


@pytest.mark.parametrize("variables, attendu", [
    ({"INTERVAL_NODES": "1h", "DOCKER_HOSTS": "a=http://a.example.test"}, "INTERVAL_NODES"),
    ({"PROXMOX_URL": "https://pve.example.test"}, "PROXMOX_TOKEN"), ({}, "source")])
def test_l4_configuration_invalide_dite_en_une_ligne(tmp_path, variables, attendu):
    import os
    import subprocess
    import sys

    from conftest import APP
    p = subprocess.Popen([sys.executable, "-B", "-m", "collector.main"], cwd=APP, text=True,
                         env={**os.environ, "TINYCMDB_DB": str(tmp_path / "a.db"), **variables},
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    sortie, _ = p.communicate(timeout=20)
    assert p.returncode == 1 and attendu in sortie and "Traceback" not in sortie, sortie


def test_l4_base_inaccessible_dite_en_une_ligne(tmp_path):
    import os
    import subprocess
    import sys

    from conftest import APP
    p = subprocess.Popen([sys.executable, "-B", "-m", "collector.main"], cwd=APP, text=True,
                         env={**os.environ, "TINYCMDB_DB": "/proc/interdit/a.db",
                              "DOCKER_HOSTS": "a=http://127.0.0.1:9", "SIGNAL_DIR": str(tmp_path)},
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    sortie, _ = p.communicate(timeout=20)
    assert p.returncode == 1 and "/proc/interdit" in sortie and "Traceback" not in sortie, sortie


def test_d60_la_boucle_donne_son_signe_de_vie_et_mesure_son_arret(boucle, depot, horloge, monkeypatch):
    from cmdb.depot import CLE_CYCLE, CLE_REPRISE
    from collector.stockage import Stockage
    signes, horodater = [], Stockage.horodater
    monkeypatch.setattr(Stockage, "horodater", lambda s, *cle: signes.append(cle) or horodater(s, *cle))
    boucle(2)
    assert signes.count(()) >= 1 + 2  # au démarrage, puis à chaque cycle
    assert depot.parametre(CLE_CYCLE) == horloge.iso() and not depot.parametre(CLE_REPRISE)
    horloge.avancer(hours=5)
    boucle(1)
    assert depot.parametre(CLE_REPRISE) == horloge.iso()


def test_l7_collecteur_muet_signale_en_pied_de_page(console_remplie):
    import os
    os.makedirs(signaux.DOSSIER)
    signaux.publier(echecs={}, prochain=1)
    assert "pied-alerte" not in console_remplie.client.get("/").text
    etat = signaux.lire()
    etat["maj"] -= 5 * 24 * 3600
    with open(os.path.join(signaux.DOSSIER, signaux.ETAT), "w", encoding="utf-8") as f:
        import json
        json.dump(etat, f)
    assert 'class="pied-alerte" href="/etat"' in console_remplie.client.get("/").text

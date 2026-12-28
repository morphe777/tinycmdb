"""Compteurs de vulnérabilités : sources/trivy.py et la file « cve »."""

from collector.sources.trivy import compter


def faille(ident, gravite, paquet="lib", statut="fixed", version="2.0"):
    return {"VulnerabilityID": ident, "PkgName": paquet, "Severity": gravite, "Status": statut,
            "FixedVersion": version}


def rapport(*failles):
    return {"Results": [{"Vulnerabilities": list(failles)}, {"Vulnerabilities": None}, {}]}


def test_d61_corrigeable_demande_statut_fixed_et_version():
    r = compter(rapport(faille("CVE-1", "CRITICAL"), faille("CVE-2", "CRITICAL", version=""),
                        faille("CVE-3", "CRITICAL", statut="will_not_fix"),
                        faille("CVE-4", "LOW")))
    assert (r["cve_critical"], r["cve_critical_fixable"]) == (3, 1)


def test_d61_corrigeable_dedoublonnee_total_non():
    r = compter(rapport(faille("CVE-1", "HIGH"), faille("CVE-1", "HIGH"),
                        faille("CVE-1", "HIGH", paquet="autre")))
    assert (r["cve_high"], r["cve_high_fixable"]) == (3, 2)


def test_d61_gravite_la_plus_haute_quel_que_soit_l_ordre():
    paire = [faille("CVE-1", "CRITICAL"), faille("CVE-1", "HIGH")]
    for ordre in (paire, paire[::-1]):
        r = compter(rapport(*ordre))
        assert (r["cve_critical_fixable"], r["cve_high_fixable"]) == (1, 0)


def test_d61_d62_file_cve_ignore_non_corrigeable_et_non_mesure(depot, instantane):
    for n, corrigeables in enumerate((2, 0, None)):
        image = depot.creer("image", {"Reference": f"demo/outil:{n}", "CVE_critical": 5,
                                      "CVE_critical_fixable": corrigeables})["id"]
        depot.creer("container", {"UID": f"h/{n}", "Name": f"c{n}", "Image": [image]})
    assert [i.name for i in instantane().queue("cve")["objets"]] == ["demo/outil:0"]
    assert depot.lignes("image")[2]["CVE_critical_fixable"] is None


def test_date_d_analyse_est_le_jour_de_paris(depot, collecteur, monkeypatch, horloge):
    from datetime import datetime
    horloge.instant = datetime.fromisoformat("2026-12-31T23:30:00+00:00")
    horloge.poser()
    depot.creer("image", {"Reference": "demo/outil:1", "Digest_local": "sha256:a"})
    collecteur.cfg.TRIVY_ENABLED, collecteur.cfg.TRIVY_CACHE_DIR = True, ""
    monkeypatch.setattr(collecteur.main.trivy_source, "collect", lambda *a: dict.fromkeys(
        ("cve_critical", "cve_high", "cve_critical_fixable", "cve_high_fixable"), 0))
    collecteur.main.run_trivy_pass(collecteur.stockage, collecteur.cfg)
    assert depot.lignes("image")[0]["Last_scan"] == "2027-01-01"

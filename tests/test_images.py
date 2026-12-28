"""Images : empreinte, mises à jour vues par Cup, compteurs de CVE (collector/main.py)."""

import pytest

from conftest import FauxDocker

LATEST = "demo/outil:latest"


@pytest.fixture
def cup(collecteur, monkeypatch):
    """Lance la passe Cup sur les images de la dernière passe Docker. `reponses(refs, socket)`
    rend {référence: à mettre à jour ?} ; `appels` garde ce qui a été demandé."""
    def lancer(cibles, reponses):
        appels = []

        def collect(refs, socket=None, timeout=120):
            appels.append((socket, sorted(refs)))
            vus = reponses(sorted(refs), socket)
            return {r: {"update_available": v} for r, v in vus.items()}, []
        monkeypatch.setattr(collecteur.main.cup_source, "collect", collect)
        collecteur.cfg.CUP_ENABLED = True
        collecteur.main.run_cup_pass(collecteur.stockage, collecteur.cfg, cibles)
        return appels
    return lancer


def image(depot):
    [ligne] = depot.lignes("image")
    return ligne


def images(depot):
    """{empreinte (une lettre): ligne}"""
    return {(ligne["Digest_local"] or ":?").split(":")[1][0]: ligne for ligne in depot.lignes("image")}


def portee(depot):
    """{conteneur: empreinte de l'image à laquelle il est rattaché}"""
    par_id = {ligne["id"]: lettre for lettre, ligne in images(depot).items()}
    return {c["Name"]: par_id[c["Image"][0]["id"]] for c in depot.lignes("container")}


A, B = {"image": LATEST}, {"image": LATEST, "empreinte": "b"}


def test_deux_versions_deployees_font_deux_images(depot, collecteur, cup):
    """Chacune avec ses conteneurs et sa propre alerte de mise à jour."""
    h1, h2 = FauxDocker(a=A), FauxDocker(b=B)
    collecteur.docker(hote1=h1, hote2=h2)
    assert {k: i["Reference"] for k, i in images(depot).items()} == {
        "a": LATEST, "b": f"{LATEST}@sha256:" + "b" * 64}
    assert portee(depot) == {"a": "a", "b": "b"}
    avant = len(depot.journal(limite=500))
    cibles = collecteur.docker(hote2=h2, hote1=h1)  # l'ordre de lecture n'y change rien
    assert len(depot.journal(limite=500)) == avant
    appels = cup(cibles, lambda refs, socket: {r: "hote1" in socket for r in refs})
    assert appels == [(f"tcp://{h}.example.test:2375", [LATEST]) for h in ("hote2", "hote1")]
    assert {k: i["Update_available"] for k, i in images(depot).items()} == {"a": True, "b": False}


def test_meme_version_sur_deux_hotes_une_seule_image(depot, collecteur, cup):
    cibles = collecteur.docker(hote1=FauxDocker(a=A), hote2=FauxDocker(b=A))
    assert image(depot)["Reference"] == LATEST
    for en_retard in ("hote1", "hote2"):  # un hôte peut répondre autrement que l'autre
        cup(cibles, lambda refs, socket, h=en_retard: {r: h in socket for r in refs})
        assert image(depot)["Update_available"] is True


def test_deux_versions_sur_le_meme_hote(depot, collecteur, cup):
    """Image retirée et un seul des deux conteneurs recréé."""
    ancien = {"image": "sha256:" + "c" * 64, "demandee": LATEST}
    cibles = collecteur.docker(hote1=FauxDocker(ancien=ancien, neuf=B))
    assert portee(depot) == {"ancien": "a", "neuf": "b"}
    cup(cibles, lambda refs, socket: dict.fromkeys(refs, False))
    assert {k: i["Update_available"] for k, i in images(depot).items()} == {"a": True, "b": False}


def test_tag_versionne_en_deux_versions_verifie_une_fois(depot, collecteur, cup):
    cibles = collecteur.docker(h1=FauxDocker(a={"image": "demo/outil:1.0"}),
                               h2=FauxDocker(b={"image": "demo/outil:1.0", "empreinte": "b"}))
    assert cup(cibles, lambda refs, socket: dict.fromkeys(refs, True)) == [(None, ["demo/outil:1.0"])]
    assert [i["Update_available"] for i in depot.lignes("image")] == [True, True]


def test_versions_reunies_une_seule_image_avec_ses_cve_et_ses_notes(depot, collecteur, horloge):
    """L'hôte en retard rattrape l'autre : la ligne d'origine reste, avec ce qui était connu."""
    collecteur.docker(hote1=FauxDocker(a=A), hote2=FauxDocker(b=B))
    avant = images(depot)
    depot.modifier("image", avant["a"]["id"], {"CVE_critical": 9, "Last_scan": "2026-01-01"})
    depot.modifier("image", avant["b"]["id"], {"CVE_critical": 2, "Last_scan": "2026-01-02", "Notes": "à garder"})
    for _ in range(80):
        collecteur.docker(hote1=FauxDocker(a=B), hote2=FauxDocker(b=B))
        horloge.avancer(hours=1)
    ligne = image(depot)
    assert (ligne["id"], ligne["Reference"], ligne["CVE_critical"], ligne["Last_scan"], ligne["Notes"]) \
        == (avant["a"]["id"], LATEST, 2, "2026-01-02", "à garder")
    assert portee(depot) == {"a": "b", "b": "b"}


def test_hote_supprime_sa_version_part_en_72_h(depot, collecteur, horloge):
    collecteur.docker(hote1=FauxDocker(a=A), hote2=FauxDocker(b=B))
    depot.modifier("image", images(depot)["b"]["id"], {"CVE_critical": 2, "Notes": "à garder"})
    for _ in range(80):
        collecteur.docker(hote2=FauxDocker(b=B))
        horloge.avancer(hours=1)
    assert (image(depot)["Reference"], image(depot)["CVE_critical"], image(depot)["Notes"]) == (LATEST, 2, "à garder")


def test_nom_court_d_une_seconde_version(depot, collecteur, instantane):
    collecteur.docker(hote1=FauxDocker(a=A), hote2=FauxDocker(b=B))
    assert {i.name for i in instantane().images} == {LATEST, f"{LATEST}@sha256:" + "b" * 12}


def registre(reseau, empreintes, adresse="https://registry-1.docker.io"):
    """Un registre d'images : {chemin/tag: empreinte (une lettre)}, avec son jeton anonyme."""
    def service(methode, chemin, params):
        if chemin == "/jeton":
            return 200, {"token": "anonyme"}
        if not reseau.requetes[-1][1].startswith(adresse) or not getattr(service, "jeton", False):
            service.jeton = True
            return 401, {}, {"WWW-Authenticate": f'Bearer realm="{adresse}/jeton",service="demo",scope="s:x:pull"'}
        assert methode == "HEAD"
        depot_, _, tag = chemin.removeprefix("/v2/").partition("/manifests/")
        lettre = empreintes.get(f"{depot_}:{tag}")
        return (200, {}, {"Docker-Content-Digest": "sha256:" + lettre * 64}) if lettre else (404, {})
    reseau.services[adresse] = service


@pytest.mark.parametrize("tag", ["latest-pg17", "ihm-latest"])
def test_variante_de_latest_comparee_au_registre(depot, collecteur, cup, reseau, tag):
    """Cup lit « 17 » dans `latest-pg17` et propose `latest-pg18`, même en lui donnant l'hôte
    (constaté sur Cup 3.5.1) : ces tags ne lui sont pas confiés."""
    ref = f"demo/base:{tag}"
    cibles = collecteur.docker(h1=FauxDocker(a={"image": ref}), h2=FauxDocker(b={"image": ref, "empreinte": "b"}))
    for ligne in depot.lignes("image"):
        depot.modifier("image", ligne["id"], {"Update_available": True, "Available_version": "latest-pg18"})
    registre(reseau, {ref: "b"})
    assert cup(cibles, lambda refs, s: dict.fromkeys(refs, True)) == []
    assert {k: (i["Update_available"], i["Available_version"]) for k, i in images(depot).items()} \
        == {"a": (True, None), "b": (False, None)}


@pytest.mark.parametrize("tag", ["17-alpine", "v1.2-latestfix"])
def test_tag_qui_n_est_pas_une_variante_de_latest(collecteur, cup, tag):
    cibles = collecteur.docker(hote=FauxDocker(a={"image": f"demo/base:{tag}"}))
    assert cup(cibles, lambda refs, s: dict.fromkeys(refs, False)) == [(None, [f"demo/base:{tag}"])]


def test_registre_muet_ne_change_rien_et_n_arrete_pas_la_passe(depot, collecteur, cup):
    cibles = collecteur.docker(hote=FauxDocker(a={"image": "demo/base:latest-pg17"}, b={"image": "demo/outil:1.0"}))
    avant = {i["Reference"]: i["Update_available"] for i in depot.lignes("image")}
    cup(cibles, lambda refs, s: dict.fromkeys(refs, True))
    apres = {i["Reference"]: i["Update_available"] for i in depot.lignes("image")}
    assert apres == {**avant, "demo/outil:1.0": True}


@pytest.mark.parametrize("reference, adresse, chemin", [
    ("postgres:latest-alpine", "https://registry-1.docker.io", "library/postgres:latest-alpine"),
    ("docker.io/demo/base:latest-pg17", "https://registry-1.docker.io", "demo/base:latest-pg17"),
    ("registre.example.test:5000/x/y:latest-a", "https://registre.example.test:5000", "x/y:latest-a")])
def test_adresse_du_registre(collecteur, reseau, reference, adresse, chemin):
    from collector.sources import registre as source
    registre(reseau, {chemin: "c"}, adresse)
    assert source.empreinte(reference) == "sha256:" + "c" * 64


def test_d61_cve_videes_quand_l_empreinte_change(depot, collecteur):
    collecteur.docker(hote1=FauxDocker(a={"image": LATEST}))
    depot.modifier("image", image(depot)["id"], {"CVE_critical": 4, "CVE_critical_fixable": 2, "Last_scan": "2026-01-01"})
    collecteur.docker(hote1=FauxDocker(a={"image": LATEST}))
    assert image(depot)["CVE_critical"] == 4
    collecteur.docker(hote1=FauxDocker(a={"image": LATEST, "empreinte": "b"}))
    ligne = image(depot)
    assert "b" * 64 in ligne["Digest_local"]
    assert (ligne["CVE_critical"], ligne["CVE_critical_fixable"], ligne["Last_scan"]) == (None, None, None)


@pytest.mark.parametrize("eteint", ["hote1", "hote2"])
def test_d61_hote_eteint_ne_change_ni_l_empreinte_ni_les_cve(depot, collecteur, eteint):
    hotes = {"hote1": FauxDocker(a={"image": LATEST}), "hote2": FauxDocker(b={"image": LATEST, "empreinte": "b"})}
    collecteur.docker(**hotes)
    avant = images(depot)
    for ligne in avant.values():
        depot.modifier("image", ligne["id"], {"CVE_critical": 4})
    for service in (None, hotes[eteint]):
        collecteur.docker(**{**hotes, eteint: service})
        assert {k: (i["id"], i["Reference"], i["CVE_critical"]) for k, i in images(depot).items()} \
            == {k: (i["id"], i["Reference"], 4) for k, i in avant.items()}


@pytest.mark.parametrize("version", ["7.0.14", "v26.09.3-ls301", None])
def test_latest_compare_par_empreinte_quel_que_soit_son_label(depot, collecteur, cup, version):
    """Une version substituée à `latest` ferait proposer une bêta, ou répondre « à jour » à tort
    (images LinuxServer)."""
    labels = {"org.opencontainers.image.version": version} if version else {}
    cibles = collecteur.docker(hote1=FauxDocker(a={"image": "docker.io/demo/outil", "labels_image": labels}))
    appels = cup(cibles, lambda refs, socket: dict.fromkeys(refs, True))
    # La forme courte est celle que Cup rend ; la ligne garde la référence d'origine.
    assert appels == [("tcp://hote1.example.test:2375", [LATEST])]
    ligne = image(depot)
    assert (ligne["Reference"], ligne["Update_available"], ligne["Available_version"]) \
        == ("docker.io/demo/outil", True, None)


def test_etiquette_deplacee_garde_l_image_et_demande_une_mise_a_jour(depot, collecteur, cup):
    """Nouvelle image tirée, conteneur pas recréé : Docker ne nomme plus que l'identifiant."""
    collecteur.docker(hote1=FauxDocker(a={"image": LATEST}))
    cibles = collecteur.docker(hote1=FauxDocker(a={"image": "sha256:" + "c" * 64, "demandee": LATEST}))
    assert image(depot)["Reference"] == LATEST
    cup(cibles, lambda refs, socket: dict.fromkeys(refs, False))
    assert image(depot)["Update_available"] is True


def test_conteneur_en_cours_de_suppression_n_arrete_pas_l_hote(depot, collecteur):
    collecteur.docker(hote1=FauxDocker(a={}, b={"noms": []}))
    assert [c["Name"] for c in depot.lignes("container")] == ["a"]


@pytest.mark.parametrize("reference, depot_", [
    ("demo/outil:1.2", "demo/outil"), ("registre.example.test:5000/outil", "registre.example.test:5000/outil"),
    ("registre.example.test:5000/outil:1", "registre.example.test:5000/outil"), ("demo/outil@sha256:abc", "demo/outil")])
def test_depot_d_une_reference_avec_port(reference, depot_):
    from collector.sources.docker import repo_from_reference
    assert repo_from_reference(reference) == depot_


# ------------------------------------------------------------------ version annoncée et montages

def _conteneur(depot, collecteur, **decrit):
    collecteur.docker(hote=FauxDocker(outil=decrit))
    return depot.lignes("container")[0]


@pytest.mark.parametrize("image, etiquette, attendue", [
    ("demo/outil:latest", "2.4.1", "2.4.1"),
    ("demo/outil:latest", None, None),
    ("demo/outil:latest", "24.04", None),  # celle d'Ubuntu, héritée de l'image de base
    ("ubuntu:latest", "24.04", "24.04"),
])
def test_version_annoncee_par_l_image(depot, collecteur, image, etiquette, attendue):
    labels = {"org.opencontainers.image.version": etiquette} if etiquette else {}
    assert _conteneur(depot, collecteur, image=image, labels_image=labels)["Label_version"] == attendue


def test_montages_d_un_conteneur(depot, collecteur):
    montages = [
        {"Type": "volume", "Name": "f" * 64, "Source": "/var/lib/docker/volumes/x", "Destination": "/cache", "RW": True},
        {"Type": "volume", "Name": "donnees", "Source": "/var/lib/docker/volumes/y", "Destination": "/var/lib/demo", "RW": True},
        {"Type": "bind", "Source": "/srv/demo", "Destination": "/config", "RW": False},
        {"Type": "tmpfs", "Destination": "/run", "RW": True}]
    ligne = _conteneur(depot, collecteur, montages=montages)
    assert ligne["Mounts"] == "(anonyme):/cache, /srv/demo:/config:ro, tmpfs:/run, donnees:/var/lib/demo"
    # Docker ne répond plus sur ce conteneur : l'inventaire garde ce qu'il savait.
    service = FauxDocker(outil={"montages": montages})
    repondre = service.__call__
    collecteur.docker(hote=lambda m, chemin, p: (500, {}) if chemin.startswith("/containers/outil") else repondre(m, chemin, p))
    assert depot.lignes("container")[0]["Mounts"] == ligne["Mounts"]
    assert not _conteneur(depot, collecteur)["Mounts"]


def test_empreinte_prise_sur_l_hote_qui_en_a_une(depot, collecteur):
    """Chargée à la main sur le premier hôte, l'image n'y a pas d'empreinte."""
    docker = FauxDocker(a={"image": LATEST})
    chargee = lambda m, chemin, p: (200, {"RepoDigests": []}) if chemin.startswith("/images/") else docker(m, chemin, p)
    collecteur.docker(hote1=chargee, hote2=FauxDocker(b={"image": LATEST}))
    assert image(depot)["Digest_local"] == "sha256:" + "a" * 64


def test_detail_d_image_illisible_garde_l_image_du_conteneur(depot, collecteur, monkeypatch):
    hotes = {"hote1": FauxDocker(a=A), "hote2": FauxDocker(b=B)}
    collecteur.docker(**hotes)
    avant = len(depot.journal(limite=500))
    from collector.sources import docker
    monkeypatch.setattr(docker, "_fetch_image", lambda *a: (None, None))
    collecteur.docker(**hotes)
    assert portee(depot) == {"a": "a", "b": "b"} and len(depot.journal(limite=500)) == avant


def test_mise_a_jour_d_un_hote_ne_deplace_pas_l_autre(depot, collecteur):
    collecteur.docker(hote1=FauxDocker(a=A), hote2=FauxDocker(b=B))
    avant = images(depot)
    depot.modifier("image", avant["a"]["id"], {"CVE_critical": 9})
    collecteur.docker(hote2=FauxDocker(b=B), hote1=FauxDocker(a={**A, "empreinte": "c"}))
    apres = images(depot)
    assert (apres["c"]["id"], apres["b"]["id"]) == (avant["a"]["id"], avant["b"]["id"])
    assert apres["c"]["CVE_critical"] is None and portee(depot) == {"a": "c", "b": "b"}


def test_reference_a_empreinte_fixe_reste_une_seule_image(depot, collecteur):
    fixe = "demo/outil@sha256:" + "a" * 64
    collecteur.docker(hote1=FauxDocker(a={"image": fixe}), hote2=FauxDocker(b={"image": fixe, "empreinte": "b"}))
    assert image(depot)["Reference"] == fixe


def test_trivy_analyse_chaque_version(depot, collecteur, monkeypatch):
    collecteur.docker(hote1=FauxDocker(a=A), hote2=FauxDocker(b=B))
    vus = []
    monkeypatch.setattr(collecteur.main.trivy_source, "collect", lambda ref, cache: vus.append(ref))
    collecteur.cfg.TRIVY_ENABLED, collecteur.cfg.TRIVY_CACHE_DIR = True, "/nonexistent"
    collecteur.main.run_trivy_pass(collecteur.stockage, collecteur.cfg)
    assert sorted(vus) == ["demo/outil@sha256:" + x * 64 for x in "ab"]

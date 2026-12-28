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


def test_meme_image_sur_deux_hotes_ne_change_pas_a_chaque_passage(depot, collecteur, cup):
    h1, h2 = FauxDocker(a={"image": LATEST}), FauxDocker(b={"image": LATEST, "empreinte": "b"})
    collecteur.docker(hote1=h1, hote2=h2)
    avant = len(depot.journal(limite=500))
    cibles = collecteur.docker(hote1=h1, hote2=h2)
    assert len(depot.journal(limite=500)) == avant
    # À jour sur un hôte, en retard sur l'autre : l'image est à mettre à jour.
    for en_retard in ("hote1", "hote2"):
        appels = cup(cibles, lambda refs, socket: {r: en_retard in socket for r in refs})
        assert len(appels) == 2 and image(depot)["Update_available"] is True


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
    empreinte = image(depot)["Digest_local"]
    depot.modifier("image", image(depot)["id"], {"CVE_critical": 4})
    for service in (None, hotes[eteint]):
        collecteur.docker(**{**hotes, eteint: service})
        assert (image(depot)["Digest_local"], image(depot)["CVE_critical"]) == (empreinte, 4)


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

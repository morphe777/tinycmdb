"""Source Docker -> tables Container, Images.

Interroge un docker-socket-proxy en lecture seule (jamais le socket Docker en
direct : c'est équivalent à root). Renvoie des dicts normalisés, un par
conteneur. Aucun accès à la base ici.

`Application` n'est plus alimentée par cette source (choix explicite : un projet
Docker Compose est un fait technique sur le conteneur, pas la même chose qu'une
Application au sens métier — qui reste 100% manuelle). `Container.Stack` porte
ce fait, exactement comme `Container.Host` : jamais interprété, juste rapporté.
"""

import logging
import re

import requests

from . import materiel

logger = logging.getLogger("cmdb.docker")

_STATUS_MAP = {
    "running": "Running",
    "exited": "Exited",
    "paused": "Paused",
    "restarting": "Restarting",
}

_RESTART_POLICY_MAP = {
    "no": "No",
    "always": "Always",
    "unless-stopped": "Unless-Stopped",
    "on-failure": "On-Failure",
}

VERSION_UBUNTU = re.compile(r"\d{2}\.(04|10)$")
VOLUME_ANONYME = re.compile(r"[0-9a-f]{64}$")

_TYPE_COMPOSE = "Docker_Compose"
_TYPE_STANDALONE = "Container"


def collect(host_url, cfg):
    session = requests.Session()

    resp = session.get(f"{host_url}/containers/json", params={"all": "true"}, timeout=15)
    resp.raise_for_status()
    raw_containers = resp.json()

    results = []
    for c in raw_containers:
        if not c.get("Names"):
            continue  # en cours de suppression : Docker lui a déjà retiré son nom
        name = c["Names"][0].lstrip("/")
        labels = c.get("Labels") or {}
        project = labels.get("com.docker.compose.project")
        working_dir = labels.get("com.docker.compose.project.working_dir")
        service = labels.get("com.docker.compose.service")

        restart_policy, demandee, montages = _fetch_detail(session, host_url, c["Id"], name)

        # Une nouvelle image tirée sans recréer le conteneur : l'étiquette l'a quitté, Docker
        # ne le désigne plus que par son identifiant. Il est à recréer, donc à mettre à jour.
        image_ref = c.get("Image")
        perimee = bool(demandee) and image_ref != demandee
        if perimee:
            image_ref = demandee
        parsed = parse_image_reference(image_ref)
        # Par identifiant : c'est l'image qui tourne, pas celle que l'étiquette désigne.
        digest_local, etiquette = _fetch_image(session, host_url, c.get("ImageID") or image_ref)
        # Une image bâtie sur Ubuntu hérite de son étiquette : « 24.04 » n'est pas sa version.
        if etiquette and VERSION_UBUNTU.match(etiquette) and parsed["repository"].split("/")[-1] != "ubuntu":
            etiquette = ""

        image_fields = {
            "Registry": parsed["registry"],
            "Repository": parsed["repository"],
        }
        if parsed["tag"]:
            image_fields["Tag"] = parsed["tag"]
        if digest_local:
            image_fields["Digest_local"] = digest_local

        # Comment vérifier les mises à jour avec Cup pour cette image (voir main.py:run_cup_pass) :
        # - tag déjà versionné ("15-alpine") -> Cup s'en sert directement, aucun accès Docker requis.
        # - "latest" -> comparaison par empreinte via le socket-proxy de CET hôte : l'image qui
        #   tourne contre le `latest` du registre. Sans jamais lui substituer la version lue
        #   dans l'image : Cup proposerait la plus grande de même forme, bêta comprise, et ne
        #   retrouverait pas la suivante d'une version à suffixe (`v26.09.3-ls301`).
        # - variante de "latest" ("latest-pg17") -> comparée au registre sans passer par Cup : il
        #   y lit la version 17 et propose "latest-pg18", même par le socket-proxy.
        if parsed["tag"] and parsed["tag"] != "latest" and "latest" in re.split(r"[-_.]", parsed["tag"]):
            cup_mode, cup_reference = "registre", image_ref
        elif parsed["tag"] and parsed["tag"] != "latest":
            cup_mode, cup_reference = "version", image_ref
        else:
            cup_mode, cup_reference = "digest", nom_familier(image_ref)

        status = _STATUS_MAP.get(c.get("State"))
        if c.get("State") and status is None:
            logger.warning("Conteneur %s : état Docker '%s' non mappé, status omis", name, c.get("State"))

        container_fields = _drop_none({
            "Name": name,
            "Service": service,
            "Status": status,
            "Ports": _format_ports(c.get("Ports")),
            "Restart_policy": restart_policy,
            "Label_version": etiquette,
            "Mounts": montages,
            # écrit explicitement "" quand on SAIT qu'il n'y a pas de projet Compose (règle 3) :
            # révèle ce qui tourne hors de tout `docker compose`, donc hors reproductibilité.
            "Stack": project or "",
            "Type": _TYPE_COMPOSE if project else _TYPE_STANDALONE,
            # connu seulement si le label working_dir est présent (rare qu'il manque avec un
            # projet) ; absent de tout compose -> "" explicite, comme Stack.
            "Compose_path": working_dir if project else "",
        })

        results.append({
            "name": name,
            "fields": container_fields,
            "reseaux": _adresses(c),
            "image_reference": image_ref,
            "image_fields": image_fields,
            "cup_mode": cup_mode,
            "cup_reference": cup_reference,
            "perimee": perimee,
        })

    return results


def architecture(host_url):
    """Architecture de l'hôte, ou None. `GET /version` est ouvert par défaut sur le
    socket-proxy (VERSION=1). Un `arm` sans version reste sans réponse."""
    try:
        resp = requests.get(f"{host_url}/version", timeout=15)
        resp.raise_for_status()
        return materiel.arch(resp.json().get("Arch"))
    except (requests.RequestException, ValueError):
        return None


def _adresses(conteneur):
    """Adresses IPv4 du conteneur sur ses réseaux Docker : [{"ip", "mac", "fixe"}], ou None
    s'il ne tourne pas — Docker n'en dit alors rien. Savoir lesquelles sont propres au réseau
    local revient à main.py, qui connaît les VLAN : le socket-proxy ne donne pas accès au type
    des réseaux, et l'exiger obligerait à reconfigurer chaque hôte."""
    if conteneur.get("State") not in ("running", "paused"):
        return None
    reseaux = ((conteneur.get("NetworkSettings") or {}).get("Networks") or {}).values()
    return [{"ip": r["IPAddress"], "mac": (r.get("MacAddress") or "").upper() or None,
             "fixe": bool((r.get("IPAMConfig") or {}).get("IPv4Address"))}
            for r in reseaux if r and r.get("IPAddress")]


def _fetch_detail(session, host_url, container_id, name):
    """(politique de redémarrage, image demandée à la création, montages)."""
    try:
        resp = session.get(f"{host_url}/containers/{container_id}/json", timeout=15)
        resp.raise_for_status()
        detail = resp.json()
        raw = detail.get("HostConfig", {}).get("RestartPolicy", {}).get("Name") or "no"
        policy = _RESTART_POLICY_MAP.get(raw)
        if policy is None:
            logger.warning("Conteneur %s : restart_policy Docker '%s' non mappée, omise", name, raw)
        return policy, (detail.get("Config") or {}).get("Image"), _format_montages(detail.get("Mounts"))
    except requests.RequestException:
        logger.warning("Détail indisponible pour le conteneur %s, restart_policy omis", name)
        return None, None, None


def _fetch_image(session, host_url, image_ref):
    """(empreinte dans le registre, ou None pour une image construite sur place ; version
    qu'elle annonce, "" si elle n'en dit rien et None si on n'a pas pu lire)."""
    if not image_ref:
        return None, None
    try:
        resp = session.get(f"{host_url}/images/{image_ref}/json", timeout=15)
        resp.raise_for_status()
        image = resp.json()
        repo_digests = image.get("RepoDigests") or []
        labels = (image.get("Config") or {}).get("Labels") or {}
        return (repo_digests[0].split("@", 1)[-1] if repo_digests else None,
                labels.get("org.opencontainers.image.version") or "")
    except requests.RequestException:
        logger.debug("Détail image indisponible pour %s", image_ref)
        return None, None


def _drop_none(fields):
    """Ne jamais envoyer une clé à None : ça effacerait un champ dont on ne connaît
    en fait pas la valeur à ce passage (règle 3, distincte d'une valeur réellement vide)."""
    return {k: v for k, v in fields.items() if v is not None}


def _format_montages(montages):
    """« source:destination », dans l'ordre des destinations. Un volume se nomme par son nom ;
    un volume anonyme, dont le nom change à chaque création, n'en a pas."""
    parts = []
    for m in sorted(montages or [], key=lambda m: m.get("Destination") or ""):
        source = m.get("Source") or m.get("Type") or "?"
        if m.get("Type") == "volume":
            source = "(anonyme)" if VOLUME_ANONYME.match(m.get("Name") or "") else m.get("Name") or source
        parts.append(f"{source}:{m.get('Destination')}" + (":ro" if m.get("RW") is False else ""))
    return ", ".join(parts)


def _format_ports(ports):
    if not ports:
        return ""
    parts = []
    for p in ports:
        private_port = p.get("PrivatePort")
        public_port = p.get("PublicPort")
        proto = p.get("Type", "tcp")
        if public_port:
            parts.append(f"{public_port}:{private_port}/{proto}")
        else:
            parts.append(f"{private_port}/{proto}")
    return ", ".join(sorted(set(parts)))


def repo_from_reference(reference):
    """'ghcr.io/org/app:1.2' -> 'ghcr.io/org/app' (retire le tag et/ou le digest). Réutilisé
    par main.py:run_trivy_pass pour reconstruire une référence pointée par digest."""
    if not reference:
        return None
    ref = reference.split("@", 1)[0]
    tete, _, queue = ref.rpartition(":")
    return tete if tete and "/" not in queue else ref  # `registre:5000/outil` : un port


def nom_familier(reference):
    """La forme que Docker range dans `RepoTags`, seule que Cup rende en comparant par
    empreinte : `docker.io/library/nginx` -> `nginx:latest`."""
    if "@" in reference:
        return reference
    ref = reference.removeprefix("docker.io/").removeprefix("library/")
    return ref if ":" in ref.rsplit("/", 1)[-1] else f"{ref}:latest"


def parse_image_reference(reference):
    """'ghcr.io/org/app:1.2' -> {registry, repository, tag, digest}.

    La première composante n'est un registry que si elle contient un point, un
    deux-points, ou vaut "localhost" ; sinon c'est le début du namespace Docker Hub
    (`docker.io` implicite). Gère aussi la forme par digest (`@sha256:...`).
    """
    ref = reference
    digest = None
    if "@" in ref:
        ref, digest = ref.split("@", 1)

    tag = None
    name_part = ref
    last_segment = ref.rsplit("/", 1)[-1]
    if ":" in last_segment:
        name_part, tag = ref.rsplit(":", 1)

    parts = name_part.split("/", 1)
    if len(parts) == 2 and ("." in parts[0] or ":" in parts[0] or parts[0] == "localhost"):
        registry, repository = parts
    else:
        registry, repository = "docker.io", name_part

    if tag is None and digest is None:
        tag = "latest"

    return {"registry": registry, "repository": repository, "tag": tag, "digest": digest}

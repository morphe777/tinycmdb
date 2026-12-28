"""Registre d'images -> l'empreinte que désigne un tag en ce moment.

Pour les seules variantes de `latest` (`latest-pg17`), que Cup prend pour des numéros de
version. Lecture anonyme, d'un en-tête : rien n'est téléchargé.
"""

import re

import requests

from .docker import parse_image_reference

DOCKER_HUB = "registry-1.docker.io"
# Un index (plusieurs architectures) d'abord : c'est son empreinte que Docker retient.
_FORMATS = ("application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, "
            "application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json")


def empreinte(reference, timeout=15):
    """`sha256:…` du tag dans son registre. Lève `requests.RequestException` s'il ne répond pas."""
    image = parse_image_reference(reference)
    hote, depot = image["registry"], image["repository"]
    if hote == "docker.io":
        hote = DOCKER_HUB
        depot = depot if "/" in depot else f"library/{depot}"
    url = f"https://{hote}/v2/{depot}/manifests/{image['tag']}"
    entetes = {"Accept": _FORMATS}
    resp = requests.head(url, headers=entetes, timeout=timeout)
    if resp.status_code == 401:
        # Même une image publique demande un jeton, délivré sans compte.
        defi = dict(re.findall(r'(\w+)="([^"]*)"', resp.headers.get("WWW-Authenticate", "")))
        jeton = requests.get(defi.pop("realm", ""), params=defi, timeout=timeout)
        jeton.raise_for_status()
        corps = jeton.json()
        entetes["Authorization"] = f"Bearer {corps.get('token') or corps.get('access_token')}"
        resp = requests.head(url, headers=entetes, timeout=timeout)
    resp.raise_for_status()
    return resp.headers.get("Docker-Content-Digest")

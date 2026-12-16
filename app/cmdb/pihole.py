"""Réglages Pi-hole, partagés par la console (qui les saisit) et le collecteur (qui s'en sert).

Une seule règle : une valeur enregistrée dans l'administration remplace la variable
d'environnement du même nom, même vide. Le collecteur les relit à chaque cycle, sans
redémarrage.

Le mot de passe est en clair dans la base : le collecteur doit le présenter à Pi-hole, un
condensat ne servirait à rien. Il ne ressort nulle part — ni page, ni API, ni journal —
mais les copies de sauvegarde l'emportent. D'où le mot de passe d'application, révocable.
"""

import os
from urllib.parse import urlsplit

CLE_URL, CLE_SECRET, CLE_TLS = "pihole_url", "pihole_password", "pihole_verify_tls"
_VARIABLES = {CLE_URL: "PIHOLE_URL", CLE_SECRET: "PIHOLE_PASSWORD", CLE_TLS: "PIHOLE_VERIFY_TLS"}


def _valeur(depot, cle):
    enregistree = depot.parametre(cle)
    return (enregistree if enregistree is not None else os.environ.get(_VARIABLES[cle], "")).strip()


def lire(depot):
    """Réglages en vigueur : {"url", "secret", "verify_tls", "administration"}."""
    return {
        "url": _valeur(depot, CLE_URL),
        "secret": _valeur(depot, CLE_SECRET),
        "verify_tls": _valeur(depot, CLE_TLS).lower() in ("1", "true", "yes", "on"),
        "administration": depot.parametre(CLE_URL) is not None,
    }


def adresses(url):
    """Plusieurs adresses possibles, séparées par des virgules."""
    return [u.strip().rstrip("/").removesuffix("/admin") for u in url.split(",") if u.strip()]


def couples(url, secret):
    """[(adresse, mot de passe)] : un seul mot de passe pour toutes, ou un par adresse dans
    le même ordre. ValueError si les nombres ne correspondent pas."""
    urls = adresses(url)
    # Une seule adresse : le mot de passe se prend entier, virgules comprises.
    secrets = [secret] if len(urls) == 1 else [s.strip() for s in secret.split(",")]
    if len(secrets) == 1:
        secrets = secrets * len(urls)
    if urls and len(secrets) != len(urls):
        raise ValueError("Pi-hole : un seul mot de passe, ou autant que d'adresses")
    return list(zip(urls, secrets))


def enregistrer(depot, url, secret, sans_secret, verify_tls, acteur):
    """Valide et enregistre une saisie. ValueError, avec la raison, si elle est refusée.

    `secret` vide garde le mot de passe en place — sauf si les adresses changent : la console
    n'a pas d'authentification, et il suffirait sinon d'y saisir l'adresse de son choix pour
    se faire envoyer le mot de passe.
    """
    actuels = lire(depot)
    urls = adresses(url or "")
    for u in urls:
        try:
            morceaux = urlsplit(u)
            valide = (morceaux.scheme in ("http", "https") and morceaux.hostname
                      and morceaux.username is None)
        except ValueError:
            valide = False
        if not valide:
            raise ValueError(f"adresse invalide : « {u} ». Attendu : https://pihole.example.test")
    secret = (secret or "").strip()
    if not urls or sans_secret:
        secret = ""
    elif not secret:
        if urls != adresses(actuels["url"]):
            raise ValueError("l'adresse change : ressaisir le mot de passe.")
        secret = None
    couples(",".join(urls), actuels["secret"] if secret is None else secret)
    with depot.transaction():
        depot.definir_parametre(CLE_URL, ",".join(urls), acteur)
        depot.definir_parametre(CLE_TLS, "true" if verify_tls else "false", acteur)
        if secret is not None:
            depot.definir_parametre(CLE_SECRET, secret, acteur, secret=True)
    return bool(urls)

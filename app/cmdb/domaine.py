"""Le domaine DNS du réseau local, partagé par la console et le collecteur.

Il sépare un nom d'hôte de son nom complet (`nas` + `example.test`). La valeur enregistrée
dans l'administration remplace la variable d'environnement `DNS_SUFFIX`, même vide.
"""

import os
import re

CLE = "domaine"
_VALIDE = re.compile(r"[a-z0-9_]([a-z0-9_-]{0,62})(\.[a-z0-9_][a-z0-9_-]{0,62})*")


def normaliser(texte):
    return (texte or "").strip().strip(".").lower()


def en_vigueur(enregistre):
    """Le domaine, d'après la valeur enregistrée (None : jamais enregistrée)."""
    return normaliser(os.environ.get("DNS_SUFFIX", "") if enregistre is None else enregistre)


def lire(depot):
    enregistre = depot.parametre(CLE)
    return {"domaine": en_vigueur(enregistre), "administration": enregistre is not None}


def enregistrer(depot, texte, acteur):
    """ValueError, avec la raison, si la saisie est refusée."""
    domaine = normaliser(texte)
    if domaine and (len(domaine) > 253 or not _VALIDE.fullmatch(domaine)):
        raise ValueError(f"domaine invalide : « {domaine} ». Attendu : example.test")
    depot.definir_parametre(CLE, domaine, acteur)
    return domaine


def noms(nom, domaine):
    """(nom d'hôte, nom complet) d'un enregistrement : `nas.example.test` -> `nas` et
    `nas.example.test`. Un nom d'un autre domaine reste entier : l'amputer donnerait un nom
    d'hôte qui n'existe pas. Sans domaine réglé, un nom seul n'a pas de nom complet."""
    if domaine and nom.endswith("." + domaine):
        return nom[:-len(domaine) - 1], nom
    if "." in nom:
        return nom, nom
    return nom, f"{nom}.{domaine}" if domaine else None

"""Source Pi-hole -> table DNS (enregistrements locaux, et date de dernière requête).

API de Pi-hole v6 (https://docs.pi-hole.net/api/), en lecture seulement :

- `POST /api/auth` échange le mot de passe contre une session, `DELETE` la ferme — leur
  nombre est limité côté Pi-hole, en laisser traîner finirait par fermer la porte ;
- `GET /api/config/dns/hosts` : `"IP NOM [NOM ...]"` ;
- `GET /api/config/dns/cnameRecords` : `"alias,cible[,TTL]"` ;
- `GET /api/queries?domain=…` : la requête la plus récente pour un nom.

Utiliser un mot de passe d'application : tant que `webserver.api.app_sudo` reste à false
(le défaut), Pi-hole lui refuse de modifier la configuration.
"""

import ipaddress
import logging
from datetime import datetime, timezone

import requests

logger = logging.getLogger("cmdb.pihole")

TIMEOUT = 15
# L'historique sur disque couvre trois mois par défaut : le parcourir prend du temps sur
# un petit matériel.
TIMEOUT_HISTORIQUE = 60


class PiholeErreur(Exception):
    pass


class Client:
    """Une session sur un Pi-hole, à employer avec `with`."""

    def __init__(self, url, mot_de_passe, verify=True):
        self.url = url
        self.mot_de_passe = mot_de_passe
        self.session = requests.Session()
        self.session.verify = verify
        self.ouverte = False

    def __enter__(self):
        if not self.mot_de_passe:
            return self  # Pi-hole sans mot de passe : l'API répond sans session
        # Pas de redirection suivie : un POST redirigé de http vers https redevient un GET,
        # et l'échec qui suit ne dirait rien de sa cause.
        reponse = self.session.post(f"{self.url}/api/auth", json={"password": self.mot_de_passe},
                                    timeout=TIMEOUT, allow_redirects=False)
        if reponse.is_redirect:
            raise PiholeErreur(f"{self.url} redirige vers {reponse.headers.get('Location')} : "
                               "mettre cette adresse dans PIHOLE_URL")
        if reponse.status_code == 401:
            raise PiholeErreur(f"{self.url} : mot de passe refusé (PIHOLE_PASSWORD)")
        if reponse.status_code == 404:
            raise PiholeErreur(f"{self.url} : pas d'API v6 à cette adresse (Pi-hole v6 requis)")
        reponse.raise_for_status()
        session = reponse.json().get("session") or {}
        if not session.get("valid"):
            raise PiholeErreur(f"{self.url} : session refusée ({session.get('message') or 'sans motif'})")
        if session.get("sid"):
            self.session.headers["X-FTL-SID"] = session["sid"]
            self.ouverte = True
        return self

    def __exit__(self, *_):
        if self.ouverte:
            try:
                self.session.delete(f"{self.url}/api/auth", timeout=TIMEOUT)
            except requests.RequestException as exc:
                # Sans conséquence : Pi-hole ferme de lui-même une session inactive.
                logger.debug("Fermeture de session Pi-hole en échec : %s", exc)
        self.session.close()

    def get(self, chemin, timeout=TIMEOUT, **params):
        reponse = self.session.get(f"{self.url}/api/{chemin}", params=params, timeout=timeout)
        if reponse.status_code in (401, 403):
            raise PiholeErreur(f"{self.url} : lecture de {chemin} refusée à ce mot de passe "
                               f"(HTTP {reponse.status_code})")
        reponse.raise_for_status()
        return reponse.json()


def collect(client):
    """Enregistrements locaux d'un Pi-hole : [{"uid", "name", "type", "target", "ttl"}]."""
    trouves = {}
    for ligne in _liste(client, "hosts"):
        for e in lire_hote(ligne):
            trouves[e["uid"]] = e
    for ligne in _liste(client, "cnameRecords"):
        for e in lire_cname(ligne):
            trouves[e["uid"]] = e
    return list(trouves.values())


def _liste(client, cle):
    valeur = ((client.get(f"config/dns/{cle}").get("config") or {}).get("dns") or {}).get(cle)
    if not isinstance(valeur, list):
        # Une réponse d'une autre forme prise pour une liste vide ferait supprimer tous les
        # enregistrements au bout du délai de grâce.
        raise PiholeErreur(f"{client.url} : réponse inattendue pour dns.{cle}")
    return valeur


def nom_dns(texte):
    return texte.strip().rstrip(".").lower()


def _enregistrement(nom, type_, cible, ttl=None):
    return {"uid": f"{type_}/{nom}/{cible}", "name": nom, "type": type_, "target": cible,
            "ttl": ttl}


def lire_hote(ligne):
    morceaux = ligne.split("#")[0].split()
    if len(morceaux) < 2:
        return []
    try:
        ip = ipaddress.ip_address(morceaux[0])
    except ValueError:
        logger.warning("Pi-hole : enregistrement illisible, ignoré : %r", ligne)
        return []
    type_ = "A" if ip.version == 4 else "AAAA"
    return [_enregistrement(nom_dns(n), type_, str(ip)) for n in morceaux[1:]]


def lire_cname(ligne):
    morceaux = [m.strip() for m in ligne.split(",") if m.strip()]
    ttl = None
    if len(morceaux) > 2 and morceaux[-1].isdigit():
        ttl = int(morceaux.pop())
    if len(morceaux) < 2:
        logger.warning("Pi-hole : CNAME illisible, ignoré : %r", ligne)
        return []
    # dnsmasq admet plusieurs alias avant la cible.
    *alias, cible = morceaux
    return [_enregistrement(nom_dns(a), "CNAME", nom_dns(cible), ttl) for a in alias]


def derniere_requete(client, nom):
    """(dernière requête pour ce nom ou None, début de l'historique)."""
    # Un nom sans domaine peut être demandé sous sa forme complète (« nas » -> « nas.lan »).
    motifs = [nom] if "." in nom else [nom, f"{nom}.*"]
    vue, debut = None, None
    for motif in motifs:
        reponse = client.get("queries", timeout=TIMEOUT_HISTORIQUE, domain=motif, length=1,
                             disk="true")
        for q in reponse.get("queries") or []:
            if q.get("time"):
                vue = max(vue or 0, q["time"])
        debut = reponse.get("earliest_timestamp_disk") or debut
    if not debut:
        # Sans historique, « aucune requête » ne veut rien dire : mieux vaut ne pas mesurer.
        raise PiholeErreur(f"{client.url} : pas d'historique des requêtes (database.maxDBdays "
                           "à 0, ou base vide), usage des noms non mesurable")
    return _date(vue), _date(debut)


def _date(secondes):
    return datetime.fromtimestamp(secondes, timezone.utc) if secondes else None

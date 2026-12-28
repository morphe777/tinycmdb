"""Découverte de l'icône d'une application.

Pourquoi ce module existe : `<origine>/favicon.ico` ne trouve qu'une minorité des icônes.
La plupart des applications déclarent la leur dans le HTML — `<link rel="icon"
href="/assets/logo-a1b2.png">` — avec un chemin versionné qu'aucune convention ne permet
de deviner. C'est pour ça que le navigateur affiche une icône dans son onglet là où la
console n'en trouvait pas : lui lit la page, pas seulement la racine.

Compromis assumé sur le périmètre réseau. La console ne parle qu'à sa base ; elle
récupère en plus le HTML des applications listées dans la table Application. La
concession reste bornée :

- seules sont interrogées les URL saisies à la main dans `Application.URL` — jamais une
  adresse venue d'ailleurs, jamais une redirection suivie hors de l'hôte d'origine ;
- seul le HTML est lu, et sur ses 200 premiers kilo-octets. Les octets de l'image, eux,
  ne transitent jamais par ce service : c'est le navigateur qui charge l'icône ensuite ;
- la découverte est désactivable (`WEB_FAVICON_DISCOVERY=false`), et son échec est sans
  conséquence : l'application retombe sur son initiale.
"""

import logging
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urljoin, urlsplit

import requests

logger = logging.getLogger("cmdb.web.favicons")

# <link rel="apple-touch-icon" href="..."> et ses variantes, attributs dans n'importe quel
# ordre. Une expression régulière suffit : on cherche une balise auto-fermante dans un
# en-tête, pas à comprendre le document.
_LINK = re.compile(r"<link\b[^>]*>", re.IGNORECASE)
_REL = re.compile(r"""\brel\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
_HREF = re.compile(r"""\bhref\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
_SIZES = re.compile(r"""\bsizes\s*=\s*["']\s*(\d+)""", re.IGNORECASE)

_MAX_HTML = 200_000


def origin_of(url):
    if not url:
        return None
    try:
        parts = urlsplit(url.strip())
    except ValueError:  # adresse mal formée, entrée avant que la saisie ne la refuse
        return None
    if parts.scheme not in ("http", "https") or not parts.netloc:
        return None
    return f"{parts.scheme}://{parts.netloc}"


class FaviconResolver:
    """Résout une icône par origine, et garde le résultat.

    Le cache est volontairement long : une icône ne change pas d'un jour à l'autre, et une
    application éteinte ne doit pas faire payer son délai d'attente à chaque rechargement
    de l'instantané.

    La découverte tourne **en tâche de fond**, jamais pendant une requête. C'était la
    cause de la page lente « après une longue période sans utilisation » : passé les
    vingt-quatre heures du cache, la première page ouverte attendait la page d'accueil de
    chaque application — quatre secondes pour chacune de celles qui étaient éteintes.
    Désormais la page s'affiche avec ce qui est connu (au pire, l'emplacement
    conventionnel `/favicon.ico`, que le navigateur essaie lui-même), et l'icône
    découverte apparaît au rechargement suivant.
    """

    def __init__(self, enabled=True, timeout=4, workers=8, ttl=86400, verify_tls=False):
        self.enabled = enabled
        self.timeout = timeout
        self.workers = workers
        self.ttl = ttl
        self.verify_tls = verify_tls
        self._cache = {}  # origine -> (url_icone | None, horodatage)
        self._verrou = threading.Lock()
        self._en_cours = set()
        # Incrémenté à chaque découverte terminée : le store s'en sert pour savoir qu'il
        # doit reposer les icônes sur l'instantané qu'il sert déjà.
        self.generation = 0

    def apply(self, apps):
        """Pose `app.favicon` sur chaque application à partir du cache, sans attendre ; les
        origines inconnues ou périmées partent en découverte en arrière-plan. Sans
        découverte, chacune garde le `/favicon.ico` de son origine, déjà calculé par le
        store."""
        if not self.enabled:
            return
        origins = {}
        for app in apps:
            origin = origin_of(app.get("URL") or app.get("URL 2"))
            if origin:
                origins.setdefault(origin, []).append(app)

        with self._verrou:
            a_chercher = [o for o in origins if not self._frais(o) and o not in self._en_cours]
            self._en_cours.update(a_chercher)
        if a_chercher:
            threading.Thread(target=self._decouvrir_lot, args=(a_chercher,),
                             name="favicons", daemon=True).start()

        for origin, membres in origins.items():
            icone = self._cache.get(origin, (None, 0))[0]
            for app in membres:
                # L'icône découverte passe en tête ; les emplacements conventionnels
                # restent derrière, en repli pour le navigateur.
                if icone:
                    app.favicon_candidats = [icone] + [c for c in app.favicon_candidats
                                                       if c != icone]
                    app.favicon = icone

    def _decouvrir_lot(self, origines):
        started = time.time()
        try:
            with ThreadPoolExecutor(max_workers=self.workers) as pool:
                for origin, icone in zip(origines, pool.map(self._decouvrir, origines)):
                    self._cache[origin] = (icone, time.time())
        finally:
            with self._verrou:
                self._en_cours.difference_update(origines)
                self.generation += 1
        trouvees = sum(1 for o in origines if self._cache.get(o, (None,))[0])
        logger.info("Icônes : %d origines interrogées en %.1fs, %d trouvées",
                    len(origines), time.time() - started, trouvees)

    def _frais(self, origin):
        entree = self._cache.get(origin)
        return entree is not None and (time.time() - entree[1]) < self.ttl

    def _decouvrir(self, origin):
        try:
            # Les redirections, sur la même machine seulement : une application ne doit pas
            # pouvoir faire lire à la console une autre adresse du réseau.
            url, hote = origin, urlsplit(origin).hostname
            for _ in range(5):
                resp = requests.get(url, timeout=self.timeout, verify=self.verify_tls, stream=True,
                                    headers={"Accept": "text/html"}, allow_redirects=False)
                if not resp.is_redirect:
                    break
                url = urljoin(url, resp.headers["Location"])
                if urlsplit(url).hostname != hote or urlsplit(url).scheme not in ("http", "https"):
                    return None
            # Pas de raise_for_status : une page de connexion renvoyée en 401 ou 403 reste
            # une vraie page, et déclare son icône comme n'importe quelle autre. Le code de
            # retour dit si l'accès est accordé, pas si le document est exploitable.
            if "html" not in resp.headers.get("Content-Type", ""):
                return None
            html = resp.raw.read(_MAX_HTML, decode_content=True).decode("utf-8", "replace")
            return self._meilleur_lien(html, url)
        except Exception as exc:
            logger.debug("Icône introuvable pour %s : %s", origin, exc)
            return None

    @staticmethod
    def _meilleur_lien(html, base):
        """Retient le plus grand format déclaré.

        `apple-touch-icon` passe devant à taille égale : c'est presque toujours un PNG carré
        et opaque, là où un `.ico` historique peut être une vignette de 16 pixels.
        """
        meilleur, meilleur_score = None, -1
        for balise in _LINK.findall(html[:_MAX_HTML]):
            rel = _REL.search(balise)
            href = _HREF.search(balise)
            if not rel or not href:
                continue
            rels = rel.group(1).lower().split()
            if not any(r in ("icon", "shortcut", "apple-touch-icon",
                             "apple-touch-icon-precomposed") for r in rels):
                continue
            taille = _SIZES.search(balise)
            score = int(taille.group(1)) if taille else 0
            if "apple-touch-icon" in rels:
                score += 1
            if score > meilleur_score:
                meilleur, meilleur_score = href.group(1).strip(), score
        if not meilleur or meilleur.startswith("data:"):
            return None
        return urljoin(base, meilleur)

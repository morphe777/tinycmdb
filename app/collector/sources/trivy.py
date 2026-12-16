"""Source Trivy -> table Images (CVE_critical, CVE_high, leurs parts corrigeables, Last_scan).

Trivy tourne en sous-processus dans ce conteneur, comme Cup — aucun accès Docker : il
scanne directement le contenu d'une image via le registre (ou via le digest exact qu'on
lui donne), pas besoin de socket-proxy ni de serveur séparé.

Contrairement à Cup, pas d'ambiguïté sur "quelle image regarder" : `main.py` lui donne
toujours `repo@sha256:<Digest_local>`, l'image exacte qui tourne réellement — jamais un
tag `latest` qui pourrait pointer ailleurs demain.

Base de vulnérabilités (~1 Go, dont la base Java, obligatoire même sans image Java au
premier lancement) : mise en cache dans /cache, un volume persistant (voir compose.yaml).
Sans ce volume, retéléchargement complet à chaque redémarrage du conteneur.
"""

import json
import logging
import subprocess

logger = logging.getLogger("cmdb.trivy")

_SEVERITIES = ("CRITICAL", "HIGH")


def collect(reference, cache_dir, timeout=300):
    """Renvoie les compteurs de `compter` pour une référence d'image donnée (idéalement
    `repo@sha256:digest`, voir docstring du module). None si le scan échoue."""
    # Pas de --skip-*-db-update : Trivy a déjà sa propre logique de fraîcheur (la base Java
    # se garde plusieurs jours) — l'imposer nous-mêmes casserait le tout premier scan, avant
    # que le cache n'existe (Trivy refuse ce flag tant qu'aucune base n'a jamais été là).
    try:
        resp = subprocess.run(
            [
                "trivy", "image",
                "--cache-dir", cache_dir,
                "--scanners", "vuln",
                "-f", "json",
                "-q",
                reference,
            ],
            capture_output=True, text=True, timeout=timeout, check=True,
        )
    except subprocess.CalledProcessError as e:
        logger.warning("Trivy : scan de '%s' en échec : %s", reference, e.stderr.strip())
        return None
    except subprocess.TimeoutExpired:
        logger.warning("Trivy : scan de '%s' expiré après %ss", reference, timeout)
        return None

    try:
        data = json.loads(resp.stdout)
    except json.JSONDecodeError:
        logger.warning("Trivy : sortie illisible pour '%s'", reference)
        return None

    return compter(data)


def compter(data):
    """Compteurs d'un rapport JSON de Trivy : totaux, et part corrigeable.

    Le total compte chaque ligne du rapport, comme toujours. La part corrigeable compte une
    faille une seule fois par paquet : un paquet embarqué dix fois se corrige d'un geste.
    Elle ne retient que ce qui a un correctif publié — `fixed` et une version à installer ;
    `affected`, `will_not_fix` ou `end_of_life` n'en ont pas.
    """
    counts = {sev: 0 for sev in _SEVERITIES}
    corrigeables = {}
    for result in data.get("Results") or []:
        for vuln in result.get("Vulnerabilities") or []:
            severity = vuln.get("Severity")
            if severity in counts:
                counts[severity] += 1
                if vuln.get("Status") == "fixed" and vuln.get("FixedVersion"):
                    cle = (vuln.get("VulnerabilityID"), vuln.get("PkgName"))
                    # Deux sources peuvent noter différemment la même faille : la plus
                    # grave l'emporte, quel que soit l'ordre du rapport.
                    if corrigeables.get(cle) != "CRITICAL":
                        corrigeables[cle] = severity

    gravites = list(corrigeables.values())
    return {"cve_critical": counts["CRITICAL"], "cve_high": counts["HIGH"],
            "cve_critical_fixable": gravites.count("CRITICAL"),
            "cve_high_fixable": gravites.count("HIGH")}

"""Copies de la base, cohérentes et datées, à côté d'elle dans /data/backups.

Pourquoi ne pas se contenter de la sauvegarde du dossier par l'hôte : copier
`tinycmdb.db` pendant qu'il est écrit peut donner un fichier incohérent, et en WAL une
partie des dernières écritures vit encore dans `tinycmdb.db-wal`. `VACUUM INTO` écrit une
base autonome, complète, compactée, en un seul fichier — que l'hôte peut alors copier
sans précaution particulière.

Restaurer : arrêter les deux services, mettre de côté `tinycmdb.db`, `-wal` et `-shm`
ensemble, poser la copie choisie sous le nom `tinycmdb.db`, redémarrer.
"""

import logging
import re
import sqlite3
import time
from datetime import datetime, timezone
from pathlib import Path

from . import db

logger = logging.getLogger("cmdb.sauvegarde")

MOTIF = re.compile(r"^tinycmdb-(\d{4}-\d{2}-\d{2}_\d{6})(-manuelle)?\.db$")


def dossier_par_defaut(chemin_base):
    return Path(chemin_base).resolve().parent / "backups"


def lister(dossier):
    dossier = Path(dossier)
    if not dossier.is_dir():
        return []
    copies = []
    for f in dossier.iterdir():
        m = MOTIF.match(f.name)
        if not m or not f.is_file():
            continue
        stat = f.stat()
        copies.append({
            "nom": f.name,
            "manuelle": bool(m.group(2)),
            "chemin": f,
            "taille": stat.st_size,
            "date": datetime.strptime(m.group(1), "%Y-%m-%d_%H%M%S").replace(tzinfo=timezone.utc),
        })
    copies.sort(key=lambda c: c["date"], reverse=True)
    return copies


def derniere(dossier):
    copies = lister(dossier)
    return copies[0] if copies else None


def sauvegarder(chemin_base, dossier, conservation, manuelle=False):
    """Écrit une copie et applique la rotation. Renvoie le chemin de la copie."""
    dossier = Path(dossier)
    dossier.mkdir(parents=True, exist_ok=True)
    horodatage = datetime.now(timezone.utc).strftime("%Y-%m-%d_%H%M%S")
    destination = dossier / f"tinycmdb-{horodatage}{'-manuelle' if manuelle else ''}.db"
    temporaire = destination.with_suffix(".db.partiel")
    # Restes d'une copie interrompue net. Récents, ils peuvent être celle que l'autre service
    # est en train d'écrire.
    for reste in dossier.glob("tinycmdb-*.db.partiel"):
        if reste == temporaire or time.time() - reste.stat().st_mtime > 3600:
            reste.unlink(missing_ok=True)
    conn = db.connecter(str(chemin_base))
    try:
        # Créée vide d'abord, pour n'être lisible par personne d'autre dès le premier octet.
        temporaire.touch(mode=0o600)
        conn.execute("VACUUM INTO ?", (str(temporaire),))
    except Exception:
        temporaire.unlink(missing_ok=True)
        raise
    finally:
        conn.close()
    # Contrôle avant de la déclarer valide : une copie qu'on n'a jamais relue n'est pas
    # une sauvegarde, c'est un espoir.
    verif = sqlite3.connect(str(temporaire))
    try:
        etat = verif.execute("PRAGMA integrity_check").fetchone()[0]
    finally:
        verif.close()
    if etat != "ok":
        temporaire.unlink(missing_ok=True)
        raise RuntimeError(f"copie corrompue ({etat}), abandonnée")
    temporaire.rename(destination)
    for ancienne in lister(dossier):  # écrites par une version précédente
        try:
            ancienne["chemin"].chmod(0o600)
        except OSError as exc:  # à un autre compte (conteneur lancé en root autrefois)
            logger.warning("Droits de %s non restreints : %s", ancienne["nom"], exc)
    supprimees = rotation(dossier, conservation)
    logger.info("Sauvegarde écrite : %s (%d o), %d anciennes supprimées",
                destination.name, destination.stat().st_size, len(supprimees))
    return destination


def en_trop(dossier, conservation):
    """Les copies au-delà du nombre gardé. Automatiques et manuelles se comptent à part : cinq
    copies faites à la main le même jour ne chassent pas cinq jours de copies."""
    conservation = max(int(conservation or 1), 1)
    copies = lister(dossier)
    return [c for sorte in (False, True)
            for c in [c for c in copies if c["manuelle"] is sorte][conservation:]]


def rotation(dossier, conservation):
    supprimees = []
    for copie in en_trop(dossier, conservation):
        copie["chemin"].unlink(missing_ok=True)
        supprimees.append(copie["nom"])
    return supprimees


def copie(dossier, nom):
    """Chemin d'une copie désignée par son nom, ou None — jamais un chemin arbitraire."""
    if not MOTIF.match(nom or ""):
        return None
    chemin = Path(dossier) / nom
    return chemin if chemin.is_file() else None

# Image de TinyCMDB : deux services, un seul artefact. Le collecteur et la console web
# partagent le même code et les mêmes dépendances ; seule la commande les distingue
# (voir compose.yaml). Construire deux images pour ça coûterait deux fois le temps de
# construction et créerait la possibilité qu'elles divergent.

# Binaire Cup (5 Mo, sources/cup.py l'appelle en sous-processus) : copié depuis l'image
# officielle plutôt qu'un serveur séparé, jamais d'accès Docker (-s none), voir cup.py.
FROM ghcr.io/sergi0g/cup:v3.5.1 AS cup

# Binaire Trivy (sources/trivy.py) : scanne par référence/digest, aucun accès Docker non
# plus. Sa base de vulnérabilités (~1 Go) vit dans /cache, un volume persistant (voir
# compose.yaml) — sans ça, retéléchargement complet à chaque redémarrage du conteneur.
FROM aquasec/trivy:0.74.0 AS trivy

# Les deux sont épinglés sur une version et non sur `latest` : ce sont des outils dont le
# comportement se lit dans l'inventaire. Deux constructions à quinze jours d'écart doivent
# donner le même résultat, sinon un changement de CVE ne veut plus rien dire.

FROM python:3.14-slim

# iputils-ping : vérification de vie best-effort pour IPAM.status (voir netcheck.py). Le
# paquet Debian pose une capability CAP_NET_RAW sur le binaire, utilisable sans root.
RUN apt-get update && apt-get install -y --no-install-recommends iputils-ping \
    && rm -rf /var/lib/apt/lists/*

COPY --from=cup /cup /usr/local/bin/cup
COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy
RUN chmod +x /usr/local/bin/cup /usr/local/bin/trivy

# UID fixe : le répertoire de la base (montage bind en /data, voir compose.yaml) doit
# appartenir à cet utilisateur côté hôte pour que SQLite puisse y écrire.
RUN useradd --uid 1000 --create-home --shell /usr/sbin/nologin tinycmdb

WORKDIR /app

# Les dépendances avant le code : elles changent rarement, le code souvent. Inverser les
# deux relancerait un `pip install` complet à chaque modification d'un gabarit.
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Le code est dans l'image. Pour développer sans reconstruire, remonter ./app par-dessus :
# voir compose.override.yaml.example.
COPY app/ /app/
# Affiché par la console (« Nouveautés »), à la même place relative que dans le dépôt.
COPY CHANGELOG.md /CHANGELOG.md

# Injectés par la CI depuis l'étiquette git. Ce sont eux, et non le fichier VERSION,
# qui disent si le conteneur qui tourne est bien celui qu'on vient de publier : un
# fichier du dépôt dit la même chose quelle que soit l'image.
ARG TINYCMDB_COMMIT=""
ARG TINYCMDB_BUILD_DATE=""
ENV TINYCMDB_COMMIT=$TINYCMDB_COMMIT
ENV TINYCMDB_BUILD_DATE=$TINYCMDB_BUILD_DATE

# Le cache Trivy, le canal console/collecteur et la base sont montés en volume. Les créer
# ici, appartenant à l'utilisateur du conteneur, est ce qui rend un volume nommé
# utilisable : Docker initialise un volume vide à partir du répertoire correspondant de
# l'image, propriétaire et permissions compris. Sans ces répertoires, le volume est créé
# root, le conteneur ne peut rien y écrire, et le message d'erreur ne désigne pas la
# cause — panne classique des déploiements par Portainer.
#
# /data fait exception en production : c'est un montage bind (le répertoire de l'hôte
# que l'hôte sauvegarde), et un montage bind ne s'initialise pas depuis l'image. Le
# répertoire côté hôte doit appartenir à l'UID 1000 — voir README, « Installation ».
RUN mkdir -p /cache /signal /data && chown tinycmdb:tinycmdb /cache /signal /data

USER 1000:1000

# Collecteur figé : visible dans `docker ps`. La console a sa propre sonde, voir compose.yaml.
HEALTHCHECK --interval=5m --timeout=10s --start-period=1m CMD ["python", "-m", "signaux"]

ENV PYTHONUNBUFFERED=1

CMD ["python", "-m", "collector.main"]

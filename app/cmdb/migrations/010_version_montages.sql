-- Ce qu'un conteneur dit de lui-même et que son étiquette ne dit pas : la version annoncée
-- par l'image qui tourne (utile derrière `latest`), et où sont ses données.
ALTER TABLE container ADD COLUMN label_version TEXT;
ALTER TABLE container ADD COLUMN mounts TEXT;

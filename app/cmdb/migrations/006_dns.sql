-- Les enregistrements DNS locaux, relevés sur Pi-hole (A, AAAA, CNAME).
--
-- Un nom est ce par quoi on atteint un service ; l'adresse et la machine derrière étaient
-- déjà connues, pas le nom. Une ligne par couple nom + valeur : un même nom peut mener à
-- plusieurs adresses.
--
-- Ni l'adresse IPAM ni la machine ne sont stockées ici : elles se déduisent de `target` à
-- la lecture (web/store.py). Une adresse ajoutée à l'IPAM, ou supprimée, se voit ainsi
-- tout de suite, sans attendre un passage du collecteur.
--
-- Les trois dates d'usage vont ensemble : sans savoir depuis quand on observe un nom et
-- jusqu'à quand, « aucune requête » ne distingue pas un nom inutile d'un nom non mesuré.

CREATE TABLE dns (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    uid            TEXT NOT NULL UNIQUE,
    name           TEXT NOT NULL,
    type           INTEGER REFERENCES option(id) ON DELETE SET NULL,
    target         TEXT,
    ttl            INTEGER,
    last_query     TEXT,
    observed_since TEXT,
    last_check     TEXT,
    last_seen      TEXT,
    notes          TEXT
);

CREATE INDEX dns_name ON dns(name);

CREATE TABLE dns_application (
    dns_id         INTEGER NOT NULL REFERENCES dns(id) ON DELETE CASCADE,
    application_id INTEGER NOT NULL REFERENCES application(id) ON DELETE CASCADE,
    PRIMARY KEY (dns_id, application_id)
);

CREATE TRIGGER dns_menage AFTER DELETE ON dns BEGIN
    DELETE FROM choix WHERE tab = 'dns' AND ligne_id = OLD.id;
    DELETE FROM valeur_perso WHERE ligne_id = OLD.id
        AND champ_id IN (SELECT id FROM champ_perso WHERE tab = 'dns');
END;

INSERT OR IGNORE INTO option (tab, champ, valeur, couleur, ordre) VALUES
    ('dns', 'Type', 'A', 'blue', 1), ('dns', 'Type', 'AAAA', 'cyan', 2),
    ('dns', 'Type', 'CNAME', 'purple', 3);

-- Les cartes réseau des machines, et l'usage de chacune.
--
-- Une machine présente dans plusieurs VLAN contourne le pare-feu : ce n'est admissible que
-- si chaque patte a une raison d'être, écrite (`usage`). L'identifiant contient l'adresse
-- MAC : une carte remplacée, ou un vmid réattribué, n'hérite pas de l'usage d'une autre.
--
-- Les adresses sont gardées en texte et reliées à l'IPAM à la lecture, comme la cible d'un
-- enregistrement DNS (web/store.py).

CREATE TABLE interface (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    uid       TEXT NOT NULL UNIQUE,
    name      TEXT,
    node_id   INTEGER REFERENCES node(id) ON DELETE CASCADE,
    device    TEXT,
    mac       TEXT,
    bridge    TEXT,
    tag       TEXT,
    addresses TEXT,
    usage     TEXT,
    last_seen TEXT
);

CREATE INDEX interface_node ON interface(node_id);

CREATE TRIGGER interface_menage AFTER DELETE ON interface BEGIN
    DELETE FROM choix WHERE tab = 'interface' AND ligne_id = OLD.id;
    DELETE FROM valeur_perso WHERE ligne_id = OLD.id
        AND champ_id IN (SELECT id FROM champ_perso WHERE tab = 'interface');
END;

-- Hors Proxmox, aucune carte n'est relevée : l'adresse saisie en tient lieu, et porte
-- l'usage elle-même.
ALTER TABLE ipam ADD COLUMN usage TEXT;

-- `ipam.hostname` et `ipam.fqdn` ne sont plus ni lus ni écrits : les noms se déduisent des
-- enregistrements DNS. Les colonnes restent, pour qu'un retour à la version précédente
-- retrouve une base qu'elle sait lire.

-- Un hôte Docker à une seule adresse connue était joint par celle-ci. Ses autres adresses
-- vont apparaître : sans la désigner, il serait désormais joint par son nom.
UPDATE node SET docker_ip_id = (SELECT i.id FROM ipam i WHERE i.node_id = node.id)
WHERE docker_ip_id IS NULL
  AND (SELECT count(*) FROM ipam i WHERE i.node_id = node.id) = 1
  AND EXISTS (SELECT 1 FROM choix c JOIN option o ON o.id = c.option_id
              WHERE c.tab = 'node' AND c.champ = 'Roles' AND c.ligne_id = node.id
                AND lower(o.valeur) = 'docker');

-- Le lien entre un nom DNS et une application devient une saisie. Ceux que la console
-- déduisait jusqu'ici de l'URL sont repris une fois, selon la même règle : le nom exact,
-- sinon le joker le plus proche, parmi les enregistrements encore vus sur Pi-hole.
INSERT OR IGNORE INTO dns_application (dns_id, application_id)
WITH urls(app, u) AS (
    SELECT id, lower(trim(url)) FROM application UNION ALL
    SELECT id, lower(trim(url_2)) FROM application
), sans_schema(app, u) AS (
    SELECT app, replace(replace(substr(u, instr(u, '://') + 3), '?', '/'), '#', '/') || '/'
    FROM urls WHERE instr(u, '://') > 0
), autorite(app, u) AS (
    SELECT app, substr(u, 1, instr(u, '/') - 1) FROM sans_schema
), sans_compte(app, u) AS (
    SELECT app, substr(u, instr(u, '@') + 1) || ':' FROM autorite
), hotes(app, hote) AS (
    SELECT DISTINCT app, rtrim(substr(u, 1, instr(u, ':') - 1), '.') FROM sans_compte
), actifs(id, name) AS (
    SELECT id, lower(name) FROM dns
    WHERE last_seen IS NULL
       OR julianday(last_seen) >= (SELECT max(julianday(last_seen)) FROM dns) - 1.5 / 24
), candidats(app, hote, id, rang) AS (
    SELECT h.app, h.hote, a.id, 1000 FROM hotes h JOIN actifs a ON a.name = h.hote
    UNION ALL
    SELECT h.app, h.hote, a.id, length(a.name) FROM hotes h JOIN actifs a
        ON substr(a.name, 1, 2) = '*.' AND length(h.hote) >= length(a.name)
       AND substr(h.hote, 1 - length(a.name)) = substr(a.name, 2)
)
SELECT c.id, c.app FROM candidats c
WHERE c.rang = (SELECT max(d.rang) FROM candidats d WHERE d.app = c.app AND d.hote = c.hote);

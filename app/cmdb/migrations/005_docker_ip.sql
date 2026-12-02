-- L'adresse à laquelle le collecteur joint le socket-proxy Docker d'un hôte.
--
-- Il construisait jusqu'ici l'URL à partir du nom du nœud (`http://{Name}{DNS_SUFFIX}:2375`),
-- en supposant que le nom dans la CMDB est aussi un nom DNS. C'est faux pour une machine
-- saisie à la main (un Mac Mini nommé à notre façon), et inutile : l'IPAM connaît déjà ses
-- adresses. Une machine qui en a plusieurs (une par VLAN) n'expose le proxy que sur une
-- seule, celle du VLAN de management : c'est celle-ci qu'on désigne, parmi les adresses
-- rattachées au nœud. Une adresse supprimée ramène simplement à la règle par défaut.

ALTER TABLE node ADD COLUMN docker_ip_id INTEGER REFERENCES ipam(id) ON DELETE SET NULL;

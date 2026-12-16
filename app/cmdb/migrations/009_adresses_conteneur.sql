-- L'adresse propre d'un conteneur (macvlan, ipvlan) : il est présent sur le réseau comme une
-- machine, et son hôte l'est avec lui dans ce VLAN. Gardée en texte et reliée à l'IPAM à la
-- lecture, comme celles d'une interface (web/store.py).
ALTER TABLE container ADD COLUMN addresses TEXT;

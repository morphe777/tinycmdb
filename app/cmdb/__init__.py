"""Stockage de TinyCMDB : une base SQLite, partagée par le collecteur et la console.

Ce paquet est le seul à connaître SQL. Le collecteur et la console lui parlent en
« lignes » — des dictionnaires indexés par le nom des champs (`Name`, `Parent_host`,
`Application - Stack`…) : les gabarits, le graphe de `web/store.py` et les règles de
réconciliation du collecteur ne dépendent ainsi pas du stockage.
"""

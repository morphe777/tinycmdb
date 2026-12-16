-- Les CVE qu'une mise à jour peut faire disparaître, à côté du total.
--
-- `cve_critical` et `cve_high` comptent aussi les failles sans correctif publié, devant
-- lesquelles il n'y a rien à faire : elles noyaient celles qui en ont un. NULL, et non 0,
-- tant que Trivy n'est pas repassé : « pas encore mesuré » n'est pas « rien à corriger ».

ALTER TABLE image ADD COLUMN cve_critical_fixable INTEGER;
ALTER TABLE image ADD COLUMN cve_high_fixable INTEGER;

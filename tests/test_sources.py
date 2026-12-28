"""Ce que le collecteur tire des réponses de Proxmox et de Docker (collector/sources/)."""

import pytest


def couverture(invites, *jobs):
    """{vmid: sauvegardé ?} pour ces invités et ces jobs vzdump."""
    from collector.sources import proxmox
    pools = {i.get("pool") for i in invites}
    return {i["vmid"]: proxmox._is_backed_up(i, proxmox._jobs_actifs(jobs), pools) for i in invites}


A = {"vmid": 101, "node": "hv1", "pool": "prod"}
B = {"vmid": 102, "node": "hv2"}


@pytest.mark.parametrize("jobs, attendu", [
    ([{"all": 1}], (True, True)),
    ([{"all": 1, "node": "hv1"}], (True, False)),
    ([{"pool": "prod"}], (True, False)),
    ([{"all": 1, "exclude": "101"}, {"vmid": "101;102"}], (True, True)),
    ([{"all": 1, "exclude": "101"}], (False, True)),
    ([{"all": 1, "enabled": 0}], (False, False)),
    ([{"pool": "invisible"}], (None, None)),
    ([{"pool": "invisible"}, {"vmid": "102"}], (None, True)),
    ([], (False, False)),
])
def test_sauvegarde_calculee_job_par_job_comme_vzdump(jobs, attendu):
    assert tuple(couverture([A, B], *jobs).values()) == attendu


@pytest.mark.parametrize("lu, usure", [(98, 2), ("100", 0), (99.5, 0), ("N/A", None), (None, None), (-3, 100)])
def test_usure_d_un_disque_et_non_vie_restante(lu, usure):
    """Proxmox publie sous « wearout » la vie restante."""
    from collector.sources import materiel
    [disque] = materiel.composants_disques("hv1", [{"devpath": "/dev/sda", "wearout": lu}])
    assert disque["fields"]["Wearout"] == usure


@pytest.mark.parametrize("octets, attendu", [(512 << 20, 0.5), (2 << 30, 2), (33500000000, 31.2), (None, None)])
def test_memoire_au_dixieme_de_go(octets, attendu):
    from collector.sources import proxmox
    lu = proxmox._bytes_to_gb(octets, 1)
    assert lu == attendu and type(lu) is type(attendu)

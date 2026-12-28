"""Parcours clés, dans un vrai navigateur (Playwright). Sautés si Chromium n'est pas installé :
`.venv/bin/python -m playwright install chromium`. À jouer avant chaque version."""

import os
import random
import socket
import subprocess
import sys
import time

import pytest

from conftest import APP, remplir

playwright = pytest.importorskip("playwright.sync_api")

PAGES = ("/", "/infra", "/securite", "/applications", "/stacks", "/ipam", "/dns", "/materiel", "/etat",
         "/recherche?q=demo", "/noeud/2", "/noeud/2?edition=1", "/vlan/1", "/admin", "/admin/listes",
         "/admin/jetons", "/admin/journal", "/admin/sauvegardes")


@pytest.fixture(scope="module")
def navigateur():
    with playwright.sync_playwright() as p:
        try:
            chromium = p.chromium.launch()
        except playwright.Error as exc:
            if os.environ.get("CI"):  # avant une publication, rien ne se saute en silence
                raise
            pytest.skip(f"Chromium absent : {exc.message.splitlines()[0]}")
        yield chromium
        chromium.close()


@pytest.fixture
def adresse(depot, tmp_path):
    """La console, servie pour de bon sur une base de démonstration."""
    from datetime import UTC, datetime
    remplir(depot, datetime.now(UTC).isoformat())
    prise = socket.socket()
    prise.bind(("127.0.0.1", 0))
    port = prise.getsockname()[1]
    prise.close()
    service = subprocess.Popen(
        [sys.executable, "-B", "-m", "uvicorn", "web.main:app", "--host", "127.0.0.1", "--port", str(port)],
        cwd=APP, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        env={**os.environ, "TINYCMDB_DB": str(depot.chemin), "SIGNAL_DIR": str(tmp_path),
             "WEB_FAVICON_DISCOVERY": "false"})
    try:
        for _ in range(100):
            with socket.socket() as essai:
                if essai.connect_ex(("127.0.0.1", port)) == 0:
                    break
            time.sleep(0.1)
        yield f"http://127.0.0.1:{port}"
    finally:
        service.terminate()
        service.wait(10)


@pytest.fixture
def page(navigateur, adresse):
    contexte = navigateur.new_context(base_url=adresse, viewport={"width": 1300, "height": 850})
    contexte.set_default_timeout(5000)
    onglet, erreurs = contexte.new_page(), []
    onglet.on("pageerror", lambda e: erreurs.append(str(e)))
    yield onglet
    contexte.close()
    assert erreurs == []


def test_creer_modifier_retrouver_puis_supprimer_une_application(page):
    page.goto("/applications")
    page.click("a.bouton[data-nouvelle]")
    page.fill("dialog[open] [name='champ.Name']", "Photothèque")
    page.click("dialog[open] button[type=submit]")
    page.wait_for_selector("text=Ligne créée")
    page.click(".icone-action")
    page.fill("[name='champ.Notes']", "Notes d'essai")
    page.click(".barre-form button[type=submit]")
    page.wait_for_selector("text=1 champ enregistré")
    page.goto("/recherche?q=phototheque")
    page.click(".resultats a:has-text('Photothèque')")
    page.click(".gestes > summary")
    page.check(".gestes input[name=confirme]")
    page.click(".gestes button:has-text('Supprimer')")
    page.wait_for_url("**/applications")
    assert page.locator("text=Photothèque").count() == 0


@pytest.mark.parametrize("chemin", ["/ipam?nouveau=1", "/infra?nouveau=1", "/materiel?nouveau=cpu"])
def test_echap_ferme_la_fenetre_et_recharger_ne_la_rouvre_pas(page, chemin):
    page.goto(chemin)
    assert page.locator("dialog[open]").count() == 1
    page.keyboard.press("Escape")
    page.wait_for_url("**" + chemin.split("?")[0])
    page.reload()
    assert page.locator("dialog[open]").count() == 0


def test_echap_pendant_une_modification(page):
    questions = []
    page.on("dialog", lambda d: (questions.append(d.message), d.dismiss()))
    page.goto("/noeud/2?edition=1")
    page.locator(".combo-declencheur").first.click()
    page.keyboard.press("Escape")  # ferme la liste, pas la modification
    assert "edition=1" in page.url and questions == []
    page.fill("[name='champ.notes']", "à garder")
    page.keyboard.press("Escape")
    assert len(questions) == 1 and page.input_value("[name='champ.notes']") == "à garder"


def test_echap_apres_un_refus_ne_perd_pas_la_saisie(page):
    questions = []
    page.on("dialog", lambda d: (questions.append(d.message), d.dismiss()))
    page.goto("/application/1?edition=1")
    page.fill("[name='champ.Notes']", "longue saisie")
    page.eval_on_selector("[name='champ.URL']", "e => { e.type = 'text'; e.value = 'x'; e.form.noValidate = true; }")
    page.click(".barre-form button[type=submit]")
    page.wait_for_selector(".alerte-form")
    page.keyboard.press("Escape")
    assert len(questions) == 1 and page.input_value("[name='champ.Notes']") == "longue saisie"


@pytest.mark.parametrize("raccourci", ["Control+k", "bouton"])
def test_recherche_rapide_au_clavier(page, raccourci):
    """Ouvrir, taper, descendre, valider ; Échap ferme et rend la main au même endroit."""
    page.goto("/applications")
    if raccourci == "bouton":
        page.click("button.recherche-raccourci")
    else:
        page.focus("a.bouton[data-nouvelle]")
        page.keyboard.press(raccourci)
    boite = page.locator("dialog.rapide[open]")
    boite.wait_for()
    centre = boite.evaluate("e => { const r = e.getBoundingClientRect(); return r.left + r.width / 2; }")
    assert abs(centre - 650) < 10
    page.keyboard.type("vm")
    boite.locator("[role=option]").first.wait_for()
    assert boite.locator("[role=option][aria-selected=true]").count() == 1
    page.keyboard.press("Escape")
    boite.wait_for(state="detached")
    if raccourci == "Control+k":
        assert page.evaluate("document.activeElement.hasAttribute('data-nouvelle')")
        page.keyboard.press(raccourci)
        boite.wait_for()
        assert page.input_value("dialog.rapide input") == ""
        page.keyboard.type("vm")
        boite.locator("[role=option]").first.wait_for()
        cible = boite.locator("[role=option]").first.get_attribute("href")
        page.keyboard.press("ArrowDown")
        page.keyboard.press("ArrowUp")
        page.keyboard.press("Enter")
        page.wait_for_url("**" + cible)


def test_recherche_rapide_derniere_frappe_seule_affichee(page):
    """Une réponse lente à une frappe précédente ne remplace pas la bonne."""
    page.route("**/recherche/rapide?q=vm", lambda r: (time.sleep(0.6), r.continue_()))
    page.goto("/")
    page.keyboard.press("Control+k")
    page.fill("dialog.rapide input", "vm")
    page.wait_for_timeout(250)
    page.fill("dialog.rapide input", "zzzz")
    page.wait_for_timeout(1200)
    assert "Aucune correspondance" in page.inner_text("dialog.rapide")


def test_documentation_de_l_api_affichee_sans_reseau_externe(page):
    demandes = []
    page.on("request", lambda r: demandes.append(r.url))
    page.goto("/api/v1/docs")
    page.wait_for_selector("text=/recherche")
    origine = page.evaluate("location.origin")
    assert not [u for u in demandes if not u.startswith((origine, "data:"))]


@pytest.mark.parametrize("valeurs", [
    ["1.9.0", "1.10.0", "1.25", "3.9-slim", "3.14-slim", "latest"], ["1 Go", "8 Go", "12 Go", "128 Go"],
    ["0/4", "3/9", "3/12", "12/0"], ["198.18.2.9", "198.18.10.1", "198.18.20.2", "198.18.20.11"],
    ["02:00:00:00:00:09", "02:00:00:00:00:0A", "02:00:00:00:00:10", "0A:00:00:00:00:01"],
    ["0000:00:02.0", "0000:01:00.0", "0000:01:00.1", "0000:0a:00.0", "0000:10:00.0"],
    ["2026-01-31", "2026-12-28", "jamais"], ["1", "2", "10", "—"], ["pve2", "pve10"]])
def test_tri_d_une_colonne_puis_retour_a_l_ordre_d_origine(page, valeurs):
    melange = random.Random(3).sample(valeurs, len(valeurs))
    page.goto("/")
    page.set_content("<table class=tbl><thead><tr><th>C</th></tr></thead><tbody>"
                     + "".join(f"<tr><td>{v}</td></tr>" for v in melange) + "</tbody></table>")
    page.add_script_tag(path=str(APP / "web/static/console.js"))
    lire = lambda: page.locator("tbody td").all_text_contents()
    page.click(".tri-entete")
    assert lire() == valeurs
    page.click(".tri-entete")
    page.click(".tri-entete")
    assert lire() == melange


def test_i5_infobulle_au_clavier_comme_a_la_souris(page):
    page.goto("/noeud/2")
    assert page.locator("[title]").count() == 0
    page.locator(".icone-action").first.focus()
    assert page.locator(".bulle").inner_text() == "Modifier les champs manuels"
    page.keyboard.press("Escape")
    assert not page.locator(".bulle").is_visible()


def test_telephone_rien_ne_deborde(navigateur, adresse):
    contexte = navigateur.new_context(base_url=adresse, viewport={"width": 375, "height": 812},
                                      is_mobile=True, has_touch=True)
    page = contexte.new_page()
    for chemin in PAGES:
        page.goto(chemin)
        debordent = page.evaluate("""() => [...document.querySelectorAll("main *, header *")].filter(e => {
            if (document.documentElement.scrollWidth <= 375 || e.getBoundingClientRect().right <= 376) return false;
            for (let x = e.parentElement; x; x = x.parentElement)
                if (/auto|scroll|hidden/.test(getComputedStyle(x).overflowX)) return false;
            return true;
        }).map(e => e.outerHTML.slice(0, 120))""")
        assert debordent == [], chemin
        petits = page.eval_on_selector_all(
            "input:not([type=hidden]):not([type=checkbox]), select, textarea",
            "l => l.filter(e => e.checkVisibility() && parseFloat(getComputedStyle(e).fontSize) < 16).length")
        assert petits == 0, chemin
    contexte.close()


def test_l7_nouveautes_en_fenetre_et_nouvelle_version_annoncee(page):
    page.goto("/")
    page.click(".pied-version")
    page.wait_for_selector("dialog[open] .nouveautes")
    page.keyboard.press("Escape")
    page.wait_for_selector("dialog[open]", state="detached")
    page.route("**/version", lambda r: r.fulfill(body="99.0.0", content_type="text/plain"))
    page.evaluate("document.dispatchEvent(new Event('visibilitychange'))")
    assert page.wait_for_selector(".pied-nouvelle").inner_text() == "Nouvelle version : recharger"

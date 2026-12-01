"""Páginas públicas para buscadores y asistentes de IA (portada, lecciones, robots, sitemap, llms.txt)."""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET

import pytest

from api.controllers.public import lessons
from sast.rules.registry import default_ruleset

from .conftest import ORIGIN


@pytest.fixture
def web(app):
    return app.test_client()


def _jsonld(html: str) -> dict:
    m = re.search(r'<script type="application/ld\+json">(.*?)</script>', html, re.S)
    assert m, "falta el JSON-LD"
    return json.loads(m.group(1))


def _types(data: dict) -> set[str]:
    return {n["@type"] for n in data["@graph"]}


def test_home_without_session_is_a_crawlable_landing(web):
    r = web.get("/", base_url=ORIGIN)
    html = r.get_data(as_text=True)
    assert r.status_code == 200 and r.mimetype == "text/html"
    assert "<h1>Aprende a corregir las vulnerabilidades de tu código</h1>" in html
    assert '<meta name="description"' in html and f'<link rel="canonical" href="{ORIGIN}/">' in html
    assert 'property="og:image"' in html and "noindex" not in html
    assert _types(_jsonld(html)) == {"WebSite", "SoftwareApplication"}
    assert html.count('href="/aprende/') == len(default_ruleset().ids)  # enlaza todas las lecciones


def test_home_with_session_goes_to_the_app(web):
    web.set_cookie("__Host-sast_session", "x", domain="sast.test", secure=True)
    r = web.get("/", base_url=ORIGIN)
    assert r.status_code == 302 and r.headers["Location"].endswith("/login")  # sin la web compilada en pruebas


def test_every_rule_has_a_lesson_with_its_content(web):
    assert len(lessons()) == len(default_ruleset().ids)
    for x in lessons():
        r = web.get(f"/aprende/{x['slug']}", base_url=ORIGIN)
        html = r.get_data(as_text=True)
        assert r.status_code == 200, x["slug"]
        assert html.count("<h1>") == 1 and "Cómo corregirla" in html
        assert f'<link rel="canonical" href="{ORIGIN}/aprende/{x["slug"]}">' in html
        data = _jsonld(html)
        assert _types(data) == {"WebSite", "TechArticle", "BreadcrumbList"}
        art = next(n for n in data["@graph"] if n["@type"] == "TechArticle")
        assert art["headline"] == x["title"] and art["dateModified"]


def test_lesson_escapes_code_examples(web):
    html = web.get("/aprende/py-xss", base_url=ORIGIN).get_data(as_text=True)
    assert "<script>alert" not in html  # los ejemplos se muestran como texto


def test_unknown_lesson_is_404(web):
    assert web.get("/aprende/no-existe", base_url=ORIGIN).status_code == 404


def test_robots_sitemap_and_llms(web):
    robots = web.get("/robots.txt", base_url=ORIGIN)
    assert robots.mimetype == "text/plain"
    text = robots.get_data(as_text=True)
    assert "Disallow: /api/" in text and "Disallow: /proyectos" in text and f"Sitemap: {ORIGIN}/sitemap.xml" in text
    sm = web.get("/sitemap.xml", base_url=ORIGIN)
    assert sm.mimetype == "application/xml"
    locs = [e.text for e in ET.fromstring(sm.data).iter("{http://www.sitemaps.org/schemas/sitemap/0.9}loc")]
    assert locs[:2] == [f"{ORIGIN}/", f"{ORIGIN}/aprende"] and len(locs) == 2 + len(lessons())
    for loc in locs:  # todo lo del sitemap responde 200
        assert web.get(loc.removeprefix(ORIGIN) or "/", base_url=ORIGIN).status_code == 200
    llms = web.get("/llms.txt", base_url=ORIGIN).get_data(as_text=True)
    assert llms.startswith("# SAST Studio") and f"{ORIGIN}/aprende/py-sql-injection" in llms


def test_spa_routes_and_404(tmp_path, app):
    from api.controllers.spa import register_spa

    (tmp_path / "index.html").write_text("<html>spa</html>", encoding="utf-8")
    app.config["SETTINGS"] = app.config["SETTINGS"].model_copy(update={"spa_dir": str(tmp_path)})
    register_spa(app)
    c = app.test_client()
    assert c.get("/proyectos/123", base_url=ORIGIN).status_code == 200
    assert c.get("/login", base_url=ORIGIN).status_code == 200
    r = c.get("/esto-no-existe", base_url=ORIGIN)
    assert r.status_code == 404 and b"spa" in r.data  # la SPA muestra su página «no existe»
    assert c.get("/assets/falta.js", base_url=ORIGIN).status_code == 404

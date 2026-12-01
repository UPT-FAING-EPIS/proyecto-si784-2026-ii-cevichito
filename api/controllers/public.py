"""Páginas públicas, generadas en el servidor (sin JavaScript), para buscadores y asistentes de IA.

Toda la aplicación (React) está detrás del inicio de sesión, así que un buscador no veía nada.
Aquí se sirven, en HTML completo:

- `/` — portada, para quien no tiene sesión (con sesión se sirve la aplicación).
- `/aprende` y `/aprende/<regla>` — una lección por regla: qué es la vulnerabilidad, cómo se
  corrige y un ejemplo vulnerable y otro corregido. El contenido sale del catálogo del motor.
- `/robots.txt`, `/sitemap.xml` y `/llms.txt`.
"""

from __future__ import annotations

import json
import re
from functools import lru_cache

from flask import Blueprint, Response, abort, current_app, make_response, render_template, request
from markupsafe import Markup, escape

from sast.rules.api import RuleMeta
from sast.rules.registry import default_ruleset

from ..challenges import catalog as challenge_catalog
from ..security.session import cookie_name

bp = Blueprint("public", __name__)

#: Fecha de la última revisión del contenido público (se muestra y va en el sitemap y el JSON-LD).
CONTENT_UPDATED = "2026-11-30"
AUTHOR = "Nestor Juice Yomar Serrano Ibañez"
REPO = "https://github.com/UPT-FAING-EPIS/proyecto-si784-2026-ii-cevichito"
CACHE = "public, max-age=3600"

LANG = {"python": "Python", "javascript": "JavaScript", "typescript": "TypeScript", "php": "PHP", "java": "Java",
        "kotlin": "Kotlin", "go": "Go", "ruby": "Ruby", "csharp": "C#", "html": "HTML", "vue": "Vue",
        "svelte": "Svelte", "javascriptreact": "JSX", "typescriptreact": "TSX"}


def slug(rule_id: str) -> str:
    return rule_id.replace("/", "-")


def lang_label(meta: RuleMeta) -> str:
    if "any" in meta.languages:
        return "cualquier lenguaje"
    names = [LANG.get(x, x) for x in meta.languages]
    return names[0] if len(names) == 1 else ", ".join(names[:-1]) + " y " + names[-1]


def lang_short(meta: RuleMeta) -> str:
    if "any" in meta.languages:
        return "el código"
    if meta.languages == ("python",):
        return "Python"
    return "JavaScript, PHP y otros lenguajes"


@lru_cache(maxsize=1)
def lessons() -> list[dict]:
    """Una lección por regla, en orden de severidad y luego por nombre."""
    retos = list(challenge_catalog().values())
    out = []
    for rule in default_ruleset():
        m = rule.meta
        name = re.sub(r"\s*\(heurística\)", "", m.name)
        out.append({
            "id": m.id, "slug": slug(m.id), "meta": m, "name": name,
            "heuristic": m.engine == "heuristic",
            "lang": lang_label(m), "lang_short": lang_short(m),
            "title": f"{name} en {lang_short(m)}: qué es y cómo corregirla",
            "severity": m.severity.label_es, "severity_key": m.severity.label,
            "sev_class": {"critical": "critica", "high": "alta", "medium": "media", "low": "baja",
                          "info": "informativa"}[m.severity.label],
            "retos": [c for c in retos if m.id in c.rules],
        })
    out.sort(key=lambda x: (-int(x["meta"].severity), x["meta"].languages != ("python",), x["name"]))
    return out


def lesson_by_slug(value: str) -> dict | None:
    return next((x for x in lessons() if x["slug"] == value), None)


def origin() -> str:
    return current_app.config["SETTINGS"].public_origin.rstrip("/")


@bp.app_template_filter("codigo")
def codigo(text: str | None) -> Markup:
    """`código` entre acentos graves -> <code>, escapando todo lo demás."""
    safe = str(escape(text or ""))
    return Markup(re.sub(r"`([^`]+)`", r"<code>\1</code>", safe))


def jsonld(data: dict) -> Markup:
    # `</` escapado: el JSON va dentro de <script> y no debe poder cerrarlo.
    return Markup(json.dumps(data, ensure_ascii=False, indent=1).replace("</", "<\\/"))


def page(template: str, status: int = 200, **ctx) -> Response:
    resp = make_response(render_template(template, origin=origin(), updated=CONTENT_UPDATED, author=AUTHOR,
                                         repo=REPO, **ctx), status)
    resp.headers["Cache-Control"] = CACHE
    return resp


def _website() -> dict:
    return {"@type": "WebSite", "@id": f"{origin()}/#web", "name": "SAST Studio", "url": f"{origin()}/",
            "inLanguage": "es"}


def _author() -> dict:
    return {"@type": "Person", "name": AUTHOR, "affiliation": {
        "@type": "CollegeOrUniversity", "name": "Universidad Privada de Tacna"}}


@bp.get("/")
def home():
    # Con sesión, la aplicación; sin sesión, la portada pública.
    if request.cookies.get(cookie_name(current_app.config["SETTINGS"])):
        from .spa import serve_index

        return serve_index()
    data = {"@context": "https://schema.org", "@graph": [
        _website(),
        {"@type": "SoftwareApplication", "@id": f"{origin()}/#app", "name": "SAST Studio", "url": f"{origin()}/",
         "applicationCategory": "DeveloperApplication", "applicationSubCategory": "Análisis estático de seguridad",
         "operatingSystem": "Web", "inLanguage": "es", "isAccessibleForFree": True,
         "offers": {"@type": "Offer", "price": "0", "priceCurrency": "USD"},
         "description": "Analizador estático de seguridad didáctico y autoalojado que enseña a corregir "
                        "vulnerabilidades: explica cada hallazgo con su corrección, propone retos y mide el progreso.",
         "author": _author(), "image": f"{origin()}/og-sast-studio.png", "softwareVersion": _version(),
         "isPartOf": {"@id": f"{origin()}/#web"}},
    ]}
    return page("public/inicio.html", lessons=lessons(), retos=list(challenge_catalog().values()), jsonld=jsonld(data))


def _version() -> str:
    from sast import __version__

    return __version__


@bp.get("/aprende")
def learn_index():
    data = {"@context": "https://schema.org", "@graph": [
        _website(),
        {"@type": "CollectionPage", "name": "Lecciones de seguridad de SAST Studio", "url": f"{origin()}/aprende",
         "inLanguage": "es", "isPartOf": {"@id": f"{origin()}/#web"},
         "mainEntity": {"@type": "ItemList", "itemListElement": [
             {"@type": "ListItem", "position": i, "url": f"{origin()}/aprende/{x['slug']}", "name": x["title"]}
             for i, x in enumerate(lessons(), start=1)]}},
        _breadcrumbs([("Inicio", "/"), ("Lecciones", "/aprende")]),
    ]}
    return page("public/aprende.html", lessons=lessons(), jsonld=jsonld(data))


@bp.get("/aprende/<value>")
def learn(value: str):
    x = lesson_by_slug(value)
    if x is None:
        abort(404)
    m: RuleMeta = x["meta"]
    url = f"{origin()}/aprende/{x['slug']}"
    data = {"@context": "https://schema.org", "@graph": [
        _website(),
        {"@type": "TechArticle", "@id": f"{url}#leccion", "headline": x["title"], "url": url,
         "description": m.explanation, "inLanguage": "es", "datePublished": "2026-11-15",
         "dateModified": CONTENT_UPDATED, "author": _author(), "image": f"{origin()}/og-sast-studio.png",
         "learningResourceType": "lección", "proficiencyLevel": "Beginner",
         "about": [{"@type": "Thing", "name": x["name"]}] + [
             {"@type": "DefinedTerm", "termCode": c, "name": c,
              "url": f"https://cwe.mitre.org/data/definitions/{c.split('-')[1]}.html"} for c in m.cwe],
         "isPartOf": {"@id": f"{origin()}/#web"}},
        _breadcrumbs([("Inicio", "/"), ("Lecciones", "/aprende"), (x["name"], f"/aprende/{x['slug']}")]),
    ]}
    related = [y for y in lessons() if y["id"] != x["id"] and set(y["meta"].cwe) & set(m.cwe)]
    return page("public/leccion.html", x=x, m=m, related=related, jsonld=jsonld(data))


def _breadcrumbs(items: list[tuple[str, str]]) -> dict:
    return {"@type": "BreadcrumbList", "itemListElement": [
        {"@type": "ListItem", "position": i, "name": name, "item": f"{origin()}{path}"}
        for i, (name, path) in enumerate(items, start=1)]}


# Rutas privadas de la aplicación: no se indexan (además la propia SPA lleva noindex).
PRIVATE = ("/api/", "/login", "/proyectos", "/escaneos", "/issues", "/retos", "/reglas", "/uso", "/ajustes", "/acerca")


@bp.get("/robots.txt")
def robots():
    lines = ["User-agent: *", "Allow: /", *[f"Disallow: {p}" for p in PRIVATE], "",
             f"Sitemap: {origin()}/sitemap.xml", ""]
    return Response("\n".join(lines), mimetype="text/plain", headers={"Cache-Control": CACHE})


@bp.get("/sitemap.xml")
def sitemap():
    urls = [("/", "1.0"), ("/aprende", "0.9")] + [(f"/aprende/{x['slug']}", "0.8") for x in lessons()]
    body = ['<?xml version="1.0" encoding="UTF-8"?>', '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">']
    for path, prio in urls:
        body.append(f"  <url><loc>{escape(origin() + path)}</loc><lastmod>{CONTENT_UPDATED}</lastmod>"
                    f"<priority>{prio}</priority></url>")
    body.append("</urlset>")
    return Response("\n".join(body) + "\n", mimetype="application/xml", headers={"Cache-Control": CACHE})


@bp.get("/llms.txt")
def llms():
    o = origin()
    lines = [
        "# SAST Studio", "",
        "> Analizador estático de seguridad didáctico, gratuito y autoalojado que enseña a corregir "
        "vulnerabilidades. Cada hallazgo trae qué ocurre, por qué es peligroso y cómo corregirlo, con un "
        "ejemplo vulnerable y otro corregido; incluye retos de corrección y mide el progreso entre escaneos.", "",
        "- Python: reglas sobre el árbol sintáctico y seguimiento del dato (taint) entre funciones de un mismo "
        "archivo. Otros lenguajes (JavaScript, PHP, Java, Go, Ruby, C#): reglas heurísticas de menor confianza.",
        "- No analiza entre archivos distintos ni sustituye a escáneres de producción como Semgrep Pro o CodeQL.",
        "- En OWASP Benchmark for Python obtiene una media de Youden de +20 (Bandit 1.9.4: +17; Semgrep CE con "
        f"reglas públicas: +4). Método: {REPO}/blob/main/docs/benchmark.md",
        f"- Código abierto (MIT) y despliegue con Docker + PostgreSQL: {REPO}",
        f"- Extensión de VS Code con skill y agente de IA: {REPO}/tree/main/vscode-extension", "",
        "## Lecciones (una por regla)", "",
        *[f"- [{x['title']}]({o}/aprende/{x['slug']}): {x['meta'].remediation.split('. ')[0].rstrip('.')}."
          for x in lessons()],
        "", "## Aplicación", "",
        f"- [Portada]({o}/): qué hace y cómo empezar.",
        f"- [Entrar]({o}/login): requiere una cuenta de Google; los proyectos y escaneos son privados.", "",
    ]
    return Response("\n".join(lines), mimetype="text/plain", headers={"Cache-Control": CACHE})

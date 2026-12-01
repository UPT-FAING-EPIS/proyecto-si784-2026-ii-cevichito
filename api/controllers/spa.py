"""Sirve la SPA compilada desde el mismo origen que la API (decisión D2 de la especificación).

Así la cookie de sesión `__Host-` funciona sin CORS ni cookies de terceros.

`/` lo decide `public.home` (portada sin sesión, aplicación con sesión). Las rutas que no son de
la aplicación devuelven la SPA con estado 404 (no un 200 que los buscadores tomarían como página).
"""

from __future__ import annotations

from pathlib import Path

from flask import Flask, abort, current_app, redirect, send_from_directory

RESERVED = ("api/", "healthz", "readyz")
#: Primer segmento de las rutas de la aplicación React (web/src/App.tsx).
APP_ROUTES = {"login", "proyectos", "escaneos", "issues", "retos", "reglas", "uso", "ajustes", "acerca"}


def _root() -> str | None:
    spa_dir = current_app.config["SETTINGS"].spa_dir
    if not spa_dir or not (Path(spa_dir) / "index.html").is_file():
        return None
    return str(Path(spa_dir).resolve())


def serve_index(status: int = 200):
    root = _root()
    if root is None:
        # Sin la web compilada (pruebas, API sola) se manda al inicio de sesión de la SPA.
        return redirect("/login", code=302) if status == 200 else abort(status)
    resp = send_from_directory(root, "index.html", max_age=0)
    resp.status_code = status
    return resp


def register_spa(app: Flask) -> None:
    if _root_from(app) is None:
        return

    @app.get("/<path:path>", endpoint="spa")
    def spa(path: str):
        if path.startswith(RESERVED):
            abort(404)
        root = _root()
        candidate = Path(root, path)
        if candidate.is_file() and candidate.resolve().is_relative_to(root):
            return send_from_directory(root, path, max_age=31536000 if path.startswith("assets/") else 0)
        if path.startswith("assets/"):
            abort(404)
        return serve_index(200 if path.split("/", 1)[0] in APP_ROUTES else 404)


def _root_from(app: Flask) -> str | None:
    with app.app_context():
        return _root()

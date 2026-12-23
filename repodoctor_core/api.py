"""The web server: a few addresses for the page, and the page itself. It answers only this computer."""

from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from starlette.exceptions import HTTPException

from . import __version__, address, config, redact
from .models import ScanError
from .scanner import Worker
from .store import Store

HOSTS = {f"127.0.0.1:{config.PORT}", f"localhost:{config.PORT}"}
HEADERS = {
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; "
                               "base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "Cache-Control": "no-store",
}


class NewScan(BaseModel):
    address: str


def error(status: int, message: str) -> JSONResponse:
    return JSONResponse({"error": message}, status)


def create(store: Store, worker: Worker, page: Path | None = None) -> FastAPI:
    @asynccontextmanager
    async def life(_):
        worker.start()
        yield
        worker.stop()

    app = FastAPI(title="RepoDoctor Core", docs_url=None, redoc_url=None, openapi_url=None, lifespan=life)

    @app.middleware("http")
    async def guard(request: Request, answer):
        # Any website can send requests to a server on this computer. These three rules keep them out.
        if request.headers.get("host") not in HOSTS:
            return error(400, f"Open RepoDoctor at http://{config.HOST}:{config.PORT}.")
        foreign = request.headers.get("sec-fetch-site", "none") not in ("same-origin", "none")
        changes = request.method not in ("GET", "HEAD")
        if changes and request.headers.get("x-repodoctor") != "1" or foreign and request.url.path.startswith("/api/"):
            return error(403, "This request did not come from RepoDoctor.")
        response = await answer(request)
        response.headers.update(HEADERS)
        return response

    @app.exception_handler(RequestValidationError)
    async def invalid(*_):
        return error(422, "This request is not valid.")  # the usual answer would repeat what was sent

    @app.exception_handler(HTTPException)
    async def not_there(_, exc: HTTPException):
        return error(exc.status_code, "There is nothing at this address.")

    def view(scan: int) -> dict | None:
        row = store.get(scan)
        if row and (progress := worker.progress.get(scan)) and row["state"] == "running":
            row["progress"] = progress.view()
        return row

    @app.post("/api/scans", status_code=202)
    def start(body: NewScan):
        try:
            target = address.parse(body.address)
        except ScanError as exc:
            return error(422, exc.message)
        if any(redact.clean(part) != part for part in (target.owner, target.repo, target.branch or "")):
            return error(422, "This address looks like it holds a password or key, so it was not saved.")
        scan = store.add(target, config.MAX_WAITING)
        if scan is None:
            return error(429, "Too many scans are waiting. Try again when one has ended.")
        worker.wake()
        return view(scan)

    @app.get("/api/scans")
    def scans():
        return store.recent()

    @app.get("/api/scans/{scan}")
    def read(scan: int):
        return view(scan) or error(404, "This scan does not exist. It may have been deleted.")

    @app.post("/api/scans/{scan}/cancel")
    def cancel(scan: int):
        row = store.get(scan)
        if row is None:
            return error(404, "This scan does not exist.")
        if row["state"] in ("waiting", "running"):
            worker.cancel(scan)
        return view(scan)

    @app.delete("/api/scans/{scan}", status_code=204)
    def delete(scan: int):
        if not store.delete(scan):
            return error(409, "This scan is still running, or it does not exist.")
        return Response(status_code=204)

    @app.get("/api/status")
    def status():
        missing = [] if worker.tools.git else [{"tool": "Git", "effect": "Nothing can be scanned without it."}]
        for c in worker.checks:
            if c.missing:
                missing.append({"tool": c.tool, "effect": f"{c.missing} The check \"{c.label}\" cannot run."})
        if not worker.tools.gitleaks:
            missing.append({"tool": "Gitleaks", "effect": "Without it, only the most common passwords and keys are found, "
                            "and reports show no code."})
        return {"version": __version__, "missing": missing}

    if page and page.is_dir():
        app.mount("/", StaticFiles(directory=page, html=True))
    return app

"""
Acme Sandwalk — single server.
  • Agents never call this server; they use API Gateway (ingest, config, rescan)
  • Admin views dashboard at / (authenticated with Google SSO)
  • No separate frontend dev server needed — dashboard is built once and served here.
"""
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from contextlib import asynccontextmanager
from pathlib import Path
from fastapi import FastAPI, HTTPException
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import FileResponse, HTMLResponse
from fastapi.staticfiles import StaticFiles

from server.database import init_db
from server.routers import findings, machines, export, rescan, software, settings_admin, impact
from server.routers.auth_google import router as auth_router

DASHBOARD_DIST = Path(__file__).parent.parent / "dashboard" / "dist"


@asynccontextmanager
async def lifespan(app: FastAPI):
    # A failed startup migration must not prevent the service from starting.
    #
    # init_db() opens a connection and, on MySQL, runs three ADD COLUMN
    # migrations that are already applied and individually try/excepted — so in
    # production it is a no-op. But it was called unguarded, so when the
    # database was too loaded to complete the auth handshake, the exception
    # escaped the lifespan handler and the container exited. ECS then restarted
    # it into the same failure, and the deploy could never land: a read-only
    # dashboard was taken down by a migration it did not need to run.
    #
    # Connections are opened per request, so starting without this succeeding
    # costs nothing — requests recover on their own once the DB is reachable.
    try:
        init_db()
        print("Database initialised.")
    except Exception as e:
        print(f"WARNING: init_db() failed at startup, continuing without it: {e}",
              file=sys.stderr)
    if not DASHBOARD_DIST.exists():
        print(
            "WARNING: dashboard/dist/ not found. "
            "Run `cd dashboard && bun run build` to build the admin UI."
        )
    yield


app = FastAPI(
    title="Acme Sandwalk",
    version="1.0.0",
    docs_url=None,      # disable public Swagger UI
    redoc_url=None,
    openapi_url=None,   # the schema listed every route, unauthenticated
    lifespan=lifespan,
)

class ScopedGZip:
    """GZip everything except paths that echo a user-supplied string back
    alongside secret material.

    Compressing a response that contains BOTH attacker-chosen input AND a
    secret leaks the secret through response length — the BREACH attack. The
    guard has to be path-scoped because Starlette's GZipMiddleware is
    all-or-nothing once added to the app.

    /api/impact is excluded because it reflects the caller's `name` parameter
    into a response carrying value_preview, which is exactly that shape.
    """

    def __init__(self, app, minimum_size: int = 1000, exclude: tuple = ()):
        self.app = app
        self.exclude = exclude
        self.gzip = GZipMiddleware(app, minimum_size=minimum_size)

    async def __call__(self, scope, receive, send):
        if scope.get("type") == "http" and scope.get("path", "").startswith(self.exclude):
            return await self.app(scope, receive, send)
        return await self.gzip(scope, receive, send)


# minimum_size=1000 skips tiny responses where gzip overhead is not worth it.
#
# NOTE: /api/findings, /api/scans and /api/export ARE still compressed. An
# earlier comment here claimed they were excluded for BREACH reasons, but
# add_middleware is global and never applied that exclusion — the claim was
# aspirational, not implemented. They are lower risk than /api/impact because
# their filters are enumerated values (status, severity, machine_id) rather
# than a free-text string, so an attacker has little chosen plaintext to work
# with. Excluding them costs real bandwidth on the hottest routes
# (/api/findings?limit=500 is 76 KB gzipped), so that trade-off is left as a
# deliberate open decision rather than changed silently here.
app.add_middleware(ScopedGZip, minimum_size=1000, exclude=("/api/impact",))

# ── Health check (ECS/ALB) ───────────────────────────────────────────────────
@app.get("/health", include_in_schema=False)
def health():
    return {"status": "ok"}

# ── API routes ────────────────────────────────────────────────────────────────
app.include_router(auth_router)
app.include_router(findings.router)    # GET  /api/findings           — admin only
app.include_router(machines.router)    # GET  /api/machines           — admin only
app.include_router(export.router)      # GET  /api/export/*           — admin only
app.include_router(rescan.router)      # POST /api/machines/{id}/rescan — admin; GET /api/rescan/pending — agent
app.include_router(software.router)        # POST /api/inventory — agent; GET /api/software/* — admin
app.include_router(settings_admin.router)  # GET/PUT /api/settings/* — admin only
app.include_router(impact.router)          # GET  /api/impact/lookup — admin only

# ── Serve built dashboard (admin UI) ─────────────────────────────────────────
# Mount after all API routes so /api/* is matched first.
# html=True makes StaticFiles serve index.html for unknown paths (SPA routing).
if DASHBOARD_DIST.exists():
    # Explicit SPA catch-all — serves index.html for all non-API paths so
    # React Router works on direct URL / page refresh.
    @app.get("/{full_path:path}", include_in_schema=False)
    def serve_spa(full_path: str):
        # An unmatched /api or /auth path is a BUG, not a client-side route.
        # Falling through to index.html returns 200 text/html for a typo'd or
        # removed endpoint, so fetch().then(res.json()) throws a parse error and
        # the caller reports a generic failure with no hint of the real cause.
        # That hid two separate bugs on 2026-09-01: a doubled /api/api/ prefix in
        # the client, and a route removed from the server that a smoke test then
        # reported as passing. 404 loudly instead.
        if full_path.startswith(("api/", "auth/")) or full_path in ("api", "auth"):
            raise HTTPException(status_code=404, detail="Not Found")
        index = DASHBOARD_DIST / "index.html"
        # Serve actual static assets directly, fall back to index.html for routes.
        # Resolve to prevent path traversal (e.g. /../../../etc/passwd).
        asset = DASHBOARD_DIST / full_path
        try:
            resolved = asset.resolve()
            if resolved.is_relative_to(DASHBOARD_DIST.resolve()) and resolved.is_file():
                return FileResponse(str(resolved))
        except (ValueError, OSError):
            pass
        return FileResponse(str(index))

    app.mount(
        "/assets",
        StaticFiles(directory=str(DASHBOARD_DIST / "assets")),
        name="assets",
    )
else:
    @app.get("/", include_in_schema=False)
    def no_ui():
        return HTMLResponse(
            "<h2>Dashboard not built.</h2>"
            "<p>Run <code>cd dashboard && bun run build</code> then restart the server.</p>"
        )


if __name__ == "__main__":
    import uvicorn
    port = int(os.getenv("PORT", 8000))
    host = os.getenv("HOST", "0.0.0.0")
    uvicorn.run("server.main:app", host=host, port=port, reload=False)

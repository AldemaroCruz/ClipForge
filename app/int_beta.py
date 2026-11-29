"""Private INT beta API, reachable from the public ClipForge proxy by IAM."""

from contextlib import asynccontextmanager

from fastapi import APIRouter, Depends, FastAPI, HTTPException
from fastapi.responses import FileResponse, JSONResponse
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from starlette.concurrency import run_in_threadpool

from .auth import AuthenticationBoundary, require_access, router as auth_router, settings
from .auth_db import AuthConfigurationError, database_ready, get_engine
from .cloud.caption_styles import router as styles_router
from .cloud.creator_logos import router as logos_router
from .cloud.config import beta_enabled, settings as cloud_settings
from .cloud.migrate import REVISION
from .cloud.migrate_beta import (
    alignment_schema_ready, beta_schema_ready, editorial_schema_ready, logos_schema_ready,
    publication_schema_ready, styles_schema_ready,
)
from .cloud.migrate_project_deletions import project_deletion_schema_ready
from .cloud.migrate_translation import translation_schema_ready
from .cloud.migrate_pauses import pause_schema_ready
from .cloud.migrate_audio_edits import audio_edit_schema_ready
from .cloud.migrate_formats import formats_schema_ready
from .cloud.migrate_progressive import progressive_schema_ready
from .cloud.migrate_person_follow import person_follow_schema_ready
from .cloud.migrate_word_highlight import caption_highlight_schema_ready
from .cloud.pilot import router as pilot_router
from .cloud.router import reconcile_project_cleanups, router as media_router
from .environment import identity
from .int_beta_proxy import PROXY_ORIGIN_HEADER, PUBLIC_HOST, PUBLIC_ORIGIN, STATIC

CLEANUP_PATH = "/internal/project-cleanup"


class TrustedPublicOrigin:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        # The Cloud Run invoker grant limits access to the frontend identity.
        # It supplies this exact header independently of the browser request.
        marker = PROXY_ORIGIN_HEADER.encode("ascii")
        supplied = [value for name, value in scope["headers"] if name == marker]
        # Cloud Scheduler calls the IAM-protected service directly. The
        # public proxy does not route this path and always supplies its marker.
        if scope["method"] == "POST" and scope["path"] == CLEANUP_PATH and not supplied:
            result = await run_in_threadpool(reconcile_project_cleanups)
            await JSONResponse(result, status_code=503 if result["status"] == "pending" else 200)(
                scope, receive, send)
            return
        if supplied != [PUBLIC_ORIGIN.encode("ascii")]:
            await JSONResponse({"detail": "Origen del proxy incorrecto."}, status_code=403)(
                scope, receive, send)
            return
        rewritten = dict(scope, scheme="https", server=(PUBLIC_HOST, 443))
        rewritten["headers"] = [(name, value) for name, value in scope["headers"]
                                if name not in {b"host", marker}]
        rewritten["headers"].append((b"host", PUBLIC_HOST.encode("ascii")))
        await self.app(rewritten, receive, send)


@asynccontextmanager
async def lifespan(application):
    auth = settings()
    cloud = cloud_settings()
    if (identity()["environment"] != "INT" or auth.origin != PUBLIC_ORIGIN
            or not auth.secure or cloud.local_test or not beta_enabled()):
        raise RuntimeError("La API beta requiere el perfil HTTPS de INT.")
    yield


app = FastAPI(title="ClipForge INT beta API", lifespan=lifespan, docs_url=None, redoc_url=None,
              openapi_url=None, redirect_slashes=False)
app.add_middleware(AuthenticationBoundary)
app.add_middleware(TrustedPublicOrigin)
app.include_router(auth_router, dependencies=[Depends(require_access)])
media_gets = {
    "/projects", "/jobs/{job_id}", "/jobs/{job_id}/clips/{filename}", "/jobs/{job_id}/clips.zip", "/jobs/{job_id}/source",
    "/jobs/{job_id}/workspace", "/jobs/{job_id}/exports", "/jobs/{job_id}/exports/{export_id}/files/{filename}",
    "/ai/config", "/jobs/{job_id}/selections/context", "/jobs/{job_id}/selections",
    "/jobs/{job_id}/selections/{run_id}", "/jobs/{job_id}/drafts", "/jobs/{job_id}/drafts/{draft_id}",
    "/jobs/{job_id}/clips/{filename}/captions", "/jobs/{job_id}/clips/{filename}/subtitles/{kind}",
    "/jobs/{project_id}/deletion",
    "/jobs/{job_id}/transcript-selection",
    "/jobs/{job_id}/publication", "/jobs/{job_id}/publication/file",
    "/jobs/{job_id}/subtitle-translations", "/jobs/{job_id}/subtitle-translations/{run_id}",
    "/jobs/{job_id}/pause-reviews", "/jobs/{job_id}/pause-reviews/{review_id}",
    "/jobs/{job_id}/pause-reviews/{review_id}/renders/{render_id}",
    "/jobs/{job_id}/pause-reviews/{review_id}/renders/{render_id}/preview",
    "/jobs/{job_id}/audio-edits", "/jobs/{job_id}/audio-edits/{edit_id}",
    "/jobs/{job_id}/audio-edits/{edit_id}/preview",
    "/jobs/{job_id}/person-follow", "/jobs/{job_id}/person-follow/{follow_id}",
    "/jobs/{job_id}/person-follow/{follow_id}/preview",
}
media_posts = {
    "/jobs/{job_id}/caption-highlight",
    "/jobs/{job_id}/editor/range", "/jobs/{job_id}/editor/exports",
    "/jobs/{job_id}/transcript-selection/prepare", "/jobs/{job_id}/transcript-selection/drafts",
    "/jobs/{job_id}/publication/preview", "/jobs/{job_id}/publication/suggestions", "/jobs/{job_id}/publication/reuse",
    "/jobs/{job_id}/subtitle-translations", "/jobs/{job_id}/subtitle-translations/preview",
    "/jobs/{job_id}/subtitle-translations/{run_id}/draft",
    "/jobs/{job_id}/pause-reviews", "/jobs/{job_id}/pause-reviews/{review_id}/renders",
    "/jobs/{job_id}/pause-reviews/{review_id}/renders/{render_id}/approve",
    "/jobs/{job_id}/audio-edits", "/jobs/{job_id}/audio-edits/{edit_id}/approve",
    "/jobs/{job_id}/person-follow", "/jobs/{job_id}/person-follow/{follow_id}/approve",
    "/jobs/{job_id}/exports/{export_id}/format-draft",
    "/jobs/{job_id}/exports/{export_id}/retry",
    "/jobs/{job_id}/selections/preview", "/jobs/{job_id}/selections",
    "/jobs/{job_id}/selections/{run_id}/candidates/{candidate_id}/draft",
    "/jobs/{job_id}/drafts", "/jobs/{job_id}/drafts/{draft_id}/exports",
    "/jobs/{job_id}/clips/{filename}/captions/retry", "/jobs/{project_id}/deletion",
}
media_puts = {
    "/jobs/{job_id}/drafts/{draft_id}", "/jobs/{job_id}/clips/{filename}/captions", "/jobs/{job_id}/captions",
    "/jobs/{job_id}/publication",
}
media_routes = APIRouter(routes=[
    route for route in media_router.routes
    if ((route.methods == {"GET"} and route.path in media_gets)
        or (route.methods == {"POST"} and route.path in media_posts)
        or (route.methods == {"PUT"} and route.path in media_puts))
])
app.include_router(media_routes, dependencies=[Depends(require_access)])
app.include_router(pilot_router, dependencies=[Depends(require_access)])
app.include_router(styles_router, dependencies=[Depends(require_access)])
app.include_router(logos_router, dependencies=[Depends(require_access)])


@app.get("/", dependencies=[Depends(require_access)])
def home():
    return FileResponse(STATIC / "beta.html")


@app.get("/login")
def login():
    return FileResponse(STATIC / "login.html")


@app.get("/recover")
def recover():
    return FileResponse(STATIC / "recover.html")


@app.get("/account", dependencies=[Depends(require_access)])
def account():
    return FileResponse(STATIC / "account.html")


@app.get("/environment")
def environment():
    return identity()


@app.get("/health")
def health():
    try:
        with get_engine().connect() as connection:
            revisions = connection.execute(text(
                "SELECT revision FROM cloud_schema_migrations ORDER BY revision"
            )).scalars().all()
            if (revisions == [REVISION] and beta_schema_ready(connection)
                    and editorial_schema_ready(connection) and project_deletion_schema_ready(connection)
                    and styles_schema_ready(connection) and logos_schema_ready(connection)
                    and alignment_schema_ready(connection) and publication_schema_ready(connection)
                    and caption_highlight_schema_ready(connection) and translation_schema_ready(connection)
                    and pause_schema_ready(connection)
                    and audio_edit_schema_ready(connection)
                    and formats_schema_ready(connection)
                    and progressive_schema_ready(connection)
                    and person_follow_schema_ready(connection)
                    and database_ready()):
                return {"status": "ok", "profile": "int-beta"}
    except (SQLAlchemyError, AuthConfigurationError):
        raise HTTPException(503, "El almacenamiento persistente todavía no está disponible.") from None
    raise HTTPException(503, "El almacenamiento persistente todavía no está disponible.")

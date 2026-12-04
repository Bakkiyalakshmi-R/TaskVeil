from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.api.routers import admin, core, email
from app.config import get_settings
from app.db.init_db import init_db
from app.db.session import open_session
from app.errors import AppError
from app.services.session_service import purge_expired

log = logging.getLogger("taskveil")
logging.basicConfig(level=logging.INFO)


def _err(status: int, code: str, message: str) -> JSONResponse:
    return JSONResponse(status_code=status, content={"error": {"code": code, "message": message}})


@asynccontextmanager
async def lifespan(_: FastAPI):
    get_settings()  # fail fast on bad/missing configuration (e.g. no signing key in production)
    init_db()
    with open_session() as db:
        purge_expired(db)
    yield


def create_app() -> FastAPI:
    cfg = get_settings()
    # Interactive docs are disabled in production to keep the public surface small.
    app = FastAPI(title="TaskVeil API", version="1.0.0", lifespan=lifespan,
                  docs_url=None if cfg.is_production else "/docs", redoc_url=None, openapi_url=None if cfg.is_production else "/openapi.json")
    app.add_middleware(CORSMiddleware, allow_origins=list(cfg.cors_origins), allow_methods=["GET", "POST", "PATCH", "DELETE"],
                       allow_headers=["Content-Type", "X-Session-Id"], max_age=600)

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        resp = await call_next(request)
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Cache-Control"] = "no-store"
        resp.headers["Referrer-Policy"] = "no-referrer"
        return resp

    @app.exception_handler(AppError)
    async def _app_error(_: Request, e: AppError):
        return _err(e.status, e.code, e.message)

    @app.exception_handler(RequestValidationError)
    async def _validation(_: Request, e: RequestValidationError):
        # Report field + rule only; never echo the submitted values (they may contain secrets).
        first = e.errors()[0]
        field = ".".join(str(p) for p in first["loc"] if p != "body")
        return _err(422, "validation_error", f"Invalid {field or 'request'}: {first['msg']}")

    @app.exception_handler(StarletteHTTPException)
    async def _http(_: Request, e: StarletteHTTPException):
        return _err(e.status_code, "http_error", "Resource not found." if e.status_code == 404 else "Request could not be processed.")

    @app.exception_handler(Exception)
    async def _unhandled(_: Request, e: Exception):
        log.exception("unhandled error")
        return _err(500, "internal_error", "Internal error. The action was not executed.")

    app.include_router(core.router, prefix="/api/v1")
    app.include_router(admin.router, prefix="/api/v1")
    app.include_router(email.router, prefix="/api/v1")
    return app


app = create_app()

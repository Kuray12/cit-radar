"""API application."""

import logging
import time
import uuid
from contextlib import asynccontextmanager

from fastapi import APIRouter, Depends, FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.exc import DataError

from app.api import ai, assets, auth, connect, domains, intel, ops
from app.config import APP_NAME, TAGLINE, VERSION, get_settings
from app.db import redis_client, session_scope
from app.logs import setup_logging
from app.security import Principal, caller

log = logging.getLogger("citradar.http")


@asynccontextmanager
async def lifespan(_app: FastAPI):
    setup_logging()
    yield


settings = get_settings()
app = FastAPI(
    title=f"{APP_NAME} API", version=VERSION, description=TAGLINE, lifespan=lifespan,
    docs_url=None, redoc_url=None, openapi_url=None,  # the list of endpoints is not published
)  # fmt: skip


@app.middleware("http")
async def access_log(request: Request, call_next):
    rid, began = uuid.uuid4().hex[:16], time.monotonic()
    try:
        response = await call_next(request)
    except Exception:
        log.exception("unhandled error", extra={"request_id": rid, "path": request.url.path})
        response = JSONResponse({"detail": "Internal error", "request_id": rid}, 500)
    response.headers["X-Request-ID"] = rid
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers.setdefault("Cache-Control", "no-store")
    response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
    log.info("request", extra={"request_id": rid, "method": request.method, "path": request.url.path,
                               "status": response.status_code, "ms": int((time.monotonic() - began) * 1000)})  # fmt: skip
    return response


@app.exception_handler(RequestValidationError)
async def invalid(_request: Request, exc: RequestValidationError):
    # The rejected input is left out: it may contain a password or an API key.
    parts = [f"{'.'.join(str(x) for x in e['loc'][1:])}: {e['msg']}" for e in exc.errors()]
    return JSONResponse({"detail": "; ".join(parts)[:600]}, 422)


@app.exception_handler(DataError)
@app.exception_handler(UnicodeEncodeError)
async def unusable(_request: Request, _exc: Exception):
    """The database refuses a value, such as a NUL character or a number that is too large."""
    return JSONResponse({"detail": "A value has the wrong format"}, 422)


@app.get("/api/health/live", tags=["system"])
def live():
    return {"status": "ok"}


@app.get("/api/health/ready", tags=["system"])
def ready():
    try:
        with session_scope() as db:
            db.execute(text("SELECT 1 FROM alembic_version"))
        redis_client().ping()
    except Exception:
        log.exception("readiness check failed")
        return JSONResponse({"status": "unavailable"}, 503)
    return {"status": "ok"}


api = APIRouter(prefix="/api/v1")
for module in (auth, intel, assets, domains, connect, ops, ai):
    api.include_router(module.router)


@api.get("/version", tags=["system"])
def version(p: Principal = Depends(caller)):
    return {"name": APP_NAME, "version": VERSION, "environment": settings.environment}


app.include_router(api)

from __future__ import annotations

import logging
import time
from collections import defaultdict, deque
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Deque

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

from app import __version__
from app.config import settings
from app.db import init_db
from app.routers import auth, clients, incidents, ingest, leads, notifications, share, tuning

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
logger = logging.getLogger("kavach")

AUTH_RATE_LIMIT = settings.auth_rate_limit    # requests
AUTH_RATE_WINDOW = settings.auth_rate_window  # seconds
RATE_LIMITED_PATHS = {"/api/v1/auth/login", "/api/v1/auth/signup", "/api/v1/leads"}
_attempts: dict[str, Deque[float]] = defaultdict(deque)

CSP_HEADER = (
    "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
    "script-src 'self'; connect-src 'self'; font-src 'self'; object-src 'none'; "
    "frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    if settings.env == "prod" and settings.jwt_secret.startswith("dev-insecure"):
        logger.warning("JWT_SECRET is using the development default — set a strong secret in production.")
    yield


def _rate_limited(client_ip: str) -> bool:
    now = time.monotonic()
    bucket = _attempts[client_ip]
    while bucket and now - bucket[0] > AUTH_RATE_WINDOW:
        bucket.popleft()
    if len(bucket) >= AUTH_RATE_LIMIT:
        return True
    bucket.append(now)
    return False


def create_app() -> FastAPI:
    app = FastAPI(
        title="Kavach AI",
        description="Evidence-first AI Tier-1 SOC analyst for MSSPs and SMBs.",
        version=__version__,
        lifespan=lifespan,
        docs_url="/docs",
        redoc_url=None,
    )

    if settings.cors_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=list(settings.cors_origins),
            allow_credentials=False,
            allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
            allow_headers=["Authorization", "Content-Type", "X-API-Key"],
        )

    @app.middleware("http")
    async def security_and_rate_limit(request: Request, call_next):
        if request.url.path in RATE_LIMITED_PATHS and request.method == "POST":
            client_ip = request.client.host if request.client else "unknown"
            if _rate_limited(client_ip):
                return JSONResponse({"detail": "Too many attempts. Please try again later."}, status_code=429)
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
        path = request.url.path
        if path == "/" or path == "/app" or path.startswith("/app/") or path.endswith(".html") or path.startswith("/static"):
            # Public share pages set their own stricter CSP inside the route handler.
            if not path.startswith("/share/"):
                response.headers.setdefault("Content-Security-Policy", CSP_HEADER)
        if request.url.path.startswith("/api/"):
            response.headers.setdefault("Cache-Control", "no-store")
        return response

    @app.exception_handler(RequestValidationError)
    async def validation_handler(_request: Request, exc: RequestValidationError):
        # Return a compact, non-leaky validation error.
        errors = []
        for err in exc.errors()[:5]:
            errors.append({"loc": [str(p) for p in err.get("loc", [])], "msg": str(err.get("msg", "invalid"))[:200]})
        return JSONResponse(status_code=422, content={"detail": "Invalid request.", "errors": errors})

    @app.exception_handler(Exception)
    async def unhandled_handler(_request: Request, exc: Exception):
        logger.exception("Unhandled error: %s", exc)
        return JSONResponse(status_code=500, content={"detail": "Internal server error."})

    app.include_router(auth.router)
    app.include_router(ingest.router)
    app.include_router(incidents.router)
    app.include_router(clients.router)
    app.include_router(notifications.router)
    app.include_router(tuning.router)
    app.include_router(share.router)
    app.include_router(share.public_router)
    app.include_router(leads.router)

    @app.get("/health", tags=["system"])
    def health():
        return {"status": "healthy", "service": "kavach-ai", "version": __version__, "llm_enabled": settings.llm_enabled}

    # Console (product app) at /app, marketing website at / (mounted last).
    frontend_dir: Path = settings.frontend_dir
    if frontend_dir.exists() and (frontend_dir / "index.html").exists():
        app.mount("/app", StaticFiles(directory=str(frontend_dir), html=True), name="frontend")
    website_dir: Path = settings.website_dir
    if website_dir.exists() and (website_dir / "index.html").exists():
        app.mount("/", StaticFiles(directory=str(website_dir), html=True), name="website")

    return app


app = create_app()

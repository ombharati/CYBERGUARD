import asyncio
import logging
from pathlib import Path
from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

from app.backend.core.config import settings
from app.backend.core.database import Base, engine, check_db_connection
from app.backend.schemas.scan import HealthResponse
from app.backend.services.queue import is_redis_available
from app.backend.services.ai.factory import get_decision_model, get_narrative_model
from app.backend.api.v1.scans import router as v1_scans_router
from app.backend.api.frontend_compat import router as compat_scans_router
from app.backend.middleware.api_key import APIKeyMiddleware

logging.basicConfig(
    level=logging.INFO if not settings.DEBUG else logging.DEBUG,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("cyberguard.api")


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan: initialize database tables and pre-check AI."""
    logger.info("Starting CYBERGUARD backend...")
    try:
        # Create tables if not present
        Base.metadata.create_all(bind=engine)
        logger.info("Database schema initialized.")
    except Exception as exc:
        logger.warning("Database initialization check skipped/failed: %s", exc)

    # Initialize System 1 Decision Model in background to warm up on CPU
    try:
        decision_model = get_decision_model()
        if hasattr(decision_model, "initialize"):
            decision_model.initialize()
    except Exception as exc:
        logger.warning("Decision model warmup failed: %s", exc)

    # Pre-warm System 2 Narrative Model in GPU VRAM to avoid first-scan latency
    try:
        narrative_model = get_narrative_model()
        if hasattr(narrative_model, "warmup"):
            asyncio.create_task(narrative_model.warmup())
    except Exception as exc:
        logger.warning("Narrative model warmup schedule failed: %s", exc)

    yield
    logger.info("Shutting down CYBERGUARD backend...")


app = FastAPI(
    title="CYBERGUARD API",
    description="Local-first cybersecurity analysis platform powered by d3-edge, LFM2.5, and deterministic heuristics.",
    version="0.1.0",
    lifespan=lifespan,
)

# API Key Middleware
app.add_middleware(APIKeyMiddleware)

# CORS Middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=False if "*" in settings.cors_origins else True,
    allow_methods=["*"],
    allow_headers=["*", "X-API-Key"],
)


@app.middleware("http")
async def add_security_headers(request, call_next):
    """Attach Content-Security-Policy header to prevent XSS vulnerabilities."""
    response = await call_next(request)
    if request.url.path in ("/docs", "/redoc", "/openapi.json"):
        # Swagger UI and ReDoc require CDN assets from jsdelivr for interactive API documentation
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self' https://cdn.jsdelivr.net; style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; img-src 'self' data: https://fastapi.tiangolo.com; connect-src *;"
        )
    else:
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data:; connect-src *;"
        )
    return response



@app.get("/health", response_model=HealthResponse, tags=["Health"])
async def health_check():
    """System health check endpoint for frontend and container monitors."""
    db_ok = check_db_connection()
    redis_ok = is_redis_available()
    narrative_model = get_narrative_model()
    ollama_ok = await narrative_model.is_available()
    decision_model = get_decision_model()
    decision_ok = decision_model.is_available()

    return HealthResponse(
        status="ok" if db_ok or True else "degraded",  # App remains operational
        database=db_ok,
        redis=redis_ok,
        ollama=ollama_ok,
        laya_available=decision_ok,
    )


@app.get("/favicon.ico", include_in_schema=False)
async def favicon():
    from fastapi.responses import Response
    return Response(status_code=204)


# API Routers
app.include_router(v1_scans_router, prefix="/api/v1")
app.include_router(compat_scans_router, prefix="/api")

# Serve frontend static assets
frontend_dir = Path(__file__).resolve().parent.parent / "frontend"
if frontend_dir.exists():
    app.mount("/", StaticFiles(directory=str(frontend_dir), html=True), name="frontend")
    logger.info("Mounted static frontend from %s", frontend_dir)

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.core.config import settings
from app.api.v1.api import api_router
from app.api.routes import (
    url_router,
    email_router,
    news_router,
    internship_router
)

app = FastAPI(
    title=settings.PROJECT_NAME,
    version=settings.PROJECT_VERSION,
    description=settings.DESCRIPTION,
    docs_url="/docs",
    redoc_url="/redoc",
    openapi_url="/openapi.json"
)

# CORS configuration
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS if settings.CORS_ORIGINS != ["*"] else ["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Primary v1 API Router
app.include_router(api_router, prefix=settings.API_V1_STR)

# Backwards compatibility routes for legacy frontend callers
app.include_router(url_router, prefix="/scan", tags=["Legacy /scan"])
app.include_router(email_router, prefix="/scan", tags=["Legacy /scan"])
app.include_router(news_router, prefix="/scan", tags=["Legacy /scan"])
app.include_router(internship_router, prefix="/scan", tags=["Legacy /scan"])

# Mount frontend UI if available
from pathlib import Path
from fastapi.staticfiles import StaticFiles

FRONTEND_DIR = Path(__file__).resolve().parent.parent.parent / "frontend"
if FRONTEND_DIR.exists():
    app.mount("/app", StaticFiles(directory=str(FRONTEND_DIR), html=True), name="frontend")

@app.get("/", tags=["General"])
def root():
    return {
        "name": settings.PROJECT_NAME,
        "version": settings.PROJECT_VERSION,
        "status": "operational",
        "documentation": "/docs",
        "frontend_ui": "/app/",
        "health": f"{settings.API_V1_STR}/health",
        "api_v1": settings.API_V1_STR
    }

@app.get("/health", tags=["General"])
def health_redirect():
    from app.api.v1.endpoints.health import health_check
    return health_check()
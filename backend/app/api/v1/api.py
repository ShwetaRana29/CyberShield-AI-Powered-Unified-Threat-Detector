from fastapi import APIRouter
from app.api.v1.endpoints import url, email, news, internship, health

api_router = APIRouter()

api_router.include_router(health.router, tags=["Health"])
api_router.include_router(url.router, prefix="/scan", tags=["URL Scanner"])
api_router.include_router(email.router, prefix="/scan", tags=["Email Scanner"])
api_router.include_router(news.router, prefix="/scan", tags=["News Scanner"])
api_router.include_router(internship.router, prefix="/scan", tags=["Internship Verifier"])

import os
from typing import List

class Settings:
    PROJECT_NAME: str = os.getenv("APP_NAME", "CyberShield")
    PROJECT_VERSION: str = os.getenv("APP_VERSION", "2.0.0")
    DESCRIPTION: str = (
        "Autonomous AI-Powered Multi-Vector Threat Intelligence & Scam Detection Platform. "
        "Combines heuristic & MCA-verified scanners with an autonomous AI investigation agent, "
        "batch triage pipelines, incident playbooks, and a security copilot."
    )
    API_V1_STR: str = "/api/v1"

    # Server configuration
    HOST: str = os.getenv("HOST", "0.0.0.0")
    PORT: int = int(os.getenv("PORT", "8000"))
    DEBUG: bool = os.getenv("DEBUG", "False").lower() in ("true", "1", "yes")

    # CORS Origins
    CORS_ORIGINS: List[str] = [
        origin.strip()
        for origin in os.getenv("CORS_ORIGINS", "*").split(",")
        if origin.strip()
    ]

    # Hybrid AI Configuration (works locally with zero keys, or enhanced via LLM keys)
    AI_PROVIDER: str = os.getenv("AI_PROVIDER", "auto").lower()  # auto, gemini, openai, groq, local
    GEMINI_API_KEY: str = os.getenv("GEMINI_API_KEY", "").strip()
    GEMINI_MODEL: str = os.getenv("GEMINI_MODEL", "gemini-2.5-flash").strip()
    OPENAI_API_KEY: str = os.getenv("OPENAI_API_KEY", "").strip()
    OPENAI_BASE_URL: str = os.getenv("OPENAI_BASE_URL", "https://api.openai.com/v1").strip().rstrip("/")
    OPENAI_MODEL: str = os.getenv("OPENAI_MODEL", "gpt-4o-mini").strip()
    GROQ_API_KEY: str = os.getenv("GROQ_API_KEY", "").strip()
    GROQ_MODEL: str = os.getenv("GROQ_MODEL", "llama-3.3-70b-versatile").strip()
    AI_TIMEOUT_SECONDS: int = int(os.getenv("AI_TIMEOUT_SECONDS", "15"))

    # Persistence
    CYBERSHIELD_DB_PATH: str = os.getenv("CYBERSHIELD_DB_PATH", "").strip()


settings = Settings()


import os
from typing import List

class Settings:
    PROJECT_NAME: str = os.getenv("APP_NAME", "CyberShield")
    PROJECT_VERSION: str = os.getenv("APP_VERSION", "0.2.0")
    DESCRIPTION: str = (
        "Multi-Vector Threat & Scam Detection Intelligence Platform. "
        "Provides real-time analysis for Phishing URLs, Fraudulent Emails, Fake News, "
        "and Internship / Advance-Fee Job Scams with verified MCA records."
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

settings = Settings()

#!/usr/bin/env python3
"""
CyberShield Production & Development Server Launcher
"""
import sys
import os
from pathlib import Path

# Ensure UTF-8 output on Windows consoles
if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    except Exception:
        pass

# Add backend directory to sys.path
BASE_DIR = Path(__file__).resolve().parent
BACKEND_DIR = BASE_DIR / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

import uvicorn
from app.core.config import settings

def main():
    print("=" * 60)
    print(f"[CYBERSHIELD] Starting {settings.PROJECT_NAME} v{settings.PROJECT_VERSION}")
    print(f"[API DOCS] Available at: http://127.0.0.1:{settings.PORT}/docs")
    print(f"[HEALTH]   Available at: http://127.0.0.1:{settings.PORT}/api/v1/health")
    print("=" * 60)

    uvicorn.run(
        "app.main:app",
        host=settings.HOST,
        port=settings.PORT,
        reload=settings.DEBUG,
        app_dir=str(BACKEND_DIR)
    )

if __name__ == "__main__":
    main()

# Stage 1: Build & runtime
FROM python:3.11-slim

# Set environment variables
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOST=0.0.0.0 \
    PORT=8000 \
    APP_VERSION=2.0.0

# Set work directory
WORKDIR /app

# Install system dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Install python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy backend code, frontend assets, and server launcher
COPY backend/ ./backend/
COPY frontend/ ./frontend/
COPY run_server.py .

# Ensure writable data directory for SQLite scan history
RUN mkdir -p /app/backend/data

# Expose default port
EXPOSE 8000

# Dynamic health check respecting injected $PORT
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD sh -c 'curl -f http://localhost:${PORT:-8000}/api/v1/health || exit 1'

# Start the application (reads PORT from environment)
CMD ["python", "run_server.py"]

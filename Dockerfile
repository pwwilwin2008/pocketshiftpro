# PocketShift Pro — Host-Neutral Production Dockerfile (Python FastAPI + Gunicorn/Uvicorn)
FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1
ENV APP_ENV=production
ENV PORT=8000
ENV DATA_DIR=/app/data

WORKDIR /app

# Install Python dependencies
COPY requirements.txt ./
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir -r requirements.txt

# Copy active Python backend and static portals
COPY backend ./backend
COPY web_landing ./web_landing
COPY student_app ./student_app
COPY shopkeeper_app ./shopkeeper_app
COPY admin_app ./admin_app
COPY chat_app ./chat_app
COPY shared ./shared
COPY assets ./assets
COPY favicon.ico ./favicon.ico

# Create non-root user and persistent data mount point (for KYC proofs when not using Cloudflare R2)
RUN useradd --create-home --shell /bin/bash appuser && \
    mkdir -p /app/data/kyc_proofs /app/data/student_resumes /app/data/master_spreadsheets && \
    chown -R appuser:appuser /app

USER appuser

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD python -c "import os, urllib.request; urllib.request.urlopen('http://127.0.0.1:' + os.environ.get('PORT', '8000') + '/api/ready', timeout=4)" || exit 1

CMD ["sh", "-c", "gunicorn -k uvicorn.workers.UvicornWorker backend.main:app --bind 0.0.0.0:${PORT:-8000} --workers ${WEB_CONCURRENCY:-1} --timeout 120 --graceful-timeout 30"]

# Docker image for the Asset Management Service
# Developed by: Yehia Afesh
# Build from the repository root:  docker build -f services/assets/Dockerfile -t sidrms-assets:2.0.0 .

FROM python:3.12-slim

LABEL org.opencontainers.image.title="sidrms-assets" \
      org.opencontainers.image.version="2.0.0" \
      org.opencontainers.image.authors="Yehia Afesh"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SERVICE_HOST=0.0.0.0 \
    DB_PATH=/data/sidrms.db

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY common/ common/
COPY database/ database/
COPY services/__init__.py services/__init__.py
COPY services/assets/ services/assets/

RUN useradd --create-home --uid 10001 sidrms && mkdir -p /data && chown sidrms /data
USER sidrms

EXPOSE 5002

HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5002/health', timeout=2)"

CMD ["python", "-m", "services.assets.app"]
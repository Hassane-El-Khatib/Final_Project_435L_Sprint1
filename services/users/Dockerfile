# Docker image for the Users and Identity Management Service
# Developed by: Hassane El Khatib
# Build from the repository root:  docker build -f services/users/Dockerfile -t sidrms-users:2.0.0 .

FROM python:3.12-slim

LABEL org.opencontainers.image.title="sidrms-users" \
      org.opencontainers.image.version="2.0.0" \
      org.opencontainers.image.authors="Hassane El Khatib"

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
COPY services/users/ services/users/

RUN useradd --create-home --uid 10001 sidrms && mkdir -p /data && chown sidrms /data
USER sidrms

EXPOSE 5001

HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5001/health', timeout=2)"

CMD ["python", "-m", "services.users.app"]

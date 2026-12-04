# Docker image for the Security Playbook and Response Automation Service
# Developed by: Abdul Rahman Habbal
# Build from the repository root:  docker build -f services/playbooks/Dockerfile -t sidrms-playbooks:2.0.0 .

FROM python:3.12-slim

LABEL org.opencontainers.image.title="sidrms-playbooks" \
      org.opencontainers.image.version="2.0.0" \
      org.opencontainers.image.authors="Abdul Rahman Habbal"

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
COPY services/playbooks/ services/playbooks/

RUN useradd --create-home --uid 10001 sidrms && mkdir -p /data && chown sidrms /data
USER sidrms

EXPOSE 5009

HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5009/health', timeout=2)"

CMD ["python", "-m", "services.playbooks.app"]

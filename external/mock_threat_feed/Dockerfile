# Mock external threat-intelligence provider used by the threats service in demonstrations.
# Developed by: Abdul Rahman Habbal
FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1 SERVICE_HOST=0.0.0.0 PORT=5010
WORKDIR /feed
RUN pip install --no-cache-dir flask
COPY external/mock_threat_feed/ .
RUN useradd --create-home --uid 10001 feed
USER feed
EXPOSE 5010
HEALTHCHECK --interval=15s --timeout=3s CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5010/health', timeout=2)"
CMD ["python", "app.py"]

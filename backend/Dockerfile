FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 STORAGE_DIR=/data/storage
RUN useradd --system --uid 10001 --create-home trustmesh
WORKDIR /app
COPY requirements.lock .
RUN pip install --require-hashes -r requirements.lock
COPY app ./app
COPY alembic ./alembic
COPY alembic.ini .
RUN mkdir -p /data/storage && chown -R trustmesh:trustmesh /data /app
USER trustmesh
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=25s CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/api/health/live', timeout=3).status == 200 else 1)"
# --forwarded-allow-ips="*" is acceptable ONLY because the container is reachable solely through the reverse proxy.
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--forwarded-allow-ips", "*", "--no-server-header"]

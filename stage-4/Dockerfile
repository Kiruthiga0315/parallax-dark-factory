FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    EXPOSURE_DB=/data/exposure.sqlite3

WORKDIR /app
COPY contract.py policy.py server.py store.py timeline.py versions.py schema.sql dashboard.html dashboard.css dashboard.js ./
RUN mkdir -p /data && chown 65532:65532 /data
USER 65532:65532

CMD ["python", "server.py"]

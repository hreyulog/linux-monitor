FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    MONITOR_HOST_PROC=/host/proc \
    MONITOR_HOST_LOG=/host/var/log \
    MONITOR_DATA_DIR=/data \
    PORT=8080

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app.py .
COPY static ./static

RUN useradd --create-home --uid 10001 monitor && \
    mkdir -p /data && \
    chown -R monitor:monitor /data

USER monitor

EXPOSE 8080

CMD ["sh", "-c", "gunicorn --bind 0.0.0.0:${PORT:-8080} --workers 1 --threads 8 --timeout 30 app:app"]

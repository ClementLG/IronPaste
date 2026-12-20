FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    FLASK_APP=app.py \
    FLASK_CONFIG=production

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Create a non-root user and persistent data directory
RUN groupadd --system ironpaste \
    && useradd --system --gid ironpaste --home-dir /app --shell /usr/sbin/nologin ironpaste \
    && mkdir -p /app/instance

COPY --chown=ironpaste:ironpaste app.py config.py database.py ./
COPY --chown=ironpaste:ironpaste static ./static
COPY --chown=ironpaste:ironpaste templates ./templates

RUN chown -R ironpaste:ironpaste /app/instance

USER ironpaste

EXPOSE 5005

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5005/health', timeout=3)"

# Note: For SQLite, keep workers=1 with threads to avoid write contention.
# Set GUNICORN_ACCESS_LOG=/dev/null in .env for strict zero-access-log privacy mode.
CMD ["sh", "-c", "flask init-db && exec gunicorn --bind 0.0.0.0:5005 --workers 1 --threads 4 --timeout 30 --limit-request-line 4094 --limit-request-fields 50 --limit-request-field_size 4096 --access-logfile \"${GUNICORN_ACCESS_LOG:--}\" --error-logfile - app:app"]

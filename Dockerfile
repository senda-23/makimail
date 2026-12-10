# syntax=docker/dockerfile:1

# ---- Stage 1: build the virtualenv (pip and its caches stay in this stage) ----
FROM python:3.12.16-slim-trixie AS builder
WORKDIR /build
RUN python -m venv /opt/venv
COPY requirements.txt .
RUN /opt/venv/bin/pip install --no-cache-dir -r requirements.txt

# ---- Stage 2: runtime image = Python + virtualenv + application code ----
FROM python:3.12.16-slim-trixie
ENV PATH=/opt/venv/bin:$PATH \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
# Dedicated unprivileged account: a code execution bug in the app does not give root
RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin app
WORKDIR /srv/makimail
COPY --from=builder /opt/venv /opt/venv
# Files stay owned by root, so the app user can read but not modify its own code
COPY app/ app/
COPY wsgi.py gunicorn.conf.py ./
COPY --chmod=755 docker/entrypoint.sh /usr/local/bin/entrypoint.sh
USER 10001
EXPOSE 8000
HEALTHCHECK --interval=15s --timeout=5s --start-period=30s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=4)"]
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]

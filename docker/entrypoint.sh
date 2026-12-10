#!/bin/sh
# Container start: wait for the database, prepare it, then hand over to gunicorn.
set -eu

echo "Waiting for the database..."
python - <<'PY'
import os
import sys
import time

from sqlalchemy import create_engine, text

engine = create_engine(os.environ["DATABASE_URL"])
for _ in range(60):
    try:
        with engine.connect() as connection:
            connection.execute(text("SELECT 1"))
        sys.exit(0)
    except Exception:
        time.sleep(1)
sys.exit("Database not reachable after 60 s")
PY

flask --app wsgi init-db
if [ -n "${SEED_PASSWORD:-}" ]; then
    flask --app wsgi seed
fi

# exec: gunicorn replaces the shell as PID 1, so it receives SIGTERM from "docker stop"
exec gunicorn wsgi:app

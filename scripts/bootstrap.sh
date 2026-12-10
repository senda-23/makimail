#!/usr/bin/env bash
# Create the local secrets (.env and secrets/) that docker compose needs. Safe to re-run:
# existing values are never overwritten.
#
# The email addresses are not hardcoded here because the repository is public:
#   SMTP_USER=you@example.com ALERT_EMAIL_TO=dest@example.com ./scripts/bootstrap.sh
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077
mkdir -p secrets
touch .env
chmod 600 .env

random_hex() { python3 -c "import secrets; print(secrets.token_hex($1))"; }

add_if_missing() { # add_if_missing NAME VALUE
    if ! grep -q "^$1=." .env; then
        sed -i "/^$1=/d" .env
        printf '%s=%s\n' "$1" "$2" >> .env
        echo "added $1"
    fi
}

add_if_missing SECRET_KEY "$(random_hex 32)"
add_if_missing METRICS_TOKEN "$(random_hex 24)"
add_if_missing POSTGRES_PASSWORD "$(random_hex 24)" # hex only: safe inside a database URL
add_if_missing GRAFANA_ADMIN_PASSWORD "$(random_hex 12)"
add_if_missing SEED_PASSWORD 'DemoPass2026!' # public demo password, local test accounts only
add_if_missing SECRETS_GID "$(id -g)"
[ -n "${SMTP_USER:-}" ] && add_if_missing SMTP_USER "$SMTP_USER"
[ -n "${ALERT_EMAIL_TO:-}" ] && add_if_missing ALERT_EMAIL_TO "$ALERT_EMAIL_TO"

# Prometheus reads the token from a file: keep it identical to .env
grep '^METRICS_TOKEN=' .env | cut -d= -f2- | tr -d '\n' > secrets/metrics_token

status=0
for name in SMTP_USER ALERT_EMAIL_TO; do
    grep -q "^$name=." .env || { echo "MISSING: $name (see the header of this script)"; status=1; }
done
if [ ! -s secrets/smtp_password ]; then
    echo "MISSING: secrets/smtp_password is empty or absent (Gmail app password)"
    status=1
else
    chmod 640 secrets/smtp_password
fi
# Alertmanager and Prometheus run as "nobody": they read these files through the group
chmod 640 secrets/metrics_token
exit $status

#!/usr/bin/env bash
# Run the k6 load test against the local stack (about 3 minutes).
set -euo pipefail
cd "$(dirname "$0")/.."
SEED_PASSWORD=$(grep '^SEED_PASSWORD=' "${ENV_FILE:-.env}" | cut -d= -f2-)
export SEED_PASSWORD K6_USER="${K6_USER:-alice}"
# -e NAME without a value copies it from the environment, so the password is not on the command line
docker run --rm -i --network host -e SEED_PASSWORD -e K6_USER grafana/k6:1.6.1 run - < load/k6-webmail.js

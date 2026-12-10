"""Gunicorn settings for the container (read automatically from the working directory)."""

bind = "0.0.0.0:8000"

# One worker process on purpose: the Prometheus counters and the login rate limiter live in
# process memory. With several processes, each scrape would hit a random one (counters jumping
# up and down) and the "5 per minute" limit would be multiplied by the number of workers.
# Concurrency comes from threads instead. Scaling out would need Redis as the rate limiter
# storage and prometheus_client multiprocess mode (or one scrape target per replica).
workers = 1
worker_class = "gthread"
threads = 8

# A worker silent for more than 30 s is killed and restarted
timeout = 30

# The optional control socket needs a writable home directory, which the app user does not have
control_socket_disable = True

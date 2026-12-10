#!/bin/sh
# Fill the two addresses into the template, then start Alertmanager.
# The password is never copied: Alertmanager reads it from its own mounted file.
set -eu
sed -e "s|__SMTP_USER__|${SMTP_USER}|g" -e "s|__ALERT_EMAIL_TO__|${ALERT_EMAIL_TO}|g" \
    /etc/alertmanager/alertmanager.yml.tmpl > /tmp/alertmanager.yml
exec /bin/alertmanager --config.file=/tmp/alertmanager.yml --storage.path=/alertmanager

#!/bin/sh
set -e
mkdir -p /data
if [ -n "$WB_INIT_PASSWORD" ] && [ ! -f /data/.wb-password-initialized ]; then
  python -m panel.server --data-dir /data --engine-dir /app/engine --init-password "$WB_INIT_PASSWORD"
  touch /data/.wb-password-initialized
  chmod 600 /data/.wb-password-initialized
fi
exec python -m panel.server --host 0.0.0.0 --port 8080 --data-dir /data --engine-dir /app/engine

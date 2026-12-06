#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

if [ ! -f demo/app/.env ]; then
  cp demo/app/.env.example demo/app/.env
  echo "Creado demo/app/.env"
fi
if [ ! -f demo/mockapi/.env ]; then
  cp demo/mockapi/.env.example demo/mockapi/.env
  echo "Creado demo/mockapi/.env"
fi

docker compose -f demo/docker-compose.yml up -d --build

echo "Esperando a que la app responda..."
for i in $(seq 1 20); do
  if curl -sf http://localhost:8000/health >/dev/null 2>&1; then
    echo "OK app: $(curl -s http://localhost:8000/health)"
    echo "OK mockapi: $(curl -s http://localhost:9000/)"
    exit 0
  fi
  sleep 2
done

echo "La app no respondió a tiempo. Ver logs: docker compose -f demo/docker-compose.yml logs --tail=80"
exit 1

#!/usr/bin/env bash
# Provision the existing two AppRoles through a limited, server-side broker.
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077
python3 -m py_compile demo/journey.py demo/server.py dashboard/demo_ui.py
test -f .env || { echo 'Start the main lab with bash start.sh first.'; exit 1; }

DEMO_API_KEY=$(sed -n 's/^DEMO_API_KEY=//p' .env | head -1)
if [[ ! "$DEMO_API_KEY" =~ ^[a-f0-9]{64}$ ]]; then
  DEMO_API_KEY=$(openssl rand -hex 32)
  if grep -q '^DEMO_API_KEY=' .env; then
    sed -i "s|^DEMO_API_KEY=.*|DEMO_API_KEY=$DEMO_API_KEY|" .env
  else
    printf '\nDEMO_API_KEY=%s\n' "$DEMO_API_KEY" >> .env
  fi
fi
chmod 600 .env
export DEMO_API_KEY

echo 'Configuring the command-centre broker: app and analyst only'
bash scripts/vexec.sh policy write demo-runner - < vault/policies/demo-runner.hcl
DEMO_BROKER_TOKEN=$(bash scripts/vexec.sh token create -policy=demo-runner -period=1h -orphan -field=token)
export DEMO_BROKER_TOKEN
trap 'unset DEMO_BROKER_TOKEN DEMO_API_KEY' EXIT

docker compose --profile demo build demo-runner </dev/null
docker compose --profile demo up -d demo-runner </dev/null
for _ in $(seq 1 30); do
  if docker compose exec -T demo-runner python -c \
    "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8081/healthz',timeout=3)" \
    </dev/null >/dev/null 2>&1; then
    echo 'Security incident demo ready: open /demo/.'
    exit 0
  fi
  sleep 2
done
echo 'Runner not ready. Check: docker compose --profile demo logs --tail=30 demo-runner'
exit 1

#!/usr/bin/env bash
# Deploy the echo Worker (privacy/latency/throughput endpoint) with one command.
#
#   export CLOUDFLARE_API_TOKEN=...        # Account -> Workers Scripts -> Edit, no zone needed
#   export CLOUDFLARE_ACCOUNT_ID=...
#   ./scripts/deploy_worker.sh
#
# The token is never written to the repository; keep it in the vault or the shell.
set -euo pipefail
: "${CLOUDFLARE_API_TOKEN:?set CLOUDFLARE_API_TOKEN}"
: "${CLOUDFLARE_ACCOUNT_ID:?set CLOUDFLARE_ACCOUNT_ID}"
NAME="${WORKER_NAME:-elite-echo}"
SRC="${WORKER_FILE:-worker/worker.js}"
API="https://api.cloudflare.com/client/v4/accounts/${CLOUDFLARE_ACCOUNT_ID}/workers/scripts/${NAME}"
cd "$(dirname "$0")/.."

echo "uploading ${NAME} ..."
# the upload response carries the script name, not the version id, so ask for the
# newest version explicitly - deploying the wrong id silently leaves old code live
curl -sS -X PUT "$API" \
  -H "Authorization: Bearer ${CLOUDFLARE_API_TOKEN}" \
  -F 'metadata={"main_module":"worker.js"};type=application/json' \
  -F "worker.js=@${SRC};type=application/javascript+module" >/dev/null
VERSION=$(curl -sS -H "Authorization: Bearer ${CLOUDFLARE_API_TOKEN}" "${API}/versions" \
  | python3 -c "import sys,json;d=json.load(sys.stdin);items=d['result']['items'];print(items[0]['id'])")

echo "deploying version ${VERSION} to 100% of traffic ..."
curl -sS -X POST "${API}/deployments" \
  -H "Authorization: Bearer ${CLOUDFLARE_API_TOKEN}" \
  -H 'Content-Type: application/json' \
  --data "{\"strategy\":\"percentage\",\"versions\":[{\"version_id\":\"${VERSION}\",\"percentage\":100}]}" >/dev/null

echo "verifying ..."
curl -sS "https://${NAME}.${WORKERS_SUBDOMAIN:-ebrahimelasid}.workers.dev/health"
echo

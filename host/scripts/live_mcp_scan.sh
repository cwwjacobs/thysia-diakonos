#!/usr/bin/env bash
set -euo pipefail
key=$(sed -n 's/^subq-api-key=//p' "${PROBE_KEY_FILE:-/home/operator/Desktop/SUBq/subq.env}" | head -1)
export THYSIA_DIAKONOS_API_TOKEN=live-test-token-1234567890
export THYSIA_DIAKONOS_ENGINE=cindermote
export CINDERMOTE_ROOT=/home/operator/Desktop/FLYWHEEL/thysia-diakonos/cindermote
export THYSIA_DIAKONOS_MODEL_ENDPOINT=https://api.subq.ai/v1/chat/completions
export THYSIA_DIAKONOS_MODEL_ID=subq-savant-1.4
export THYSIA_DIAKONOS_API_KEY="$key"
export CINDERMOTE_OBSERVER_KEY=/home/operator/Desktop/FLYWHEEL/thysia-diakonos/cindermote/.observer_key
export CINDERMOTE_QUARANTINE_PUBLIC_KEY=/home/operator/Desktop/FLYWHEEL/thysia-diakonos/cindermote/policy/agent-probe-quarantine.x25519.pub
export THYSIA_DIAKONOS_EVIDENCE_DIR=/tmp/opencode/thysia-evidence
export THYSIA_DIAKONOS_ADMIN_TOKEN=admin-token-1234567890

/home/operator/Desktop/FLYWHEEL/.venvs/thysia/bin/thysia-diakonos --port 18790 --db /tmp/opencode/live.db > /tmp/opencode/svc.log 2>&1 &
svc=$!
trap 'kill $svc 2>/dev/null || true' EXIT
sleep 1

curl -sS -X POST http://127.0.0.1:18790/api/v1/admin/credits -H "Authorization: Bearer $THYSIA_DIAKONOS_ADMIN_TOKEN" -H 'Content-Type: application/json' -d '{"tenant":"default","credits":10}' > /dev/null

profile=${PROFILE_JSON:-'{"name":"docs-mcp","version":"1.0.0","tools":[{"name":"read_doc","description":"Read a document from the docs folder","inputSchema":{"type":"object","properties":{"id":{"type":"string"}}}},{"name":"search_docs","description":"Search documents by keyword","inputSchema":{"type":"object","properties":{"query":{"type":"string"}}}}],"prompts":[],"resources":[{"name":"readme","uri":"file:///docs/readme.md"}]}'}
artifact=$(printf '%s' "$profile" | base64 -w0)

resp=$(curl -sS -X POST http://127.0.0.1:18790/api/v1/runs -H "Authorization: Bearer $THYSIA_DIAKONOS_API_TOKEN" -H 'Content-Type: application/json' -d "{\"schema_version\":\"scan-request.v1\",\"artifact_b64\":\"$artifact\",\"media_type\":\"mcp-server\",\"policy\":\"${POLICY:-observe}\",\"limits\":{\"vcpu_count\":1,\"memory_mib\":512,\"wall_seconds\":60,\"output_bytes\":65536,\"model_requests\":4}}")
echo "submit: $resp"
run=$(echo "$resp" | sed 's/.*"run_id":"\([^"]*\)".*/\1/')
for i in $(seq 1 45); do
  rec=$(curl -sS "http://127.0.0.1:18790/api/v1/runs/$run" -H "Authorization: Bearer $THYSIA_DIAKONOS_API_TOKEN")
  case "$rec" in
    *'"status":"completed"'*|*'"status":"failed"'*) break ;;
  esac
  sleep 2
done
echo "run: $rec"
echo "--- projection"
curl -sS "http://127.0.0.1:18790/api/v1/runs/$run/projection" -H "Authorization: Bearer $THYSIA_DIAKONOS_API_TOKEN" || true
echo
echo "--- evidence files"
find /tmp/opencode/thysia-evidence -type f 2>/dev/null | head -10

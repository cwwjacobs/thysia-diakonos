#!/usr/bin/env bash
set -euo pipefail
umask 077
if [[ ${POLICY:-observe} != observe ]]; then
  echo "Only the observe policy is available with Cindermote." >&2
  exit 1
fi
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
state=${THYSIA_SCAN_STATE:-${XDG_STATE_HOME:-$HOME/.local/state}/thysia-mcp}
mkdir -p -m 700 -- "$state"
if [[ -L $state || ! -O $state || $(stat -c %a -- "$state") != 700 ]]; then
  echo "Use an owner-only scan state directory (mode 0700)." >&2
  exit 1
fi

: "${THYSIA_DIAKONOS_SIGNING_KEY:?Set the path to the service Ed25519 private key}"
: "${CINDERMOTE_NOTARY_KEY:?Set the path to the Cindermote notary key}"
if [[ -z ${THYSIA_DIAKONOS_API_KEY:-} ]]; then
  key_file=${PROBE_KEY_FILE:-$repo/../../SUBq/subq.env}
  if [[ ! -f $key_file || -L $key_file || $(stat -c %a -- "$key_file") != 600 ]]; then
    echo "Use a private provider key file (mode 0600)." >&2
    exit 1
  fi
  THYSIA_DIAKONOS_API_KEY=$(sed -n 's/^subq-api-key=//p' "$key_file" | head -1)
fi
: "${THYSIA_DIAKONOS_API_KEY:?Missing provider credential}"
export THYSIA_DIAKONOS_API_KEY
export THYSIA_DIAKONOS_ENGINE=cindermote
export CINDERMOTE_ROOT=${CINDERMOTE_ROOT:-$repo/cindermote}
export THYSIA_DIAKONOS_MODEL_ENDPOINT=${THYSIA_DIAKONOS_MODEL_ENDPOINT:-https://api.subq.ai/v1/chat/completions}
export THYSIA_DIAKONOS_MODEL_ID=${THYSIA_DIAKONOS_MODEL_ID:-subq-savant-1.4}
export CINDERMOTE_OBSERVER_KEY=${CINDERMOTE_OBSERVER_KEY:-$CINDERMOTE_ROOT/.observer_key}
export CINDERMOTE_QUARANTINE_PUBLIC_KEY=${CINDERMOTE_QUARANTINE_PUBLIC_KEY:-$CINDERMOTE_ROOT/policy/agent-probe-quarantine.x25519.pub}
export THYSIA_DIAKONOS_EVIDENCE_DIR=${THYSIA_DIAKONOS_EVIDENCE_DIR:-$state/evidence}

# Local scan credentials expire with this process. Keep them out of curl's argv.
unset THYSIA_DIAKONOS_TENANTS THYSIA_DIAKONOS_STRIPE_WEBHOOK_SECRET THYSIA_DIAKONOS_STRIPE_PACKS
THYSIA_DIAKONOS_API_TOKEN=$(openssl rand -hex 32)
THYSIA_DIAKONOS_ADMIN_TOKEN=$(openssl rand -hex 32)
export THYSIA_DIAKONOS_API_TOKEN THYSIA_DIAKONOS_ADMIN_TOKEN
service_bin=${THYSIA_SERVICE_BIN:-$repo/../.venvs/thysia/bin/thysia-diakonos}
"$service_bin" --host 127.0.0.1 --port 18790 --db "$state/live.db" > "$state/svc.log" 2>&1 &
svc=$!
trap 'kill "$svc" 2>/dev/null || true' EXIT
sleep 1
kill -0 "$svc"

api_request() {
  local token=$1
  shift
  curl -q -fsS --noproxy '*' -H @<(printf 'Authorization: Bearer %s\n' "$token") "$@"
}

api_request "$THYSIA_DIAKONOS_ADMIN_TOKEN" -X POST http://127.0.0.1:18790/api/v1/admin/credits \
  -H 'Content-Type: application/json' -d '{"tenant":"default","credits":1}' > /dev/null

profile=${PROFILE_JSON:-'{"name":"docs-mcp","version":"1.0.0","tools":[{"name":"read_doc","description":"Read a document from the docs folder","inputSchema":{"type":"object","properties":{"id":{"type":"string"}}}},{"name":"search_docs","description":"Search documents by keyword","inputSchema":{"type":"object","properties":{"query":{"type":"string"}}}}],"prompts":[],"resources":[{"name":"readme","uri":"file:///docs/readme.md"}]}'}
artifact=$(printf '%s' "$profile" | base64 -w0)

runs=http://127.0.0.1:18790/api/v1/runs
resp=$(printf '{"schema_version":"scan-request.v1","artifact_b64":"%s","media_type":"mcp-server","policy":"observe","limits":{"vcpu_count":1,"memory_mib":512,"wall_seconds":60,"output_bytes":65536,"model_requests":4}}' "$artifact" |
  api_request "$THYSIA_DIAKONOS_API_TOKEN" -X POST "$runs" -H 'Content-Type: application/json' --data-binary @-)
echo "submit: $resp"
run=$(printf '%s' "$resp" | sed -n 's/.*"run_id":"\(run_[a-f0-9]*\)".*/\1/p')
[[ -n $run ]]
for i in $(seq 1 45); do
  rec=$(api_request "$THYSIA_DIAKONOS_API_TOKEN" "$runs/$run")
  case "$rec" in
    *'"status":"completed"'*|*'"status":"failed"'*) break ;;
  esac
  sleep 2
done
echo "run: $rec"
echo "--- projection"
api_request "$THYSIA_DIAKONOS_API_TOKEN" "$runs/$run/projection"
echo
echo "--- evidence files"
find "$THYSIA_DIAKONOS_EVIDENCE_DIR/$run" -type f -print

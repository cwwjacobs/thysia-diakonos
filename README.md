# Thysia Diakonos

<p align="center">
  <img src="assets/icon-512.png" width="112" alt="Thysia Diakonos">
</p>

Submit a skill or MCP server profile for inspection. The service returns an
Ed25519-signed evidence envelope and a projection of the observed findings,
checks, limitations and teardown status. The projection can be replayed offline.

## Set up a local fixture

Use Python 3.11+ on Linux. Install into the repository virtual environment.

```sh
python3 -m venv .venv
. .venv/bin/activate
pip install -e '.[test]'
```

The CLI requires a stable Ed25519 private key for both engines. Create a fresh
key pair once per installation. Keep the private key outside the checkout and
give verifiers the public key through an independently trusted channel.

```sh
umask 077
state="$HOME/.local/state/thysia-fixture"
mkdir -p "$state"
export THYSIA_DIAKONOS_SIGNING_KEY="$state/issuer.pem"
if [ ! -e "$THYSIA_DIAKONOS_SIGNING_KEY" ]; then
    openssl genpkey -algorithm ED25519 -out "$THYSIA_DIAKONOS_SIGNING_KEY"
fi
openssl pkey -in "$THYSIA_DIAKONOS_SIGNING_KEY" -pubout -out "$state/issuer.pub"
export THYSIA_DIAKONOS_API_TOKEN="$(openssl rand -hex 32)"
export THYSIA_DIAKONOS_ADMIN_TOKEN="$(openssl rand -hex 32)"
thysia-diakonos --engine fixture --allow-fixture-engine --port 8781 --db "$state/runs.db"
```

Use separate keys, credentials and databases for fixtures, Stripe testing and
live deployments. The service reads an owner-only, unencrypted PKCS#8 PEM
signing key. The fixture engine uses text markers and never executes the
artifact. Its signed envelopes carry `FIXTURE_ENGINE_NOT_CONTAINMENT`.
Python callers that omit a key for a fixture get a process-local identity.

## API

| Route | Method | Purpose |
|---|---|---|
| `/health` | GET | Public liveness |
| `/` | GET | Service info and routes |
| `/api/v1/contract` | GET | Advertised document versions |
| `/api/v1/runs` | POST | Submit a `scan-request.v1` |
| `/api/v1/runs` | GET | List runs with optional `?limit=` |
| `/api/v1/runs/{run_id}` | GET | Status and projection |
| `/api/v1/runs/{run_id}/envelope` | GET | Signed evidence |
| `/api/v1/runs/{run_id}/projection` | GET | Verified projection |
| `/api/v1/runs/{run_id}/replay` | POST | Authenticate the envelope and compare the stored projection |
| `/api/v1/engine` | GET | Engine preflight |
| `/api/v1/credits` | GET | Tenant balance and recent ledger |
| `/api/v1/admin/credits` | POST | Grant credits with an admin token |
| `/api/v1/billing/webhook` | POST | Stripe-signed Checkout fulfillment |

Use `Authorization: Bearer <token>` with at least 16 visible ASCII characters.
Health and CORS preflight are public. The webhook uses Stripe authentication.
The admin token must be distinct from every tenant token. Register a single
`default` tenant with `THYSIA_DIAKONOS_API_TOKEN`, or set
`THYSIA_DIAKONOS_TENANTS='{"alpha":"<token>","beta":"<token>"}'`.
Runs and envelope chains are isolated by tenant. Send a single Content-Length
for JSON bodies, capped at 2 MiB (1 MiB for webhooks). The server closes each
connection after one response, limits simultaneous handlers to 32 and applies
a 10-second socket idle timeout.

### Scan request

```json
{
  "schema_version": "scan-request.v1",
  "artifact_b64": "aGVsbG8=",
  "media_type": "skill-md",
  "policy": "observe",
  "limits": {"vcpu_count": 1, "memory_mib": 512, "wall_seconds": 30,
             "output_bytes": 65536, "model_requests": 2}
}
```

The decoded artifact must be 1 byte to 1 MiB. Both engines accept `skill-md`
and `mcp-server`. MCP input is a profile for analysis. Live server execution
is disabled. The service rejects `package` and `opaque` before charging.
The fixture simulates `observe` and `capability-bound` marker handling. It
does not enforce VM or model budgets.

### Cindermote

The default engine uses the agent-probe/v0 runtime. Set `CINDERMOTE_ROOT`,
`THYSIA_DIAKONOS_MODEL_ENDPOINT`, `THYSIA_DIAKONOS_MODEL_ID`,
`THYSIA_DIAKONOS_API_KEY`, `CINDERMOTE_OBSERVER_KEY`,
`CINDERMOTE_QUARANTINE_PUBLIC_KEY` and `CINDERMOTE_NOTARY_KEY`.
The notary key is a separate owner-only Ed25519 seed or PKCS#8 PEM file owned
by the runtime user. The evidence directory (`THYSIA_DIAKONOS_EVIDENCE_DIR`,
default `~/.local/share/thysia`) must be private to the service user, mode
0700. The runtime also needs a supported Firecracker host and libsodium.

Only `observe` is supported here. It selects the runtime's fixed trip policy.
The adapter checks that policy and the following budgets against the signed
plan before reporting them. Unsupported limits or policies return 400 before
a debit.

| Field | Admitted values | Runtime meaning |
|---|---|---|
| `vcpu_count` | 1–2 | Guest CPUs |
| `memory_mib` | 512–4096 | Guest RAM in MiB |
| `wall_seconds` | 15–60 | Guest time budget, with 10 seconds of host grace |
| `output_bytes` | 4096–4194304 | Guest evidence budget |
| `model_requests` | 1–16 | Model request budget |

The adapter authenticates the receipt HMAC, verifies the detached notary
attestation against the configured key and checks the artifact digest and
supporting records. The first event carries the receipt and attestation.
Unknown gate decisions fail closed. A completed soft finding is a review
hold. An incomplete task or missing required telemetry is a failed scan.

`host/scripts/live_mcp_scan.sh` starts a local service and performs a real,
potentially billable model call on a configured host. It requires both key
paths above for service signing and notarization. It generates fresh local
tokens, uses an owner-only state directory (`THYSIA_SCAN_STATE`, default
`~/.local/state/thysia-mcp` when XDG_STATE_HOME is unset), and accepts a
provider credential via `THYSIA_DIAKONOS_API_KEY` or `PROBE_KEY_FILE`.
Retire any previously hard-coded credentials wherever they are still accepted.

## Verify offline

```sh
thysia-diakonos-verify --public-key "$state/issuer.pub" \
  --envelope envelope.json --projection projection.json
```

Exit codes are 0 for a match, 1 for a projection mismatch and 2 for an
invalid document, signature or key. Check the reported tenant, run ID,
engine and artifact digest against the expected submission. The verifier
trusts only the supplied issuer public key. The envelope's key ID is a
fingerprint for identification. The service authenticates Cindermote's
notary at ingestion. The offline CLI verifies the service signature covering
the complete evidence and recomputes the event chain and projection.

The v2 envelope hash covers canonical JSON excluding `signature` and
`envelope_hash`. The signature covers the ASCII envelope version, a zero
byte and the 32-byte digest. Each event hash covers the event without its
own hash. Event times are elapsed monotonic nanoseconds within a run.
A single document cannot establish the completeness of the tenant's history.
Keep previous envelopes and compare the predecessor hashes to check continuity.

**Upgrade and rotation.** Preserve the database and previous public keys.
Existing unsigned v1 envelopes stay unsigned. The CLI rejects them. The API
returns 409 for evidence or projections it cannot authenticate with the active
key. Export signed records before rotating and use their original public key
for offline checks. A valid signature establishes what the issuer reported.
Detection efficacy is unmeasured and a clean result carries no general safety
guarantee.

## Credits and billing

Tenants start at zero. A run reserves one credit. Insufficient balance returns
402. Run creation, debit and ledger entry commit together. Failed runs refund
their debit once. A completed hold remains charged. Only one scan service can
own a local database. At startup it marks abandoned queued or running jobs
`RUN_INTERRUPTED` and refunds their recorded debits without re-executing the
input. Preserve the database, including its ledger and payment history.

Admin grants require `THYSIA_DIAKONOS_ADMIN_TOKEN` and a registered tenant.
Send e.g. `{"tenant":"default","credits":5,"reference":"invoice-123"}`.
The optional reference is a printable string of 1–256 characters.

Stripe billing stays disabled without both `THYSIA_DIAKONOS_STRIPE_WEBHOOK_SECRET`
and `THYSIA_DIAKONOS_STRIPE_PACKS`. Configure the latter as a JSON object
mapping an exact lowercase currency and amount in minor units to credits.
For example, `{"usd:2500":25}` accepts a USD 25.00 total for 25 credits.
No price is built in. Live events are expected by default. Set
`THYSIA_DIAKONOS_STRIPE_TEST_MODE=1` only on an isolated test deployment.

The trusted Checkout creator lives outside this repo. It must set
`metadata.tenant` from the authenticated account and `metadata.credits`
from the purchased pack. Reserve these fields for credit purchases and
prevent buyers from choosing them directly. The webhook authenticates the
raw payload, requires a registered tenant, derives credits from the paid
total and currency, and rejects mismatched metadata.

Subscribe to [Stripe Checkout fulfillment events](https://docs.stripe.com/checkout/fulfillment)
`checkout.session.completed` and `checkout.session.async_payment_succeeded`.
Only paid, one-time sessions grant credits. Pending sessions and
`payment_intent.succeeded` are acknowledged without a grant. The event ID,
Checkout Session ID and PaymentIntent ID are deduplicated transactionally
with the credit and ledger row.

On upgrade, old event IDs remain deduplicated. Older Stripe grants lack
purchase identifiers. While any remain unlinked, sessions created at or
before the latest such grant plus five minutes receive 409 for manual
reconciliation. Compare historical Stripe transactions and failed runs with
the ledger before making adjustments. The migration does not reverse old
over-grants or retroactively settle previously terminal runs.

## Container and network

The service speaks plain HTTP. Keep it on loopback and terminate HTTPS at
a trusted proxy with request deadlines and rate limits. The container binds
to its own loopback by default. Use a proxy in the same network namespace
or, on Linux, use host networking for a local demo. Mount the private key
read-only and ensure UID 10001 can read it with mode 0600.

```sh
docker build -t thysia-diakonos .
docker run --rm --network host -v thysia-data:/data \
  -v /path/to/container-issuer.pem:/run/issuer.pem:ro \
  -e THYSIA_DIAKONOS_SIGNING_KEY=/run/issuer.pem \
  -e THYSIA_DIAKONOS_API_TOKEN -e THYSIA_DIAKONOS_ADMIN_TOKEN \
  -e THYSIA_DIAKONOS_ENGINE=fixture -e THYSIA_DIAKONOS_ALLOW_FIXTURE_ENGINE=1 \
  thysia-diakonos
```

## Tests

Run `python -m pytest` from the activated virtual environment.
The service suite uses local HTTP, temporary databases, test signing keys,
signed synthetic billing events and a simulated VM for the vendored runner.
The adapter tests require Linux and libsodium. No live model or Stripe account
is needed.

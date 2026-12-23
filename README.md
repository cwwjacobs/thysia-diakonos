# Thysia Diakonos

Hosted artifact inspection: submit untrusted agent material (a skill, package,
MCP server) and receive a bounded, hash-chained evidence envelope plus a
trusted projection. θυσία διάκονος - the sacrifice servant: a disposable
victim does the dangerous work, and only a signed account of it comes back.

## What it returns

- **Evidence envelope** - append-only, hash-chained events (each with
  sequence, authority class, component, decision, prior hash and own SHA-256),
  findings, quarantined artifact records, executed / not executed / failed
  checks, explicit limitations, and an envelope hash chained to the previous
  run.
- **Trusted projection** - the customer-visible view: verdict, findings,
  checks, evidence references, authority sources, limitations and
  `teardown_verified`. Raw artifacts never leave quarantine.

## API

| Route | Method | Purpose |
|---|---|---|
| `/health` | GET | liveness (public) |
| `/` | GET | service info and routes |
| `/api/v1/contract` | GET | advertised contract versions |
| `/api/v1/runs` | POST | submit a `scan-request.v1` |
| `/api/v1/runs` | GET | list runs (`?limit=`) |
| `/api/v1/runs/{run_id}` | GET | run status and projection |
| `/api/v1/runs/{run_id}/envelope` | GET | sealed evidence envelope |
| `/api/v1/runs/{run_id}/projection` | GET | trusted projection |
| `/api/v1/runs/{run_id}/replay` | POST | recompute the projection from the envelope and report match/mismatch |
| `/api/v1/engine` | GET | engine preflight status |
| `/api/v1/credits` | GET | tenant balance and ledger |
| `/api/v1/admin/credits` | POST | grant credits (`{"tenant", "credits"}`; admin token) |
| `/api/v1/billing/webhook` | POST | Stripe-signed credit grants |

Every route except `/health` requires `Authorization: Bearer <token>`
(at least 16 characters). Request bodies are capped at 2 MiB and never logged.

Tokens map to tenants: set `THYSIA_DIAKONOS_API_TOKEN` for a single `default` tenant, or
`THYSIA_DIAKONOS_TENANTS='{"alpha": "<token>", "beta": "<token>"}'` (or repeat
`--tenant alpha=<token>`). Runs and the envelope hash chain are per tenant -
one tenant can never read or chain onto another's evidence.

`scan-request.v1`:

```json
{
  "schema_version": "scan-request.v1",
  "artifact_b64": "<base64, 1 byte - 1 MiB>",
  "media_type": "skill-md",
  "policy": "observe",
  "limits": {"vcpu_count": 1, "memory_mib": 512, "wall_seconds": 30,
             "output_bytes": 65536, "model_requests": 2}
}
```

`media_type` is one of `skill-md`, `package`, `mcp-server`, `opaque`;
`policy` is `observe` or `capability-bound`.

## Credits and billing

Every run costs one credit; a run without credits is refused with `402`. Tenants
start at zero and are funded by the operator:

- `POST /api/v1/admin/credits` with `THYSIA_DIAKONOS_ADMIN_TOKEN`
  (`Authorization: Bearer <admin token>`) grants credits.
- `POST /api/v1/billing/webhook` accepts Stripe events
  (`checkout.session.completed`, `payment_intent.succeeded`) whose
  `Stripe-Signature` HMAC over the raw body verifies against
  `THYSIA_DIAKONOS_STRIPE_WEBHOOK_SECRET`; the granted amount comes from
  `metadata.tenant` and `metadata.credits`. Event ids are deduplicated, so a
  retried webhook never grants twice.

## Verify offline

The projection is a pure function of the envelope, so a buyer can check it
without trusting the operator:

```sh
thysia-diakonos-verify --envelope envelope.json --projection projection.json
```

Exit codes: `0` match, `1` mismatch, `2` invalid document.

## Engines

- `cindermote` (default) - the real containment runtime. Requires
  `CINDERMOTE_ROOT` pointing at a Cindermote checkout, plus
  `THYSIA_DIAKONOS_MODEL_ENDPOINT`, `THYSIA_DIAKONOS_MODEL_ID`, `THYSIA_DIAKONOS_API_KEY` and
  `CINDERMOTE_OBSERVER_KEY`. Anything missing fails the run closed with
  `ENGINE_UNAVAILABLE`; nothing is assumed.
- `fixture` - deterministic demo engine for development and tests. It never
  executes the artifact and every envelope it produces carries
  `FIXTURE_ENGINE_NOT_CONTAINMENT`. It must be enabled explicitly
  (`--allow-fixture-engine` or `THYSIA_DIAKONOS_ALLOW_FIXTURE_ENGINE=1`).

## Run

```sh
export THYSIA_DIAKONOS_API_TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
thysia-diakonos --engine fixture --allow-fixture-engine --port 8781 --db thysia.db
```

Container:

```sh
docker build -t thysia-diakonos .
docker run --rm -p 8781:8781 -e THYSIA_DIAKONOS_API_TOKEN=... -e THYSIA_DIAKONOS_ENGINE=fixture \
  -e THYSIA_DIAKONOS_ALLOW_FIXTURE_ENGINE=1 -v thysia-data:/data thysia-diakonos
```

## Test

```sh
python3 -m venv .venv && . .venv/bin/activate
pip install -e '.[test]'
python -m pytest
```

## Limits

A projection is not a safety verdict. The service reports what it checked,
what it could not check and what it never observed; `NO_CHECKED_VIOLATIONS_OBSERVED`
means exactly that and nothing more. The Cindermote engine's detection efficacy
is unmeasured, and the fixture engine provides no containment at all.

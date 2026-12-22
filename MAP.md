# FLYWHEEL map

Snapshot of the 25 repositories cloned into `/home/operator/Desktop/FLYWHEEL`,
the product reasoning, and the engine gap map. Read this before touching
anything.

Naming: the product is **Thysia Diakonos** (θυσία διάκονος, "sacrifice
servant") and its API/service is built in the `thysia-diakonos` repository.
`savant-flywheel` is the agent workspace carrying the same map and patches;
`thysia-diakonos` is canonical for the product.

## 1. Inventory

| Family | Repos | What they are |
|---|---|---|
| GTDataworks spine | `gtdataworks`, `gtdataworks-labyrinth`, `gtdataworks-foundry`, `gtdataworks-refinery`, `gold-trace-dataworks` | Tier 1 mine → Tier 2 assay → Tier 3 productization, plus the umbrella monorepo |
| GTDataworks surface | `gtdataworks-site-release`, `gtdataworks-agent-studio`, `gtdataworks-world-builder` | marketing site (static HTML), empty clone, local agent workbench (FastAPI, single-user) |
| Dataset factory | `gtd-dataset-factory-core`, `gtd-evals-lab`, `gtd-vqcc`, `gtd-assay-agent-evals` | dataset factory with own feedstock + pack builders; local eval UI; quantum compilation workbench; empty |
| GoldTrace Gym | `GoldTrace-Gym`, `goldtrace-gym` (empty), `GoldTrace-Gym-CLI`, `Gold-Trace-Exercises`, `Gold-Trace-Datasets`, `Premium-Gold-Trace-Datasets`, `gold-trace-dataworks-industrial-park` (empty) | the already-deployed Gym, its CLI, content packs and dataset products - **used for parts, not as the product** |
| Cindermote family | `cindermote`, `CINDERmVM` (public sanitized copy), `cinder-space`, `motefield`, `crumple-zone` | Firecracker containment runtimes; `crumple-zone` adds the full contract/evidence suite |

Empty clones (nothing to audit): `gold-trace-gym`,
`gtdataworks-agent-studio`, `gtd-assay-agent-evals`,
`gold-trace-dataworks-industrial-park`.

Test baseline: `cindermote` main passes 556 tests (+3 skipped, 348 subtests) on
Python 3.13 before any change; host has `/dev/kvm` and Docker.

## 2. Product question

Goal: a profitable, advertisable, hostable SaaS. Constraints learned in
conversation:

- Not the Gym as it stands (already deployed and broken) - but its parts are fair game.
- It must be able to manufacture its own benchmark/eval material - not depend
  on an externally supplied benchmark library.
- Selling skill packs / eval packs / cyber-scenario training data is rejected:
  no buyer, one-time sales, leaks.

Conclusion: the advertisable product is **hosted artifact inspection** under
the name **Thysia Diakonos**: submit an untrusted MCP server / agent skill /
package, get back a signed evidence envelope. It sells a capability
(subscription/usage), not a data file, and the containment tech is the
differentiator. The API lives in the `thysia-diakonos` repository.

## 3. The assembly

```
        received request                trusted projection
customer ──────────────►  service layer  ──────────────► customer
                              │
              ┌───────────────┼────────────────┐
              ▼               ▼                ▼
     crumple-zone        cindermote       GoldTrace-Gym
     contracts           engine           chassis
     (envelope,          (Firecracker,    (auth, credits,
      projection,         broker, gate,    Stripe, receipts,
      findings)           canaries,        HTTP routing,
                          observer)        Dockerfile/render/worker)
```

- **Contracts** (`crumple-zone/contracts/`): `run_request`, `event`,
  `evidence_envelope` (hash-chained), `finding`, `trusted_projection`
  (verdict, checks executed/not/failed, limitations, `teardown_verified`).
  This is the API surface already written down.
- **Engine** (`cindermote/`): real Firecracker boot chain, capability broker,
  egress proxy, sinkhole DNS, 7 canary probes, ptrace observer, HPKE +
  SecretStream sealed evidence.
- **Chassis** (`GoldTrace-Gym/studio/src/labyrinth/gym_http.py`): token auth,
  credits, Stripe checkout + webhook, admin tokens, run/episode APIs, signed
  receipts, deployment files.

## 4. Engine gap map - Cindermote as the engine of the scan API

| # | Gap | Where | Status |
|---|-----|-------|--------|
| 1 | No contract-shaped output: no hash-chained `evidence_envelope`, no `trusted_projection`, no checks table | `agent_probe/receipt.py` | open |
| 2 | No `run_request` entry point (`scenario_uri`, `policy`, `limits`) - runtime driven by function args/CLI | `agent_probe/runner.py` | open |
| 3 | No scenario / tool-surface registry | `agent_probe/`, `mote/` | open |
| 4 | No policy-replay record bound to the receipt | `gate/policy_gate.py` | open |
| 5 | No `checks.executed/not_executed/failed` or `limitations` in customer output | `agent_probe/receipt.py` | open |
| 6 | Receipts HMAC-only, not third-party verifiable | `agent_probe/contract.py` | **fixed - detached Ed25519 notary, see below** |
| 7 | No run store / envelope chaining | - | open |
| 8 | No multi-tenant control plane | docs risk #3 | open (chassis provides the base) |

Already in Cindermote and missing from the contract shell: Firecracker boot
chain, mediated egress + sinkhole, canary probe library, ptrace detectors,
HPKE-sealed evidence, browser probe, MCP probe suite (disabled), kernel-law
checks.

## 5. Done so far

### Detached Ed25519 notary attestation (risk #5)

`patches/cindermote-notary-attestation.patch`:

- `agent_probe/notary.py` - attestation over an already signed envelope,
  binding payload type, recomputed payload SHA-256 and HMAC key id; verify
  needs only the public key, never raises on hostile input.
- `agent_probe/runner.py` - `notary_key_path=` writes `<job_id>.notary.json`.
- `tests/test_notary.py` - 16 tests.
- `CHANGELOG.md`, `docs/UNRESOLVED_RISKS.md` updated.

Verified: 572 passed, 3 skipped, 348 subtests; `ruff` and `mypy` clean.

## 6. Open decisions

1. KVM host strategy: bare metal (AWS/GCP) vs nested virtualization; cost per
   detonation.
2. Scenario library: which of labyrinth's scenario archives get ported to the
   scan product, and what the tool surface is.
3. Tenancy: single-tenant per deployment or multi-tenant; where the Gym auth
   boundary stops and raw guest relay is forbidden.
4. Pricing: per detonation vs credit packs (Gym already implements 25 credits
   for $5).
5. Third-party verification UX: how the notary public key is distributed and
   pinned by customers.

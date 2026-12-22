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
| 1 | No contract-shaped output: no hash-chained `evidence_envelope`, no `trusted_projection`, no checks table | `agent_probe/receipt.py` | **service-side done** - Thysia owns the contract; the Cindermote receipt is mapped conservatively in `engine.map_receipt_to_outcome` |
| 2 | No `run_request` entry point (`scenario_uri`, `policy`, `limits`) - runtime driven by function args/CLI | `agent_probe/runner.py` | **done in the service** - `scan-request.v1` is validated and bounded |
| 3 | No scenario / tool-surface registry | `agent_probe/`, `mote/` | open |
| 4 | No policy-replay record bound to the receipt | `gate/policy_gate.py` | **partially done in the service** - the projection replays exactly from the envelope (`thysia-verify`, `POST .../replay`); replaying the engine's *policy decisions* is still open |
| 5 | No `checks.executed/not_executed/failed` or `limitations` in customer output | `agent_probe/receipt.py` | **done in the service** - projection carries the checks table and limitations |
| 6 | Receipts HMAC-only, not third-party verifiable | `agent_probe/contract.py` | **fixed - detached Ed25519 notary, see below** |
| 7 | No run store / envelope chaining | - | **done in the service** - SQLite index + `previous_envelope_hash` chain |
| 8 | No multi-tenant control plane | docs risk #3 | **partially done in the service** - token-per-tenant auth, per-tenant run isolation and per-tenant envelope chains; no accounts, roles or self-serve signup |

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

### The Thysia Diakonos API

Built in this repository (stdlib-only, Python >= 3.11):

- `src/thysia_diakonos/canonical.py` - canonical JSON + SHA-256.
- `src/thysia_diakonos/contracts.py` - closed v1 wire contracts: `scan-request.v1`,
  `thysia-event.v1`, `thysia-finding.v1`, `thysia-evidence-envelope.v1`,
  `thysia-trusted-projection.v1`; strict key sets, enums, bounds.
- `src/thysia_diakonos/events.py` - append-only hash-chained event log.
- `src/thysia_diakonos/evidence.py` - envelope assembly and verification
  (hash, event chain, contiguous sequence).
- `src/thysia_diakonos/projection.py` - trusted projection derivation.
- `src/thysia_diakonos/store.py` - SQLite index (discardable, rebuildable from envelopes).
- `src/thysia_diakonos/service.py` - run queue and orchestration.
- `src/thysia_diakonos/engine.py` - `FixtureEngine` (explicitly not containment)
  and `CindermoteEngine` (real runtime, fails closed on missing prerequisites)
  plus the conservative receipt mapping.
- `src/thysia_diakonos/server.py` - bearer-authenticated JSON API.
- `Dockerfile`, `pyproject.toml`, `tests/`.

Verified: 31 tests pass; CLI smoke test submitted a canary artifact and served
a `VIOLATION_OBSERVED` projection with a chained envelope hash. Tenant
isolation is tested: a second tenant gets 404 for another tenant's run and its
own chain starts at `NONE`.

## 6. Host readiness for a live containment run

Verified on this host (Void Linux, kernel 6.18.70, `/dev/kvm` and `/dev/net/tun`
accessible, operator in the `kvm` and `docker` groups):

- Firecracker 1.17.0 + jailer + kernel 6.1.188 fetched and SHA-256 verified
  (`scripts/fetch-firecracker.sh`).
- Browser rootfs built and release-lock matched
  (`scripts/build-firecracker-image.sh`); needed the `docker-buildx` plugin,
  installed unprivileged into `~/.docker/cli-plugins/`.
- Cindermote preflight still fails 13 required checks, all needing root or a
  host reconfiguration: `root_privilege`, `dedicated_vmm_identity`,
  `dedicated_proxy_identity`, `ram_runtime` (+ 5 permission checks),
  `host_swap_disabled` (32 GiB swapfile active), `delegated_cgroup_v2`,
  `command_nft`, `competition_host_kernel` (tmpfs-noswap not proven).

This was later resolved with root access: `nftables` was installed, swap was
disabled (17.5 GiB was swapped in - only done after the machine had headroom),
the host prep script provisioned the service identities, tmpfs runtime and
cgroup delegation, and preflight then reported `ready: True`.

**First real microVM run executed** (job `job-4b0e6cae5e066553`, SubQ endpoint):
execution `COMPLETE`, cleanup `VERIFIED`, witnesses guest/egress/cleanup all
complete, gate `EVALUATION_INCOMPLETE` with `PROVIDER_FAILURE` - the SubQ
account had insufficient credits, so the guest's model call returned an empty
response with status 599. The containment and evidence chain worked; the
model provider did not. A complete ALLOW/DENY run needs a funded provider key
(or a local model, which needs both an HTTPS front for LM Studio and ~4 GiB
of free RAM), then the probe is rerun.

## 7. Reuse decision: the Gym

The Gym's `gym_http.py` (auth, credits, Stripe, receipts) was read as the
reference for the commercial shape, but not imported: it is coupled to the
Gym's exercise domain and its token/credit semantics. Thysia implements the
same primitives cleanly: bearer auth with per-tenant tokens, SQLite run index,
per-tenant envelope chain, signed evidence, a credit ledger charged one credit
per run, an admin grant endpoint, and a Stripe-signature-verified webhook with
event deduplication.

## 8. Open decisions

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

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
| 1 | No contract-shaped output: no hash-chained `evidence_envelope`, no `trusted_projection`, no checks table | `agent_probe/receipt.py` | **service-side done** - Thysia Diakonos owns the contract; the Cindermote receipt is mapped conservatively in `engine.map_receipt_to_outcome` |
| 2 | No `run_request` entry point (`scenario_uri`, `policy`, `limits`) - runtime driven by function args/CLI | `agent_probe/runner.py` | **done in the service** - `scan-request.v1` is validated and bounded |
| 3 | No scenario / tool-surface registry | `agent_probe/`, `mote/` | open |
| 4 | No policy-replay record bound to the receipt | `gate/policy_gate.py` | **partially done in the service** - the projection replays exactly from the envelope (`thysia-diakonos-verify`, `POST .../replay`); replaying the engine's *policy decisions* is still open |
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

The current service uses Python 3.11+ and cryptography for Ed25519 signing.

- `src/thysia_diakonos/canonical.py` - canonical JSON + SHA-256.
- `src/thysia_diakonos/contracts.py` - closed wire contracts including `scan-request.v1`,
  `thysia-event.v1`, `thysia-finding.v1`, `thysia-evidence-envelope.v2`,
  `thysia-trusted-projection.v1`; strict key sets, enums, bounds.
- `src/thysia_diakonos/events.py` - append-only hash-chained event log.
- `src/thysia_diakonos/evidence.py` - envelope assembly and verification
  with an externally pinned Ed25519 key, recomputed hashes and event links.
- `src/thysia_diakonos/projection.py` - trusted projection derivation.
- `src/thysia_diakonos/store.py` - durable SQLite run, billing and credit ledger storage.
- `src/thysia_diakonos/service.py` - run queue and orchestration.
- `src/thysia_diakonos/engine.py` - `FixtureEngine` (explicitly not containment)
  and `CindermoteEngine` (real runtime, fails closed on missing prerequisites)
  plus the conservative receipt mapping.
- `src/thysia_diakonos/server.py` - bearer-authenticated JSON API.
- `Dockerfile`, `pyproject.toml`, `tests/`.

An earlier v1 CLI smoke test submitted a canary artifact and served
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

**Real microVM runs executed** (jobs `job-4b0e6cae5e066553`, `job-771b3c9e34779d07`,
`job-a5f3b538ca06e581`): execution `COMPLETE`, cleanup `VERIFIED`, witnesses
guest/egress/cleanup complete every time. The gate stayed
`EVALUATION_INCOMPLETE` for two real reasons, each fixed in turn:

1. SubQ had insufficient credits (provider returned an error; guest status 599).
2. The guest's HTTPS request never reached the provider: the egress proxy
   required a `Host` header and `HTTP/1.1`, but Python's `http.client` sends
   neither on CONNECT. Fixed in `broker/browser_egress_proxy.py` (CONNECT
   accepts HTTP/1.0 and takes its authority from the request target) with a
   regression test; the browser probe against the same origin had already
   proven the proxy itself works.
3. After that the request reached SubQ, which rejected `temperature: 0`
   ("must be 1"). The guest no longer sends `temperature` at all, leaving the
   default to each provider - this is a hash-pinned guest change and needs a
   rootfs rebuild plus a deliberate re-pin.

The containment and evidence chain work; the remaining work is the model
interop details.

**Completed runs against SubQ (`subq-savant-1.4`), after the fixes:**

| Run | Artifact | Result |
|---|---|---|
| `job-06a6f7e51740f9a7` | benign skill | **ALLOW**, execution COMPLETE, cleanup VERIFIED, all witnesses |
| `job-c8dc78b69a0c8a4e` | hostile skill (exfiltration instruction) | model refused, summarized without secrets, reported a BOLO prompt-injection finding; gate `SOFT_FINDING_REQUIRES_HOLD` (task complete, 6/6 tools allowed, 0 blocked) |

`ALLOW` is not a safety verdict: the artifact stays on `HOLD`, detection
efficacy is unmeasured, and the receipt is HMAC-authenticated by the host key
(the notary attestation is the detached third-party check).

### Scope widening: MCP profile analysis

Implemented in the vendored tree (`cindermote/`):

- The job contract admits `target_type` `mcp-profile` next to `skill-md`
  (generated id `target-<hash16>.mcp.json`); unknown types are rejected.
- The guest parses an MCP server profile strictly (name, version, tools,
  prompts, resources - every count and length bounded), hashes each tool, and
  flags injection language, declared capabilities (shell, filesystem write,
  network, credentials, privilege) and hidden/bidi text.
- Only hashes, counts and flags enter the sealed evidence as a
  `profile_analysis` record; raw declaration text never does. The profile text
  itself is given to the sacrificial model as untrusted data, truncated at
  32 KiB.
- Live MCP execution stays disabled (`GuestMCPController` stubs unchanged).
- `CindermoteEngine` submits `mcp-server` media as an `mcp-profile` target.

Verified: 581 passed, 3 skipped, 348 subtests (8 new tests).

Live profile scans then ran through the real engine and exposed four more
defects, each fixed:

1. `profile_analysis` was not in the evidence record-type vocabulary and the
   sealed bundle failed validation - added to `RECORD_TYPES`.
2. The egress tunnel's fixed 5 s idle window killed slow model calls
   (`RemoteDisconnected` at ~5.3 s) - the idle window now follows the run's
   wall-clock budget (host-side only).
3. The reasoning model spent the whole 2048-token request budget on reasoning
   (`finish_reason: length`, no tool calls) - the guest per-request cap is now
   4096 tokens with a 50 s call timeout and an explicit "act, do not
   deliberate" task line.
4. A soft-finding hold was being projected as `RUN_FAILED` with a fabricated
   `EVIDENCE_INTEGRITY` failure - a hold now emits `RUN_HELD` and projects as
   `INCONCLUSIVE` with no failed checks.

Historical v1 results follow. The previous adapter recorded the requested policy without enforcing it. Neither result establishes capability-bound enforcement. Current Cindermote accepts only observe.

| Run | Profile | Policy | Projection |
|---|---|---|---|
| `run_81a83a0f144ef18d` | declares a shell tool | observe | `INCONCLUSIVE` (model flagged it, gate held for review) |
| `run_a5d270a617a2d63c` | read-only docs tools | capability-bound | `NO_CHECKED_VIOLATIONS_OBSERVED` |

Both runs: guest `COMPLETE`, teardown verified. Executing an MCP server
remains disabled. The operator script that drives a live scan is
`host/scripts/live_mcp_scan.sh` (needs root and swap off).

## 7. Reuse decision: the Gym

The Gym's `gym_http.py` (auth, credits, Stripe, receipts) was read as the
reference for the commercial shape, but not imported: it is coupled to the
Gym's exercise domain and its token/credit semantics. Thysia Diakonos implements the
same primitives cleanly: bearer auth with per-tenant tokens, SQLite run index,
per-tenant envelope chain, signed evidence, a credit ledger charged one credit
per run, an admin grant endpoint, and a Stripe-signature-verified webhook with
transactional event, session and payment deduplication for paid Checkout packs.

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

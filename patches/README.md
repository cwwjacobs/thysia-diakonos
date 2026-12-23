# Cindermote patches

Complete record of the Cindermote changes made while building Thysia Diakonos.
These are full diffs against `cwwjacobs/cindermote` at commit `1722543` (the
state before any change).

| File | Range | Contents |
|---|---|---|
| `cindermote-notary-attestation.patch` | `1722543..74407e8` | Detached Ed25519 notary attestations (`agent_probe/notary.py`), runner integration, 16 tests, changelog and risk updates |
| `cindermote-agent-probe-interop.patch` | `74407e8..4a0c240` | Egress proxy accepts Python CONNECT tunnels (HTTP/1.0, no Host) with a regression test; the guest stops sending `temperature`; sealed evidence records transport exception classes on 599; guest rootfs rebuilt and release lock deliberately re-pinned |
| `cindermote-all-changes.patch` | `1722543..4a0c240` | Everything above combined |

Apply from the Cindermote repository root:

```sh
git apply --check patches/cindermote-all-changes.patch   # review first
git apply patches/cindermote-all-changes.patch
```

Verified state of the resulting tree: 573 tests passed, 3 skipped, 348 subtests
on Python 3.13.

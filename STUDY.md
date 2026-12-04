# e482-oel-fresh-salt-2026-11-30

**AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL**

**Why this repository exists.** Fresh-salt replication of the open-ended-lineage ceiling.

| | |
|---|---|
| OMEGA seal | OMEGA-000001014 |
| Seal verdict | ALLOWED |
| Sealed at | 2026-11-30T11:42:30Z |
| Merkle root | `28b3fef145e461b8cfe719bebce6cba1ddccbaa748ef1178762d49be98abe674` |
| Root matches seal | yes |
| Study verdict (from the bundle) | **OPEN_ENDED_LINEAGE_SUPPORTED** |
| Files | 15 |

## What this does not prove

A seal certifies that CAIN-42 re-ran this bundle's own verifier and the IP guard at sealing time. It does **not** prove the study's claim is true, it is **not** a third-party audit, and external reviewer attestations remain **0**. Read the bundle's own `*LIMITATIONS*` / `LIMIT*` document before citing a number. The study is a constructed microcosm unless its report says otherwise.

## Verify it

```bash
pip install cryptography
python3 verify_all.py --full        # runs this bundle's own verifier in a temporary copy
```

`verify_all.py` imports no CAIN code. The bundle's report and preregistration are inside `bundle/e482-oel-fresh-salt-2026-11-30/`.

## Contents

- `MANIFEST.json`
- `MERKLE_ROOT.txt`
- `OEL2_ENGINE_FREEZE.json`
- `OEL2_FINAL_REPORT.md`
- `OEL2_LIMITATIONS.md`
- `OEL2_MEMORY_PUBKEY.hex`
- `OEL2_PREREGISTRATION.json`
- `OEL2_RUN_REPORT.json`
- `SALTS.revealed.json`
- `entries/fresh_COEVO.json`
- `entries/fresh_FROZEN.json`
- `entries/fresh_GEN.json`
- `entries/fresh_OEL.json`
- `entries/fresh_PROC.json`
- `verify_oel_offline.py`

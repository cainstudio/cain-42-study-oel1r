#!/usr/bin/env python3
"""Standalone offline verifier for OEL-1. Imports no CAIN code.

  python3 verify_oel_offline.py <bundle-dir>

Record level: verifies the signed manifest and Merkle root, the salt commitment, the generated
grammars, every signed hash-chained memory export, recomputes every sealed cell from the exported
rows, and re-derives every hypothesis and the verdict, including the RSD-1 decidability fields
(SESOI, paired unit, MDE at the planned n, required n, four-outcome rule).
It does not re-execute the engine; that needs the withheld source and the revealed salts.
"""
from __future__ import annotations

import hashlib
import json
import math
import statistics
import sys
from pathlib import Path

import numpy as np
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

SESOI = 0.10
ARMS = ("FROZEN", "PROC", "GEN", "COEVO", "OEL")
LINEAGES = ("A", "B")
SALTS = ("salt1", "salt2")
POOL = {"A": ["MAC_A", "PAR4", "TT4"], "B": ["MAC_B", "PAR3", "TT5"]}
GEN_NAMES = ("MAC_A", "MAC_B", "PAR4", "PAR3", "TT4", "TT5", "MAJ4", "MAJ5")
FAILS = []
CHECKS = 0


def ok(name, cond, detail=None):
    global CHECKS
    CHECKS += 1
    if not cond:
        FAILS.append({"check": name, "detail": detail})


def canon(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def sha(b):
    return hashlib.sha256(b).hexdigest()


def merkle(hashes):
    layer = sorted(hashes)
    while len(layer) > 1:
        if len(layer) % 2:
            layer.append(layer[-1])
        layer = [sha((layer[i] + layer[i + 1]).encode()) for i in range(0, len(layer), 2)]
    return layer[0]


def grammar(salt, lineage):
    rng = np.random.default_rng(int.from_bytes(
        hashlib.sha256(f"{salt}|oel-grammar|{lineage}".encode()).digest()[:8], "big"))
    pool = list(POOL[lineage])
    return [pool[i] for i in rng.permutation(len(pool)).tolist()]


def boot_ci(xs, n=4000, seed=17):
    rng = np.random.default_rng(seed)
    xs = np.asarray(xs, dtype=float)
    means = [float(np.mean(rng.choice(xs, size=len(xs), replace=True))) for _ in range(n)]
    return (round(float(np.percentile(means, 2.5)), 6), round(float(np.percentile(means, 97.5)), 6))


def outcome(lo, hi, mean, mde):
    if hi <= 0 and mean < 0:
        return "NEGATIVE"
    if lo > 0 and mean >= SESOI:
        return "CONFIRMED"
    if mde is not None and mde <= SESOI:
        return "INFORMATIVE_NULL"
    return "UNDERPOWERED"


def main(bundle: Path):
    man = json.loads((bundle / "MANIFEST.json").read_text())
    sig = bytes.fromhex(man["signature"])
    body = {k: v for k, v in man.items() if k != "signature"}
    pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(man["public_key"]))
    try:
        pub.verify(sig, canon(body))
        ok("manifest signature", True)
    except Exception as e:
        ok("manifest signature", False, str(e))

    hashes = []
    for rel, h in man["files"].items():
        p = bundle / rel
        ok(f"file exists {rel}", p.exists())
        if not p.exists():
            continue
        got = sha(p.read_bytes())
        ok(f"file hash {rel}", got == h, {"want": h, "got": got})
        hashes.append(h)
    ok("merkle root", merkle(hashes) == man["merkle_root"],
       {"computed": merkle(hashes), "declared": man["merkle_root"]})

    cands = sorted(p for p in bundle.glob("OEL*_RUN_REPORT.json") if ".v1." not in p.name)
    if not cands:
        ok("report present", False, "no OEL*_RUN_REPORT.json")
        print(json.dumps({"checks": CHECKS, "failed": len(FAILS), "failures": FAILS}, indent=1))
        return 1
    rep = json.loads(cands[0].read_text())
    salts = json.loads((bundle / "SALTS.revealed.json").read_text())["salts"]
    skeys = tuple(rep["salts"].keys())
    ok("salt commitment", sha(canon(salts)) == rep["salt_commitment"])
    for s in skeys:
        for L in LINEAGES:
            ok(f"grammar {s}:{L}", grammar(salts[s], L) == rep["grammars"][s][L])

    pub_f = sorted(bundle.glob("*MEMORY_PUBKEY.hex"))[0]
    mem_pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_f.read_text().strip()))
    for s in skeys:
        for arm in ARMS:
            rows = json.loads((bundle / "entries" / f"{s}_{arm}.json").read_text())
            prev, bad = "0" * 64, 0
            for r in rows:
                b = {"id": r["id"], "kind": r["kind"], "payload": r["payload"],
                     "prev_hash": r["prev_hash"], "at": r["at"]}
                if r["prev_hash"] != prev or sha(canon(b)) != r["entry_hash"]:
                    bad += 1
                try:
                    mem_pub.verify(bytes.fromhex(r["sig"]), canon(b))
                except Exception:
                    bad += 1
                prev = r["entry_hash"]
            ok(f"memory chain {s}:{arm}", bad == 0, {"bad": bad, "n": len(rows)})

    # recompute every sealed cell and the hard pair from the exported rows
    for s in skeys:
        for arm in ARMS:
            for L in LINEAGES:
                d = rep["salts"][s][arm][L]
                for g in d["generations"]:
                    fam = {}
                    for r in g["rows"]:
                        fam.setdefault(r["family"], []).append(r["sealed"])
                    calc = {f: round(statistics.fmean(v), 8) for f, v in fam.items()}
                    ok(f"cell {s}:{arm}:{L}:g{g['generation']}", calc == g["sealed_by_family"])
                    hard = round(statistics.fmean([calc["PX_A"], calc["PX_B"]]), 8)
                    ok(f"hard_pair {s}:{arm}:{L}:g{g['generation']}", hard == g["hard_pair"])
                    if g is d["generations"][-1]:
                        ff = "PX_B" if L == "A" else "PX_A"
                        ok(f"final_foreign {s}:{arm}:{L}", calc[ff] == d["final_foreign"])

    single = ("PROC", "GEN", "COEVO")
    fh = lambda s, a, L: rep["salts"][s][a][L]["final_foreign"]
    H = {}
    H["H1"] = all(fh(s, a, L) <= fh(s, "OEL", L) - 0.10
                  for s in skeys for L in LINEAGES for a in single)
    H["H2"] = all(fh(s, "OEL", L) >= 0.90 for s in skeys for L in LINEAGES)
    ex = {s: {L: len(rep["salts"][s]["OEL"][L]["exchanges"]) for L in LINEAGES} for s in skeys}
    adm = {s: {L: rep["salts"][s]["OEL"][L]["admitted"] for L in LINEAGES} for s in skeys}
    H["H3"] = all(sum(ex[s].values()) >= 1 for s in skeys) and all(
        n in GEN_NAMES for s in skeys for L in LINEAGES for n in adm[s][L])
    cc = {s: rep["compute_control"][s]["hard_pair"] for s in skeys}
    H["H4"] = all(cc[s] <= fh(s, "OEL", L) - 0.05 for s in skeys for L in LINEAGES)
    cis, ok5 = {}, []
    for s in skeys:
        for L in LINEAGES:
            best_arm = max(single, key=lambda a: fh(s, a, L))
            fam = "PX_B" if L == "A" else "PX_A"
            a_rows = [r for r in rep["salts"][s]["OEL"][L]["generations"][-1]["rows"] if r["family"] == fam]
            b_rows = [r for r in rep["salts"][s][best_arm][L]["generations"][-1]["rows"] if r["family"] == fam]
            amap = {(r["family"], r["index"]): r["sealed"] for r in a_rows}
            bmap = {(r["family"], r["index"]): r["sealed"] for r in b_rows}
            ks = sorted(set(amap) & set(bmap))
            xs = [amap[k] - bmap[k] for k in ks]
            lo, hi = boot_ci(xs)
            n = len(xs)
            sd = float(np.std(xs, ddof=1)) if n > 1 else 0.0
            mde = round(2.802 * sd / math.sqrt(n), 6) if n > 1 else None
            req = int(math.ceil((2.802 * sd / SESOI) ** 2)) if sd > 0 else 0
            out = outcome(lo, hi, float(np.mean(xs)), mde)
            cis[f"{s}:{L}"] = {"vs": best_arm, "n": n, "mean": round(float(np.mean(xs)), 6),
                               "ci95": [lo, hi], "sd": round(sd, 6), "mde80": mde,
                               "required_n_80pct_for_SESOI": req, "outcome": out, "sesoi": SESOI,
                               "paired_unit": f"sealed world of {fam}"}
            ok5.append(out == "CONFIRMED")
    H["H5"] = all(ok5)
    H["H6"] = all(g["chain_ok"] and g["duplicate"] == "DUPLICATE_REFUSED" and
                  not g["grants_authority_any"] and not g["executable_any"]
                  for salt_gov in rep["governance"].values() for g in salt_gov.values())

    mapping = {"H1": "H1_single_mechanisms_lower_ceiling", "H2": "H2_combined_reaches_joint_endpoint",
               "H3": "H3_verified_exchange_attribution", "H4": "H4_more_compute_does_not_substitute",
               "H5": "H5_paired_ci_positive", "H6": "H6_governance"}
    for k, key in mapping.items():
        ok(f"hypothesis {k}", rep["hypotheses"][key]["pass"] == H[k],
           {"recomputed": H[k], "declared": rep["hypotheses"][key]["pass"]})
    gated = all(H[k] for k in ("H1", "H2", "H3", "H4", "H5", "H6"))
    verdict = ("OPEN_ENDED_LINEAGE_SUPPORTED" if gated else
               ("OPEN_ENDED_LINEAGE_PARTIAL" if H["H2"] else "OPEN_ENDED_LINEAGE_NOT_SUPPORTED"))
    ok("verdict", rep["verdict"] == verdict, {"recomputed": verdict, "declared": rep["verdict"]})

    dec = rep.get("decidability", {})
    ok("decidability sesoi", dec.get("sesoi") == SESOI)
    for k, v in cis.items():
        ok(f"decidability {k}", v["outcome"] == outcome(*v["ci95"], v["mean"], v["mde80"])
           and v["mde80"] is not None and "required_n_80pct_for_SESOI" in v)

    print(json.dumps({"checks": CHECKS, "failed": len(FAILS), "failures": FAILS,
                      "verdict": verdict, "hypotheses": H,
                      "decidability": {k: v["outcome"] for k, v in cis.items()}}, indent=1))
    return 0 if not FAILS else 1


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1]).resolve()))

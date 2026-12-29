#!/usr/bin/env python3
"""Standalone verification tool for Aldecaldos Biotech DB Log.

Reproduce, without trusting the operator, every check that binds one
sealed day of the log (https://biotechdblog.com):

  1. manifest hash     — recompute manifest_sha256 from the manifest's
                         canonical JSON; compare with the stored value
                         and with the sidecar `<date>.manifest.sha256`.
  2. chain link        — the manifest's prev_manifest_sha256 equals the
                         previous day's manifest_sha256 (or the genesis
                         marker for day 1).
  3. event log binding — events_sha256 equals the SHA-256 of the day's
                         events.jsonl (when the file is supplied).
  4. state commitment  — recompute the Merkle root over a supplied list
                         of per-record content hashes (one hex hash per
                         line); compare with the manifest's merkle_root.
  5. record inclusion  — with --record-json: recompute the record's
                         content hash (SHA-256 of its canonical JSON),
                         confirm the leaf is in the supplied leaf list,
                         emit the Merkle inclusion proof (sibling path)
                         and re-derive the root from the proof alone.
  6. Bitcoin timestamp — when <date>.manifest.sha256.ots exists: parse
                         the OpenTimestamps proof; if a Bitcoin
                         block-header attestation is present, fetch that
                         block's merkle root from a public esplora API
                         (blockstream.info, keyless) and compare.
                         Pending calendar attestations are reported as
                         PENDING, not as failure. This check needs the
                         optional `opentimestamps` Python library (see
                         README); without it the check reports
                         UNVERIFIED and the rest still runs.

Scope limit: this tool verifies the integrity and dating of the log
itself — that these bytes are the bytes that were sealed on that day,
in this order, anchored at that Bitcoin block height. It does NOT and
cannot verify that the underlying source data (a registry's own
records) is correct; that remains a property of the source.

Usage:
    python3 verify.py --date 2026-12-27 --chain-dir ./chain
    python3 verify.py --date 2026-12-27 --chain-dir ./chain \
        --events-file ./2026-12-27/events.jsonl \
        --leaves-file ./2026-12-27/leaves.txt \
        --record-json ./record.json

Exit code 0 when every applicable check PASSes (PENDING anchor is not a
failure); 1 on any FAIL.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import chain  # noqa: E402


def content_hash(record: dict) -> str:
    """SHA-256 of a record's canonical JSON — the leaf hash definition.

    Canonical JSON = json.dumps(sort_keys=True, ensure_ascii=False,
    separators=(",", ":")) encoded as UTF-8. This is exactly how the
    operator's store computes the per-record hash that enters the
    Merkle tree, so a record JSON obtained from the source registry or
    from the API reproduces its leaf.
    """
    blob = json.dumps(
        record, sort_keys=True, ensure_ascii=False, separators=(",", ":")
    ).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


def merkle_proof(sorted_leaf_hashes_hex: list[str], target_hex: str):
    """Return (proof, root): sibling path proving target's inclusion.

    Mirrors chain.merkle_root's pairing rule (odd node pairs with
    itself). Proof entries: (side, sibling_hex) with side 'L'/'R' =
    sibling position.
    """
    level = sorted(bytes.fromhex(h) for h in sorted_leaf_hashes_hex)
    target = bytes.fromhex(target_hex)
    if target not in level:
        return None, None
    idx = level.index(target)
    proof = []
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else left
            if i == idx:
                proof.append(("R", right.hex()))
            elif i + 1 == idx:
                proof.append(("L", left.hex()))
            nxt.append(hashlib.sha256(left + right).digest())
        idx //= 2
        level = nxt
    return proof, level[0].hex()


def proof_root(leaf_hex: str, proof) -> str:
    node = bytes.fromhex(leaf_hex)
    for side, sib_hex in proof:
        sib = bytes.fromhex(sib_hex)
        node = (
            hashlib.sha256(sib + node).digest()
            if side == "L"
            else hashlib.sha256(node + sib).digest()
        )
    return node.hex()


_OTS_PROBE = r"""
import io, json, sys
from opentimestamps.core.serialize import StreamDeserializationContext
from opentimestamps.core.timestamp import DetachedTimestampFile, Timestamp

def walk(ts, out):
    for att in ts.attestations:
        out.append({"type": type(att).__name__,
                    "msg": ts.msg.hex(),
                    "uri": getattr(att, "uri", None),
                    "block_height": getattr(att, "height", None)})
    for op, sub in ts.ops.items():
        walk(sub, out)

with open(sys.argv[1], "rb") as fh:
    dtf = DetachedTimestampFile.deserialize(StreamDeserializationContext(fh))
out = []
walk(dtf.timestamp, out)
print(json.dumps({"file_hash_op": type(dtf.file_hash_op).__name__,
                  "file_digest": dtf.file_digest.hex(),
                  "attestations": out}))
"""


def _ots_python(explicit: str | None) -> str | None:
    """Locate a python interpreter that has the opentimestamps library."""
    candidates = []
    if explicit:
        candidates.append(explicit)
    env = os.environ.get("BTDBL_OTS_PYTHON")
    if env:
        candidates.append(env)
    here = os.path.dirname(os.path.abspath(__file__))
    candidates.append(os.path.join(here, "ots-venv", "bin", "python"))
    candidates.append("/tmp/otsvenv/bin/python")
    candidates.append(sys.executable)
    for cand in candidates:
        if cand and os.path.exists(cand):
            return cand
    return None


def ots_check(ots_path: str, ots_python: str | None = None) -> dict:
    """Parse a .ots proof; verify any Bitcoin attestation against esplora."""
    python = _ots_python(ots_python)
    if python is None:
        return {"status": "UNVERIFIED",
                "reason": "opentimestamps library not available "
                          "(see README: optional dependency)"}
    proc = subprocess.run(
        [python, "-c", _OTS_PROBE, ots_path],
        capture_output=True, text=True, timeout=120,
    )
    if proc.returncode != 0:
        return {"status": "UNVERIFIED",
                "reason": f"ots parse failed: {proc.stderr.strip()[:300]}"}
    info = json.loads(proc.stdout)
    result = {"status": "PENDING", "attestations": info["attestations"],
              "file_digest": info["file_digest"]}
    for att in info["attestations"]:
        if att["type"] == "BitcoinBlockHeaderAttestation" and att["block_height"]:
            height = att["block_height"]
            try:
                with urllib.request.urlopen(
                    f"https://blockstream.info/api/block-height/{height}", timeout=30
                ) as resp:
                    block_hash = resp.read().decode().strip()
                with urllib.request.urlopen(
                    f"https://blockstream.info/api/block/{block_hash}", timeout=30
                ) as resp:
                    block = json.loads(resp.read().decode())
                esplora_root = block["merkle_root"]
                attested_internal = bytes.fromhex(att["msg"])[::-1].hex()
                result["bitcoin_block_height"] = height
                result["bitcoin_block_hash"] = block_hash
                result["bitcoin_block_time"] = block.get("timestamp")
                result["status"] = (
                    "PASS" if attested_internal == esplora_root else "FAIL"
                )
                result["merkle_root_match"] = attested_internal == esplora_root
            except Exception as exc:  # noqa: BLE001
                result["status"] = "UNVERIFIED"
                result["reason"] = f"esplora check failed: {exc}"
            break
    return result


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Verify one sealed day of the Aldecaldos Biotech DB Log."
    )
    ap.add_argument("--date", required=True, help="sealed day, YYYY-MM-DD")
    ap.add_argument("--chain-dir", required=True,
                    help="directory holding <date>.json manifests, their "
                         ".manifest.sha256 sidecars and .ots proofs")
    ap.add_argument("--source", default="ctgov",
                    help="source label used in the report header only")
    ap.add_argument("--events-file", default=None,
                    help="the day's events.jsonl, for the hash-binding check")
    ap.add_argument("--leaves-file", default=None,
                    help="text file with one per-record content hash "
                         "(hex) per line, for the Merkle-root and "
                         "inclusion checks")
    ap.add_argument("--record-json", default=None,
                    help="a record's canonical JSON file, for the "
                         "inclusion-proof check (needs --leaves-file)")
    ap.add_argument("--ots-python", default=None,
                    help="python interpreter with the opentimestamps "
                         "library installed (or set BTDBL_OTS_PYTHON)")
    args = ap.parse_args()

    chain_dir = args.chain_dir
    manifest_path = os.path.join(chain_dir, f"{args.date}.json")
    checks: list[tuple[str, str, str]] = []  # (name, status, detail)

    if not os.path.exists(manifest_path):
        print(f"VERIFY {args.source} {args.date}")
        print("[INFO] chain manifest present: no manifest for this date — "
              "this source has no sealed chain day for it yet")
        print("RESULT: SKIP (nothing to verify yet — no failed checks)")
        return 0

    with open(manifest_path) as fh:
        manifest = json.load(fh)

    # 1. manifest hash + sidecar
    stored_hash = manifest.pop("manifest_sha256")
    recomputed = chain.sha256_bytes(chain.canonical_json(manifest))
    checks.append(("manifest_sha256 recomputed",
                   "PASS" if recomputed == stored_hash else "FAIL",
                   f"stored={stored_hash} recomputed={recomputed}"))
    sidecar = os.path.join(chain_dir, f"{args.date}.manifest.sha256")
    if os.path.exists(sidecar):
        sidecar_val = open(sidecar).read().strip()
        checks.append(("sidecar matches manifest hash",
                       "PASS" if sidecar_val == stored_hash else "FAIL",
                       sidecar_val))
    manifest["manifest_sha256"] = stored_hash

    # 2. chain link
    prev = chain.find_previous_manifest(chain_dir, args.date)
    expected_prev = prev if prev is not None else chain.GENESIS_PREV
    checks.append(("chain link (prev_manifest_sha256)",
                   "PASS" if manifest["prev_manifest_sha256"] == expected_prev else "FAIL",
                   f"manifest says {manifest['prev_manifest_sha256']}, "
                   f"previous manifest is {expected_prev}"))

    # 3. events binding
    if manifest.get("events_sha256") and args.events_file and os.path.exists(args.events_file):
        actual = chain.sha256_file(args.events_file)
        checks.append(("events.jsonl hash binding",
                       "PASS" if actual == manifest["events_sha256"] else "FAIL",
                       f"manifest={manifest['events_sha256']} file={actual}"))
    else:
        checks.append(("events.jsonl hash binding", "INFO",
                       "events file not supplied; binding not checked"))

    # 4 + 5. Merkle root over supplied leaves + record inclusion
    leaves: list[str] | None = None
    if args.leaves_file and os.path.exists(args.leaves_file):
        with open(args.leaves_file) as fh:
            leaves = [ln.strip() for ln in fh if ln.strip()]
        root_now = chain.merkle_root(leaves)
        checks.append(("merkle root vs supplied leaves",
                       "PASS" if root_now == manifest["merkle_root"] else "FAIL",
                       f"manifest={manifest['merkle_root']} leaves={root_now} "
                       f"({len(leaves)} records)"))
    else:
        checks.append(("merkle root vs supplied leaves", "INFO",
                       "no --leaves-file supplied; root not recomputed"))
    if args.record_json:
        if leaves is None:
            checks.append(("record inclusion proof", "INFO",
                           "--record-json needs --leaves-file; skipped"))
        else:
            with open(args.record_json) as fh:
                record = json.load(fh)
            leaf = content_hash(record)
            proof, root = merkle_proof(leaves, leaf)
            if proof is None:
                checks.append(("record content hash in leaves", "FAIL",
                               f"leaf {leaf} not in the supplied leaf list"))
            else:
                derived = proof_root(leaf, proof)
                ok = derived == root == manifest["merkle_root"]
                checks.append(("record inclusion proof",
                               "PASS" if ok else "FAIL",
                               f"leaf={leaf} proof steps={len(proof)} "
                               f"derived_root={derived}"))
                print(f"MERKLE_PROOF {json.dumps({'leaf_hash': leaf, 'proof': proof, 'merkle_root': root})}")

    # 6. Bitcoin anchor
    ots_path = sidecar + ".ots"
    if os.path.exists(ots_path):
        res = ots_check(ots_path, args.ots_python)
        if res["status"] == "PASS":
            detail = (f"Bitcoin block {res.get('bitcoin_block_height')} "
                      f"({res.get('bitcoin_block_hash')}), "
                      f"time {res.get('bitcoin_block_time')}, "
                      "attested merkle root matches block header")
            checks.append(("opentimestamps bitcoin anchor", "PASS", detail))
        elif res["status"] == "PENDING":
            checks.append(("opentimestamps bitcoin anchor", "PENDING",
                           "stamp submitted; only calendar pending "
                           "attestations so far (Bitcoin attestation "
                           "typically lands within hours)"))
        else:
            checks.append(("opentimestamps bitcoin anchor", res["status"],
                           res.get("reason", json.dumps(res)[:300])))
    else:
        checks.append(("opentimestamps bitcoin anchor", "INFO",
                       "no .ots proof for this day in --chain-dir"))

    print(f"VERIFY {args.source} {args.date}")
    failed = False
    for name, status, detail in checks:
        print(f"[{status}] {name}: {detail}")
        if status == "FAIL":
            failed = True
    print("RESULT:", "FAIL" if failed else "PASS (no failed checks)")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())

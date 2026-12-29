"""Tamper-evident hash chain for snapshots and daily event logs.

This module is published as part of the standalone verification tool for
Aldecaldos Biotech DB Log (https://biotechdblog.com) so that anyone can
reproduce the chain math independently. It is byte-for-byte the same
code the operator's pipeline uses to seal each day.

Design:
- Every daily run produces a *day manifest* containing:
    1. `merkle_root` — root of a sorted SHA-256 binary tree over ALL
       per-study content hashes in the current state (not just the day's
       changes), so the root commits to the entire registry state.
    2. `prev_manifest_sha256` — SHA-256 of the previous day's manifest
       (canonical JSON). The baseline is the genesis entry and records
       the string "genesis:no-previous-manifest".
    3. `events_sha256` — SHA-256 of the day's diff-event file (events.jsonl),
       so the event log is bound into the chain the day it is produced.
    4. `manifest_sha256` — SHA-256 of the manifest itself (canonical JSON
       with this field excluded), stored inside the manifest and in a
       sidecar `<date>.manifest.sha256` file.
- The daily root hash (manifest_sha256) is small and self-contained: it can
  later be anchored externally (e.g. OpenTimestamps/Bitcoin or a cheap L2)
  for third-party timestamp proof WITHOUT putting any data on-chain.
  The operator anchors each day's manifest hash with OpenTimestamps;
  this module itself only does the hash-chain math.

Canonical JSON = json.dumps(sort_keys=True, separators, ensure_ascii=False).
"""

from __future__ import annotations

import hashlib
import json
import os

GENESIS_PREV = "genesis:no-previous-manifest"


def canonical_json(obj) -> bytes:
    return json.dumps(
        obj, sort_keys=True, ensure_ascii=False, separators=(",", ":")
    ).encode("utf-8")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def merkle_root(leaf_hashes_hex: list[str]) -> str:
    """Sorted SHA-256 binary-tree root over hex leaf hashes.

    Leaves are sorted first so the root is order-independent; an odd node
    at any level is paired with itself (standard duplication rule).
    """
    if not leaf_hashes_hex:
        return hashlib.sha256(b"").hexdigest()
    level = sorted(bytes.fromhex(h) for h in leaf_hashes_hex)
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else left
            nxt.append(hashlib.sha256(left + right).digest())
        level = nxt
    return level[0].hex()


def build_day_manifest(
    date: str,
    study_hashes: list[str],
    events_path: str | None,
    prev_manifest_sha256: str | None,
    extra: dict | None = None,
) -> dict:
    manifest = {
        "chain_version": "1.0",
        "date": date,
        "studies": len(study_hashes),
        "merkle_root": merkle_root(study_hashes),
        "prev_manifest_sha256": prev_manifest_sha256 or GENESIS_PREV,
        "events_sha256": sha256_file(events_path)
        if events_path and os.path.exists(events_path)
        else None,
    }
    if extra:
        manifest.update(extra)
    manifest["manifest_sha256"] = sha256_bytes(canonical_json(manifest))
    return manifest


def find_previous_manifest(chain_dir: str, before_date: str) -> str | None:
    """Return manifest_sha256 of the latest chain record before `before_date`."""
    if not os.path.isdir(chain_dir):
        return None
    candidates = sorted(
        f for f in os.listdir(chain_dir) if f.endswith(".json")
    )
    prev = None
    for name in candidates:
        day = name[:10]
        if day < before_date:
            with open(os.path.join(chain_dir, name)) as fh:
                prev = json.load(fh)["manifest_sha256"]
    return prev


def seal_day(chain_dir: str, manifest: dict) -> str:
    """Persist a day manifest + sidecar hash file; return its path."""
    os.makedirs(chain_dir, exist_ok=True)
    date = manifest["date"]
    path = os.path.join(chain_dir, f"{date}.json")
    with open(path, "w") as fh:
        json.dump(manifest, fh, indent=2, sort_keys=True)
    with open(os.path.join(chain_dir, f"{date}.manifest.sha256"), "w") as fh:
        fh.write(manifest["manifest_sha256"] + "\n")
    return path

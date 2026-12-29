# btdbl-verify — standalone verifier for Aldecaldos Biotech DB Log

Aldecaldos Biotech DB Log (<https://biotechdblog.com>) is a daily change
log for clinical-trial registries and FDA data. Every day, for every
source, the operator seals the day's state and changes into a SHA-256
hash chain and anchors the chain head on Bitcoin via OpenTimestamps.

This repository is the **independent verification tool** for that log.
It contains no product code and needs no account and no API key: given
a day's published chain artefacts, it reproduces every check that binds
the day — so you can confirm the log's integrity and dating **without
trusting the operator**.

## What it verifies

Given a date and a directory of chain artefacts, `verify.py` checks:

1. **Manifest hash** — the day manifest's `manifest_sha256` is
   recomputed from its canonical JSON and compared with the stored
   value and with the sidecar file `<date>.manifest.sha256`.
2. **Chain link** — the manifest's `prev_manifest_sha256` equals the
   previous day's `manifest_sha256` (or the genesis marker
   `genesis:no-previous-manifest` for the first day). A rewritten or
   reordered history breaks this link.
3. **Event-log binding** — when the day's `events.jsonl` is supplied,
   its SHA-256 must equal the manifest's `events_sha256`: the change
   events are bound into the chain the day they are produced.
4. **State commitment** — when a leaf list is supplied (one per-record
   content hash per line), the Merkle root recomputed over it must
   equal the manifest's `merkle_root`. The root commits to the entire
   registry state of that day, not just the day's changes.
5. **Record inclusion** — when a record's canonical JSON is supplied,
   its content hash (SHA-256 of the canonical JSON, see below) is
   located in the leaf list, a Merkle inclusion proof (sibling path) is
   emitted, and the root is re-derived from the proof alone and
   compared with the manifest.
6. **Bitcoin timestamp** — when the OpenTimestamps proof
   `<date>.manifest.sha256.ots` is present, it is parsed; if it carries
   a Bitcoin block-header attestation, that block's merkle root is
   fetched from a public esplora API (blockstream.info, keyless) and
   compared with the attested value. A proof whose Bitcoin attestation
   has not landed yet reports **PENDING**, not failure (attestations
   typically land within hours of stamping).

Exit code is `0` when every applicable check passes, `1` on any FAIL.
Checks whose inputs you did not supply report INFO and are skipped.

## What it does *not* verify — scope limit

This tool verifies the **integrity and dating of the log itself**: that
these bytes are the bytes that were sealed on that day, in this order,
anchored at that Bitcoin block height. It does **not** — and cannot —
verify that the underlying source data is correct. Whether a registry's
own record was right is a property of the source (ClinicalTrials.gov,
EU CTIS, openFDA, …), not of this log. The log's claim is narrower and
is exactly what is checked here: *this is what the source published,
recorded verbatim, and the record has not been altered since.*

## Inputs: the chain artefacts

For one source and one day you need, in a single directory
(`--chain-dir`):

| File | Required for |
| --- | --- |
| `<date>.json` | the day manifest (checks 1, 2; reference values for 4, 5) |
| `<date>.manifest.sha256` | sidecar hash file (check 1) |
| `<date>.manifest.sha256.ots` | OpenTimestamps proof (check 6) |
| previous days' `<date>.json` manifests in the same directory | check 2 |

Optional inputs, passed as flags:

| Flag | Used for |
| --- | --- |
| `--events-file <events.jsonl>` | check 3 |
| `--leaves-file <leaves.txt>` | checks 4, 5 — one per-record content hash (lowercase hex) per line |
| `--record-json <record.json>` | check 5 — the record as a single JSON object |

The same checks run online, unmetered and without an account, at
<https://biotechdblog.com/verify> and via the API
(`GET https://biotechdblog.com/api/v1/verify/{source}/{date}`, and
`.../inclusion/{record_id}` for check 5) — this tool exists so you do
not have to take that endpoint's word for it.

## Running it

Requirements: Python 3.10+. Checks 1–5 use only the standard library.
Check 6 additionally needs the `opentimestamps` Python library in some
interpreter (point to it with `--ots-python` or the `BTDBL_OTS_PYTHON`
environment variable, or place a venv at `./ots-venv`), plus network
access to `blockstream.info`.

```sh
python3 verify.py --date 2026-12-27 --chain-dir ./chain-ctgov
python3 verify.py --date 2026-12-27 --chain-dir ./chain-ctgov \
    --events-file ./2026-12-27/events.jsonl \
    --leaves-file ./2026-12-27/leaves.txt \
    --record-json ./record.json
```

Example output (genesis day of the ClinicalTrials.gov chain):

```
VERIFY ctgov 2026-12-27
[PASS] manifest_sha256 recomputed: stored=… recomputed=…
[PASS] sidecar matches manifest hash: …
[PASS] chain link (prev_manifest_sha256): manifest says genesis:no-previous-manifest, previous manifest is genesis:no-previous-manifest
[INFO] events.jsonl hash binding: events file not supplied; binding not checked
[PASS] merkle root vs supplied leaves: manifest=… leaves=… (617293 records)
[PASS] opentimestamps bitcoin anchor: Bitcoin block 981862 (…), time …, attested merkle root matches block header
RESULT: PASS (no failed checks)
```

## Format definitions (so you can reimplement this)

- **Canonical JSON**: `json.dumps(obj, sort_keys=True,
  ensure_ascii=False, separators=(",", ":"))`, UTF-8 encoded.
- **Record content hash (leaf)**: SHA-256 of the record's canonical
  JSON.
- **Merkle tree**: leaves are sorted as raw bytes; each level pairs
  adjacent nodes as `SHA-256(left ‖ right)`; an odd trailing node is
  paired with itself. The root of an empty leaf set is SHA-256 of the
  empty string.
- **Manifest hash**: SHA-256 of the manifest's canonical JSON with the
  `manifest_sha256` field itself excluded.
- **OpenTimestamps proof**: a standard detached timestamp file over the
  sidecar file `<date>.manifest.sha256`, verifiable with any
  OpenTimestamps client.

## Files

- `verify.py` — the CLI verifier (checks 1–6).
- `chain.py` — the chain/Merkle math, identical to the code the
  operator's pipeline seals each day with.

## License

MIT — see `LICENSE`. The verification code is deliberately free to
copy: a check only counts if anyone can run it.

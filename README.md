# hash-chain-audit-log

A linear, hash-chained, append-only audit log in a single stdlib-only
Python module. Every entry commits to the hash of the entry before it, so
editing, deleting, reordering, or (with a checkpoint) truncating history
is detectable on verification.

Requires Python 3.10+. No dependencies, no build step.

## Log format

The log is a JSON Lines file: one JSON object per line, UTF-8, keys sorted,
separators `,` and `:` (no spaces), written by
`json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)`.

Each entry:

```json
{"action":"login","actor":"alice","data":"event 0","hash":"<64 hex>","prev":"0000…0000","seq":0,"ts":"2026-12-04T05:00:00Z"}
```

| field   | meaning |
|---------|---------|
| `seq`   | integer sequence number, starting at 0, increasing by 1 |
| `ts`    | ISO-8601 UTC timestamp, e.g. `2026-12-04T05:00:00Z` |
| `actor` | who did it (string) |
| `action`| what happened (string) |
| `data`  | free-form payload (string) |
| `prev`  | hex SHA-256 of the previous entry; the genesis entry uses 64 zeros |
| `hash`  | this entry's hash, computed as specified below |

## Canonical hashing spec (byte-for-byte)

The entry hash is SHA-256 over this exact byte string:

1. The 5 ASCII bytes `HCAL1` (domain prefix).
2. For each field, **in this order** — `str(seq)` (decimal, no padding),
   `prev`, `ts`, `actor`, `action`, `data`:
   - the field's UTF-8 encoding length as an **8-byte big-endian unsigned
     integer**, followed by
   - the field's UTF-8 bytes.

The digest is stored as lowercase hex in `hash`. Length-prefixing makes the
encoding unambiguous: no two different field tuples can produce the same
byte string. Hash and HMAC comparisons use `hmac.compare_digest`.

## Checkpoints

A checkpoint file (`*.ckpt.jsonl`, one JSON object per line) anchors a
`(seq → hash)` point in the log:

```json
{"count":5,"head_hash":"<64 hex>","hmac":null,"upto_seq":4}
```

- `upto_seq`: seq of the last entry covered; `count` = `upto_seq + 1`;
  `head_hash`: that entry's hash (the genesis hash, 64 zeros, when
  `count` is 0).
- With `--key FILE`, `hmac` is HMAC-SHA256 (hex) over
  `b"HCAL1-CKPT"` followed by the same 8-byte length-prefixed encoding of
  `str(upto_seq)`, `head_hash`, `str(count)`. The key is the key file's
  bytes with surrounding whitespace stripped. Without a key, `hmac` is
  `null`.
- A signed checkpoint verified without a key, or an unsigned checkpoint
  verified with a key, fails verification.
- **Plain (unsigned) checkpoints only help if the checkpoint file itself
  is stored separately and trusted** — an attacker who can rewrite both
  files can rewrite both consistently. Use the HMAC key and/or keep
  checkpoints somewhere the log writer cannot touch.

## Usage

```bash
python3 audit_log.py add --log audit.jsonl --actor alice --action login --data "from 192.0.2.1"
python3 audit_log.py add --log audit.jsonl --actor bob --action logout --data "session 42"
python3 audit_log.py head --log audit.jsonl
# count=2 head=<64 hex>

python3 audit_log.py checkpoint --log audit.jsonl --out audit.ckpt.jsonl
python3 audit_log.py checkpoint --log audit.jsonl --out audit.ckpt.jsonl --key key.txt

python3 audit_log.py verify --log audit.jsonl
# OK count=2 head=<64 hex>          (exit 0)
python3 audit_log.py verify --log audit.jsonl --checkpoints audit.ckpt.jsonl --key key.txt
# FAIL seq=2 reason=hash_mismatch: … (exit 1, on a tampered log)
```

Python API:

```python
from audit_log import append_entry, verify_log, make_checkpoint, head, load_key

append_entry("audit.jsonl", "alice", "login", "from 192.0.2.1")
ok, count, head_hash, failure = verify_log("audit.jsonl", "audit.ckpt.jsonl", load_key("key.txt"))
# failure is None, or {"seq": int, "reason": str, "detail": str}
```

## What verification detects

`verify` replays the whole chain and reports the **first** failure with its
seq and a distinct reason:

| tamper | reason |
|--------|--------|
| entry content edited | `hash_mismatch` at that entry |
| middle entry deleted | `seq_gap` at the missing seq |
| entries reordered | `seq_out_of_order` |
| entry edited *and* its hash recomputed | `prev_mismatch` at the **next** entry (its `prev` no longer matches) |
| log truncated, checkpoint / expected count supplied | `truncation` |
| log head differs from a checkpoint | `checkpoint_mismatch` |
| checkpoint HMAC forged / wrong key | `checkpoint_hmac_mismatch` |
| malformed line | `invalid_json` |

Appending is guarded: `add` runs a **full verification** of the existing
log first (O(n) — a deliberate choice; audit logs are appended far more
often than they are huge, and correctness beats a tail-only check) and
refuses to extend a log that fails. `checkpoint` likewise refuses to
anchor a tampered log.

Defined edge case: a nonexistent or empty log verifies OK with
`count=0` and head = the genesis hash (64 zeros). Consequently,
**truncating a log and verifying it without any checkpoint passes** —
the remaining prefix is a perfectly valid chain, just with a different
head. That is exactly why checkpoints / a recorded head matter.

## What verification does NOT prove

A hash chain proves **tamper-evidence only relative to a trusted head or
checkpoint**. It does not prove the entries were true when written, who
really wrote them (there is no signing of entries), or that nothing was
appended after your last checkpoint.

Plainly: **an attacker who can rewrite the whole log *and* all its
checkpoints can forge an entirely new, self-consistent history** that
verifies cleanly. The chain makes quiet, partial edits detectable; it
cannot survive total replacement of every copy you check against. Mitigate
by storing checkpoints separately, HMAC-signing them with a key the log
writer doesn't have, anchoring heads externally (another machine, email,
print), and keeping the log itself append-only at the OS/permissions level
where you can.

Other honest limits:

- No encryption: log contents are plaintext JSON.
- No concurrency control: one writer at a time; concurrent appends can race.
- Verification is O(n) in log size; there is no incremental / Merkle-tree
  shortcut.
- Timestamps are whatever the writer's clock said; nothing validates them.

## Tests

```bash
python3 test_audit_log.py
```

Plain asserts over a temp directory: add/verify/head, every tamper case in
the table above, HMAC checkpoints (right key, wrong key, missing key),
append-to-tampered refusal, the empty-log edge case, and a unicode
roundtrip.

## Support

If this project saved you time, you can support its development on Ko-fi: https://ko-fi.com/shirebound

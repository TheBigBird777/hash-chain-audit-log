#!/usr/bin/env python3
"""Linear hash-chained append-only audit log (HCAL1). Stdlib only, Python 3.10+.

Canonical entry hash (see README for the byte-for-byte spec):
    SHA-256( b"HCAL1" || for each field in (str(seq), prev, ts, actor, action, data):
                          8-byte big-endian length of its UTF-8 bytes || those bytes )
Checkpoint HMAC (when a key is given):
    HMAC-SHA256(key, b"HCAL1-CKPT" || length-prefixed (str(upto_seq), head_hash, str(count)))
"""
import argparse, hashlib, hmac, json, sys
from datetime import datetime, timezone
from pathlib import Path

GENESIS = "0" * 64
DOMAIN = b"HCAL1"
CKPT_DOMAIN = b"HCAL1-CKPT"
FIELDS = ("seq", "ts", "actor", "action", "data", "prev", "hash")


def _lp(hasher, text: str) -> None:
    b = text.encode("utf-8")
    hasher.update(len(b).to_bytes(8, "big"))
    hasher.update(b)


def entry_hash(seq, prev, ts, actor, action, data) -> str:
    h = hashlib.sha256()
    h.update(DOMAIN)
    for f in (str(seq), prev, ts, actor, action, data):
        _lp(h, f)
    return h.hexdigest()


def checkpoint_hmac(key: bytes, upto_seq, head_hash, count) -> str:
    m = hmac.new(key, digestmod=hashlib.sha256)
    m.update(CKPT_DOMAIN)
    for f in (str(upto_seq), head_hash, str(count)):
        _lp(m, f)
    return m.hexdigest()


def load_key(key_path) -> bytes:
    # Key file: raw bytes, surrounding whitespace/newline stripped (same rule everywhere).
    return Path(key_path).read_bytes().strip()


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _dump(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _read_entries(log_path):
    """Return (entries, failure). Nonexistent/empty file = zero entries, no failure."""
    p = Path(log_path)
    if not p.exists():
        return [], None
    entries = []
    for i, line in enumerate(p.read_text(encoding="utf-8").splitlines()):
        if not line.strip():
            continue
        try:
            e = json.loads(line)
            if not isinstance(e, dict) or any(k not in e for k in FIELDS):
                raise ValueError("missing fields")
            if not isinstance(e["seq"], int):
                raise ValueError("seq not int")
        except (ValueError, TypeError):
            return entries, {"seq": i, "reason": "invalid_json",
                             "detail": f"line {i} is not a well-formed entry"}
        entries.append(e)
    return entries, None


def verify_log(log_path, checkpoints_path=None, key=None,
               expected_head=None, expected_count=None):
    """Verify a log. Returns (ok, count, head_hash, failure_or_None).

    key is raw key bytes (see load_key). failure is {"seq", "reason", "detail"}.
    Distinct reasons: invalid_json, seq_gap, seq_out_of_order, prev_mismatch,
    hash_mismatch, truncation, head_mismatch, checkpoint_mismatch,
    checkpoint_hmac_mismatch, checkpoint_key_required.
    """
    entries, failure = _read_entries(log_path)
    if failure:
        return False, len(entries), GENESIS, failure
    seqs = [e["seq"] for e in entries]
    strictly_increasing = all(a < b for a, b in zip(seqs, seqs[1:]))
    for i, e in enumerate(entries):
        if e["seq"] != i:
            reason = "seq_gap" if (e["seq"] > i and strictly_increasing) else "seq_out_of_order"
            return False, len(entries), GENESIS, {
                "seq": i, "reason": reason,
                "detail": f"expected seq {i}, found seq {e['seq']}"}
    prev = GENESIS
    for e in entries:
        if not hmac.compare_digest(str(e["prev"]), prev):
            return False, len(entries), GENESIS, {
                "seq": e["seq"], "reason": "prev_mismatch",
                "detail": f"entry {e['seq']} prev does not match hash of previous entry"}
        recomputed = entry_hash(e["seq"], e["prev"], e["ts"], e["actor"], e["action"], e["data"])
        if not hmac.compare_digest(recomputed, str(e["hash"])):
            return False, len(entries), GENESIS, {
                "seq": e["seq"], "reason": "hash_mismatch",
                "detail": f"entry {e['seq']} stored hash does not match its contents"}
        prev = e["hash"]
    head = prev
    count = len(entries)
    if expected_count is not None and count < expected_count:
        return False, count, head, {"seq": expected_count - 1, "reason": "truncation",
                                    "detail": f"log has {count} entries, expected {expected_count}"}
    if expected_head is not None and not hmac.compare_digest(head, expected_head):
        return False, count, head, {"seq": count - 1, "reason": "head_mismatch",
                                    "detail": "head hash does not match expected head"}
    if checkpoints_path is not None:
        ok, failure = _verify_checkpoints(checkpoints_path, entries, key)
        if not ok:
            return False, count, head, failure
    return True, count, head, None


def _verify_checkpoints(checkpoints_path, entries, key):
    p = Path(checkpoints_path)
    if not p.exists():
        return False, {"seq": -1, "reason": "checkpoint_mismatch",
                       "detail": f"checkpoint file not found: {checkpoints_path}"}
    for line in p.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            c = json.loads(line)
            upto, chead, ccount = c["upto_seq"], c["head_hash"], c["count"]
        except (ValueError, KeyError, TypeError):
            return False, {"seq": -1, "reason": "checkpoint_mismatch",
                           "detail": "malformed checkpoint line"}
        chmac = c.get("hmac")
        if chmac is not None:
            if key is None:
                return False, {"seq": upto, "reason": "checkpoint_key_required",
                               "detail": "checkpoint is HMAC-signed but no key was supplied"}
            expected = checkpoint_hmac(key, upto, chead, ccount)
            if not hmac.compare_digest(expected, str(chmac)):
                return False, {"seq": upto, "reason": "checkpoint_hmac_mismatch",
                               "detail": f"checkpoint at seq {upto} HMAC does not verify"}
        elif key is not None:
            return False, {"seq": upto, "reason": "checkpoint_hmac_mismatch",
                           "detail": f"checkpoint at seq {upto} is unsigned but a key was supplied"}
        if ccount != upto + 1:
            return False, {"seq": upto, "reason": "checkpoint_mismatch",
                           "detail": "checkpoint count != upto_seq + 1"}
        if len(entries) < ccount:
            return False, {"seq": upto, "reason": "truncation",
                           "detail": f"log has {len(entries)} entries, checkpoint covers {ccount}"}
        actual = entries[upto]["hash"] if ccount else GENESIS
        if not hmac.compare_digest(str(actual), str(chead)):
            return False, {"seq": upto, "reason": "checkpoint_mismatch",
                           "detail": f"log hash at seq {upto} does not match checkpoint head_hash"}
    return True, None


def append_entry(log_path, actor, action, data, ts=None):
    """Append one entry and return it. Refuses if the existing log fails full verification.

    Choice (documented in README): append runs the full O(n) chain verification,
    not just a tail check, so a tamper anywhere in the log blocks extension.
    """
    ok, count, head, failure = verify_log(log_path)
    if not ok:
        raise ValueError(f"refusing to append to tampered log: seq {failure['seq']}: "
                         f"{failure['reason']} ({failure['detail']})")
    ts = ts or _now()
    e = {"seq": count, "ts": ts, "actor": actor, "action": action, "data": data,
         "prev": head}
    e["hash"] = entry_hash(e["seq"], e["prev"], e["ts"], e["actor"], e["action"], e["data"])
    with open(log_path, "a", encoding="utf-8") as f:
        f.write(_dump(e) + "\n")
    return e


def make_checkpoint(log_path, out_path, key=None):
    """Verify the log, then append a checkpoint for its current head. Returns the checkpoint."""
    ok, count, head, failure = verify_log(log_path)
    if not ok:
        raise ValueError(f"refusing to checkpoint tampered log: seq {failure['seq']}: "
                         f"{failure['reason']} ({failure['detail']})")
    c = {"upto_seq": count - 1, "head_hash": head, "count": count,
         "hmac": checkpoint_hmac(key, count - 1, head, count) if key is not None else None}
    with open(out_path, "a", encoding="utf-8") as f:
        f.write(_dump(c) + "\n")
    return c


def head(log_path):
    """Return (count, head_hash). Raises ValueError if the log fails verification."""
    ok, count, head_hash, failure = verify_log(log_path)
    if not ok:
        raise ValueError(f"log fails verification: seq {failure['seq']}: {failure['reason']}")
    return count, head_hash


def main(argv=None):
    ap = argparse.ArgumentParser(prog="audit_log", description="Hash-chained append-only audit log")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("add"); p.add_argument("--log", required=True)
    p.add_argument("--actor", required=True); p.add_argument("--action", required=True)
    p.add_argument("--data", required=True)

    p = sub.add_parser("verify"); p.add_argument("--log", required=True)
    p.add_argument("--checkpoints"); p.add_argument("--key")

    p = sub.add_parser("checkpoint"); p.add_argument("--log", required=True)
    p.add_argument("--out", required=True); p.add_argument("--key")

    p = sub.add_parser("head"); p.add_argument("--log", required=True)

    a = ap.parse_args(argv)
    try:
        if a.cmd == "add":
            e = append_entry(a.log, a.actor, a.action, a.data)
            print(f"added seq={e['seq']} hash={e['hash']}")
        elif a.cmd == "verify":
            key = load_key(a.key) if a.key else None
            ok, count, head_hash, failure = verify_log(a.log, a.checkpoints, key)
            if ok:
                print(f"OK count={count} head={head_hash}")
                return 0
            print(f"FAIL seq={failure['seq']} reason={failure['reason']}: {failure['detail']}")
            return 1
        elif a.cmd == "checkpoint":
            key = load_key(a.key) if a.key else None
            c = make_checkpoint(a.log, a.out, key)
            print(f"checkpoint upto_seq={c['upto_seq']} count={c['count']} head={c['head_hash']} "
                  f"hmac={c['hmac']}")
        elif a.cmd == "head":
            count, head_hash = head(a.log)
            print(f"count={count} head={head_hash}")
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

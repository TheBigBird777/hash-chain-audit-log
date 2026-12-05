#!/usr/bin/env python3
"""Plain-assert tests. Run: python3 test_audit_log.py"""
import json, sys, tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from audit_log import (GENESIS, append_entry, entry_hash, head, load_key,
                       make_checkpoint, verify_log)

passed = 0
def check(cond, label):
    global passed
    assert cond, label
    passed += 1
    print(f"ok {passed}: {label}")

def read_lines(p): return Path(p).read_text(encoding="utf-8").splitlines()
def write_lines(p, lines): Path(p).write_text("\n".join(lines) + "\n", encoding="utf-8")
def entries(p): return [json.loads(l) for l in read_lines(p)]

with tempfile.TemporaryDirectory() as d:
    d = Path(d)
    log = d / "a.jsonl"

    # Empty / nonexistent log: defined to verify OK with count 0, head = genesis.
    ok, count, h, f = verify_log(log)
    check(ok and count == 0 and h == GENESIS and f is None, "nonexistent log verifies OK, count 0")
    log.touch()
    ok, count, h, f = verify_log(log)
    check(ok and count == 0 and h == GENESIS, "empty log verifies OK, count 0")
    check(head(log) == (0, GENESIS), "head of empty log is (0, genesis)")

    # Add N entries -> verify OK; head matches last entry hash.
    made = [append_entry(log, "alice", "login", f"event {i}") for i in range(5)]
    ok, count, h, f = verify_log(log)
    check(ok and count == 5, "5 entries verify OK")
    check(h == made[-1]["hash"] == entries(log)[-1]["hash"], "head matches last entry hash")
    check(made[0]["prev"] == GENESIS and made[0]["seq"] == 0, "genesis prev and seq 0")
    check(all(made[i]["prev"] == made[i-1]["hash"] for i in range(1, 5)), "prev links chain")

    orig = read_lines(log)

    # (a) Edit one entry's data -> hash_mismatch at that seq.
    es = entries(log); es[2]["data"] = "forged"
    write_lines(log, [json.dumps(e) for e in es])
    ok, _, _, f = verify_log(log)
    check(not ok and f["seq"] == 2 and f["reason"] == "hash_mismatch", "edited data -> hash_mismatch at seq 2")

    # Append to a tampered log is refused.
    try:
        append_entry(log, "mallory", "login", "x"); refused = False
    except ValueError:
        refused = True
    check(refused, "append to tampered log refused")
    write_lines(log, orig)

    # (b) Delete a middle line -> seq_gap.
    lines = read_lines(log); del lines[2]; write_lines(log, lines)
    ok, _, _, f = verify_log(log)
    check(not ok and f["reason"] == "seq_gap" and f["seq"] == 2, "deleted middle entry -> seq_gap at 2")
    write_lines(log, orig)

    # (c) Swap two lines -> seq_out_of_order.
    lines = read_lines(log); lines[1], lines[2] = lines[2], lines[1]; write_lines(log, lines)
    ok, _, _, f = verify_log(log)
    check(not ok and f["reason"] == "seq_out_of_order", "swapped entries -> seq_out_of_order")
    write_lines(log, orig)

    # (e) Edit entry AND recompute its hash -> next entry's prev breaks.
    es = entries(log); es[1]["data"] = "forged"
    es[1]["hash"] = entry_hash(es[1]["seq"], es[1]["prev"], es[1]["ts"],
                                es[1]["actor"], es[1]["action"], es[1]["data"])
    write_lines(log, [json.dumps(e) for e in es])
    ok, _, _, f = verify_log(log)
    check(not ok and f["seq"] == 2 and f["reason"] == "prev_mismatch",
          "recomputed-hash forgery -> prev_mismatch at next seq")
    write_lines(log, orig)

    # Checkpoints (plain) + (d) truncation.
    ckpt = d / "a.ckpt.jsonl"
    c = make_checkpoint(log, ckpt)
    check(c["upto_seq"] == 4 and c["count"] == 5 and c["hmac"] is None, "plain checkpoint fields")
    ok, _, _, _ = verify_log(log, ckpt)
    check(ok, "verify with plain checkpoint passes")

    full_head = head(log)[1]
    write_lines(log, read_lines(log)[:3])  # drop last 2
    ok, _, _, f = verify_log(log, ckpt)
    check(not ok and f["reason"] == "truncation", "truncation with checkpoint -> truncation failure")
    # Documented: without a checkpoint the remaining chain verifies, but head differs.
    ok, count, h, _ = verify_log(log)
    check(ok and count == 3 and h != full_head, "truncation without checkpoint passes, head differs")
    write_lines(log, orig)

    # (f) HMAC checkpoints: valid key passes, wrong key fails, unsigned-with-key fails.
    keyf = d / "key.txt"; keyf.write_bytes(b"test-secret-key\n")
    wrongf = d / "wrong.txt"; wrongf.write_bytes(b"other-key\n")
    key, wrong = load_key(keyf), load_key(wrongf)
    ckpt2 = d / "signed.ckpt.jsonl"
    c2 = make_checkpoint(log, ckpt2, key)
    check(c2["hmac"] and len(c2["hmac"]) == 64, "signed checkpoint carries HMAC")
    ok, _, _, _ = verify_log(log, ckpt2, key)
    check(ok, "HMAC checkpoint with correct key passes")
    ok, _, _, f = verify_log(log, ckpt2, wrong)
    check(not ok and f["reason"] == "checkpoint_hmac_mismatch", "wrong key -> checkpoint_hmac_mismatch")
    ok, _, _, f = verify_log(log, ckpt2)  # signed ckpt, no key supplied
    check(not ok and f["reason"] == "checkpoint_key_required", "signed checkpoint without key fails")
    ok, _, _, f = verify_log(log, ckpt, key)  # plain ckpt, key supplied
    check(not ok and f["reason"] == "checkpoint_hmac_mismatch", "unsigned checkpoint with key fails")

    # Forged checkpoint head (plain) -> checkpoint_mismatch.
    bad = d / "bad.ckpt.jsonl"
    bad.write_text(json.dumps({"upto_seq": 4, "head_hash": "f" * 64, "count": 5, "hmac": None}) + "\n",
                   encoding="utf-8")
    ok, _, _, f = verify_log(log, bad)
    check(not ok and f["reason"] == "checkpoint_mismatch", "forged plain checkpoint -> checkpoint_mismatch")

    # expected_head / expected_count API.
    ok, _, _, f = verify_log(log, expected_count=99)
    check(not ok and f["reason"] == "truncation", "expected_count -> truncation")
    ok, _, _, f = verify_log(log, expected_head="f" * 64)
    check(not ok and f["reason"] == "head_mismatch", "expected_head -> head_mismatch")

    # Unicode roundtrip.
    log2 = d / "u.jsonl"
    e = append_entry(log2, "björk", "café ☕", "données — ünïcode ✓")
    got = entries(log2)[0]
    check(got["data"] == "données — ünïcode ✓" and got["actor"] == "björk", "unicode roundtrip")
    ok, _, _, _ = verify_log(log2)
    check(ok, "unicode log verifies")

print(f"\nAll {passed} tests passed.")

#!/usr/bin/env python3
"""Rebuilds every fixture, runs the checker on it, compares the verdict.
Run: python3 tests/run_tests.py     Licence: Apache-2.0 (see LICENSE at the top of the repository)"""
import copy, hashlib, json, pathlib, subprocess, sys

HERE = pathlib.Path(__file__).resolve().parent
CHECKER = HERE.parent / "scripts" / "check_log.py"
FIX = HERE / "fixtures"
CODES = {"NO GAP FOUND": 0, "GAP FOUND": 1, "HOLD": 2}


def seal(rec):
    body = {k: v for k, v in rec.items() if k != "digest"}
    raw = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    rec["digest"] = hashlib.sha256(raw.encode("utf-8")).hexdigest()


def chain(events, start=1, prev="0" * 64):
    out = []
    for i, ev in enumerate(events):
        rec = {"seq": start + i, "ts": "2026-12-09T09:%02d:00Z" % i, "prev_digest": prev, **ev}
        seal(rec)
        prev = rec["digest"]
        out.append(rec)
    return out


def point(recs, **over):
    return {"scope": "demo-agent", "first_seq": recs[0]["seq"], "last_seq": recs[-1]["seq"],
            "count": recs[-1]["seq"] - recs[0]["seq"] + 1, "root_digest": recs[-1]["digest"], **over}


def build():
    """name -> (log lines, checkpoint or None, extra flags, verdict, integrity, reason code)"""
    ev = [{"type": "event", "action": "step %d" % n} for n in range(1, 11)]
    base = chain(ev)
    cp, c = point(base), {}
    cut = [r for r in base if r["seq"] != 5]
    c["01_clean"] = (base, cp, [], "NO GAP FOUND", "NO CHANGE FOUND", "all_accounted")
    c["02_one_deletion"] = (cut, cp, [], "GAP FOUND", "NO CHANGE FOUND", "missing_seq")
    c["03_tail_truncation"] = (base[:8], cp, [], "GAP FOUND", "NO CHANGE FOUND", "missing_seq")
    c["04_regenerated_shorter"] = (chain(ev[:4] + ev[5:]), cp, [], "GAP FOUND", "NO CHANGE FOUND", "missing_seq")
    swapped = chain(ev[:4] + [{"type": "event", "action": "invented"}] + ev[5:])
    c["05_regenerated_same_length"] = (swapped, cp, [], "GAP FOUND", "NO CHANGE FOUND", "root_mismatch")
    c["06_reordered"] = (base[:3] + [base[4], base[3]] + base[5:], cp, [], "HOLD", "NO CHANGE FOUND", "reordered")
    c["07_duplicate"] = (base[:5] + [base[4]] + base[5:], cp, [], "HOLD", "NO CHANGE FOUND", "duplicate_seq")
    edited = copy.deepcopy(base)
    edited[4]["action"] = "something else"
    c["08_edited_record"] = (edited, cp, [], "HOLD", "CHANGE FOUND", "digest_mismatch")
    clr = {"type": "clear", "cleared_from": 2, "cleared_to": 4, "cleared_last_digest": base[3]["digest"],
           "reason": "90 day retention policy"}
    full = chain(ev + [clr])
    kept = [r for r in full if not 2 <= r["seq"] <= 4]
    c["09_clear_with_record"] = (kept, point(full), [], "NO GAP FOUND", "NO CHANGE FOUND", "all_accounted")
    c["10_clear_without_record"] = ([r for r in base if not 2 <= r["seq"] <= 4], cp, [], "GAP FOUND",
                                    "NO CHANGE FOUND", "missing_seq")
    c["11_clear_record_after_checkpoint"] = (kept, cp, [], "HOLD", "NO CHANGE FOUND", "clear_not_sealed")
    c["12_missing_checkpoint"] = (base, None, [], "HOLD", "NO CHANGE FOUND", "no_checkpoint")
    c["13_wrong_checkpoint_count"] = (base, point(base, count=12), [], "HOLD", "NO CHANGE FOUND", "bad_checkpoint")
    c["14_empty_log"] = ([], None, [], "HOLD", "HOLD", "empty_log")
    c["15_empty_log_with_checkpoint"] = ([], cp, [], "GAP FOUND", "HOLD", "missing_seq")
    c["16_records_after_checkpoint"] = (base, point(base[:8]), [], "HOLD", "NO CHANGE FOUND", "unsealed_tail")
    c["17_judged_to_checkpoint"] = (base, point(base[:8]), ["--through-checkpoint"], "NO GAP FOUND",
                                    "NO CHANGE FOUND", "all_accounted")
    c["18_head_truncation"] = (base[3:], cp, [], "GAP FOUND", "NO CHANGE FOUND", "missing_seq")
    c["19_unreadable_line"] = (base[:4] + ['{"seq": 5, "ts": '] + base[5:], cp, [], "HOLD",
                               "NO CHANGE FOUND", "unreadable_line")
    c["20_repeated_json_key"] = (base[:4] + [json.dumps(base[4])[:-1] + ', "seq": 5}'] + base[5:], cp, [], "HOLD",
                                 "NO CHANGE FOUND", "unreadable_line")
    other = copy.deepcopy(base)
    for r in other:
        r["digest"] = hashlib.sha256(r["digest"].encode()).hexdigest()
    c["21_unknown_digest_recipe"] = (other, None, [], "HOLD", "HOLD", "digest_recipe_unknown")
    c["22_wrong_scope"] = (base, cp, ["--scope", "other-agent"], "HOLD", "NO CHANGE FOUND", "scope_mismatch")
    renamed = [{"n" if k == "seq" else k: v for k, v in r.items()} for r in base]
    prev = "0" * 64
    for r in renamed:
        r["prev_digest"] = prev
        seal(r)
        prev = r["digest"]
    c["23_renamed_field"] = (renamed, {**cp, "root_digest": prev}, ["--seq-field", "n"], "NO GAP FOUND",
                             "NO CHANGE FOUND", "all_accounted")
    c["24_huge_gap"] = (base + chain([{"type": "event", "action": "far"}], 10 ** 15, base[-1]["digest"]), cp, [],
                        "GAP FOUND", "NO CHANGE FOUND", "missing_seq")
    c["25_gap_and_unrelated_edit"] = ([r for r in edited if r["seq"] != 7], cp, [], "GAP FOUND",
                                      "CHANGE FOUND", "missing_seq")
    c["26_relinked_after_deletion"] = (base[:4] + chain(ev[5:], 5, "f" * 64), None, [], "HOLD",
                                       "NO CHANGE FOUND", "broken_link")
    return c


def main():
    FIX.mkdir(exist_ok=True)
    bad = 0
    cases = build()
    for name, (log, cp, flags, verdict, integrity, code) in cases.items():
        lp = FIX / (name + ".jsonl")
        lp.write_text("".join((r if isinstance(r, str) else json.dumps(r, ensure_ascii=False)) + "\n" for r in log),
                      encoding="utf-8")
        cmd = [sys.executable, str(CHECKER), str(lp)] + flags
        if cp:
            pp = FIX / (name + ".checkpoint.json")
            pp.write_text(json.dumps(cp, indent=1) + "\n", encoding="utf-8")
            cmd += ["--checkpoint", str(pp)]
        run = subprocess.run(cmd, capture_output=True, text=True)
        try:
            got = json.loads(run.stdout)
            codes = [r["code"] for r in got["reasons"]]
            ok = (got["verdict"], got["integrity"], run.returncode) == (verdict, integrity, CODES[verdict]) \
                and code in codes
            seen = "%s / %s / %s" % (got["verdict"], got["integrity"], ",".join(codes))
        except (ValueError, KeyError):
            ok, seen = False, "no JSON: " + run.stderr.strip()[-200:]
        bad += not ok
        print("%-8s %-34s %s" % ("ok" if ok else "NOT OK", name, seen))
    missing = subprocess.run([sys.executable, str(CHECKER), "no_such_file.jsonl"], capture_output=True)
    ok = missing.returncode == 3
    bad += not ok
    print("%-8s %-34s exit code %d" % ("ok" if ok else "NOT OK", "27_unreadable_file", missing.returncode))
    print("%d tests, %d not ok" % (len(cases) + 1, bad))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())

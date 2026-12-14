#!/usr/bin/env python3
"""completeness-check: is anything missing from this log?

Reads a JSONL log (one record per line) and, optionally, a checkpoint file.
Standard library only. No network. Never changes the files it reads.
JSON goes to stdout, a short summary to stderr.
Exit codes: 0 NO GAP FOUND, 1 GAP FOUND, 2 HOLD, 3 the files could not be read.
Licence: Apache-2.0 (see LICENSE at the top of the repository)"""
import argparse, hashlib, json, sys
from datetime import datetime

NONE, GAP, HOLD = "NO GAP FOUND", "GAP FOUND", "HOLD"
ZERO = "0" * 64


def strict(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError("repeated key")
        out[k] = v
    return out


def no_constants(name):
    raise ValueError("not valid JSON: " + name)


def parse(text):
    return json.loads(text, object_pairs_hook=strict, parse_constant=no_constants)


def is_seq(n):
    return isinstance(n, int) and not isinstance(n, bool) and n >= 0


def recompute(rec, field):
    """SHA-256 of the record without its own digest: sorted keys, no spaces, UTF-8."""
    body = {k: v for k, v in rec.items() if k != field}
    raw = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def ranges_missing(seqs, lo, hi):
    """Missing numbers in lo..hi as [from, to] pairs. seqs is sorted and has no repeats."""
    out, want = [], lo
    for s in seqs:
        if lo <= s <= hi:
            if s > want:
                out.append([want, s - 1])
            want = s + 1
    if want <= hi:
        out.append([want, hi])
    return out


def subtract(gaps, clears):
    """Take declared cleared ranges out of the missing ranges."""
    for a, b in clears:
        rest = []
        for lo, hi in gaps:
            if b < lo or a > hi:
                rest.append([lo, hi])
                continue
            if lo < a:
                rest.append([lo, a - 1])
            if hi > b:
                rest.append([b + 1, hi])
        gaps = rest
    return gaps


def show(rs):
    words = [str(a) if a == b else "%d to %d" % (a, b) for a, b in rs[:8]]
    return ", ".join(words) + (" and %d more ranges" % (len(rs) - 8) if len(rs) > 8 else "")


def load_log(path, f):
    recs, bad = [], []
    with open(path, encoding="utf-8-sig") as fh:
        for n, line in enumerate(fh, 1):
            if not line.strip():
                continue
            try:
                r = parse(line)
                if not isinstance(r, dict) or not is_seq(r[f["seq"]]):
                    raise ValueError("no usable sequence number")
                if not isinstance(r[f["prev"]], str) or not isinstance(r[f["digest"]], str) or f["ts"] not in r:
                    raise ValueError("a needed field is absent")
                recompute(r, f["digest"])
                recs.append(r)
            except (ValueError, KeyError, RecursionError):
                bad.append(n)
    return recs, bad


def checkpoint_fault(cp):
    if not isinstance(cp, dict):
        return "it is not a JSON object"
    if not all(is_seq(cp.get(k)) for k in ("first_seq", "last_seq", "count")):
        return "first_seq, last_seq or count is absent or not a whole number"
    if not isinstance(cp.get("root_digest"), str):
        return "root_digest is absent"
    if cp["count"] < 1 or cp["last_seq"] - cp["first_seq"] + 1 != cp["count"]:
        return "its count (%d) does not match its own range (%d to %d)" % (
            cp["count"], cp["first_seq"], cp["last_seq"])
    return None


def judge(recs, bad, cp, cp_given, f, scope=None, through=False):
    reasons, notes = [], []

    def add(code, verdict, text):
        reasons.append({"code": code, "verdict": verdict, "reason": text})

    if bad:
        add("unreadable_line", HOLD, "Could not read line %s." % ", ".join(map(str, bad[:8])))
    # 1. Is the checkpoint usable?
    if not cp_given:
        add("no_checkpoint", HOLD, "No checkpoint was given, so entries cut from the end, or a log rebuilt "
            "from scratch, would not show.")
    else:
        fault = checkpoint_fault(cp)
        if fault:
            add("bad_checkpoint", HOLD, "The checkpoint cannot be used: %s." % fault)
            cp = None
        elif scope is not None and cp.get("scope") != scope:
            add("scope_mismatch", HOLD, "The checkpoint is for a different scope (%r)." % cp.get("scope"))
            cp = None
    all_recs = recs
    if cp and through:
        recs = [r for r in recs if r[f["seq"]] <= cp["last_seq"]]
    # 2. Integrity: does each record still match its own digest?
    wrong = [r[f["seq"]] for r in recs if recompute(r, f["digest"]) != r[f["digest"]]]
    if not recs:
        integrity = HOLD
        if not bad:
            add("empty_log", HOLD, "The log holds no records to check.")
    elif len(wrong) == len(recs):
        integrity = HOLD
        add("digest_recipe_unknown", HOLD, "No record matches its digest. Either every one was changed or this "
            "log makes its digests another way.")
    elif wrong:
        integrity = "CHANGE FOUND"
        add("digest_mismatch", HOLD, "Changed after it was written: record %s. A changed record is present, "
            "but its number cannot be relied on." % ", ".join(map(str, wrong[:8])))
    else:
        integrity = "NO CHANGE FOUND"
    # 3. Order and duplicates
    seqs = [r[f["seq"]] for r in recs]
    if any(b < a for a, b in zip(seqs, seqs[1:])):
        add("reordered", HOLD, "The records are not in number order in the file.")
    by, dups, forks = {}, set(), set()
    for r in recs:
        s = r[f["seq"]]
        if s in by:
            dups.add(s)
            if by[s][f["digest"]] != r[f["digest"]]:
                forks.add(s)
        else:
            by[s] = r
    if dups:
        add("duplicate_seq", HOLD, "Number used more than once: %s%s." % (
            ", ".join(map(str, sorted(dups)[:8])), " (with different contents)" if forks else ""))
    uniq = sorted(by)
    # 4. Clearing records: entries removed on purpose, and said so
    clears, heads, unsealed = [], {}, []
    for r in all_recs:
        a, b, s = r.get("cleared_from"), r.get("cleared_to"), r[f["seq"]]
        if r.get("type") == "clear" and is_seq(a) and is_seq(b) and a <= b < s \
                and recompute(r, f["digest"]) == r[f["digest"]]:
            clears.append([a, b])
            heads[b] = r.get("cleared_last_digest")
            if not cp or not cp["first_seq"] <= s <= cp["last_seq"]:
                unsealed.append([a, b])
    # 5. Missing numbers
    lo = min([cp["first_seq"]] if cp else [], default=None)
    if uniq:
        lo = uniq[0] if lo is None else min(lo, uniq[0])
    hi = max(([cp["last_seq"]] if cp else []) + uniq[-1:], default=None)
    absent = ranges_missing(uniq, lo, hi) if lo is not None else []
    missing = subtract(absent, clears)
    total = sum(b - a + 1 for a, b in missing)
    if total and total <= len(bad):
        add("missing_seq_unsure", HOLD, "Number %s is absent, but there are unreadable lines that may hold it."
            % show(missing))
    elif total:
        add("missing_seq", GAP, "Missing: number %s (%d in all), with no clearing record." % (show(missing), total))
    used = [c for c in unsealed if subtract(absent, [c]) != absent]
    if used:
        add("clear_not_sealed", HOLD, "A clearing record explains why %s is gone, but no checkpoint covers that "
            "clearing record, so it could have been added afterwards." % show(used))
    # 6. Chain links, in number order
    loose = []
    for a, b in zip(uniq, uniq[1:]):
        prev = by[b][f["prev"]]
        if b == a + 1 and prev != by[a][f["digest"]]:
            loose.append(b)
        elif b > a + 1 and not subtract([[a + 1, b - 1]], clears) and prev != heads.get(b - 1):
            loose.append(b)
    if loose and not bad:
        add("broken_link", HOLD, "Record %s does not link to the one before it." % ", ".join(map(str, loose[:8])))
    # 7. The checkpoint itself
    if cp and uniq:
        head = by.get(cp["last_seq"])
        if head is not None and cp["last_seq"] not in dups and head[f["digest"]] != cp["root_digest"]:
            add("root_mismatch", GAP, "The record the checkpoint saw at number %d is not in this log. Either the "
                "log was rebuilt or the checkpoint belongs to another log." % cp["last_seq"])
        if uniq[0] < cp["first_seq"]:
            add("before_checkpoint", HOLD, "Records before number %d are outside the checkpoint." % cp["first_seq"])
        if uniq[-1] > cp["last_seq"]:
            add("unsealed_tail", HOLD, "Records after number %d are outside the checkpoint, so a cut at the end "
                "would not show. Use --through-checkpoint to judge only the covered part." % cp["last_seq"])
    if uniq and uniq[0] == lo and by[uniq[0]][f["prev"]] != ZERO:
        notes.append("The first record links back to an earlier one that is not in this file.")
    last = None
    for s in uniq:
        try:
            t = datetime.fromisoformat(str(by[s][f["ts"]]).replace("Z", "+00:00"))
            if last and t < last:
                notes.append("The clock goes backwards at number %d." % s)
                break
            last = t
        except (ValueError, TypeError):
            notes.append("Some times could not be read or compared.")
            break
    kinds = {r["verdict"] for r in reasons}
    verdict = GAP if GAP in kinds else HOLD if HOLD in kinds else NONE
    if verdict == NONE:
        add("all_accounted", NONE, "Every number from %d to %d is present or covered by a clearing record, and "
            "the log agrees with the checkpoint." % (lo, hi))
    return {"tool": "completeness-check 0.1", "verdict": verdict, "integrity": integrity, "reasons": reasons,
            "range_checked": [lo, hi], "records_read": len(recs), "missing": missing[:1000],
            "cleared_by_policy": clears[:1000], "altered": wrong[:1000], "notes": notes,
            "limit": "This cannot find events that were never recorded, and it trusts whoever holds the checkpoint."}


def main(argv=None):
    p = argparse.ArgumentParser(description="Check whether entries are missing from a JSONL log.")
    p.add_argument("log")
    p.add_argument("--checkpoint", help="JSON file: scope, first_seq, last_seq, count, root_digest")
    p.add_argument("--scope", help="the scope you expect the checkpoint to name")
    p.add_argument("--through-checkpoint", action="store_true", help="judge only what the checkpoint covers")
    for name, default in (("seq", "seq"), ("ts", "ts"), ("prev", "prev_digest"), ("digest", "digest")):
        p.add_argument("--%s-field" % name, dest=name, default=default)
    try:
        a = p.parse_args(argv)
    except SystemExit as e:
        return 3 if e.code else 0
    f = {k: getattr(a, k) for k in ("seq", "ts", "prev", "digest")}
    try:
        recs, bad = load_log(a.log, f)
    except (OSError, UnicodeError) as e:
        print("Could not read the log: %s" % e, file=sys.stderr)
        return 3
    cp = None
    if a.checkpoint:
        try:
            with open(a.checkpoint, encoding="utf-8-sig") as fh:
                cp = parse(fh.read())
        except OSError as e:
            print("Could not read the checkpoint: %s" % e, file=sys.stderr)
            return 3
        except (ValueError, RecursionError):
            cp = None
    out = judge(recs, bad, cp, bool(a.checkpoint), f, a.scope, a.through_checkpoint)
    print(json.dumps(out, indent=1, ensure_ascii=True))
    print("%s\nIntegrity: %s\n%s\nLimit: %s" % (out["verdict"], out["integrity"], "\n".join(
        "  %s: %s" % (r["verdict"], r["reason"]) for r in out["reasons"]), out["limit"]), file=sys.stderr)
    return {NONE: 0, GAP: 1, HOLD: 2}[out["verdict"]]


if __name__ == "__main__":
    sys.exit(main())

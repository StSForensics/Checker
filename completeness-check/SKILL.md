---
name: completeness-check
description: Checks whether entries are missing from an AI agent's log, as well as whether any were changed. Use when someone asks if a JSONL log, audit trail or agent record is complete.
license: Apache-2.0
compatibility: Requires Python 3.8 or later. No packages and no network.
metadata:
  author: StS Forensics
  version: "0.1"
---

# Completeness check

Most log checks ask whether entries were altered. This one also asks whether any are missing.

## Run it

1. Find the log. It must be JSONL: one JSON record per line, each with a sequence number, a time, the digest of the record before it, and its own digest.
2. Ask who holds a checkpoint. A checkpoint is a small JSON file made earlier, best kept by someone who does not run the log, that says how many entries there were. Without one the script cannot answer NO GAP FOUND.
3. Run the script from this skill's folder:

```bash
python3 scripts/check_log.py LOG.jsonl --checkpoint CHECKPOINT.json
```

Useful flags:

- `--scope NAME` refuses a checkpoint made for a different log.
- `--through-checkpoint` judges only the part the checkpoint covers. Use it when the log has grown since.
- `--seq-field`, `--ts-field`, `--prev-field`, `--digest-field` rename the fields.

JSON goes to standard output and a short summary goes to standard error. The script never writes to the log.

## Read the result

| Verdict | Exit code | What to tell the person |
|---|---|---|
| NO GAP FOUND | 0 | Nothing was found missing, between the first and last numbers checked. |
| GAP FOUND | 1 | Entries are missing or replaced. Give the numbers from `missing` and the reason. |
| HOLD | 2 | It cannot be decided from these files. Say what would settle it. |
| (none) | 3 | A file could not be read. |

`integrity` is a separate answer: CHANGE FOUND, NO CHANGE FOUND or HOLD. A log can show NO CHANGE FOUND and GAP FOUND together, and that is the case worth explaining: every entry present matches its digest, and some entries are gone.

## Explain the limits every time

Say these in plain words, whatever the verdict:

- It cannot find events that were never recorded.
- It trusts whoever holds the checkpoint. If that is the same party who runs the log, say so.
- NO GAP FOUND does not mean the entries are true.

Report HOLD as undecided. Keep to the words NO GAP FOUND and do not upgrade them to "complete". The script cannot know who removed an entry or why, so do not guess. For more, read [LIMITS.md](LIMITS.md).

## Common cases

- `digest_recipe_unknown`: no record matches its digest. Either the log makes its digests another way, or every record was changed (on a log of one or two records the two cases cannot be told apart). Do not say it is harmless and do not say it is tampering: say it is undecided, and ask how the log makes its digests. The recipe this script expects is in [README.md](README.md).
- `no_checkpoint`: ask for a count from someone outside, such as a model supplier, payment firm or mail server.
- `clear_not_sealed`: the operator says entries were removed under a policy, but nothing independent shows the note was written at the time.

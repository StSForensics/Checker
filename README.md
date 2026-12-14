# Checker

A free, small check for one question: from the log and an outside checkpoint, is anything missing, and has anything been changed? Draft 0.1, StS Forensics, 14 December 2026.

The skill lives in the folder `completeness-check`. Start with [completeness-check/README.md](completeness-check/README.md), then read [completeness-check/LIMITS.md](completeness-check/LIMITS.md) before relying on any answer. It is a beta. It has been tested only by its author and a red team run by the same model family, and no one outside has reproduced the results.

To try it, run `python3 completeness-check/tests/run_tests.py` (27 tests) and `python3 completeness-check/tests/stress_deletions.py`.

Copyright 2026 Gareth Wong. Code under Apache-2.0 (LICENSE). Written text under CC BY 4.0.

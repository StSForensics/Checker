# Limits

1. **It cannot find events that were never recorded.** A gap shows only when a number was used and its entry is gone.
2. **A party controlling the whole log and the checkpoint store defeats it.** The checkpoint has to be held by somebody else, from before the question arose.
3. **It does not check who made the checkpoint.** There are no signatures. A checkpoint is a claim by whoever handed it to you.
4. **Without a checkpoint it never says NO GAP FOUND.** Cuts at the end, and rebuilt logs, look like clean logs.
5. **Entries after the checkpoint are not covered.** A cut there will not show.
6. **It checks one sequence.** It cannot tell whether a second log exists, or whether the agent has another route that writes nothing.
7. **It does not check truth.** A false entry, correctly chained, looks like any other.
8. **It does not judge the scope.** If the declared scope leaves out an action, its absence is invisible.
9. **A policy clear is accepted on the operator's word,** once a checkpoint covers the clearing record. It shows the removal was declared by then. It does not show the removal was proper.
10. **GAP FOUND does not mean wrongdoing.** A crash, a lost file or the wrong checkpoint can cause it.
11. **Unreadable lines lead to HOLD** when there are enough of them to account for the missing numbers. Look at those lines yourself.
12. **It understands one digest recipe.** A genuine log that uses another gives HOLD or GAP FOUND, with `digest_recipe_unknown` among the reasons.
13. **Times are noted, never judged.** A clock running backwards is reported but does not change the verdict.
14. **It holds the log in memory.** Very large logs may need splitting, with a checkpoint for each part.
15. **The tests were written by the same hand as the code.** Nobody else has reproduced the results. `tests/stress_deletions.py` repeats the 3,000-log run and the attack cases below, so anyone can re-run them.
16. **Junk lines turn GAP FOUND into HOLD.** If as many unreadable lines are added as numbers are missing, the verdict is HOLD (`missing_seq_unsure`), not GAP FOUND. It is never NO GAP FOUND, but a HOLD on a log with unreadable lines deserves a close look at those lines.
17. **On a log of one or two records, an edit looks like an unknown recipe.** Every record fails its digest, so the reason is `digest_recipe_unknown`.
18. **`--scope` is optional.** Without it a checkpoint naming another log is not refused. The root digest still has to match the log.
19. **Not tested below Python 3.11.** The 3.8 claim comes from the code using no newer features, not from a run.

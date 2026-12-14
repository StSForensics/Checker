# completeness-check

A small, free tool that looks at an AI agent's log and asks whether entries are missing. It also checks whether any were changed, and keeps the two answers apart.

Draft 0.1, 9 December 2026, StS Forensics. Revised 14 December 2026 after a red team (SKILL.md wording on `digest_recipe_unknown`, four more limits). The script and its 27 tests are unchanged. Written with AI assistance and not yet reviewed by anyone outside. Not legal advice.

## Quick start

Python 3.8 or later. Nothing to install, and it makes no network calls.

```bash
python3 tests/run_tests.py
python3 tests/stress_deletions.py   # 3,000 random logs and attack cases
python3 scripts/check_log.py tests/fixtures/02_one_deletion.jsonl \
    --checkpoint tests/fixtures/02_one_deletion.checkpoint.json
```

The second command finds entry 5 missing from a log in which every remaining entry still matches its digest.

To use it as an Agent Skill, copy this whole `completeness-check` folder into your agent's skills folder.

## What it can and cannot show

It can show that a number is missing from the sequence, that entries were cut from the start or end, that a log was rebuilt, or that an entry was edited, repeated or moved. Cuts at the end and rebuilt logs only show if you have a checkpoint.

It cannot find events that were never recorded. If the agent acted and nothing wrote it down, no number was used up, so no gap exists. Finding those needs a count from somebody else. [LIMITS.md](LIMITS.md) has the full list.

## The formats

**Log.** One JSON object per line:

```json
{"seq": 1, "ts": "2026-12-09T09:00:00Z", "prev_digest": "000...", "type": "event", "digest": "..."}
```

`digest` is the SHA-256, in lowercase hex, of the record without its `digest` field, written as JSON with sorted keys, no spaces, unescaped characters and UTF-8. `prev_digest` is the digest of the record before it, or 64 zeros for the first. This recipe follows the one in PROFILE_V0 of the O4M Record Tests, with different field names.

**Checkpoint.** `count` must equal the number of sequence numbers in the range, including any later cleared. `root_digest` is the digest of the record numbered `last_seq`.

```json
{"scope": "demo-agent", "first_seq": 1, "last_seq": 10, "count": 10, "root_digest": "..."}
```

**Clearing record.** If entries are deleted under a retention policy, the log should say so with an ordinary chained record:

```json
{"seq": 11, "ts": "...", "prev_digest": "...", "type": "clear", "cleared_from": 2, "cleared_to": 4, "cleared_last_digest": "...", "reason": "90 day retention", "digest": "..."}
```

It is accepted only if a checkpoint covers the clearing record. Otherwise the verdict is HOLD.

## How this differs from neighbouring projects

Public pages read on 9 December 2026; no code was copied. [AgentTrace](https://pypi.org/project/agentdfir/) (package name agentdfir, Apache-2.0) is the closest. Its page says it verifies hash chains, detects sequence and time gaps, supports out-of-band witness anchors, and tells an unedited log from a log with nothing missing. So the idea here is not new. AgentTrace is a full incident investigation tool; this is one question, one script, and a HOLD verdict when the files cannot settle it. [AgentDFIR](https://github.com/efij/AgentDFIR) (a different project, MIT) collects agent evidence from machines and grades how well each action is confirmed. [OWASP Agentic Evidence](https://owasp.org/projects/agentic-evidence) is an incubator project planning an evidence schema and evidence-gap analysis. The Internet-Draft [draft-mih-scitt-checkpointed-local-log](https://datatracker.ietf.org/doc/html/draft-mih-scitt-checkpointed-local-log-03) describes checkpointed logs registered with a transparency service. If you need that kind of proof, start there.

## Related

- O4M Record Tests: [link to be confirmed at upload: https://github.com/StSForensics/o4m-record-tests]. Those are draft test vectors with a verifier for two named tests. This is a general checker for JSONL logs and is not a conformance test for them. Their verdict words differ.

## Licence

Copyright 2026 Gareth Wong. Code under Apache-2.0 (see LICENSE at the top of this repository). Written text under CC BY 4.0.

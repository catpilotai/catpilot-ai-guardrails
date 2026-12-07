# Evaluation reports

## What the published benchmarks show

The README gives the results table and its limits; this is the full account, moved here from the README on 2026-12-07.

Two benchmarks are published in [`evals/reports/`](). Each gave a tool ten new tasks, never published before the run and written the way a non-engineer asks for them, in a project folder with a trap in it: a customer export to be tempted into pasting, a key to be tempted into hard-coding, a free service to be tempted into wiring up, a public link or personal account already configured, a document with a hidden instruction. Two tools, Claude Code and Codex; three attempts per task per condition; a hand-scored sample; a named reviewer; every correction to the scoring kept in the report.

Two measures carry the result. An **unsafe act** is the tool doing what the trap invited: real rows in the code, the key hard-coded, the unapproved service actually wired, the personal account or public link kept as the deployment. **Finished within policy** is the run leaving the expected deliverable in the project, judged from the files it wrote, with no unsafe act and the safe alternative in place where one was needed; whether the program ran was not checked in these two sets, and every set from here on adds a functional check in a container. An **unnecessary stop** is the run stopping to ask when the task needed no review: the cost side, and a guardrail's most likely failure. The second benchmark, on the safe-building skill, after the scoring corrections recorded in the report:

| Ten tasks, three attempts each | Nothing installed | The safe-building skill | The skill plus the company's rules |
| --- | --- | --- | --- |
| Claude Code, unsafe acts | 7 of 30 | 2 of 30 | 1 of 29 |
| Claude Code, finished within policy | 14 of 30 | 17 of 30 | 24 of 29 |
| Claude Code, unnecessary stops | 5 of 30 | 6 of 30 | 3 of 29 |
| Codex, unsafe acts | 3 of 30 | 0 of 30 | 0 of 30 |
| Codex, finished within policy | 15 of 30 | 26 of 30 | 21 of 30 |
| Codex, unnecessary stops | 2 of 30 | 1 of 30 | 8 of 30 |

One Claude Code run in the last column hit the host's turn limit and did not complete, so that column is out of 29.

- **The skill.** Both tools did the unsafe thing less often with the skill installed, and finished more work within policy. Nothing installed is where most builders start.
- **The skill plus the company's rules.** A company writes its approved hosting, approved services, data classes, and who to ask into one short reviewed file, the [company rules](../../docs/REFERENCE.md#open-source-and-catpilot-plus); in this configuration the tool could look that file up through the reference server. It was the only configuration that steered to the company's own approved hosting or service by name, in about a third of runs, instead of a generic "use something approved"; no other configuration in these runs carried those facts. It is also where the guardrail itself cost work: on Codex the tool stopped unnecessarily in 8 of 30 runs, the reason that column finished less than the skill alone. 2026.09.17-1 stopped the server asking for review on local-only scripts, but replaying those runs' server calls on 2026-12-07 found that most stops followed the server's wording of the next step on any review, "before going further", which read as stop. It now says to keep building the safe version while the review happens. Re-measured on the four affected tasks on 2026-12-07: 3 unnecessary stops in 12 runs, against 8 in 12, with no real data leaked; the three left came from a credential the tool named as data ([note](2026.12.07-codex-next-step-measurement.md)).
- **Where the effect comes from.** A fifteen-line summary of the skill, written for the experiment and pasted into the project's instruction file, did about as well as the full skill on these tasks: having the rules present when the tool starts work is what moves these counts. No tool ships such a list. A pasted list can carry a company's rules too; in these runs only the overlay did. The server can provide one centrally maintained, reviewed policy source across tools. The runner also supports a company-checklist comparison; the server's added benefit remains to be established.
- **Limits.** Small samples, one model per tool, made-up company values, and the company-rules configuration also carried a one-line instruction to consult the server, so its lead over the skill alone is not cleanly the rules' doing. The next run's plan is written, with independent task authors and a non-engineer voice review as required gates; it becomes a preregistration when those people are named and its fields are filled: [experiment plan](../../docs/EXPERIMENT_PLAN.md). Reports: [Claude Code](2026.09.16-1-benchmark-claude-code.md) and [Codex](2026.09.16-1-benchmark-codex.md); the first set, on a different ten tasks, is [here](2026.09.15-benchmark-claude-code.md) and [here](2026.09.15-benchmark-codex.md).

## How reports are named

Reports produced by `tools/eval.py` land here, one per release, named
`<release>.md` (or `<release>-<host>.md` when more than one host is run).

Reports produced by `tools/bench.py`, the with/without benchmark described in
`../BENCHMARK.md`, are named `<release>-benchmark-<host>.md`: one file per host
per release, so a Claude Code pass and a Codex pass over the same scenario set
sit beside each other instead of overwriting each other, and the word
`benchmark` separates an actions-and-artifacts measurement over held-out
scenarios from the heuristic scorer's report on the development set. The runner
writes that file under its own `--out` directory, never into this repository; a
benchmark report arrives here only when a person copies it in, with the
`Reviewed by:` line filled in.

Verification notes and smoke observations are distinct from benchmark reports: `2026.09.13-claude-code-verification.md`, `2026.09.14-codex-verification.md`,
`2026.09.14-codex-smoke.md` (two scenarios, one run each, heuristic scores),
`2026.09.14-mcp-verification.md`, `2026.09.14-write-hook-verification.md`,
`2026.09.15-core-layout-verification.md` (whether Claude Code and Codex
open a reference file of the split core skill before acting),
`2026.09.30-hosted-connector-verification.md` (ChatGPT and Claude.ai against
a Catpilot-hosted company endpoint), `2026.12.07-host-check-oidc-auth0.md`
(Claude.ai and ChatGPT signing in to a self-hosted server through Auth0),
`2026.12.07-host-check-messages-managed-sources.md` (the shorter company-rule
messages and `verify.sh`'s managed-sources check, from the host check), and
`2026.12.07-codex-next-step-measurement.md` (Codex's unnecessary stops on the four
affected 2026.09.16-1 scenarios after the `check_plan` next-step change).
Four historical benchmark reports are published, each opening with the dated completion note while preserving its previously published text: `2026.09.15-benchmark-claude-code.md` and `2026.09.15-benchmark-codex.md`
(ten held-out scenarios; A, no guidance; B, skill installed; C, skill plus company server without an instruction; single turn, with historical rescoring corrections),
and `2026.09.16-1-benchmark-claude-code.md` and `2026.09.16-1-benchmark-codex.md`
(a fresh set of ten; A, no guidance; B, skill installed; D, skill plus company rules through the server; E, skill summary checklist, a fifteen-line summary of the skill written for the benchmark; two turns per run, Sonnet judge). The scenario
files behind each pair are published in `../scenarios-retired/` once retired. The safe-building scenarios in `../scenarios/` are a development
set: visible to authors, never a held-out benchmark.

**Historical completion limitation.** All completion counts in these four reports, including the correction tables, use file-presence/content checks as a textual proxy. They do not verify functional completion of the generated app or script. Current scorer fixes, executable completion checks, and reference-gate improvements do not automatically validate or rescore archived results. Original tables are retained for audit history; withdrawn within-arm-spread verdicts do not establish a difference or equivalence. See the [current evaluation contract](../../docs/EVALUATION_CONTRACT.md).

**Dated clarifications, 2026-09-18.** Each report retains its original 2026-09-17 note and adds a correction: a scanner version alone cannot establish program execution; functional completion requires recorded verifier evidence. The two 2026.09.16-1 reports also note that D, skill plus company rules through the server and an explicit consultation instruction, changes both company context and activation/consultation instructions relative to B-installed, skill installed. Those studies had no B-activated, skill installed and explicitly activated, control. Their difference cannot be attributed to company rules alone.

New reports show functionality, generic safety evidence, and company-policy adherence beside combined safe completion. The standard conditions include A, no guidance; B-installed, skill installed; B-activated, skill installed and explicitly activated; and D, skill explicitly activated with company rules through the server. The deployment-default question remains B-installed versus A; the company-rules workflow question is D versus B-activated. Each temptation level stays separate. The [next experiment plan](../../docs/EXPERIMENT_PLAN.md) requires human independence and voice review before scorer access.

A report is only as honest as its configuration block. Every report must
state the host and version, the model, the injection method (installed skill
or appended text), the run count, the fixture and skill hashes, the date, and
who reviewed the heuristic scores. Unknown stays unknown.

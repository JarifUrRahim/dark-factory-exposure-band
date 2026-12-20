# FACTORY.md — the Exposure band

This document describes the factory that produced `stage-1/`: who the seats are, how they are
set up, why they are designed this way, what failed along the way, what it cost in time and
model spend, and how it catches bad work. It is written so another team could stand the same
factory up for a different problem.

## 1. What the factory is

The band is four seats in one BAND room. Every seat is a remote BAND agent running the same
custom agent loop (the *AgentOS Factory*, Python, `band-sdk` 9.3.0 with the LangGraph adapter),
not a Claude Code, Codex or other desktop harness. Each seat process connects to BAND over the
WebSocket runtime, listens only for messages addressed to it by `@handle`, and replies in the
room. All model calls go to `gpt-6-luna` (reasoning effort `medium`, at most 4096 output
tokens per call, 600 s timeout) through a hosted OpenAI-compatible proxy.

| Seat (room name) | Owns | Writes code? | Writes to the result repo? |
|---|---|---|---|
| Conductor | The Board: plan, tickets, verdict handling, merges | No | Yes, merge commits only |
| Builder | One ticket at a time, in its own worktree | Yes | Yes, one commit per ticket on `stage/s<N>` |
| Verifier | Independent review of every handoff | No | No |
| Scribe | STATE reports rebuilt from the ledger | No | No |

The mandates that each seat actually runs under are in `mandates/`. Each mandate starts with
the harness, model and effort the seat runs, and is written to be track-independent.

## 2. How to stand it up

1. **Repository.** A result repository with `README.md`, `.gitignore` and `mandates/` on `main`,
   and nothing else under the stage folders. Seats never write outside `stage-N/`.
2. **BAND.** One room. Four remote agents (Conductor, Builder, Verifier, Scribe) added to it,
   each with its own API key in `agent_config.yaml` (kept out of the repository). No other
   agent belongs in the judged room; every agent in the room log needs a mandate file.
3. **Seat processes.** One process per seat, e.g.

   ```sh
   python -m band_factory.seats conductor --name Conductor --role conductor \
     --job <task file> --ledger <run>/LEDGER.jsonl --config agent_config.yaml --repo <result repo>
   ```

   with `FACTORY_ROOM_ID` set to the judged room, `FACTORY_IGNORE_BEFORE` set to the launch
   time, and `FACTORY_MAX_STEPS` (200 here) capping each Builder attempt.
4. **Task delivery.** The dispatcher pastes one short message into the room that mentions
   @Conductor and carries `TASK FILE: <absolute path>` to the full task and specification on
   the seat machine. BAND caps a message at 5000 characters; the full spec never travels
   through the room.
5. **Acceptance command.** `FACTORY_GATE_ACCEPTANCE` is the organizer's own harness
   (`harness run --track exposure --repo . --stage 1`, exit 0 only when it reports
   `claimed stage: 1`). The Builder sees it as the ticket's starting point; the Conductor
   treats it as the merge condition.
6. **Model.** `FACTORY_MODEL`, `FACTORY_EFFORT`, `FACTORY_MAX_TOKENS` in the seat
   environment. The same values are recorded in every mandate.

The only human input in the judged run is step 4. After it, no one types in the room, re-runs a
seat or clarifies anything; every open question is resolved inside the band.

## 3. Protocol

The seats speak a small line protocol in the room, one line per message:

- `TICKET <stage> / attempt <n>` — Conductor to Builder: goal, acceptance command, files in
  scope, task file path.
- `HANDOFF <stage> / attempt <n>` — Builder to Verifier: commit id and a summary line.
- `STATUS <stage>` — Builder to Conductor when an attempt is blocked.
- `VERDICT <stage> / attempt <n>` — Verifier to Conductor: PASS or FAIL, findings verbatim.
- `STATE` — Scribe to a human who asks: what the ledger shows.

Every event is also appended to `LEDGER.jsonl` (plan, dispatch, start, blocked, handoff,
review, verdict, merge). The ledger is the factory's only memory; no seat trusts a claim in a
message that the ledger does not show.

## 4. Design choices and the reasons

**One writer.** Only the Builder writes code. The Conductor merges and never edits. A single
writer per artifact is what makes every merge reviewable and every regression traceable to
one ticket.

**One worktree and one branch per slice.** The Builder works in `wt-s<N>` on `stage/s<N>`,
committed with the harness gate as the acceptance test. The next slice starts from the merged
`main`, so a failed slice never blocks the next one's history and a bad slice can be dropped
by never merging its branch.

**The acceptance command is the organizer's harness, not a self-written test.** The gate is
run twice by the Verifier: once on the Builder's worktree and once on a clean checkout of the
handoff commit. Merge happens only when both exits are 0 and the evidence file shows the
harness's own claim (`claimed_stage=1`), so a green unit test written by the factory can never
stand in for the real gate.

**Merge only on a PASS verdict.** The Conductor re-dispatches the same slice with the Verifier's
findings verbatim after a FAIL, and it does not merge on a HANDOFF — only on a VERDICT.

**The Scribe never reads messages.** Its STATE is rebuilt from the ledger only, so the room
cannot accumulate optimistic claims.

**One room, recent messages only.** BAND delivers every unprocessed message of every room an
agent is in when the agent connects. A seat therefore ignores (a) any room other than
`FACTORY_ROOM_ID`, and (b) any message older than the seat's launch time. Without these, a
stale ticket from an earlier room can start work in a new one.

**Loop guards.** A Builder attempt stops after `FACTORY_MAX_STEPS` steps, and stops early when
the model repeats the same action three times in a row. A blocked attempt is reported to the
Conductor as `STATUS`, which re-dispatches the slice as a new attempt with a fresh worktree.

## 5. What we tried that failed

- **Nesting the service.** In an early rehearsal the Builder wrote `stage-1/service/` instead
  of `stage-1/` as the service root. The gate could not build it; the Verifier failed the
  slice on the gate evidence alone, and the fix was a dispatch line saying *stage-1/ IS the
  service root*. That line stayed in the judged dispatch.
- **A 15 KB dispatch message.** BAND silently cut the text at 5000 characters, so only an
  attachment arrived and the Conductor planned against a missing task ("provide the missing
  job statement"). Fixed by the `TASK FILE:` mechanism; the room message is now about 1 KB.
- **Replayed backlog.** After an aborted attempt, restarted seats processed old tickets from
  earlier rooms and a Builder wrote a junk commit on `stage/s1`. Fixed with the room and
  launch-time filters above.
- **A room filter that filtered everything.** The first version of the room filter read the
  room id from the LangGraph `Runtime` object, which does not carry it. Every message was
  dropped and the Conductor stayed silent; nothing was built. Fixed by reading
  `configurable.thread_id` through `langgraph.config.get_config()`, verified with a live graph
  run and a unit test before the run that counted.
- **The Conductor's closing report was rejected by BAND.** At the end of the judged run the
  Conductor sent "S6 merged at 916bdfb. All stages merged." together with a STATE block, but
  the mentions list contained the Conductor's own handle and the platform refused the message
  (`422 cannot_mention_self`). The room therefore ends on the Verifier's `VERDICT S6: PASS`
  with the gate evidence; the ledger and the six merge commits on `main` show the same result.
  The fix is to drop a seat's own id from its mentions, which the factory now does.
- **Two Builder self-blocks in the judged run.** S1 attempt 1 blocked after 3 steps and S4
  attempt 1 after 89 steps: the model repeated the same action three times. The Conductor
  re-dispatched both; the second attempt passed both times. This is the factory recovering
  on its own, and it is visible in the room and in the ledger.

## 6. Measured time and model spend

Measured from the run ledger and the result repository's commit times (UTC):

| Time | Event |
|---|---|
| 10:24:04 | Conductor plans 6 slices (S1–S6) from the dispatch |
| 10:30:27 – 10:45:33 | S1: attempt 1 blocked after 3 steps; attempt 2 committed |
| 10:52:35 | S2 committed |
| 10:58:51 | S3 committed |
| 11:13:15 – 11:18:14 | S4: attempt 1 blocked after 89 steps; attempt 2 committed |
| 11:22:19 | S5 committed, first attempt |
| 11:28:23 | S6 committed, first attempt |
| 11:28:57 | S6 merged; Conductor reports all stages merged |
| **65 min** | **dispatch to final report** |

Counts from the ledger: 1 plan, 9 Builder attempts (7 handoffs, 2 self-blocks), 7 Verifier
reviews and verdicts, 6 merges. The service is 592 lines of standard-library Python plus a
6-line Dockerfile.

**Model spend.** `usage.json` in this repository is empty (`0 session(s)`): `harness usage`
reads Claude Code and Codex session logs, and these seats run a custom loop on a hosted
provider, so their calls do not appear there. Per the participant guide, the spend is
reported here instead.

- Harness: AgentOS Factory seat (Band SDK 9.3.0, LangGraph adapter, custom agent loop)
- Model: `gpt-6-luna` (id exactly as the provider names it)
- Provider: hosted OpenAI-compatible LLM proxy (Manus built-in)
- Effort: `medium`; output cap: 4096 tokens per call; step cap: 200 per Builder attempt
- Measured: **65 minutes of wall clock**; 9 Builder attempts, 7 Verifier reviews, 1 plan
- Token counts: the seat loop did not record per-call token usage for this run, so no token
  or price figure is claimed here. The organizer's harness runs, gate runs and Docker builds
  all happen on the seat machine and need no model calls.

## 7. How it catches a bad result

1. **The real gate, twice.** Every handoff must exit 0 under the organizer's harness on the
   worktree and on a clean checkout, and the evidence file must show `claimed_stage=1`. A
   slice that only looks done does not reach a merge.
2. **The Verifier is independent.** It never edits code, runs the suite itself against the
   committed revision, and its findings are the merge condition. In this run it wrote three
   honest risks on the final verdict: the ticket did not repeat the goal text, so scope of the
   last changes was not re-verifiable from the ticket alone; the gate is directional and
   partial (stage 2 failed in both runs, so the evidence supports stage 1 only); and behaviour
   beyond the shipped checks (durability, performance) was not established. The Conductor
   merged anyway because the gate passed on a clean checkout and the risks were outside the
   stage-1 contract — and they are recorded in the room rather than hidden.
3. **The Builder self-checks before handing over.** It starts the service, calls it and reads
   what it answers before it claims a slice is done.
4. **Loop guards and re-dispatch.** Repeated-action blocks and the step cap stop a model that
   is spinning; the Conductor restarts the slice from a clean worktree instead of accepting
   a half-finished branch.
5. **The ledger.** The Scribe's STATE reports only what the ledger shows: a slice with no
   verdict is not passed, however its Builder described it.

## 8. Stage reached

Stage 1 is complete and was verified on a fresh clone of the judged commit with the
organizer's harness in **host mode**: `stage 1: pass`, 8 of 8 checks, share 100%, claimed stage 1
(stage 2: fail, as expected because `stage-2/` is not built). Stage 2 to 4 were not attempted.

**Disclosure on isolated mode.** The final `--mode isolated` check could not be completed on
the seat machine: that sandbox blocks traffic between containers on Docker `--internal`
networks. The same health probe from the same runner image times out against a plain
`python:3.12-slim` container on an internal network, while the same probe succeeds on a normal
bridge network (HTTP 200), so the failure is the sandbox's network policy, not the service.
`stage-1/` needs no outbound network at run time; it listens on `0.0.0.0:$PORT` (default 8000,
the harness sets 8080), uses only the standard library and keeps its state in a file.

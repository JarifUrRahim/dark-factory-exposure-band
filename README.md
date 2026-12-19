# Exposure — a dark factory band

Team: 𝐓𝐡𝐞 𝐀𝐰𝐚𝐤𝐞𝐧𝐢𝐧𝐠 | 𝑹 𝒂 𝒔 𝒉 𝒊 𝒌 — Jarif Ur Rahim (Rashik).
Track: Exposure (Dark Factory Hackathon, Starfield Labs × BAND).

This repository is the result of one judged run of a four-seat coding-agent band in a single
BAND room. A short dispatch message was the only human input. The Conductor planned the work,
the Builder implemented it slice by slice in its own worktree, the Verifier checked every
handoff with the organizer's own harness, and the Conductor merged only what the Verifier saw
pass. `stage-1/` is a complete vulnerability-exposure service built that way.

## What is here

| Path | What it is |
|---|---|
| `stage-1/` | The Exposure service: stdlib-only Python (`app.py`), `Dockerfile`, `RUN.md`. Stage 1 of the track, verified with the harness. |
| `mandates/` | One mandate per seat (`architect`, `conductor`, `builder`, `verifier`, `scribe`), each starting with its harness, model and effort. |
| `FACTORY.md` | The factory: seats, setup, protocol, design choices, failures, measured time, and how bad work is caught. |
| `room.json` | The whole BAND room of the judged run, downloaded unchanged. |
| `usage.json` | `harness usage` output. Empty (`0 session(s)`): the seats run a custom agent loop, not Claude Code or Codex; their model is reported in `FACTORY.md`. |

## How to read it

Start with `FACTORY.md` for how the band works. Then read `stage-1/RUN.md` to run the service
(`PORT=8000 python3 app.py`, or `docker build` and `docker run -p 8080:8080 -e PORT=8080`).
The room log (`room.json`) and the commit history (`git log`) show the teamwork itself: one
`S<N>: ...` commit per slice on `stage/s<N>` and one merge commit per slice on `main`.

To check stage 1 the way it was checked here, from a fresh clone, with the organizer's
kickoff kit:

```sh
python -m harness run --track exposure --repo <this repo> --stage 1 --mode host --out <new dir>
```

# Dark Factory entry: a four-seat OpenCode band on free models

- **Team:** 0xGp (solo)
- **Track:** exposure
- **Stage reached:** stage 1 (accepted by the Reviewer, 8/8 shipped checks; the Auditor's
  own checks 160 passed, 0 failed)
- **Model spend:** $0. Every seat runs OpenCode on a different free hosted model.

## How to read this repository

| Path | What it is |
|---|---|
| `FACTORY.md` | The factory: seats, how to stand it up, design choices, what failed, measured cost and time, how bad work is caught |
| `mandates/` | One file per Band Desktop seat: Coordinator, Implementer, Reviewer, Auditor |
| `room.json` | The full Band room session for the submitted run, downloaded from Band Desktop and not edited |
| `stage-1/` | The stage 1 Exposure service, with its `Dockerfile` and `RUN.md` |
| `audit/` | The Auditor seat's requirements list and its own checks |
| `usage.json` | The `harness usage` report: 0 sessions, because no seat runs Claude Code or Codex |

`usage.json` is empty on purpose. `harness usage` reads only Claude Code and Codex logs,
and all four seats run OpenCode, so token usage per seat is reported in `FACTORY.md`.

## Where to look first

- **The service:** `stage-1/RUN.md` builds and starts it.
- **Teamwork:** in `room.json`, the Auditor's checks found two spec violations (R7 and
  R17). The Implementer fixed them in commit `65757f3`, then the Auditor re-ran its checks
  (160/0) and the Reviewer accepted.
- **Why it stopped at stage 1:** see "What failed" in `FACTORY.md`. The isolated-check
  image would not download, and then the machine slept and the band lost its connection.

## Provenance

Every line under `stage-1/` and `audit/` was written by the band in the room recorded in
`room.json`. Commits by the human are limited to setup (mandates and draft docs) and to
adding `room.json`, `FACTORY.md` and this README after the run. No band commit was
amended, rebased or squashed.

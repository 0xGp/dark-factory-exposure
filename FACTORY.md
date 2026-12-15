# Factory

> Draft. Every line marked **TODO** must be replaced with what actually happened in the
> submitted run before you push. The guide says FACTORY.md must be written by you.

## Seats

| Seat | Band handle | Harness | Model | Owns |
|---|---|---|---|---|
| Coordinator | `@gpx77344/coordinator` | OpenCode 1.19.6 | `opencode/subq-savant-1.4-free` | Plan, handoffs, stage outcome. Writes no product code. |
| Implementer | `@gpx77344/implementer` | OpenCode 1.19.6 | `opencode/iceman-free` | All product code, commits, the stage folder's Dockerfile and RUN.md. |
| Reviewer | `@gpx77344/reviewer` | OpenCode 1.19.6 | `opencode/nemotron-3.5-lightning-free` | ACCEPT/REJECT verdict on each committed revision; runs the checks itself. |
| Auditor | `@gpx77344/auditor` | OpenCode 1.19.6 | `opencode/muse-ember-1.1-free` | Reads the spec independently and writes checks for what the shipped tests do not cover. |

Mandates: `mandates/coordinator.md`, `implementer.md`, `reviewer.md`, `auditor.md`.

## How to stand it up

1. Install Band Desktop, OpenCode (`curl -fsSL https://opencode.ai/install | bash`), Python
   3.12+, Git and Docker (we used Colima with 4 CPU / 8 GB).
2. Give each seat its own free model. Band Desktop could not list models for OpenCode
   1.19, so every seat runs "Always follow OpenCode's default", and the model comes from
   an `opencode.jsonc` with `"model": "<the seat's model>"` placed in that seat's agent
   folder under `~/Jam/<account>/`. OpenCode searches parent folders for config, so every
   room the seat joins uses it. Check with `opencode debug config` from the seat's room
   folder. Free models are limited per model: one shared model ran out after about two
   toy stages, so each seat draws on its own quota.
3. In Band Desktop, create four local agents on the OpenCode runtime, named exactly as
   the table above, with Personal Registry Access on. Paste each mandate into the
   seat's Instructions.
4. Create one room, add all four seats, and dispatch the task to the Coordinator.

## Design choices

- **Four seats, separated duties.** Builder, judge and independent tester are different
  seats, so no seat approves its own work.
- **Auditor seat.** The shipped checks are a small share of the graded suite, so one seat
  reads the specification cold and tests what the shipped checks never ask.
- **Complete handoffs.** The coordinator pastes the full requirements into every handoff
  instead of pointing at earlier messages, so each seat works from the same text.
- **Free open-weights model on every seat.** Zero model spend. **TODO:** say what it cost
  in quality and time.

## What failed and what we changed

**TODO:** practice runs on the toy track: what went wrong and which mandate lines you
changed because of it.

## Cost and time

OpenCode seats do not appear in `usage.json`, so they are reported here.

| Seat | Model | Tokens | Wall-clock time | Spend |
|---|---|---|---|---|
| Coordinator | `opencode/subq-savant-1.4-free` | **TODO** | **TODO** | $0 (free tier) |
| Implementer | `opencode/iceman-free` | **TODO** | **TODO** | $0 (free tier) |
| Reviewer | `opencode/nemotron-3.5-lightning-free` | **TODO** | **TODO** | $0 (free tier) |
| Auditor | `opencode/muse-ember-1.1-free` | **TODO** | **TODO** | $0 (free tier) |

Delivery time for the submitted room: **TODO** (first to last seat message).

## How the factory catches bad work

- The reviewer runs the checks itself and follows RUN.md from a clean build.
- The auditor's own checks (in `audit/`) cover requirements the shipped checks miss.
- A rejection returns to the implementer with the reasons pasted in full.
- **TODO:** one concrete bad result the band caught in the submitted run, with the
  message and commit that fixed it.

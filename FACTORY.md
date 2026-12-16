# Factory

A four-seat band on Band Desktop. Every seat runs OpenCode on a free hosted model, each
seat on a different one. Model spend: $0. One seat writes the code, one judges it, one
tests the specification independently, and one coordinates.

## Seats

| Seat | Band handle | Harness | Model | Owns |
|---|---|---|---|---|
| Coordinator | `@gpx77344/coordinator` | OpenCode 1.19.6 | `opencode/subq-savant-1.4-free` | Plan, handoffs, stage outcome. Writes no product code. |
| Implementer | `@gpx77344/implementer` | OpenCode 1.19.6 | `opencode/iceman-free` | All product code, the stage folder's Dockerfile and RUN.md, commits. |
| Reviewer | `@gpx77344/reviewer` | OpenCode 1.19.6 | `opencode/nemotron-3.5-lightning-free` | ACCEPT/REJECT on each committed revision. Runs the checks itself. |
| Auditor | `@gpx77344/auditor` | OpenCode 1.19.6 | `opencode/muse-ember-1.1-free` | Reads the spec without the code and writes its own checks in `audit/`. |

Provider for all four: OpenCode Zen, free tier (hosted). Mandates are in `mandates/`, one
per seat, named after the seat.

Hardware: Apple M3, 16 GB RAM, macOS. Docker through Colima with 4 CPU and 8 GB.
Band Desktop 0.6.3.

## How to stand it up

1. Install Band Desktop, OpenCode 1.19 (`curl -fsSL https://opencode.ai/install | bash`),
   Python 3.12+, Git and Docker. Isolated checks need at least 2 vCPU and 3 GiB for Docker.
2. In Band Desktop, create four local agents on the OpenCode runtime, named exactly as in
   the table, on This Device with a managed workspace and Personal Registry Access on.
   Load each mandate as that seat's instructions, in the app or with
   `band agent instructions set --as <owner>/<seat> --instructions-stdin < mandates/<seat>.md`.
   Instructions apply when a seat next starts, not to a seat that is already running.
3. Give each seat its own model. Band Desktop 1.19 could not list OpenCode's models
   ("could not verify native API support"), so every seat is left on "Always follow
   OpenCode's default". The model comes from a file instead. Put an `opencode.jsonc` with
   `"model": "<the seat's model>"` in that seat's agent folder,
   `~/Jam/<account>/<agent folder>/`. Band creates one sub-folder per room inside it, and
   OpenCode reads config from parent folders, so every room the seat joins uses that
   model. To confirm, run `opencode debug config` from inside a room folder. Also set a
   working fallback in `~/.config/opencode/opencode.jsonc`.
4. Before the run, build the isolated-check image once:
   `docker build -t df-harness-runner -f harness/Dockerfile harness/` from the challenge
   repository. Later builds come from Docker's cache. See "What failed" for why.
5. Keep the machine awake and on power for the whole run (`caffeinate -i` on macOS).
6. Create one room with all four seats and send the task to the Coordinator only. Send
   nothing else.

## Design choices

- **Separated duties.** Builder, judge and independent tester are different seats, so no
  seat signs off its own work.
- **An Auditor that reads the spec cold.** The shipped checks are only part of what is
  graded. The Auditor lists every requirement, writes checks for the ones the shipped
  checks do not exercise, and reports failures by requirement number. It works in
  parallel with the Implementer, so it costs no extra wall-clock time.
- **Complete handoffs.** The Coordinator pastes the full requirement text into every
  handoff, so each seat works from the same words, not from a summary.
- **One free model per seat.** OpenCode's free tier limits each model separately. With
  four models the band has four quotas, and the seats do not compete for one.
- **Commits authored by the seat.** The Implementer and Auditor mandates commit with
  `git -c user.name=<Seat>`, so each commit in the history traces to a seat in the room.
- **Generic mandates.** The mandates describe roles, handoffs and when to reject. They
  were checked against the track's vocabulary file and name none of it.

**What the free models cost us.** No money, but reliability. Free quotas run out without
warning, and model quality is unknown until you try it. We tested each candidate on a
small coding task and on writing a file through its tools before giving it a seat.

## What failed and what we changed

1. **One shared model ran out.** In the first toy practice every seat used
   `deepseek-v4.1-flash-free`. After stages 1 and 2 passed, about 15 minutes in, all
   seats hit "Free usage limit reached" during the stage 3 handoff. The model was still
   blocked 18 hours later. Change: one model per seat. The next toy practice, on four
   models, passed all four stages in about 37 minutes with no limit errors.
2. **Not every free model can drive tools.** `flint-v1.1-free` wrote correct code but
   leaked raw tool-call text into its answer, so we did not use it. Three other free
   models were already at their limits.
3. **Commits under the human's name.** In practice the seats committed as the machine's
   git user, which hides which seat did the work. Change: the commit-author line in the
   Implementer and Auditor mandates.
4. **The isolated-check image would not build during the run.** The final check of each
   stage runs in isolated mode, which needs a Docker image with Python packages and
   Chromium. On our network the downloads timed out (one build ran 23 minutes and
   failed). The Coordinator spent about 40 minutes retrying and added pip retry settings
   to the harness Dockerfile. We reverted that edit afterwards. Change: build the image
   before the run (step 4 above).
5. **The machine slept and the run died.** The Mac went to sleep overnight. Band lost its
   connection, the Coordinator logged `Internal error: SSE read timed out`, and the band
   stopped after stage 1. Change: keep the machine awake (step 5 above).
6. **A seat looked at the next stage's tests too early.** While reviewing stage 1, the
   Reviewer ran the harness, which also runs the next stage's suite to check for
   overshoot. That suite failed, as it should, and to understand why, the Reviewer opened
   the stage 2 test files and simulator (about 22:15 to 22:17 UTC). That was before the
   last stage 1 commit (`65757f3`, 22:19 UTC). The stage 1 fix in that commit came from
   the Auditor's spec-based findings (R7, R17), not from stage 2 material, but the read is
   in `room.json`. Change for the next run: the Reviewer's mandate should say that a
   failing next-stage suite is expected, and that no seat opens a later stage's spec,
   tests or simulator until the Coordinator starts that stage. The submitted mandates
   are left as they were in the run.

## Cost and time (submitted run)

OpenCode seats do not appear in `usage.json`, so usage is reported here. The committed
`usage.json` was made with `harness usage`, leaving out (`--exclude`) two Claude Code
sessions that helped the human set up the workspace and write these documents; they were
not seats and never posted in the room. With those left out it counts 0 sessions. Tokens are from
OpenCode's local database (assistant messages in the run window). Spend was $0 on every
call.

| Seat | Model | Calls | Input tokens | Output tokens | Reasoning tokens | Cache read | Spend |
|---|---|---|---|---|---|---|---|
| Coordinator | `opencode/subq-savant-1.4-free` | 48 | 131,049 | 9,541 | 12,591 | 2,281,216 | $0 |
| Implementer | `opencode/iceman-free` | 73 | 187,658 | 34,192 | 21,849 | 5,304,320 | $0 |
| Reviewer | `opencode/nemotron-3.5-lightning-free` | 65 | 270,150 | 8,256 | 8,773 | 5,598,912 | $0 |
| Auditor | `opencode/muse-ember-1.1-free` | 31 | 102,897 | 14,904 | 1,430 | 1,186,084 | $0 |

- Dispatch 2026-12-15 21:59 UTC. First seat message 21:59:31. Stage 1 accepted by the
  Reviewer at 22:23:27: **24 minutes** from dispatch to an accepted stage 1.
- The room log's delivery time runs to the Coordinator's error message the next morning,
  because the run stalled (see "What failed", items 4 and 5).
- Room: 903 messages. Tool calls by seat: Coordinator 78, Implementer 79, Reviewer 67,
  Auditor 31. Commits by seat: Implementer 3, Auditor 2.

For comparison, the four-model toy practice used 524 calls across the seats and passed
all four toy stages in about 37 minutes.

## How the factory catches bad work

- The Reviewer runs the checks itself on the exact revision, building from the stage
  folder's Dockerfile and RUN.md, and replies ACCEPT or REJECT with a numbered list.
- The Auditor's own checks cover what the shipped checks miss, and failures go back to
  the Implementer through the room with what was sent, what came back and what was
  expected.
- A new revision goes back through both, so a fix is re-checked, not trusted.

**Caught in the submitted run.** The Auditor's stage 1 checks found two requirements the
shipped checks passed over:

- **R7:** `POST /tokens` with an unknown team returned 422; the spec says 404.
- **R17:** the daily plan did not prefer the upgrade that also closes the deployment's
  other open advisories for the same package.

The Implementer fixed both in commit `65757f3`. The Auditor re-ran its checks against
that revision: **160 passed, 0 failed**. The Reviewer re-reviewed and accepted it (8/8
shipped checks). The Auditor also corrected three of its own checks (R11, R15, R12) in
`51e59ce` when they reported false failures, so a wrong check did not block correct code.

**Caught in practice.** The Reviewer twice reported ACCEPT without a passing run of its
own (a local browser setup error). The Coordinator sent it back until its own run printed
the claimed stage.

## Result

Stage 1 completed and accepted. The run stopped before stage 2 because of the
infrastructure failures above, not because of a failed review.

# Stage 1 audit — requirements inventory

Revision audited: TBD by harness run (fill at run time from `git rev-parse HEAD`).
Sample: `challenges/exposure/test/stage_1/test_sample.py` (7 tests).

| # | Requirement (spec §) | Sample? | Audit check(s) |
|---|---|---|---|
| R1 | Health 200 (§4) | yes | sanity only |
| R2 | Scan opens exposure, fix_by sev70-89=+30, exploited flag (§7-9) | yes | boundary tiers 89/90,69/70,39/40 |
| R3 | Plan closes only after scan; plan changes nothing (§1.1,§10) | yes | re-assert + max-only-closing |
| R4 | Summary risk, exploited ×10 (§11) | yes | overdue ×5, change criticality after change-day, counts |
| R5 | Other team deployment 404 (§5) | yes | exposures list isolation & ?deployment_id=other→404 |
| R6 | Change criticality (§8) | yes | windows change affects plan eligibility; fix_by unchanged by change |
| R7 | New feed token works (§5) | yes | old token 401, token_taken incl. historical, reuse of own old, exactly-one-of role/feed/scanner, body fields, unknown team 404, answer hides token, team-token rotation keeps idempotency scope |
| R8 | Small quarter loss matches world (§11) | yes | — |
| R9 | Auth: missing/unknown 401, known-not-allowed 403; checks order token>permission>path-id>body>idempotency>stale>state (§4,§5) | NO | audit_auth_order |
| R10 | Validation: malformed/unknown field/wrong type/range 422 `validation_failed` envelope (§4); version syntax incl leading zero, 9-digit cap, `1.10>1.9` (§3); package/id regex; range introduced<fixed, 1-10 ranges, sev 0-100, lik 0-1000 (§7) | NO | audit_validation_* |
| R11 | stale_time 409, highest day rises only on 200/201, lower refused changes nothing; GETs don't carry day (§3) | NO | audit_stale |
| R12 | Idempotency: missing/invalid key 422; same key+body=first response incl refusals, no side effect; different body/path 409 reuse; recognised before stale; scoped to caller not token (§12) | NO | audit_idempotency_* |
| R13 | Conflicts: already_released, already_exists, already_exploited, already_planned (§6,7,10) | NO | audit_conflicts |
| R14 | Scan: dup package 422, unknown release 409, empty list runs nothing, packages sorted, last_scan_day null→day, unknown deployment 404 (§8) | NO (part) | audit_scan_* |
| R15 | Exposure lifecycle: opens via advisory publication for already-running version; closes on scan away; reopen = new exposure new fix_by; null introduced/fixed edges; fix_by never changes (§1.5,§9) | NO | audit_exposure_* |
| R16 | Exposures pagination: order dep,adv; limit 1-500 default100; after cursor; invalid limit/after 422; has_more; deployment filter (§9) | NO | audit_pagination |
| R17 | Plan rules §1.3/§1.4: windows include day, only running packages, only newer released, ≤slots, ≤1 per dep+pkg, <slots only if no further closing upgrade exists; slots 0..1000 (§10) | NO | audit_plan_* |
| R18 | Reset: invalid body 422 changes nothing; valid replaces all, day=0, no releases/advisories/scans/plans; dup ids/tokens, bad criticality/windows, unknown team (§4) | NO | audit_reset_* |
| R19 | Export/import round-trip restores everything incl idempotency completions & highest day; foreign/garbage import 422 changes nothing (§13) | NO | audit_export_import (in-run; restart rule §2/§12 covered by harness restart fixture only — note at run) |
| R20 | Changes: ≥1 of criticality/windows, values validated, day monotonic (§8,§4) | NO | audit_changes_validation |
| R21 | GET advisory ops-only, unknown 404; exploited response fields (§7) | NO | audit_advisory_get |
| R22 | Errors envelope `{"error":{"code","message"}}` (§4) | implied | asserted in helpers for every error check |
| R23 | Persistence across kill/restart (§2): cannot be exercised by plain HTTP audit script alone; requires harness restart — flagged, export/import is proxy only | NO | NOT RUN by this script; needs harness restart check |

Concurrency (50 in flight, §2): spot-checked with parallel conflicting plans/releases in audit script (best-effort).

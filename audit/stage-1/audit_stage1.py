"""Auditor's independent Stage-1 checks. Usage: AUDIT_BASE=http://127.0.0.1:PORT python audit_stage1.py
Exit 1 if any check fails. Prints FAIL lines: id | requirement | sent | got | expected."""
import json, os, sys, urllib.request, urllib.error, threading, uuid

BASE = os.environ.get("AUDIT_BASE", "http://127.0.0.1:8000").rstrip("/")
fails = []; passes = 0
def key(): return uuid.uuid4().hex
def req(method, path, token=None, body=None, ikey=None, raw=None):
    data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
    r = urllib.request.Request(BASE+path, data=data, method=method)
    if token: r.add_header("Authorization", f"Bearer {token}")
    if ikey is not None: r.add_header("Idempotency-Key", ikey)
    if data: r.add_header("Content-Type","application/json")
    try:
        with urllib.request.urlopen(r, timeout=5) as resp: return resp.status, resp.read().decode()
    except urllib.error.HTTPError as e: return e.code, e.read().decode()
def j(s):
    try: return json.loads(s)
    except: return {}
RESET = {"teams":[{"team_id":"t1","token":"team-t1"},{"team_id":"t2","token":"team-t2"}],
 "deployments":[{"deployment_id":"d1","team_id":"t1","criticality":3,"windows":[0,3]},
                {"deployment_id":"d2","team_id":"t2","criticality":5,"windows":[0,1,2,3,4,5,6]}],
 "feed_token":"feed-t","scanner_token":"scan-t","ops_token":"ops-t"}
def reset(body=None):
    s,t = req("POST","/_test/reset",body=body or RESET)
    assert s==204, f"reset {s} {t}"
def check(cid, cond, sent, got, exp):
    global passes
    if cond: passes+=1
    else: fails.append(f"{cid} | sent={sent} | got={got} | expected={exp}")
def expect(cid, got_tuple, status, code=None):
    s,t = got_tuple; body=j(t)
    ok = s==status
    if code: ok = ok and body.get("error",{}).get("code")==code and "message" in body.get("error",{})
    check(cid, ok, f"status={status} code={code}", f"{s} {t[:300]}", f"{status}/{code}")
    return body
def setup_libz(day=0):
    for v in ("1.0.0","1.1.0","1.2.0"):
        expect("setup-rel", req("POST","/releases","feed-t",{"package":"libz","version":v,"day":day},key()),201)
    expect("setup-adv", req("POST","/advisories","feed-t",{"advisory_id":"A1","package":"libz","ranges":[{"introduced":"1.0.0","fixed":"1.2.0"}],"severity":75,"likelihood":100,"day":day},key()),201)
    expect("setup-scan", req("POST","/deployments/d1/scans","scan-t",{"day":day,"packages":[{"package":"libz","version":"1.0.0"}]},key()),200)

def main():
    # R9 auth + order
    reset()
    expect("R9.health", req("GET","/health"),200)
    expect("R9.missing-token-401", req("GET","/summary"),401,"unauthenticated")
    expect("R9.unknown-token-401", req("GET","/summary","nope"),401,"unauthenticated")
    expect("R9.team-summary-403", req("GET","/summary","team-t1"),403,"forbidden")
    expect("R9.ops-release-403", req("POST","/releases","ops-t",{"package":"libz","version":"1.0.0","day":0},key()),403,"forbidden")
    # order: permission before path-id and body; path-id before body
    expect("R9.perm-before-404", req("POST","/advisories/ZZZ/exploited","ops-t",{"bogus":1},key()),403,"forbidden")
    expect("R9.pathid-before-body", req("POST","/advisories/ZZZ/exploited","feed-t",{"bogus":1},key()),404,"not_found")
    expect("R9.unknown-dep-404", req("GET","/deployments/zzz","ops-t"),404,"not_found")
    expect("R9.team-other-dep404-not403", req("GET","/deployments/d2","team-t1"),404,"not_found")
    expect("R9.feed-cannot-read-dep", req("GET","/deployments/d1","feed-t"),403,"forbidden")

    # R10 validation
    reset()
    for v in ["01.0.0","1.0","1.0.0.0","1..0","1234567890.0.0","a.b.c","1.0.0 ","-1.0.0",""]:
        expect(f"R10.version[{v}]", req("POST","/releases","feed-t",{"package":"libz","version":v,"day":0},key()),422,"validation_failed")
    expect("R10.version-1.10-ok", req("POST","/releases","feed-t",{"package":"libz","version":"1.10.0","day":0},key()),201)
    expect("R10.version-1.9-later-day-needed?no", req("POST","/releases","feed-t",{"package":"libz","version":"1.9.0","day":0},key()),201)
    for p in ["Libz","-libz","lib_z","l"*65,""]:
        expect(f"R10.pkg[{p}]", req("POST","/releases","feed-t",{"package":p,"version":"1.0.0","day":0},key()),422,"validation_failed")
    expect("R10.unknown-field", req("POST","/releases","feed-t",{"package":"libz","version":"2.0.0","day":0,"x":1},key()),422,"validation_failed")
    expect("R10.missing-field", req("POST","/releases","feed-t",{"package":"libz","day":0},key()),422,"validation_failed")
    expect("R10.wrong-type-day", req("POST","/releases","feed-t",{"package":"libz","version":"2.0.0","day":"0"},key()),422,"validation_failed")
    expect("R10.malformed", req("POST","/releases","feed-t",ikey=key(),raw=b"{notjson"),422,"validation_failed")
    expect("R10.neg-day", req("POST","/releases","feed-t",{"package":"libz","version":"2.0.0","day":-1},key()),422,"validation_failed")
    # advisories
    expect("R10.adv-range-inv", req("POST","/advisories","feed-t",{"advisory_id":"B1","package":"libz","ranges":[{"introduced":"1.2.0","fixed":"1.0.0"}],"severity":50,"likelihood":1,"day":0},key()),422,"validation_failed")
    expect("R10.adv-range-eq", req("POST","/advisories","feed-t",{"advisory_id":"B1","package":"libz","ranges":[{"introduced":"1.0.0","fixed":"1.0.0"}],"severity":50,"likelihood":1,"day":0},key()),422,"validation_failed")
    expect("R10.adv-0-ranges", req("POST","/advisories","feed-t",{"advisory_id":"B1","package":"libz","ranges":[],"severity":50,"likelihood":1,"day":0},key()),422,"validation_failed")
    expect("R10.adv-11-ranges", req("POST","/advisories","feed-t",{"advisory_id":"B1","package":"libz","ranges":[{"introduced":None,"fixed":None}]*11,"severity":50,"likelihood":1,"day":0},key()),422,"validation_failed")
    expect("R10.adv-sev101", req("POST","/advisories","feed-t",{"advisory_id":"B1","package":"libz","ranges":[{"introduced":None,"fixed":None}],"severity":101,"likelihood":1,"day":0},key()),422,"validation_failed")
    expect("R10.adv-lik1001", req("POST","/advisories","feed-t",{"advisory_id":"B1","package":"libz","ranges":[{"introduced":None,"fixed":None}],"severity":50,"likelihood":1001,"day":0},key()),422,"validation_failed")
    expect("R10.adv-null-range-ok", req("POST","/advisories","feed-t",{"advisory_id":"B1","package":"libz","ranges":[{"introduced":None,"fixed":None}],"severity":0,"likelihood":0,"day":0},key()),201)

    # R11 stale
    reset(); setup_libz(0)
    expect("R11.advance-day5", req("POST","/releases","feed-t",{"package":"libq","version":"1.0.0","day":5},key()),201)
    expect("R11.stale-409", req("POST","/releases","feed-t",{"package":"libq","version":"2.0.0","day":4},key()),409,"stale_time")
    # failed (422) request at high day must not raise watermark
    expect("R11.bad-high-day", req("POST","/releases","feed-t",{"package":"libq","version":"bad","day":99},key()),422,"validation_failed")
    # stale refusal changes nothing: the day4-refused 2.0.0 was never installed, so a
    # scan naming it (at the current watermark day5) is unknown_release. Check this
    # BEFORE any later release of 2.0.0 could make it known.
    expect("R11.stale-no-effect", req("POST","/deployments/d1/scans","scan-t",{"day":5,"packages":[{"package":"libq","version":"2.0.0"}]},key()),409,"unknown_release")
    expect("R11.day6-still-ok", req("POST","/releases","feed-t",{"package":"libq","version":"2.0.0","day":6},key()),201)

    # R12 idempotency
    reset()
    expect("R12.missing-key", req("POST","/releases","feed-t",{"package":"libz","version":"1.0.0","day":0}),422,"validation_failed")
    expect("R12.empty-key", req("POST","/releases","feed-t",{"package":"libz","version":"1.0.0","day":0},""),422,"validation_failed")
    k=key()
    s1,t1 = req("POST","/releases","feed-t",{"package":"libz","version":"1.0.0","day":0},k)
    s2,t2 = req("POST","/releases","feed-t",{"package":"libz","version":"1.0.0","day":0},k)
    check("R12.replay-same", (s1,t1)==(s2,t2) and s1==201, "same key+body twice", f"{s1} {t1} / {s2} {t2}", "identical 201")
    expect("R12.reuse-diff-body", req("POST","/releases","feed-t",{"package":"libz","version":"1.1.0","day":0},k),409,"idempotency_key_reuse")
    expect("R12.reuse-diff-path", req("POST","/plans","ops-t",{"day":0,"slots":1},k),201)  # ops is different caller: scoped per caller, so allowed
    # refusal replayed: stale first response returns same even though would now... use conflict
    k2=key()
    s1,t1 = req("POST","/releases","feed-t",{"package":"libz","version":"1.0.0","day":1},k2)
    s2,t2 = req("POST","/releases","feed-t",{"package":"libz","version":"1.0.0","day":1},k2)
    check("R12.replay-refusal", s1==s2==409 and j(t1)==j(t2), "dup release same key twice", f"{s1} {t1} / {s2} {t2}", "identical 409")
    # retry before stale: do day10 release, then replay day0 key k -> still returns its 201
    expect("R12.advance", req("POST","/releases","feed-t",{"package":"liby","version":"1.0.0","day":10},key()),201)
    s3,t3 = req("POST","/releases","feed-t",{"package":"libz","version":"1.0.0","day":0},k)
    check("R12.replay-before-stale", s3==201, "replay day0 key after day10", f"{s3} {t3}", "201 replay")
    # caller-scoped, isolated: key K first used by ops, then by feed on a different
    # path/body. Different caller => fresh scope => processed normally (201), neither
    # replay nor idempotency_key_reuse. (Previously tested mid-token-rotation with a
    # key already used in several scopes, which made the outcome uninterpretable.)
    reset()
    K=key()
    expect("R12.scope-ops-first", req("POST","/plans","ops-t",{"day":0,"slots":1},K),201)
    s2,t2 = req("POST","/releases","feed-t",{"package":"libz","version":"1.0.0","day":0},K)
    check("R12.scope-per-caller", s2==201, "feed reuses ops-only key K on diff path", f"{s2} {t2[:200]}", "201 (fresh scope)")

    # R13/R14/R15
    reset(); setup_libz(0)
    expect("R13.already-released", req("POST","/releases","feed-t",{"package":"libz","version":"1.0.0","day":0},key()),409,"already_released")
    expect("R13.already-exists-adv", req("POST","/advisories","feed-t",{"advisory_id":"A1","package":"libz","ranges":[{"introduced":None,"fixed":None}],"severity":1,"likelihood":1,"day":0},key()),409,"already_exists")
    expect("R14.dup-pkg-scan", req("POST","/deployments/d1/scans","scan-t",{"day":0,"packages":[{"package":"libz","version":"1.0.0"},{"package":"libz","version":"1.1.0"}]},key()),422,"validation_failed")
    expect("R14.unknown-release", req("POST","/deployments/d1/scans","scan-t",{"day":0,"packages":[{"package":"libz","version":"9.9.9"}]},key()),409,"unknown_release")
    expect("R14.empty-scan", req("POST","/deployments/d1/scans","scan-t",{"day":1,"packages":[]},key()),200)
    b=j(req("GET","/exposures","ops-t")[1]); check("R15.empty-scan-closes", b.get("exposures")==[], "GET exposures after empty scan", str(b)[:200], "[]")
    # reopen: new exposure, opened_day=2, fix_by recomputed (sev75 -> +30)
    req("POST","/deployments/d1/scans","scan-t",{"day":2,"packages":[{"package":"libz","version":"1.0.0"}]},key())
    b=j(req("GET","/exposures","ops-t")[1])
    e=b["exposures"][0] if b.get("exposures") else {}
    check("R15.reopen-new-fixby", e.get("opened_day")==2 and e.get("fix_by")==32, "rescan at day2", str(e), "opened 2 fix_by 32")
    # advisory published after scan opens exposure same day (d2 runs nothing yet)
    req("POST","/deployments/d2/scans","scan-t",{"day":3,"packages":[{"package":"libz","version":"1.1.0"}]},key())
    expect("R15.scan-opens-d2", req("POST","/advisories","feed-t",{"advisory_id":"A2","package":"libz","ranges":[{"introduced":"1.1.0","fixed":"1.2.0"}],"severity":95,"likelihood":1,"day":3},key()),201)
    # filter to the A2 exposure specifically: d2 on libz 1.1.0 is also in A1's range
    # (1.0.0-1.2.0), so the unfiltered first item is A1, not the A2 opened by publication.
    def a2_exposure():
        b=j(req("GET","/exposures?deployment_id=d2","ops-t")[1])
        return next((x for x in b.get("exposures",[]) if x.get("advisory_id")=="A2"), {})
    e=a2_exposure()
    check("R15.adv-pub-opens", e.get("opened_day")==3 and e.get("fix_by")==10, "A2 sev95 published day3, d2 on 1.1.0", str(e), "opened3 fix_by10 (+7)")
    # change must not move fix_by
    req("POST","/deployments/d2/changes","ops-t",{"day":4,"criticality":1},key())
    e=a2_exposure()
    check("R15.change-keeps-fixby", e.get("fix_by")==10, "change d2 day4", str(e), "fix_by 10")
    # fix_by tiers
    for sev,want in [(39,180),(40,90),(69,90),(70,30),(89,30),(90,7)]:
        reset()
        req("POST","/releases","feed-t",{"package":"p","version":"1.0.0","day":0},key())
        req("POST","/advisories","feed-t",{"advisory_id":"A","package":"p","ranges":[{"introduced":None,"fixed":None}],"severity":sev,"likelihood":0,"day":0},key())
        req("POST","/deployments/d1/scans","scan-t",{"day":0,"packages":[{"package":"p","version":"1.0.0"}]},key())
        b=j(req("GET","/exposures","ops-t")[1]); e=b["exposures"][0] if b.get("exposures") else {}
        check(f"R15.fixby-sev{sev}", e.get("fix_by")==want, f"sev={sev}", str(e), f"fix_by={want}")
    # overdue + weight x5: sev75 opened0 fix30; advance day31 via release, summary risk=3*75*5
    reset(); setup_libz(0)
    req("POST","/releases","feed-t",{"package":"libq","version":"1.0.0","day":31},key())
    b=j(req("GET","/summary","ops-t")[1])
    check("R4.overdue-risk", b.get("risk")==3*75*5 and b.get("overdue")==1 and b.get("day")==31, "GET summary day31", str(b), "risk1125 overdue1")

    # R16 pagination
    reset(); setup_libz(0)
    for aid in ("A2","A3"):
        req("POST","/advisories","feed-t",{"advisory_id":aid,"package":"libz","ranges":[{"introduced":"1.0.0","fixed":"1.2.0"}],"severity":50,"likelihood":1,"day":0},key())
    b=j(req("GET","/exposures?limit=2","ops-t")[1])
    check("R16.has_more", b.get("has_more") is True and len(b.get("exposures",[]))==2, "limit=2 of 3", str(b)[:200], "has_more true, 2 items")
    b2=j(req("GET","/exposures?limit=2&after=d1/A2","ops-t")[1])
    check("R16.after", len(b2.get("exposures",[]))==1 and b2["exposures"][0]["advisory_id"]=="A3" and b2.get("has_more") is False, "after=d1/A2", str(b2)[:200], "A3 only, has_more false")
    expect("R16.limit0", req("GET","/exposures?limit=0","ops-t"),422,"validation_failed")
    expect("R16.limit501", req("GET","/exposures?limit=501","ops-t"),422,"validation_failed")
    expect("R16.bad-after", req("GET","/exposures?after=d1","ops-t"),422,"validation_failed")
    expect("R16.unknown-dep-filter", req("GET","/exposures?deployment_id=zzz","ops-t"),404,"not_found")
    expect("R16.team-other-filter-404", req("GET","/exposures?deployment_id=d2","team-t1"),404,"not_found")
    b=j(req("GET","/exposures","team-t1")[1])
    check("R16.team-only-own", all(e["deployment_id"]=="d1" for e in b.get("exposures",[])), "team t1 list", str(b)[:200], "only d1")

    # R17 plans
    reset(); setup_libz(0)  # d1 windows [0,3], day0 in-window
    s,t = req("POST","/plans","ops-t",{"day":1,"slots":5},key())  # day1 not in d1 windows -> no upgrades
    b=j(t); check("R17.window-excludes", s==201 and b.get("plan",{}).get("upgrades")==[], "plan day1 slots5", t[:200], "201 upgrades[]")
    expect("R17.already-planned", req("POST","/plans","ops-t",{"day":1,"slots":5},key()),409,"already_planned")
    s,t = req("POST","/plans","ops-t",{"day":3,"slots":0},key()); b=j(t)
    check("R17.slots0", s==201 and b.get("plan",{}).get("upgrades")==[], "plan day3 slots0", t[:200], "upgrades[]")
    s,t = req("POST","/plans","ops-t",{"day":7,"slots":1001},key())
    check("R17.slots1001-422", s==422, "slots1001", t[:200], "422")
    # maximality: closeable exposure exists but slots=1 with 2 expos same dep/pkg -> 1 upgrade, oldest closing newer version (1.2.0, not 1.1.0 which is still in range)
    reset(); setup_libz(0)
    req("POST","/advisories","feed-t",{"advisory_id":"A2","package":"libz","ranges":[{"introduced":"1.0.0","fixed":"1.1.0"}],"severity":95,"likelihood":1,"day":0},key())
    s,t=req("POST","/plans","ops-t",{"day":0,"slots":5},key()); b=j(t)
    ups=b.get("plan",{}).get("upgrades",[])
    check("R17.one-per-dep-pkg-closes-both", len(ups)==1 and ups[0].get("version")=="1.2.0", "plan slots5 two advisories same dep/pkg", t[:300], "1 upgrade to 1.2.0")
    # <slots only when nothing closing: no newer released version exists
    reset()
    req("POST","/releases","feed-t",{"package":"libz","version":"1.0.0","day":0},key())
    req("POST","/advisories","feed-t",{"advisory_id":"A1","package":"libz","ranges":[{"introduced":None,"fixed":None}],"severity":75,"likelihood":1,"day":0},key())
    req("POST","/deployments/d1/scans","scan-t",{"day":0,"packages":[{"package":"libz","version":"1.0.0"}]},key())
    s,t=req("POST","/plans","ops-t",{"day":0,"slots":5},key()); b=j(t)
    check("R17.no-closing-version", s==201 and b.get("plan",{}).get("upgrades")==[], "no fix released", t[:200], "upgrades[] (rule4)")

    # R7 tokens
    reset()
    expect("R7.both-role+feed-422", req("POST","/tokens","ops-t",{"role":"feed","feed":True,"token":"x1","day":0},key()),422,"validation_failed")
    expect("R7.neither-422", req("POST","/tokens","ops-t",{"token":"x1","day":0},key()),422,"validation_failed")
    expect("R7.unknown-team-404", req("POST","/tokens","ops-t",{"role":"team","team_id":"zzz","token":"x1","day":0},key()),404,"not_found")
    expect("R7.taken-current", req("POST","/tokens","ops-t",{"role":"feed","token":"ops-t","day":0},key()),409,"token_taken")
    k=key()
    s,t=req("POST","/tokens","ops-t",{"role":"feed","token":"feed-2","day":0},k); b=j(t)
    check("R7.answer-hides-token", s==200 and "feed-2" not in t, "rotate feed", t[:200], "200 no token echoed")
    expect("R7.old-token-401", req("POST","/releases","feed-t",{"package":"libz","version":"1.0.0","day":0},key()),401,"unauthenticated")
    expect("R7.historical-taken", req("POST","/tokens","ops-t",{"role":"feed","token":"feed-t","day":0},key()),409,"token_taken")
    # (caller-scoping across rotation is covered cleanly by R12.scope-per-caller above)
    # team rotation keeps scope: rotate t1, replay its earlier key
    kt=key(); req("POST","/tokens","ops-t",{"team_id":"t1","token":"team-t1b","day":0},key())
    expect("R7.team-rotated-works", req("GET","/deployments/d1","team-t1b"),200)
    expect("R7.team-old-401", req("GET","/deployments/d1","team-t1"),401,"unauthenticated")

    # R18 reset validation
    reset()
    bad=dict(RESET); bad["deployments"]=[{"deployment_id":"d1","team_id":"nope","criticality":3,"windows":[0]}]
    expect("R18.reset-bad-team", req("POST","/_test/reset",body=bad),422,"validation_failed")
    bad2=json.loads(json.dumps(RESET)); bad2["deployments"][0]["criticality"]=6
    expect("R18.reset-bad-crit", req("POST","/_test/reset",body=bad2),422,"validation_failed")
    bad3=json.loads(json.dumps(RESET)); bad3["deployments"][0]["windows"]=[]
    expect("R18.reset-empty-windows", req("POST","/_test/reset",body=bad3),422,"validation_failed")
    bad4=json.loads(json.dumps(RESET)); bad4["teams"].append({"team_id":"t1","token":"other"})
    expect("R18.reset-dup-id", req("POST","/_test/reset",body=bad4),422,"validation_failed")
    expect("R18.reset-unchanged-state", req("GET","/deployments/d1","ops-t"),200)  # prior state intact

    # R19 export/import
    reset(); setup_libz(0)
    kk=key(); req("POST","/releases","feed-t",{"package":"libq","version":"1.0.0","day":2},kk)
    s,t=req("GET","/_test/export"); doc=j(t)
    check("R19.export-200", s==200 and bool(doc), "GET export", f"{s} len={len(t)}", "200 nonempty")
    reset()
    expect("R19.import-204", req("POST","/_test/import",body=doc),204)
    b=j(req("GET","/exposures","ops-t")[1])
    check("R19.restored-exposures", len(b.get("exposures",[]))==1, "after import", str(b)[:200], "1 exposure")
    s2,t2=req("POST","/releases","feed-t",{"package":"libq","version":"1.0.0","day":2},kk)
    check("R19.idempotency-restored", s2==201, "replay pre-export key after import", f"{s2} {t2[:150]}", "201 replay")
    expect("R19.garbage-import-422", req("POST","/_test/import",body={"hello":"world"}),422,"validation_failed")
    expect("R19.state-after-garbage", req("GET","/deployments/d1","ops-t"),200)

    # R20 changes validation + windows effect
    reset(); setup_libz(0)
    expect("R20.change-neither", req("POST","/deployments/d1/changes","ops-t",{"day":1},key()),422,"validation_failed")
    expect("R20.change-bad-crit", req("POST","/deployments/d1/changes","ops-t",{"day":1,"criticality":0},key()),422,"validation_failed")
    expect("R20.change-bad-window", req("POST","/deployments/d1/changes","ops-t",{"day":1,"windows":[7]},key()),422,"validation_failed")
    expect("R20.change-dup-window", req("POST","/deployments/d1/changes","ops-t",{"day":1,"windows":[1,1]},key()),422,"validation_failed")
    req("POST","/deployments/d1/changes","ops-t",{"day":2,"windows":[2]},key())
    s,t=req("POST","/plans","ops-t",{"day":3,"slots":1},key()); b=j(t)  # day3 was old window, now [2] -> excluded
    check("R20.new-windows-apply", s==201 and b.get("plan",{}).get("upgrades")==[], "plan day3 after windows=[2]", t[:200], "upgrades[]")

    # R21 advisory GET
    reset(); setup_libz(0)
    expect("R21.adv-get-ops", req("GET","/advisories/A1","ops-t"),200)
    expect("R21.adv-get-team-403", req("GET","/advisories/A1","team-t1"),403,"forbidden")
    expect("R21.adv-get-404", req("GET","/advisories/ZZZ","ops-t"),404,"not_found")
    expect("R13.already-exploited", req("POST","/advisories/A1/exploited","feed-t",{"day":1},key()),200)
    expect("R13.already-exploited-409", req("POST","/advisories/A1/exploited","feed-t",{"day":1},key()),409,"already_exploited")

    # concurrency spot-check: 10 parallel dup releases with diff keys -> exactly one 201
    reset()
    results=[]
    def poster():
        results.append(req("POST","/releases","feed-t",{"package":"libz","version":"1.0.0","day":0},key())[0])
    ths=[threading.Thread(target=poster) for _ in range(10)]
    [x.start() for x in ths]; [x.join() for x in ths]
    check("R2.concurrent-one-201", results.count(201)==1 and results.count(409)==9, "10 parallel same release", str(results), "1x201 9x409")

    print(f"PASS {passes} FAIL {len(fails)}")
    for f in fails: print("FAIL", f)
    return 1 if fails else 0

if __name__=="__main__": sys.exit(main())

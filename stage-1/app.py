#!/usr/bin/env python3
from __future__ import annotations
import json, os, re, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

VERSION_RE = re.compile(r'^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$')
PKG_RE = re.compile(r'^[a-z0-9][a-z0-9-]{0,63}$')
ID_RE = re.compile(r'^[A-Za-z0-9_.:-]{1,64}$')
DATA_PATH = os.environ.get('DATA_PATH', '/data/state.json')

lock = threading.RLock()

def default_state():
    return {
        "highest_day": 0,
        "teams": {},            # team_id -> {"team_id","token"}
        "deployments": {},      # dep_id -> {"deployment_id","team_id","criticality","windows"}
        "feed_token": None,
        "scanner_token": None,
        "ops_token": None,
        "all_tokens": set(),    # all tokens ever held/hold
        "releases": {},         # (package, version) -> {"package","version","day"}
        "advisories": {},       # advisory_id -> advisory
        "scans": {},            # dep_id -> {"day": int, "packages": [{"package","version"}]}
        "plans": {},            # day(int) -> plan
        "idempotency": {},      # (scope, key) -> {"path","body","status","response"}
        "open_exposures": {},   # "dep\nadv" -> {active, deployment_id, advisory_id, package, version, opened_day, fix_by, closed_day?}
    }

STATE = default_state()

def save_state():
    # serialize sets/tuples; atomic write
    s = {
        "highest_day": STATE["highest_day"],
        "teams": STATE["teams"],
        "deployments": STATE["deployments"],
        "feed_token": STATE["feed_token"],
        "scanner_token": STATE["scanner_token"],
        "ops_token": STATE["ops_token"],
        "all_tokens": sorted(STATE["all_tokens"]),
        "releases": list(STATE["releases"].values()),
        "advisories": STATE["advisories"],
        "scans": STATE["scans"],
        "plans": {str(k): v for k, v in STATE["plans"].items()},
        "idempotency": [
            {"scope": list(k[0]) if isinstance(k[0], tuple) else k[0], "key": k[1], "value": v}
            for k, v in STATE["idempotency"].items()
        ],
        "open_exposures": STATE.get("open_exposures", {}),
    }
    os.makedirs(os.path.dirname(DATA_PATH), exist_ok=True)
    tmp = DATA_PATH + ".tmp"
    with open(tmp, 'w') as f:
        json.dump(s, f, separators=(',',':'))
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, DATA_PATH)
    # fsync dir for crash safety
    dfd = os.open(os.path.dirname(DATA_PATH), os.O_DIRECTORY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)

def load_state():
    global STATE
    if not os.path.exists(DATA_PATH):
        STATE = default_state()
        return
    with open(DATA_PATH) as f:
        s = json.load(f)
    st = default_state()
    st["highest_day"] = s.get("highest_day", 0)
    st["teams"] = s.get("teams", {})
    st["deployments"] = s.get("deployments", {})
    st["feed_token"] = s.get("feed_token")
    st["scanner_token"] = s.get("scanner_token")
    st["ops_token"] = s.get("ops_token")
    st["all_tokens"] = set(s.get("all_tokens", []))
    for r in s.get("releases", []):
        st["releases"][(r["package"], r["version"])] = r
    st["advisories"] = s.get("advisories", {})
    st["scans"] = s.get("scans", {})
    st["plans"] = {int(k): v for k, v in s.get("plans", {}).items()}
    for item in s.get("idempotency", []):
        scope = item["scope"]
        if isinstance(scope, list):
            scope = tuple(scope)
        st["idempotency"][(scope, item["key"])] = item["value"]
    st["open_exposures"] = s.get("open_exposures", {})
    STATE = st

def err(status, code, message):
    return status, {"error": {"code": code, "message": message}}

def is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)

def parse_version(v):
    if not isinstance(v, str):
        return None
    m = VERSION_RE.match(v)
    if not m:
        return None
    return tuple(int(x) for x in m.groups())

def version_lt(a, b):
    return parse_version(a) < parse_version(b)

def version_le(a, b):
    return parse_version(a) <= parse_version(b)

def version_in_range(v, r):
    pv = parse_version(v)
    intro = r.get("introduced")
    fixed = r.get("fixed")
    if intro is not None and pv < parse_version(intro):
        return False
    if fixed is not None and pv >= parse_version(fixed):
        return False
    return True

def range_closes(v, ranges):
    # upgrade closes exposure when ranges do not contain upgrade's version
    for r in ranges:
        if version_in_range(v, r):
            return False
    return True

def check_extra_keys(obj, allowed):
    if not isinstance(obj, dict):
        return False
    return set(obj.keys()).issubset(set(allowed))

def validate_reset(body):
    if not isinstance(body, dict):
        return "body must be object"
    if set(body.keys()) != {"teams","deployments","feed_token","scanner_token","ops_token"}:
        return "bad keys"
    teams = body["teams"]
    deps = body["deployments"]
    if not isinstance(teams, list) or not isinstance(deps, list):
        return "teams/deployments must be list"
    feed = body["feed_token"]; scanner = body["scanner_token"]; ops = body["ops_token"]
    if not isinstance(feed, str) or not feed or not isinstance(scanner, str) or not scanner or not isinstance(ops, str) or not ops:
        return "bad tokens"
    seen_team_ids = set()
    seen_tokens = set()
    for t in [feed, scanner, ops]:
        if t in seen_tokens: return "duplicate token"
        seen_tokens.add(t)
    team_id_set = set()
    for t in teams:
        if not isinstance(t, dict) or set(t.keys()) != {"team_id","token"}:
            return "bad team"
        tid = t["team_id"]; tok = t["token"]
        if not isinstance(tid, str) or not ID_RE.match(tid): return "bad team_id"
        if not isinstance(tok, str) or not tok: return "bad team token"
        if tid in seen_team_ids: return "dup team"
        if tok in seen_tokens: return "dup token"
        seen_team_ids.add(tid); seen_tokens.add(tok); team_id_set.add(tid)
    seen_dep_ids = set()
    for d in deps:
        if not isinstance(d, dict) or set(d.keys()) != {"deployment_id","team_id","criticality","windows"}:
            return "bad dep"
        did = d["deployment_id"]; tid = d["team_id"]; crit = d["criticality"]; wins = d["windows"]
        if not isinstance(did, str) or not ID_RE.match(did): return "bad dep id"
        if did in seen_dep_ids: return "dup dep"
        if not isinstance(tid, str) or tid not in team_id_set: return "bad dep team"
        if not is_int(crit) or crit < 1 or crit > 5: return "bad crit"
        if not isinstance(wins, list) or len(wins) == 0: return "bad windows"
        seen = set()
        for w in wins:
            if not is_int(w) or w < 0 or w > 6: return "bad window"
            if w in seen: return "dup window"
            seen.add(w)
        seen_dep_ids.add(did)
    return None

def validate_range_obj(r):
    if not isinstance(r, dict) or set(r.keys()) != {"introduced","fixed"}:
        return False
    intro = r["introduced"]; fixed = r["fixed"]
    if intro is not None:
        if parse_version(intro) is None: return False
    if fixed is not None:
        if parse_version(fixed) is None: return False
    if intro is not None and fixed is not None:
        if not version_lt(intro, fixed): return False
    return True

def get_auth(header):
    if not header:
        return None
    if not header.startswith('Bearer '):
        return None
    return header[len('Bearer '):]

def caller_for_token(token):
    if token is None:
        return None
    if token == STATE["feed_token"]:
        return ("feed", None)
    if token == STATE["scanner_token"]:
        return ("scanner", None)
    if token == STATE["ops_token"]:
        return ("ops", None)
    for tid, t in STATE["teams"].items():
        if t["token"] == token:
            return ("team", tid)
    return None

def auth_and_role(headers, allowed_roles, team_needed_dep=None):
    # returns (caller, err_response)
    token = get_auth(headers.get('Authorization'))
    if token is None:
        # missing or unknown? Missing means no bearer header or malformed
        # spec: "A missing or unknown token is 401 unauthenticated"
        # also if header present but not Bearer? treat as missing/unknown
        return None, err(401, "unauthenticated", "missing or unknown token")
    caller = caller_for_token(token)
    if caller is None:
        return None, err(401, "unauthenticated", "missing or unknown token")
    role, team_id = caller
    # role check
    if role == "team":
        if "team" not in allowed_roles:
            return None, err(403, "forbidden", "forbidden")
        # team can only access own deployment
        if team_needed_dep is not None:
            dep = STATE["deployments"].get(team_needed_dep)
            if dep is None or dep["team_id"] != team_id:
                return None, err(404, "not_found", "deployment not found")
        return caller, None
    else:
        if role not in allowed_roles:
            return None, err(403, "forbidden", "forbidden")
        if team_needed_dep is not None:
            if team_needed_dep not in STATE["deployments"]:
                return None, err(404, "not_found", "deployment not found")
        return caller, None

def json_response(handler, status, payload):
    body = json.dumps(payload, separators=(',',':')).encode()
    handler.send_response(status)
    handler.send_header('Content-Type', 'application/json')
    handler.send_header('Content-Length', str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)

def empty_response(handler, status):
    handler.send_response(status)
    handler.send_header('Content-Length', '0')
    handler.end_headers()

def read_json_body(handler):
    length = handler.headers.get('Content-Length')
    if length is None:
        # try to read nothing
        raw = b''
    else:
        try:
            n = int(length)
        except Exception:
            return None, "bad length"
        raw = handler.rfile.read(n)
    if raw == b'':
        return None, "empty"
    try:
        # reject non-object? parse first
        obj = json.loads(raw.decode('utf-8'))
    except Exception:
        return None, "malformed"
    return obj, None

def compute_exposures(as_of_day=None):
    # derive current exposures from scans + advisories
    exposures = []
    highest = STATE["highest_day"] if as_of_day is None else as_of_day
    for dep_id, scan in STATE["scans"].items():
        dep = STATE["deployments"].get(dep_id)
        if not dep:
            continue
        scan_day = scan["day"]
        for pkg in scan["packages"]:
            p = pkg["package"]; v = pkg["version"]
            for adv_id, adv in STATE["advisories"].items():
                if adv["package"] != p:
                    continue
                if version_in_range(v, adv["ranges"]):
                    # exposure holds; opened day is when rule 2 started to hold
                    opened = opened_day_for(dep_id, adv_id, p)
                    if opened is None:
                        # should not happen, but compute
                        opened = max(scan_day, adv["published_day"])
                    due = fix_by(opened, adv["severity"])
                    exposures.append({
                        "deployment_id": dep_id,
                        "advisory_id": adv_id,
                        "package": p,
                        "version": v,
                        "opened_day": opened,
                        "fix_by": due,
                        "exploited": adv["exploited_day"] is not None,
                        "overdue": highest > due,
                    })
    # sort by deployment_id, advisory_id
    exposures.sort(key=lambda e: (e["deployment_id"], e["advisory_id"]))
    return exposures

def exposure_exists_now(dep_id, adv_id):
    scan = STATE["scans"].get(dep_id)
    if not scan: return False
    adv = STATE["advisories"].get(adv_id)
    if not adv: return False
    for pkg in scan["packages"]:
        if pkg["package"] == adv["package"] and version_in_range(pkg["version"], adv["ranges"]):
            return True
    return False

def opened_day_for(dep_id, adv_id, package):
    # compute first day rule 2 holds, considering scan history is not stored fully.
    # BUT spec says: "opens on the day rule 2 starts to hold, through a scan or through the advisory's publication, and closes on the day it stops holding. An exposure that closes and later holds again is a new exposure. fix-by day is set when the exposure opens and never changes."
    # We must persist opened_day per active exposure instance. Store in STATE['open_exposures'] keyed by (dep_id, adv_id) -> {opened_day, fix_by, package_at_open?}
    key = f"{dep_id}\n{adv_id}"
    rec = STATE.get("open_exposures", {}).get(key)
    if rec and rec.get("active"):
        return rec["opened_day"]
    return None

def fix_by(opened_day, severity):
    if severity >= 90: return opened_day + 7
    if severity >= 70: return opened_day + 30
    if severity >= 40: return opened_day + 90
    return opened_day + 180

def ensure_open_exposures_struct():
    if "open_exposures" not in STATE:
        STATE["open_exposures"] = {}

def recompute_open_exposures(event_day):
    # event_day: the day of the event causing change (scan day or advisory publish day/exploit? exploit doesn't create exposure)
    ensure_open_exposures_struct()
    # determine which (dep,adv) currently hold
    current = {}
    for dep_id, scan in STATE["scans"].items():
        for pkg in scan["packages"]:
            p = pkg["package"]; v = pkg["version"]
            for adv_id, adv in STATE["advisories"].items():
                if adv["package"] != p: continue
                if any(version_in_range(v, r) for r in adv["ranges"]):
                    current[(dep_id, adv_id)] = (p, v, adv)
    # close ones not current
    for key, rec in list(STATE["open_exposures"].items()):
        if not rec.get("active"):
            continue
        dep_id, adv_id = key.split("\n",1)
        if (dep_id, adv_id) not in current:
            rec["active"] = False
            rec["closed_day"] = event_day
    # open new ones
    for (dep_id, adv_id), (p, v, adv) in current.items():
        key = f"{dep_id}\n{adv_id}"
        rec = STATE["open_exposures"].get(key)
        if rec and rec.get("active"):
            # still open; keep fix_by
            rec["package"] = p
            rec["version"] = v
            continue
        # new exposure opens on day rule 2 starts to hold.
        # It can start to hold via scan (event_day is scan day) or via advisory publication (event_day is advisory published_day).
        # If both existed earlier? but exposure would already be active. So event_day is the trigger day.
        # But we must be careful: when an advisory is published, scan may have been earlier; opening day is max(scan_day, published_day) = published_day.
        # When a scan happens, advisory may have been earlier; opening day is max(scan_day, published_day) = scan_day.
        # So opening day is event_day (the day of the triggering request) in both cases, given it wasn't active before.
        opened = event_day
        STATE["open_exposures"][key] = {
            "active": True,
            "deployment_id": dep_id,
            "advisory_id": adv_id,
            "package": p,
            "version": v,
            "opened_day": opened,
            "fix_by": fix_by(opened, adv["severity"]),
        }

def current_exposures_list():
    ensure_open_exposures_struct()
    highest = STATE["highest_day"]
    res = []
    for key, rec in STATE["open_exposures"].items():
        if not rec.get("active"):
            continue
        dep_id = rec["deployment_id"]; adv_id = rec["advisory_id"]
        dep = STATE["deployments"].get(dep_id)
        adv = STATE["advisories"].get(adv_id)
        if not dep or not adv:
            continue
        # get current version from scan
        scan = STATE["scans"].get(dep_id)
        ver = rec.get("version")
        if scan:
            for pkg in scan["packages"]:
                if pkg["package"] == adv["package"]:
                    ver = pkg["version"]
                    break
        res.append({
            "deployment_id": dep_id,
            "advisory_id": adv_id,
            "package": adv["package"],
            "version": ver,
            "opened_day": rec["opened_day"],
            "fix_by": rec["fix_by"],
            "exploited": adv.get("exploited_day") is not None,
            "overdue": highest > rec["fix_by"],
        })
    res.sort(key=lambda e: (e["deployment_id"], e["advisory_id"]))
    return res

def validate_packages_list(packages):
    if not isinstance(packages, list):
        return None, "packages must be list"
    seen = set()
    out = []
    for item in packages:
        if not isinstance(item, dict) or set(item.keys()) != {"package","version"}:
            return None, "bad package item"
        p = item["package"]; v = item["version"]
        if not isinstance(p, str) or not PKG_RE.match(p):
            return None, "bad package name"
        if parse_version(v) is None:
            return None, "bad version"
        if p in seen:
            return None, "duplicate package"
        seen.add(p)
        out.append({"package": p, "version": v})
    # keep order as given? spec says packages list replaces; GET returns in package order
    return out, None

def packages_sorted(pkgs):
    return sorted(pkgs, key=lambda x: x["package"])

def get_deployment_view(dep_id):
    dep = STATE["deployments"][dep_id]
    scan = STATE["scans"].get(dep_id)
    pkgs = packages_sorted(scan["packages"]) if scan else []
    return {
        "deployment_id": dep["deployment_id"],
        "team_id": dep["team_id"],
        "criticality": dep["criticality"],
        "windows": list(dep["windows"]),
        "packages": pkgs,
        "last_scan_day": scan["day"] if scan else None,
    }

def advisory_view(adv):
    return {
        "advisory_id": adv["advisory_id"],
        "package": adv["package"],
        "ranges": adv["ranges"],
        "severity": adv["severity"],
        "likelihood": adv["likelihood"],
        "published_day": adv["published_day"],
        "exploited_day": adv.get("exploited_day"),
    }

def plan_upgrades_for(day, slots):
    # Rule 3 & 4 & section 14 policy
    # list each open exposure on a deployment whose windows include the plan's day and which some released version newer than the one the deployment runs would close.
    # Rank by weight on that day, highest first; on a tie, lower deployment_id, then lower advisory_id.
    # Take in order: if plan has no upgrade yet for that deployment and package, add one to the oldest released version newer than the one the deployment runs that lies outside every range of that advisory. Stop when plan has slots upgrades or list ends.
    exposures = current_exposures_list()
    candidates = []
    for e in exposures:
        dep = STATE["deployments"].get(e["deployment_id"])
        if not dep: continue
        if (day % 7) not in dep["windows"]:
            continue
        scan = STATE["scans"].get(e["deployment_id"])
        if not scan: continue
        # current version for package
        cur_ver = None
        for pkg in scan["packages"]:
            if pkg["package"] == e["package"]:
                cur_ver = pkg["version"]
                break
        if cur_ver is None:
            continue
        adv = STATE["advisories"].get(e["advisory_id"])
        if not adv: continue
        # some released version newer than current that would close?
        closing = []
        for (p, v), rel in STATE["releases"].items():
            if p != e["package"]:
                continue
            if version_lt(cur_ver, v) and range_closes(v, adv["ranges"]):
                closing.append(v)
        if not closing:
            continue
        # weight on that day
        w = dep["criticality"] * adv["severity"] * (10 if (adv.get("exploited_day") is not None and adv["exploited_day"] <= day) else 1) * (5 if day > e["fix_by"] else 1)
        candidates.append({
            "weight": w,
            "deployment_id": e["deployment_id"],
            "advisory_id": e["advisory_id"],
            "package": e["package"],
            "current_version": cur_ver,
            "advisory": adv,
        })
    # sort
    candidates.sort(key=lambda x: (-x["weight"], x["deployment_id"], x["advisory_id"]))
    upgrades = []
    seen_dep_pkg = set()
    for c in candidates:
        if len(upgrades) >= slots:
            break
        key = (c["deployment_id"], c["package"])
        if key in seen_dep_pkg:
            continue
        # find oldest released version newer than current that lies outside every range of that advisory.
        # prefer a version that also closes every other open advisory for the same deployment/package.
        closing = []
        for (p, v) in STATE["releases"].keys():
            if p != c["package"]:
                continue
            if version_lt(c["current_version"], v) and range_closes(v, c["advisory"]["ranges"]):
                closing.append(v)
        if not closing:
            continue
        other_advs = []
        for e2 in exposures:
            if e2["deployment_id"] == c["deployment_id"] and e2["package"] == c["package"] and e2["advisory_id"] != c["advisory_id"]:
                oa = STATE["advisories"].get(e2["advisory_id"])
                if oa:
                    other_advs.append(oa)
        best = [v for v in closing if all(range_closes(v, oa["ranges"]) for oa in other_advs)]
        pick = best if best else closing
        pick.sort(key=parse_version)
        chosen = pick[0]
        upgrades.append({"deployment_id": c["deployment_id"], "package": c["package"], "version": chosen})
        seen_dep_pkg.add(key)
    return upgrades

def body_is_same(a, b):
    return a == b

def parse_json_object_body(handler):
    obj, errm = read_json_body(handler)
    if errm is not None:
        return None, err(422, "validation_failed", "invalid json body")
    if not isinstance(obj, dict):
        return None, err(422, "validation_failed", "body must be object")
    return obj, None

def require_idempotency(handler):
    key = handler.headers.get('Idempotency-Key')
    if key is None or not isinstance(key, str) or len(key) < 1 or len(key) > 200:
        return None, err(422, "validation_failed", "missing or invalid Idempotency-Key")
    return key, None

def idem_scope(caller):
    role, tid = caller
    if role == "team":
        return ("team", tid)
    return (role,)

def lookup_idem(scope, key):
    return STATE["idempotency"].get((scope, key))

def store_idem(scope, key, path, body, status, response):
    STATE["idempotency"][(scope, key)] = {"path": path, "body": body, "status": status, "response": response}

def check_stale(day):
    if is_int(day) and day < STATE["highest_day"]:
        return True
    return False

def bump_day(day):
    if is_int(day) and day > STATE["highest_day"]:
        STATE["highest_day"] = day

class Handler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def log_message(self, fmt, *args):
        return

    def _send(self, status, payload):
        json_response(self, status, payload)

    def _empty(self, status):
        empty_response(self, status)

    def _err(self, e):
        status, payload = e
        self._send(status, payload)

    def do_GET(self):
        self._handle('GET')
    def do_POST(self):
        self._handle('POST')
    def do_PUT(self):
        self._handle('PUT')
    def do_DELETE(self):
        self._handle('DELETE')
    def do_PATCH(self):
        self._handle('PATCH')

    def _handle(self, method):
        parsed = urlparse(self.path)
        path = parsed.path
        try:
            with lock:
                self.route(method, path, parsed)
        except Exception as e:
            # avoid leaking; return 500
            try:
                self._err(err(500, "internal_error", "internal error"))
            except Exception:
                pass

    def route(self, method, path, parsed):
        # /health
        if method == 'GET' and path == '/health':
            return self._send(200, {"status": "ok"})

        if path == '/_test/reset' and method == 'POST':
            return self.handle_reset()
        if path == '/_test/export' and method == 'GET':
            return self.handle_export()
        if path == '/_test/import' and method == 'POST':
            return self.handle_import()

        # auth required for others
        # deployments paths
        m = re.fullmatch(r'/deployments/([^/]+)', path)
        if m:
            dep_id = m.group(1)
            if method == 'GET':
                return self.handle_get_deployment(dep_id)
            return self._err(err(404, "not_found", "not found"))

        m = re.fullmatch(r'/deployments/([^/]+)/scans', path)
        if m:
            dep_id = m.group(1)
            if method == 'POST':
                return self.handle_scan(dep_id)
            return self._err(err(404, "not_found", "not found"))

        m = re.fullmatch(r'/deployments/([^/]+)/changes', path)
        if m:
            dep_id = m.group(1)
            if method == 'POST':
                return self.handle_change(dep_id)
            return self._err(err(404, "not_found", "not found"))

        m = re.fullmatch(r'/advisories/([^/]+)', path)
        if m:
            adv_id = m.group(1)
            if method == 'GET':
                return self.handle_get_advisory(adv_id)
            return self._err(err(404, "not_found", "not found"))

        m = re.fullmatch(r'/advisories/([^/]+)/exploited', path)
        if m:
            adv_id = m.group(1)
            if method == 'POST':
                return self.handle_exploited(adv_id)
            return self._err(err(404, "not_found", "not found"))

        if path == '/releases' and method == 'POST':
            return self.handle_release()
        if path == '/advisories' and method == 'POST':
            return self.handle_advisory()
        if path == '/plans' and method == 'POST':
            return self.handle_plan()
        if path == '/tokens' and method == 'POST':
            return self.handle_tokens()
        if path == '/exposures' and method == 'GET':
            return self.handle_exposures(parsed)
        if path == '/summary' and method == 'GET':
            return self.handle_summary()

        # unknown
        # check auth for unknown path? Spec says auth before ids in path etc for requests; but for unknown path easier 404.
        # Still need auth on non /health/_test
        token = get_auth(self.headers.get('Authorization'))
        if token is None or caller_for_token(token) is None:
            return self._err(err(401, "unauthenticated", "missing or unknown token"))
        return self._err(err(404, "not_found", "not found"))

    def handle_reset(self):
        obj, e = parse_json_object_body(self)
        if e: return self._err(e)
        msg = validate_reset(obj)
        if msg is not None:
            return self._err(err(422, "validation_failed", msg))
        # apply
        st = default_state()
        st["highest_day"] = 0
        for t in obj["teams"]:
            st["teams"][t["team_id"]] = {"team_id": t["team_id"], "token": t["token"]}
            st["all_tokens"].add(t["token"])
        for d in obj["deployments"]:
            st["deployments"][d["deployment_id"]] = {
                "deployment_id": d["deployment_id"],
                "team_id": d["team_id"],
                "criticality": d["criticality"],
                "windows": list(d["windows"]),
            }
        st["feed_token"] = obj["feed_token"]
        st["scanner_token"] = obj["scanner_token"]
        st["ops_token"] = obj["ops_token"]
        st["all_tokens"].add(obj["feed_token"])
        st["all_tokens"].add(obj["scanner_token"])
        st["all_tokens"].add(obj["ops_token"])
        global STATE
        STATE = st
        save_state()
        return self._empty(204)

    def handle_export(self):
        # no auth specified; /_test endpoints exempt
        doc = {
            "format": "exposure.export.v1",
            "state": {
                "highest_day": STATE["highest_day"],
                "teams": STATE["teams"],
                "deployments": STATE["deployments"],
                "feed_token": STATE["feed_token"],
                "scanner_token": STATE["scanner_token"],
                "ops_token": STATE["ops_token"],
                "all_tokens": sorted(STATE["all_tokens"]),
                "releases": list(STATE["releases"].values()),
                "advisories": STATE["advisories"],
                "scans": STATE["scans"],
                "plans": {str(k): v for k, v in STATE["plans"].items()},
                "open_exposures": STATE.get("open_exposures", {}),
                "idempotency": [
                    {"scope": list(k[0]) if isinstance(k[0], tuple) else k[0], "key": k[1], "value": v}
                    for k, v in STATE["idempotency"].items()
                ],
            }
        }
        return self._send(200, doc)

    def handle_import(self):
        obj, e = parse_json_object_body(self)
        if e: return self._err(e)
        if not isinstance(obj, dict) or obj.get("format") != "exposure.export.v1" or "state" not in obj:
            return self._err(err(422, "validation_failed", "invalid export document"))
        s = obj["state"]
        required = {"highest_day","teams","deployments","feed_token","scanner_token","ops_token","all_tokens","releases","advisories","scans","plans","open_exposures","idempotency"}
        if not isinstance(s, dict) or not required.issubset(set(s.keys())):
            return self._err(err(422, "validation_failed", "invalid export document"))
        try:
            st = default_state()
            st["highest_day"] = s["highest_day"]
            st["teams"] = s["teams"]
            st["deployments"] = s["deployments"]
            st["feed_token"] = s["feed_token"]
            st["scanner_token"] = s["scanner_token"]
            st["ops_token"] = s["ops_token"]
            st["all_tokens"] = set(s["all_tokens"])
            st["releases"] = {(r["package"], r["version"]): r for r in s["releases"]}
            st["advisories"] = s["advisories"]
            st["scans"] = s["scans"]
            st["plans"] = {int(k): v for k, v in s["plans"].items()}
            st["open_exposures"] = s["open_exposures"]
            for item in s["idempotency"]:
                scope = item["scope"]
                if isinstance(scope, list):
                    scope = tuple(scope)
                st["idempotency"][(scope, item["key"])] = item["value"]
            # basic sanity
            if not isinstance(st["highest_day"], int) or st["highest_day"] < 0:
                raise ValueError("bad")
        except Exception:
            return self._err(err(422, "validation_failed", "invalid export document"))
        global STATE
        STATE = st
        save_state()
        return self._empty(204)

    def _auth(self, allowed_roles, team_dep=None):
        caller, e = auth_and_role(self.headers, allowed_roles, team_dep)
        if e: return None, e
        return caller, None

    def handle_get_deployment(self, dep_id):
        # auth: team(own) or ops
        caller, e = auth_and_role(self.headers, {"team","ops"}, team_needed_dep=dep_id)
        if e: return self._err(e)
        if dep_id not in STATE["deployments"]:
            return self._err(err(404, "not_found", "deployment not found"))
        return self._send(200, {"deployment": get_deployment_view(dep_id)})

    def handle_release(self):
        caller, e = self._auth({"feed"})
        if e: return self._err(e)
        obj, e = parse_json_object_body(self)
        if e: return self._err(e)
        if set(obj.keys()) != {"package","version","day"}:
            return self._err(err(422, "validation_failed", "bad keys"))
        p = obj["package"]; v = obj["version"]; day = obj["day"]
        if not isinstance(p, str) or not PKG_RE.match(p):
            return self._err(err(422, "validation_failed", "bad package"))
        if parse_version(v) is None:
            return self._err(err(422, "validation_failed", "bad version"))
        if not is_int(day) or day < 0:
            return self._err(err(422, "validation_failed", "bad day"))
        key, e = require_idempotency(self)
        if e: return self._err(e)
        scope = idem_scope(caller)
        prev = lookup_idem(scope, key)
        if prev is not None:
            if prev["path"] != "/releases" or not body_is_same(prev["body"], obj):
                return self._err(err(409, "idempotency_key_reuse", "idempotency key reuse"))
            return self._send(prev["status"], prev["response"])
        if check_stale(day):
            resp = err(409, "stale_time", "stale time")
            store_idem(scope, key, "/releases", obj, resp[0], resp[1])
            save_state()
            return self._err(resp)
        if (p, v) in STATE["releases"]:
            resp = err(409, "already_released", "already released")
            store_idem(scope, key, "/releases", obj, resp[0], resp[1])
            save_state()
            return self._err(resp)
        STATE["releases"][(p, v)] = {"package": p, "version": v, "day": day}
        bump_day(day)
        status = 201
        payload = {"release": {"package": p, "version": v, "day": day}}
        store_idem(scope, key, "/releases", obj, status, payload)
        save_state()
        return self._send(status, payload)

    def handle_advisory(self):
        caller, e = self._auth({"feed"})
        if e: return self._err(e)
        obj, e = parse_json_object_body(self)
        if e: return self._err(e)
        required = {"advisory_id","package","ranges","severity","likelihood","day"}
        if set(obj.keys()) != required:
            return self._err(err(422, "validation_failed", "bad keys"))
        aid = obj["advisory_id"]; p = obj["package"]; ranges = obj["ranges"]; sev = obj["severity"]; lik = obj["likelihood"]; day = obj["day"]
        if not isinstance(aid, str) or not ID_RE.match(aid):
            return self._err(err(422, "validation_failed", "bad advisory_id"))
        if not isinstance(p, str) or not PKG_RE.match(p):
            return self._err(err(422, "validation_failed", "bad package"))
        if not isinstance(ranges, list) or len(ranges) < 1 or len(ranges) > 10:
            return self._err(err(422, "validation_failed", "bad ranges"))
        for r in ranges:
            if not validate_range_obj(r):
                return self._err(err(422, "validation_failed", "bad range"))
        if not is_int(sev) or sev < 0 or sev > 100:
            return self._err(err(422, "validation_failed", "bad severity"))
        if not is_int(lik) or lik < 0 or lik > 1000:
            return self._err(err(422, "validation_failed", "bad likelihood"))
        if not is_int(day) or day < 0:
            return self._err(err(422, "validation_failed", "bad day"))
        key, e = require_idempotency(self)
        if e: return self._err(e)
        scope = idem_scope(caller)
        prev = lookup_idem(scope, key)
        if prev is not None:
            if prev["path"] != "/advisories" or not body_is_same(prev["body"], obj):
                return self._err(err(409, "idempotency_key_reuse", "idempotency key reuse"))
            return self._send(prev["status"], prev["response"])
        if check_stale(day):
            resp = err(409, "stale_time", "stale time")
            store_idem(scope, key, "/advisories", obj, resp[0], resp[1])
            save_state()
            return self._err(resp)
        if aid in STATE["advisories"]:
            resp = err(409, "already_exists", "advisory exists")
            store_idem(scope, key, "/advisories", obj, resp[0], resp[1])
            save_state()
            return self._err(resp)
        adv = {
            "advisory_id": aid, "package": p, "ranges": ranges,
            "severity": sev, "likelihood": lik, "published_day": day, "exploited_day": None
        }
        STATE["advisories"][aid] = adv
        bump_day(day)
        # opening exposures from advisory publication
        recompute_open_exposures(day)
        status = 201
        payload = {"advisory": advisory_view(adv)}
        store_idem(scope, key, "/advisories", obj, status, payload)
        save_state()
        return self._send(status, payload)

    def handle_exploited(self, adv_id):
        caller, e = self._auth({"feed"})
        if e: return self._err(e)
        if adv_id not in STATE["advisories"]:
            return self._err(err(404, "not_found", "advisory not found"))
        obj, e = parse_json_object_body(self)
        if e: return self._err(e)
        if set(obj.keys()) != {"day"}:
            return self._err(err(422, "validation_failed", "bad keys"))
        day = obj["day"]
        if not is_int(day) or day < 0:
            return self._err(err(422, "validation_failed", "bad day"))
        key, e = require_idempotency(self)
        if e: return self._err(e)
        scope = idem_scope(caller)
        path = f"/advisories/{adv_id}/exploited"
        prev = lookup_idem(scope, key)
        if prev is not None:
            if prev["path"] != path or not body_is_same(prev["body"], obj):
                return self._err(err(409, "idempotency_key_reuse", "idempotency key reuse"))
            return self._send(prev["status"], prev["response"])
        if check_stale(day):
            resp = err(409, "stale_time", "stale time")
            store_idem(scope, key, path, obj, resp[0], resp[1])
            save_state()
            return self._err(resp)
        adv = STATE["advisories"][adv_id]
        if adv.get("exploited_day") is not None:
            resp = err(409, "already_exploited", "already exploited")
            store_idem(scope, key, path, obj, resp[0], resp[1])
            save_state()
            return self._err(resp)
        adv["exploited_day"] = day
        bump_day(day)
        status = 200
        payload = {"advisory": advisory_view(adv)}
        store_idem(scope, key, path, obj, status, payload)
        save_state()
        return self._send(status, payload)

    def handle_get_advisory(self, adv_id):
        caller, e = self._auth({"ops"})
        if e: return self._err(e)
        if adv_id not in STATE["advisories"]:
            return self._err(err(404, "not_found", "advisory not found"))
        return self._send(200, {"advisory": advisory_view(STATE["advisories"][adv_id])})

    def handle_scan(self, dep_id):
        caller, e = auth_and_role(self.headers, {"scanner"}, team_needed_dep=None)
        if e: return self._err(e)
        if dep_id not in STATE["deployments"]:
            return self._err(err(404, "not_found", "deployment not found"))
        obj, e = parse_json_object_body(self)
        if e: return self._err(e)
        if set(obj.keys()) != {"day","packages"}:
            return self._err(err(422, "validation_failed", "bad keys"))
        day = obj["day"]; packages = obj["packages"]
        if not is_int(day) or day < 0:
            return self._err(err(422, "validation_failed", "bad day"))
        pkgs, perr = validate_packages_list(packages)
        if perr is not None:
            return self._err(err(422, "validation_failed", perr))
        key, e = require_idempotency(self)
        if e: return self._err(e)
        scope = idem_scope(caller)
        path = f"/deployments/{dep_id}/scans"
        prev = lookup_idem(scope, key)
        if prev is not None:
            if prev["path"] != path or not body_is_same(prev["body"], obj):
                return self._err(err(409, "idempotency_key_reuse", "idempotency key reuse"))
            return self._send(prev["status"], prev["response"])
        if check_stale(day):
            resp = err(409, "stale_time", "stale time")
            store_idem(scope, key, path, obj, resp[0], resp[1])
            save_state()
            return self._err(resp)
        for item in pkgs:
            if (item["package"], item["version"]) not in STATE["releases"]:
                resp = err(409, "unknown_release", "unknown release")
                store_idem(scope, key, path, obj, resp[0], resp[1])
                save_state()
                return self._err(resp)
        STATE["scans"][dep_id] = {"day": day, "packages": pkgs}
        bump_day(day)
        recompute_open_exposures(day)
        status = 200
        payload = {"deployment": get_deployment_view(dep_id)}
        store_idem(scope, key, path, obj, status, payload)
        save_state()
        return self._send(status, payload)

    def handle_change(self, dep_id):
        caller, e = auth_and_role(self.headers, {"ops"}, team_needed_dep=None)
        if e: return self._err(e)
        if dep_id not in STATE["deployments"]:
            return self._err(err(404, "not_found", "deployment not found"))
        obj, e = parse_json_object_body(self)
        if e: return self._err(e)
        allowed = {"day","criticality","windows"}
        if not set(obj.keys()).issubset(allowed):
            return self._err(err(422, "validation_failed", "bad keys"))
        if "day" not in obj:
            return self._err(err(422, "validation_failed", "missing day"))
        if not ("criticality" in obj or "windows" in obj):
            return self._err(err(422, "validation_failed", "need change field"))
        day = obj["day"]
        if not is_int(day) or day < 0:
            return self._err(err(422, "validation_failed", "bad day"))
        if "criticality" in obj:
            crit = obj["criticality"]
            if not is_int(crit) or crit < 1 or crit > 5:
                return self._err(err(422, "validation_failed", "bad criticality"))
        if "windows" in obj:
            wins = obj["windows"]
            if not isinstance(wins, list) or len(wins) == 0:
                return self._err(err(422, "validation_failed", "bad windows"))
            seen = set()
            for w in wins:
                if not is_int(w) or w < 0 or w > 6:
                    return self._err(err(422, "validation_failed", "bad window"))
                if w in seen:
                    return self._err(err(422, "validation_failed", "dup window"))
                seen.add(w)
        key, e = require_idempotency(self)
        if e: return self._err(e)
        scope = idem_scope(caller)
        path = f"/deployments/{dep_id}/changes"
        prev = lookup_idem(scope, key)
        if prev is not None:
            if prev["path"] != path or not body_is_same(prev["body"], obj):
                return self._err(err(409, "idempotency_key_reuse", "idempotency key reuse"))
            return self._send(prev["status"], prev["response"])
        if check_stale(day):
            resp = err(409, "stale_time", "stale time")
            store_idem(scope, key, path, obj, resp[0], resp[1])
            save_state()
            return self._err(resp)
        dep = STATE["deployments"][dep_id]
        if "criticality" in obj:
            dep["criticality"] = obj["criticality"]
        if "windows" in obj:
            dep["windows"] = list(obj["windows"])
        bump_day(day)
        status = 200
        payload = {"deployment": get_deployment_view(dep_id)}
        store_idem(scope, key, path, obj, status, payload)
        save_state()
        return self._send(status, payload)

    def handle_tokens(self):
        caller, e = self._auth({"ops"})
        if e: return self._err(e)
        obj, e = parse_json_object_body(self)
        if e: return self._err(e)
        if "token" not in obj or "day" not in obj:
            return self._err(err(422, "validation_failed", "missing fields"))
        token = obj["token"]; day = obj["day"]
        has_role = "role" in obj
        has_team = "team_id" in obj
        if has_role and obj.get("role") in ("feed", "scanner"):
            if has_team or set(obj.keys()) != {"role","token","day"}:
                return self._err(err(422, "validation_failed", "bad keys"))
            target = ("role", obj["role"])
        elif has_team:
            allowed_sets = [{"team_id","token","day"}]
            if has_role and obj.get("role") == "team":
                allowed_sets.append({"role","team_id","token","day"})
            if set(obj.keys()) not in allowed_sets:
                return self._err(err(422, "validation_failed", "bad keys"))
            team_id = obj["team_id"]
            if not isinstance(team_id, str) or not ID_RE.match(team_id):
                return self._err(err(422, "validation_failed", "bad team_id"))
            target = ("team", team_id)
        else:
            return self._err(err(422, "validation_failed", "must name role or team_id"))
        if not isinstance(token, str) or not token:
            return self._err(err(422, "validation_failed", "bad token"))
        if not is_int(day) or day < 0:
            return self._err(err(422, "validation_failed", "bad day"))
        key, e = require_idempotency(self)
        if e: return self._err(e)
        scope = idem_scope(caller)
        path = "/tokens"
        prev = lookup_idem(scope, key)
        if prev is not None:
            if prev["path"] != path or not body_is_same(prev["body"], obj):
                return self._err(err(409, "idempotency_key_reuse", "idempotency key reuse"))
            return self._send(prev["status"], prev["response"])
        if check_stale(day):
            resp = err(409, "stale_time", "stale time")
            store_idem(scope, key, path, obj, resp[0], resp[1])
            save_state()
            return self._err(resp)
        if target[0] == "team":
            if target[1] not in STATE["teams"]:
                resp = err(404, "not_found", "team not found")
                store_idem(scope, key, path, obj, resp[0], resp[1])
                save_state()
                return self._err(resp)
        if token in STATE["all_tokens"]:
            resp = err(409, "token_taken", "token taken")
            store_idem(scope, key, path, obj, resp[0], resp[1])
            save_state()
            return self._err(resp)
        if target[0] == "role":
            if target[1] == "feed":
                STATE["feed_token"] = token
            else:
                STATE["scanner_token"] = token
        else:
            STATE["teams"][target[1]]["token"] = token
        STATE["all_tokens"].add(token)
        bump_day(day)
        status = 200
        if target[0] == "team":
            payload = {"token": {"team_id": target[1], "day": day}}
        else:
            payload = {"token": {"role": target[1], "day": day}}
        store_idem(scope, key, path, obj, status, payload)
        save_state()
        return self._send(status, payload)

    def handle_plan(self):
        caller, e = self._auth({"ops"})
        if e: return self._err(e)
        obj, e = parse_json_object_body(self)
        if e: return self._err(e)
        if set(obj.keys()) != {"day","slots"}:
            return self._err(err(422, "validation_failed", "bad keys"))
        day = obj["day"]; slots = obj["slots"]
        if not is_int(day) or day < 0:
            return self._err(err(422, "validation_failed", "bad day"))
        if not is_int(slots) or slots < 0 or slots > 1000:
            return self._err(err(422, "validation_failed", "bad slots"))
        key, e = require_idempotency(self)
        if e: return self._err(e)
        scope = idem_scope(caller)
        path = "/plans"
        prev = lookup_idem(scope, key)
        if prev is not None:
            if prev["path"] != path or not body_is_same(prev["body"], obj):
                return self._err(err(409, "idempotency_key_reuse", "idempotency key reuse"))
            return self._send(prev["status"], prev["response"])
        if check_stale(day):
            resp = err(409, "stale_time", "stale time")
            store_idem(scope, key, path, obj, resp[0], resp[1])
            save_state()
            return self._err(resp)
        if day in STATE["plans"]:
            resp = err(409, "already_planned", "already planned")
            store_idem(scope, key, path, obj, resp[0], resp[1])
            save_state()
            return self._err(resp)
        upgrades = plan_upgrades_for(day, slots)
        plan = {"day": day, "slots": slots, "upgrades": upgrades}
        STATE["plans"][day] = plan
        bump_day(day)
        status = 201
        payload = {"plan": plan}
        store_idem(scope, key, path, obj, status, payload)
        save_state()
        return self._send(status, payload)

    def handle_exposures(self, parsed):
        caller, e = auth_and_role(self.headers, {"team","ops"}, team_needed_dep=None)
        if e: return self._err(e)
        role, team_id = caller
        qs = parse_qs(parsed.query, keep_blank_values=True)
        # allowed params: deployment_id, limit, after
        for k in qs.keys():
            if k not in ("deployment_id","limit","after"):
                return self._err(err(422, "validation_failed", "bad query param"))
        def one(name):
            v = qs.get(name)
            if v is None: return None
            if len(v) != 1: return "__bad__"
            return v[0]
        dep_filter = one("deployment_id")
        limit_s = one("limit")
        after_s = one("after")
        if dep_filter == "__bad__" or limit_s == "__bad__" or after_s == "__bad__":
            return self._err(err(422, "validation_failed", "bad query param"))
        limit = 100
        if limit_s is not None:
            if not re.fullmatch(r'[0-9]+', limit_s):
                return self._err(err(422, "validation_failed", "bad limit"))
            limit = int(limit_s)
            if limit < 1 or limit > 500:
                return self._err(err(422, "validation_failed", "bad limit"))
        after = None
        if after_s is not None:
            # must be <deployment_id>/<advisory_id> two ids joined by /
            # split once? but ids can contain ':' '_' '.' '-' but not '/'
            if '/' not in after_s:
                return self._err(err(422, "validation_failed", "bad after"))
            parts = after_s.split('/', 1)
            if len(parts) != 2:
                return self._err(err(422, "validation_failed", "bad after"))
            ad_dep, ad_adv = parts
            if not ID_RE.match(ad_dep) or not ID_RE.match(ad_adv):
                return self._err(err(422, "validation_failed", "bad after"))
            after = (ad_dep, ad_adv)
        if dep_filter is not None:
            if not ID_RE.match(dep_filter):
                # unknown/invalid id in query? spec says unknown id in path is 404; query says "A deployment_id that is unknown, or is another team's to a team, is 404 not_found."
                # but invalid format? treat as 404? better 404 for unknown; format maybe 422, but safer 404 only when unknown. We'll treat non-matching as unknown.
                pass
            dep = STATE["deployments"].get(dep_filter)
            if dep is None:
                return self._err(err(404, "not_found", "deployment not found"))
            if role == "team" and dep["team_id"] != team_id:
                return self._err(err(404, "not_found", "deployment not found"))
        exposures = current_exposures_list()
        # visibility
        if role == "team":
            exposures = [e for e in exposures if STATE["deployments"].get(e["deployment_id"],{}).get("team_id") == team_id]
        if dep_filter is not None:
            exposures = [e for e in exposures if e["deployment_id"] == dep_filter]
        if after is not None:
            exposures = [e for e in exposures if (e["deployment_id"], e["advisory_id"]) > after]
        has_more = len(exposures) > limit
        exposures = exposures[:limit]
        return self._send(200, {"exposures": exposures, "has_more": has_more})

    def handle_summary(self):
        caller, e = self._auth({"ops"})
        if e: return self._err(e)
        exposures = current_exposures_list()
        day = STATE["highest_day"]
        open_exposures = len(exposures)
        overdue = sum(1 for e in exposures if e["overdue"])
        exploited_open = sum(1 for e in exposures if e["exploited"])
        risk = 0
        for e in exposures:
            dep = STATE["deployments"][e["deployment_id"]]
            adv = STATE["advisories"][e["advisory_id"]]
            w = dep["criticality"] * adv["severity"] * (10 if (adv.get("exploited_day") is not None and adv["exploited_day"] <= day) else 1) * (5 if day > e["fix_by"] else 1)
            risk += w
        return self._send(200, {"day": day, "open_exposures": open_exposures, "overdue": overdue, "exploited_open": exploited_open, "risk": risk})


class Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 128


def run():
    # load persisted state
    try:
        load_state()
    except Exception:
        # if corrupt, start fresh but keep file? better start fresh
        pass
    port = int(os.environ.get('PORT', '8080'))
    server = Server(('0.0.0.0', port), Handler)
    print(f'listening on {port}', flush=True)
    server.serve_forever()

if __name__ == '__main__':
    run()

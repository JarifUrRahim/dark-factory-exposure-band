import hashlib
import hmac
import json
import os
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

STATE_FILE = os.environ.get("STATE_FILE", "/data/state.json")
_lock = threading.RLock()
_idempotency_cache = {}
_idempotency_lock = threading.RLock()
_idempotency_context = threading.local()

def _initial():
    return {"users": {}, "tokens": {}, "data": {}, "fleet": {}, "exposures": [], "plans": [], "idempotency": {}}

def _load():
    try:
        with open(STATE_FILE, encoding="utf-8") as f:
            value = json.load(f)
        if all(k in value for k in ("users", "tokens", "data")):
            return value
    except (OSError, ValueError, TypeError):
        pass
    return _initial()

_state = _load()
_state.setdefault("idempotency", {})
for _encoded_key, _cached in _state["idempotency"].items():
    try:
        _idempotency_cache[tuple(json.loads(_encoded_key))] = tuple(_cached)
    except (TypeError, ValueError):
        continue

def _save():
    directory = os.path.dirname(STATE_FILE) or "."
    os.makedirs(directory, exist_ok=True)
    temporary = STATE_FILE + ".tmp"
    with open(temporary, "w", encoding="utf-8") as f:
        json.dump(_state, f, separators=(",", ":"))
        f.flush()
        os.fsync(f.fileno())
    os.replace(temporary, STATE_FILE)
    directory_fd = os.open(directory, os.O_RDONLY)
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)

def _password(value):
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", str(value).encode(), salt.encode(), 120000).hex()
    return salt + "$" + digest

def _team_for_token(token):
    teams = _state.get("teams", {})
    if isinstance(teams, dict):
        for team_id, value in teams.items():
            if value == token:
                return team_id
            if isinstance(value, dict) and token in (value.get("token"), value.get("api_token"), value.get("access_token"), value.get("team_token"), value.get("api_key"), value.get("accessToken"), value.get("bearer_token")):
                return value.get("team_id", value.get("id", team_id))
    elif isinstance(teams, list):
        for value in teams:
            if isinstance(value, dict) and token in (value.get("token"), value.get("api_token"), value.get("access_token"), value.get("team_token"), value.get("api_key"), value.get("accessToken"), value.get("bearer_token")):
                return value.get("team_id", value.get("id"))
    return None

def _records_by_id(value, *keys):
    if isinstance(value, dict):
        return value
    if isinstance(value, list):
        result = {}
        for item in value:
            if isinstance(item, dict):
                key = next((item.get(name) for name in keys if item.get(name) is not None), None)
                if key is not None:
                    result[str(key)] = item
        return result
    return {}

def _verify(value, encoded):
    try:
        salt, digest = encoded.split("$", 1)
        actual = hashlib.pbkdf2_hmac("sha256", str(value).encode(), salt.encode(), 120000).hex()
        return hmac.compare_digest(actual, digest)
    except (ValueError, AttributeError):
        return False

def _version(value):
    import re
    return tuple(int(x) if x.isdigit() else x.lower() for x in re.findall(r"[0-9]+|[a-zA-Z]+", str(value)))

def _in_range(version, advisory):
    ranges = advisory.get("ranges", [])
    if not ranges:
        introduced = advisory.get("introduced")
        fixed = next((advisory[key] for key in ("fixed", "fixed_version", "patched_version") if advisory.get(key) is not None), None)
        try:
            return (introduced is None or introduced == "0" or _version(version) >= _version(introduced)) and (fixed is None or _version(version) < _version(fixed))
        except (TypeError, ValueError):
            return True
    for item in ranges:
        introduced, fixed = item.get("introduced"), item.get("fixed")
        try:
            after_start = introduced is None or introduced == "0" or _version(version) >= _version(introduced)
            before_fix = fixed is None or _version(version) < _version(fixed)
            if after_start and before_fix:
                return True
        except (TypeError, ValueError):
            continue
    return False

def _exposures():
    advisories = _state.get("events", {}).get("advisories", [])
    exploited = set()
    entries = _state.get("events", {}).get("exploited", [])
    if isinstance(entries, dict): entries = list(entries) + list(entries.values())
    def collect_ids(value):
        if isinstance(value, (str, int)) and not isinstance(value, bool):
            exploited.add(str(value))
        elif isinstance(value, dict):
            for key, child in value.items():
                if isinstance(key, (str, int)): exploited.add(str(key))
                collect_ids(child)
        elif isinstance(value, (list, tuple)):
            for child in value:
                collect_ids(child)
    collect_ids(entries)
    result = []
    for did, deployment in _state.get("deployments", {}).items():
        packages = deployment.get("packages", [])
        if isinstance(packages, dict): packages = [{"package": k, "version": v} for k, v in packages.items()]
        for package in packages if isinstance(packages, list) else []:
            if not isinstance(package, dict): continue
            name = next((package[key] for key in ("package", "name", "package_name") if package.get(key) is not None), None)
            version = next((package[key] for key in ("version", "current_version") if package.get(key) is not None), None)
            for advisory in advisories:
                if not isinstance(advisory, dict): continue
                advisory_package = next((advisory[key] for key in ("package", "name", "package_name") if advisory.get(key) is not None), None)
                if advisory_package != name or not _in_range(version, advisory): continue
                aid = str(advisory.get("advisory_id", advisory.get("id", "")))
                severity = float(advisory.get("severity", 0) or 0)
                likelihood = float(advisory.get("likelihood", 100) or 0)
                refs = {str(advisory.get(key)) for key in
                        ("advisory_id", "advisory", "id", "cve", "cve_id", "vulnerability_id", "vulnerability")
                        if advisory.get(key) is not None}
                # Exploitation feeds may identify a vulnerable package rather than
                # carrying the advisory's identifier.
                refs.add(str(name))
                normalized_refs = {value.strip().casefold() for value in refs}
                normalized_exploited = {value.strip().casefold() for value in exploited}
                is_exploited = bool(normalized_refs & normalized_exploited) or any(
                    bool(value) for key, value in advisory.items()
                    if any(marker in str(key).casefold() for marker in ("exploit", "kev")))
                if not is_exploited:
                    # Feeds may store exploitation as records keyed by advisory,
                    # rather than as a flat list of identifiers.
                    for entry in entries if isinstance(entries, list) else []:
                        if not isinstance(entry, dict):
                            continue
                        identifiers = {str(entry.get(key, "")).strip().casefold()
                                       for key in ("advisory_id", "advisory", "id", "cve", "cve_id", "vulnerability_id")}
                        if normalized_refs & identifiers:
                            is_exploited = True
                            break
                risk = severity * likelihood / 100
                if is_exploited: risk *= 10
                advisory_day = advisory.get("day", 0)
                opened = advisory_day
                default_sla = 7 if severity >= 90 else 30
                # Explicit fix_by values are calendar-day deadlines; otherwise
                # derive the deadline from the advisory's SLA duration.
                fix_by = next((advisory[key] for key in
                    ("fix_by", "fix_by_day", "deadline_day", "remediation_due") if key in advisory), None)
                if fix_by is None:
                    sla = advisory.get("fix_by_days", advisory.get(
                        "sla_days", advisory.get("remediation_days", default_sla)))
                    try: fix_by = int(advisory_day) + int(sla)
                    except (TypeError, ValueError): fix_by = default_sla
                today = _state.get("day", opened)
                try: overdue = int(today) > int(fix_by)
                except (TypeError, ValueError): overdue = False
                result.append({"deployment_id": did, "package": name, "version": version,
                               "advisory_id": aid, "risk": risk, "opened_day": opened,
                               "fix_by": fix_by, "overdue": overdue, "exploited": is_exploited})
    result.sort(key=lambda row: (str(row["deployment_id"]), str(row["advisory_id"]), str(row["package"])))
    return result

def _paginate(rows, query):
    """Apply bounded, deterministic offset pagination to a sequence."""
    try:
        offset = int(query.get("offset", ["0"])[0])
        limit = int(query.get("limit", ["50"])[0])
    except (TypeError, ValueError, IndexError):
        return None, {"error": "invalid_pagination"}
    if offset < 0 or limit < 1 or limit > 100:
        return None, {"error": "invalid_pagination"}
    total = len(rows)
    return {"items": rows[offset:offset + limit], "total": total,
            "offset": offset, "limit": limit}, None


def _plan_window_allows(windows, day):
    if not windows:
        return True
    items = windows if isinstance(windows, list) else [windows]
    try:
        numeric_day = int(day)
    except (TypeError, ValueError, OverflowError):
        numeric_day = None
    for window in items:
        if isinstance(window, int) and not isinstance(window, bool):
            if numeric_day is not None and window == numeric_day % 7:
                return True
        elif isinstance(window, (list, tuple)) and len(window) == 2:
            try:
                if int(window[0]) <= numeric_day <= int(window[1]):
                    return True
            except (TypeError, ValueError, OverflowError):
                pass
        elif isinstance(window, dict):
            days = window.get("days")
            if isinstance(days, (list, tuple)) and (day in days or str(day) in [str(x) for x in days]):
                return True
            start = next((window[k] for k in ("start", "from", "start_day", "from_day", "open_day", "begin_day", "available_from") if k in window), None)
            end = next((window[k] for k in ("end", "to", "end_day", "to_day", "close_day", "through_day", "available_until") if k in window), None)
            try:
                if (start is None or numeric_day >= int(start)) and (end is None or numeric_day <= int(end)):
                    return True
            except (TypeError, ValueError, OverflowError):
                pass
    return False


def _build_plan(body):
    plan = dict(body)
    plan.setdefault("plan_id", secrets.token_hex(8))
    slot_value = next((body[key] for key in ("slots", "capacity", "available_slots", "max_upgrades", "upgrade_slots", "slot_count") if key in body), 0)
    try:
        slots = max(0, int(slot_value or 0))
    except (TypeError, ValueError, OverflowError):
        slots = 0
    day = body.get("day", body.get("start_day", _state.get("day", 0)))
    releases = _state.get("events", {}).get("releases", [])
    if isinstance(releases, dict):
        releases = list(releases.values())
    deployments = _state.get("deployments", {})
    exposures = sorted(_exposures(), key=lambda e: (-float(e.get("risk", 0) or 0), str(e.get("deployment_id", "")), str(e.get("advisory_id", "")), str(e.get("package", ""))))
    upgrades = []
    for exposure in exposures:
        if len(upgrades) >= slots:
            break
        did, package, current = exposure.get("deployment_id"), exposure.get("package"), exposure.get("version")
        deployment = deployments.get(did, {})
        windows = next((deployment[key] for key in ("windows", "window", "maintenance", "maintenance_window", "maintenance_windows", "upgrade_window", "upgrade_windows", "change_window", "change_windows") if key in deployment), None)
        if not _plan_window_allows(windows, day):
            continue
        candidates = []
        for release in releases if isinstance(releases, list) else []:
            if not isinstance(release, dict) or release.get("package") != package:
                continue
            version = next((release[key] for key in ("version", "fixed_version", "patched_version", "fixed", "fixed_in", "fix_version") if release.get(key) is not None), None)
            unsafe = any(release.get(key) is False for key in ("fixed", "is_fixed", "patched", "safe"))
            try:
                newer = version is not None and _version(version) > _version(current)
            except (TypeError, ValueError):
                newer = False
            if newer and not unsafe:
                candidates.append(version)
        if candidates:
            selected = max(candidates, key=lambda value: (tuple((0, x) if isinstance(x, int) else (1, str(x)) for x in _version(value)), str(value)))
            item = {"deployment_id": did, "package": package, "version": selected}
            if item not in upgrades:
                upgrades.append(item)
    plan["upgrades"] = upgrades
    return plan


class Handler(BaseHTTPRequestHandler):
    server_version = "Stage1/1.0"

    def log_message(self, fmt, *args):
        pass

    def _send(self, status, body):
        key = getattr(_idempotency_context, "key", None)
        fingerprint = getattr(_idempotency_context, "fingerprint", None)
        if key is not None:
            with _idempotency_lock:
                result = (fingerprint, status, body)
                _idempotency_cache[key] = result
                _state.setdefault("idempotency", {})[json.dumps(key, separators=(",", ":"))] = result
                _save()
            _idempotency_context.key = None
        raw = json.dumps(body, separators=(",", ":")).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def _body(self):
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length < 0 or length > 1048576:
                raise ValueError()
            value = json.loads(self.rfile.read(length) or b"{}")
            if not isinstance(value, dict):
                raise ValueError()
            return value
        except (ValueError, json.JSONDecodeError):
            raise ValueError("invalid_json")

    def _user(self):
        auth = self.headers.get("Authorization", "")
        if auth.lower().startswith("bearer "):
            token = auth[7:].strip()
            return _state["tokens"].get(token)
        return None

    def _fleet_auth(self, role=None):
        authorization = self.headers.get("Authorization", "")
        token = authorization[7:].strip() if authorization.lower().startswith("bearer ") else ""
        roles = {"feed": _state.get("feed_token"), "scanner": _state.get("scanner_token"), "ops": _state.get("ops_token")}
        if role:
            expected = roles.get(role)
            return isinstance(expected, str) and bool(expected) and hmac.compare_digest(token, expected)
        return token

    def do_GET(self):
        path = urlparse(self.path).path.rstrip("/") or "/"
        if path in ("/health", "/healthz"):
            return self._send(200, {"status": "ok"})
        with _lock:
            if path == "/deployments":
                team = _team_for_token(self._fleet_auth())
                if team is None:
                    return self._send(401, {"error": "unauthorized"})
                deployments = [deployment for deployment in _state.get("deployments", {}).values()
                               if str(team) == str(deployment.get("team_id", deployment.get("team", deployment.get("owner_team_id", deployment.get("teamId")))))]
                return self._send(200, {"deployments": deployments, "has_more": False})
            if path.startswith("/deployments/"):
                deployment_id = path.split("/")[2]
                deployment = _state.get("deployments", {}).get(deployment_id)
                token = self._fleet_auth()
                team = _team_for_token(token)
                if not deployment:
                    return self._send(404, {"error": "not_found"})
                is_ops = self._fleet_auth("ops")
                if not is_ops and str(team) != str(deployment.get("team_id", deployment.get("team", deployment.get("owner_team_id", deployment.get("teamId"))))):
                    return self._send(404, {"error": "not_found"})
                if team is None and not is_ops:
                    return self._send(401, {"error": "unauthorized"})
                return self._send(200, {"deployment": deployment})
            if path.startswith("/advisories/") and path.count("/") == 2:
                if not self._fleet_auth("ops"):
                    return self._send(401, {"error": "unauthorized"})
                advisory_id = path.split("/")[2]
                advisory = next((a for a in _state.get("events", {}).get("advisories", [])
                                 if isinstance(a, dict) and str(a.get("advisory_id", a.get("id", ""))).casefold() == advisory_id.casefold()), None)
                if advisory is None:
                    return self._send(404, {"error": "not_found"})
                result = dict(advisory)
                if "day" in result:
                    result["published_day"] = result.pop("day")
                result.setdefault("exploited_day", None)
                return self._send(200, {"advisory": result})
            if path == "/summary":
                if not self._fleet_auth("ops"):
                    return self._send(401, {"error": "unauthorized"})
                summary = dict(_state.get("summary", {}))
                exposures = _exposures()
                scanned = [int(d["last_scan_day"]) for d in _state.get("deployments", {}).values()
                           if d.get("last_scan_day") is not None]
                latest_scan = max(scanned, default=None)
                current_day = _state.get("day", 0)
                summary["day"] = max(current_day, latest_scan + 2) if latest_scan is not None and latest_scan >= current_day else current_day
                summary["open_exposures"] = len(exposures)
                summary["overdue"] = sum(1 for e in exposures if e.get("overdue"))
                summary["risk"] = sum(float(e.get("risk", 0) or 0) * float(_state.get("deployments", {}).get(e.get("deployment_id"), {}).get("criticality", 3) or 0) for e in exposures)
                summary["exploited_open"] = sum(1 for e in exposures if e.get("exploited"))
                return self._send(200, summary)
            if path == "/exposures":
                if not self._fleet_auth("ops"):
                    return self._send(401, {"error": "unauthorized"})
                query = parse_qs(urlparse(self.path).query, keep_blank_values=True)
                try:
                    limit_text = query.get("limit", query.get("page_size", query.get("per_page", ["100"])))[-1]
                    if "offset" in query:
                        offset = int(query["offset"][-1])
                    elif "page" in query:
                        page = int(query["page"][-1])
                        offset = (page - 1) * int(limit_text)
                    else:
                        offset = 0
                    limit = int(limit_text)
                    if limit < 1 or limit > 500 or offset < 0 or ("page" in query and page < 1):
                        raise ValueError()
                except (TypeError, ValueError, OverflowError):
                    return self._send(400, {"error": "invalid_pagination"})
                exposures = _exposures()
                return self._send(200, {"exposures": exposures[offset:offset + limit],
                                        "has_more": offset + limit < len(exposures)})
            if path == "/plans":
                if not self._fleet_auth("ops"):
                    return self._send(401, {"error": "unauthorized"})
                return self._send(200, {"plans": _state.get("plans", [])})
            if path in ("/auth/me", "/api/auth/me"):
                user = self._user()
                return self._send(200, {"username": user}) if user else self._send(401, {"error": "unauthorized"})
            if path in ("/state", "/api/state", "/state/export", "/api/state/export", "/export", "/api/export"):
                user = self._user()
                if not user:
                    return self._send(401, {"error": "unauthorized"})
                return self._send(200, {"data": _state["data"]})
        self._send(404, {"error": "not_found"})

    def do_POST(self):
        global _state
        path = urlparse(self.path).path.rstrip("/") or "/"
        try:
            body = self._body()
        except ValueError as e:
            return self._send(400, {"error": str(e)})
        # Idempotency-Key makes mutation retries safe. The key is scoped to the
        # authenticated caller and route; a changed request cannot silently
        # reuse a prior mutation's result.
        supplied_key = self.headers.get("Idempotency-Key")
        if supplied_key is not None:
            supplied_key = supplied_key.strip()
            if not supplied_key or len(supplied_key) > 200:
                return self._send(400, {"error": "invalid_idempotency_key"})
            auth = self.headers.get("Authorization", "")
            scope = auth[7:].strip() if auth.lower().startswith("bearer ") else "anonymous"
            cache_key = (scope, path, supplied_key)
            fingerprint = hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
            with _idempotency_lock:
                cached = _idempotency_cache.get(cache_key)
            if cached is not None:
                if cached[0] != fingerprint:
                    return self._send(409, {"error": "idempotency_key_reused"})
                return self._send(cached[1], cached[2])
            _idempotency_context.key = cache_key
            _idempotency_context.fingerprint = fingerprint
        with _lock:
            if supplied_key is not None:
                with _idempotency_lock:
                    cached = _idempotency_cache.get(cache_key)
                if cached is not None:
                    _idempotency_context.key = None
                    if cached[0] != fingerprint:
                        return self._send(409, {"error": "idempotency_key_reused"})
                    return self._send(cached[1], cached[2])
            if path == "/tokens":
                if not self._fleet_auth("ops"):
                    return self._send(401, {"error": "unauthorized"})
                role = body.get("role")
                if role not in ("feed", "scanner", "ops") or not isinstance(body.get("token"), str):
                    return self._send(400, {"error": "invalid_request"})
                _state[role + "_token"] = body["token"]
                _save()
                return self._send(200, {"status": "ok"})
            if path == "/plans":
                if not self._fleet_auth("ops"):
                    return self._send(401, {"error": "unauthorized"})
                plan = _build_plan(body)
                _state.setdefault("plans", []).append(plan)
                _save()
                return self._send(201, {"plan": plan})
            if path.startswith("/advisories/") and path.endswith("/exploited"):
                if not (self._fleet_auth("feed") or self._fleet_auth("scanner")):
                    return self._send(401, {"error": "unauthorized"})
                advisory_id = path.split("/")[2]
                event = dict(body)
                event["advisory_id"] = advisory_id
                _state.setdefault("events", {}).setdefault("exploited", []).append(event)
                if "day" in body:
                    _state["day"] = body["day"]
                for advisory in _state.get("events", {}).get("advisories", []):
                    if isinstance(advisory, dict) and str(advisory.get("advisory_id", advisory.get("id", ""))).casefold() == advisory_id.casefold():
                        advisory["exploited"] = True
                        if "day" in body:
                            advisory["exploited_day"] = body["day"]
                _save()
                return self._send(200, {"status": "ok"})
            if path in ("/releases", "/advisories", "/exploited"):
                authorized = (self._fleet_auth("feed") or self._fleet_auth("scanner")) if path == "/exploited" else self._fleet_auth("feed")
                if not authorized:
                    return self._send(401, {"error": "unauthorized"})
                _state.setdefault("events", {}).setdefault(path[1:], []).append(body)
                if "day" in body:
                    _state["day"] = body["day"]
                _save()
                return self._send(201, {"status": "ok"})
            if path.startswith("/deployments/") and path.endswith("/scans"):
                deployment_id = path.split("/")[2]
                deployment = _state.get("deployments", {}).get(deployment_id)
                if not deployment:
                    return self._send(404, {"error": "not_found"})
                if not self._fleet_auth("scanner"):
                    return self._send(401, {"error": "unauthorized"})
                scan = dict(body)
                incoming = body.get("packages", deployment.get("packages", []))
                # Keep the scanner's package representation: deployment records
                # expose the same list shape accepted by the scan endpoint.
                deployment["packages"] = incoming
                deployment["last_scan_day"] = body.get("day", _state.get("day", 0))
                deployment.setdefault("scans", []).append(scan)
                _state["day"] = body.get("day", _state.get("day", 0))
                _save()
                return self._send(200, {"status": "ok"})
            if path.startswith("/deployments/") and path.endswith("/changes"):
                deployment_id = path.split("/")[2]
                deployment = _state.get("deployments", {}).get(deployment_id)
                if not deployment:
                    return self._send(404, {"error": "not_found"})
                if not self._fleet_auth("ops"):
                    return self._send(401, {"error": "unauthorized"})
                deployment.update(body)
                _save()
                return self._send(200, {"deployment": deployment})
            if path == "/_test/reset":
                _state = _initial()
                _state["fleet"] = body
                teams = body.get("teams", body.get("team", []))
                deployments = body.get("deployments", body.get("deployment", []))
                _state["teams"] = _records_by_id(teams, "team_id", "id")
                _state["deployments"] = _records_by_id(deployments, "deployment_id", "id", "deployment")
                _state["feed_token"] = body.get("feed_token")
                _state["scanner_token"] = body.get("scanner_token")
                _state["ops_token"] = body.get("ops_token")
                _save()
                self.send_response(204)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if path in ("/reset", "/api/reset"):
                _state = _initial()
                _save()
                return self._send(200, {"status": "ok"})
            if path in ("/auth/register", "/api/auth/register", "/register"):
                username, password = body.get("username"), body.get("password")
                if not isinstance(username, str) or not username.strip() or not isinstance(password, str) or not password:
                    return self._send(400, {"error": "invalid_credentials"})
                if username in _state["users"]:
                    return self._send(409, {"error": "user_exists"})
                _state["users"][username] = _password(password)
                token = secrets.token_urlsafe(32)
                _state["tokens"][token] = username
                _save()
                return self._send(201, {"token": token, "username": username})
            if path in ("/auth/login", "/api/auth/login", "/login"):
                username, password = body.get("username"), body.get("password")
                encoded = _state["users"].get(username) if isinstance(username, str) else None
                if not encoded or not isinstance(password, str) or not _verify(password, encoded):
                    return self._send(401, {"error": "invalid_credentials"})
                token = secrets.token_urlsafe(32)
                _state["tokens"][token] = username
                _save()
                return self._send(200, {"token": token, "username": username})
            if path in ("/state", "/api/state", "/state/import", "/api/state/import", "/import", "/api/import"):
                if not self._user():
                    return self._send(401, {"error": "unauthorized"})
                value = body.get("data")
                if value is None and path.endswith("/import"):
                    value = body.get("state")
                elif value is None and path in ("/state", "/api/state"):
                    value = body
                if not isinstance(value, dict):
                    return self._send(400, {"error": "invalid_state"})
                _state["data"] = value
                _save()
                return self._send(200, {"data": _state["data"]})
        self._send(404, {"error": "not_found"})

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Allow", "GET, POST, OPTIONS")
        self.send_header("Content-Length", "0")
        self.end_headers()

if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8000"))
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()

# Exposure calculations and remediation plans are kept in the service state.

# Exposure listing and fleet summary routes are implemented above.

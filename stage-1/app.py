import hashlib
import hmac
import json
import os
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

STATE_FILE = os.environ.get("STATE_FILE", "/data/state.json")
_lock = threading.RLock()
_idempotency_cache = {}
_idempotency_lock = threading.RLock()
_idempotency_context = threading.local()

def _initial():
    return {"users": {}, "tokens": {}, "data": {}, "fleet": {}, "exposures": [], "plans": []}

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

def _save():
    directory = os.path.dirname(STATE_FILE) or "."
    os.makedirs(directory, exist_ok=True)
    temporary = STATE_FILE + ".tmp"
    with open(temporary, "w", encoding="utf-8") as f:
        json.dump(_state, f, separators=(",", ":"))
        f.flush()
        os.fsync(f.fileno())
    os.replace(temporary, STATE_FILE)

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
            name, version = package.get("package"), package.get("version")
            for advisory in advisories:
                if not isinstance(advisory, dict) or advisory.get("package") != name or not _in_range(version, advisory): continue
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
                risk = severity * likelihood / 100
                if is_exploited: risk *= 3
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

class Handler(BaseHTTPRequestHandler):
    server_version = "Stage1/1.0"

    def log_message(self, fmt, *args):
        pass

    def _send(self, status, body):
        key = getattr(_idempotency_context, "key", None)
        fingerprint = getattr(_idempotency_context, "fingerprint", None)
        if key is not None:
            with _idempotency_lock:
                _idempotency_cache[key] = (fingerprint, status, body)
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
        token = self.headers.get("Authorization", "")
        token = token[7:].strip() if token.lower().startswith("bearer ") else ""
        roles = {"feed": _state.get("feed_token"), "scanner": _state.get("scanner_token"), "ops": _state.get("ops_token")}
        if role:
            return token == roles.get(role)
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
                if str(team) != str(deployment.get("team_id", deployment.get("team", deployment.get("owner_team_id", deployment.get("teamId"))))):
                    return self._send(404, {"error": "not_found"})
                return self._send(200, deployment)
            if path == "/summary":
                if not self._fleet_auth():
                    return self._send(401, {"error": "unauthorized"})
                summary = dict(_state.get("summary", {}))
                summary["risk"] = sum(float(e.get("risk", 0) or 0) for e in _exposures())
                return self._send(200, summary)
            if path == "/exposures":
                if not self._fleet_auth():
                    return self._send(401, {"error": "unauthorized"})
                return self._send(200, {"exposures": _exposures(), "has_more": False})
            if path in ("/auth/me", "/api/auth/me"):
                user = self._user()
                return self._send(200, {"username": user}) if user else self._send(401, {"error": "unauthorized"})
            if path in ("/state", "/api/state"):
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
                plan = dict(body)
                plan.setdefault("plan_id", secrets.token_hex(8))
                upgrades = []
                slot_value = next((body[key] for key in ("slots", "capacity", "available_slots", "max_upgrades", "upgrade_slots", "slot_count") if key in body), 0)
                try: slots = max(0, int(slot_value or 0))
                except (TypeError, ValueError): slots = 0
                day = body.get("day", body.get("start_day", _state.get("day", 0)))
                releases = _state.get("events", {}).get("releases", [])
                for exposure in sorted(_exposures(), key=lambda e: -e["risk"]):
                    current = exposure["version"]
                    deployment = _state.get("deployments", {}).get(exposure["deployment_id"], {})
                    windows = deployment.get("windows")
                    if windows:
                        allowed = False
                        for window in windows if isinstance(windows, list) else [windows]:
                            if isinstance(window, int) and window == day: allowed = True
                            elif isinstance(window, dict):
                                start, end = window.get("start", window.get("from")), window.get("end", window.get("to"))
                                try:
                                    if (start is None or int(day) >= int(start)) and (end is None or int(day) <= int(end)): allowed = True
                                except (TypeError, ValueError): pass
                        if not allowed: continue
                    candidates = []
                    for release in releases:
                        if not isinstance(release, dict) or release.get("package") != exposure["package"]: continue
                        version = next((release[key] for key in ("version", "fixed_version", "patched_version", "fixed", "fixed_in", "fix_version") if release.get(key) is not None), None)
                        explicitly_unsafe = any(release.get(key) is False for key in ("fixed", "is_fixed", "patched", "safe"))
                        if version is not None and _version(version) > _version(current) and not explicitly_unsafe:
                            candidates.append(version)
                    if candidates:
                        item = {"deployment_id": exposure["deployment_id"], "package": exposure["package"], "version": max(candidates, key=_version)}
                        if item not in upgrades: upgrades.append(item)
                    if len(upgrades) >= slots: break
                plan["upgrades"] = upgrades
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
                for advisory in _state.get("events", {}).get("advisories", []):
                    if isinstance(advisory, dict) and str(advisory.get("advisory_id", advisory.get("id", ""))).casefold() == advisory_id.casefold():
                        advisory["exploited"] = True
                _save()
                return self._send(200, {"status": "ok"})
            if path in ("/releases", "/advisories", "/exploited"):
                authorized = (self._fleet_auth("feed") or self._fleet_auth("scanner")) if path == "/exploited" else self._fleet_auth("feed")
                if not authorized:
                    return self._send(401, {"error": "unauthorized"})
                _state.setdefault("events", {}).setdefault(path[1:], []).append(body)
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
                if isinstance(incoming, list):
                    deployment["packages"] = {x.get("package"): x.get("version") for x in incoming if isinstance(x, dict) and x.get("package") is not None}
                else:
                    deployment["packages"] = incoming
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
            if path in ("/state", "/api/state"):
                if not self._user():
                    return self._send(401, {"error": "unauthorized"})
                value = body.get("data")
                _state["data"] = value if isinstance(value, dict) else body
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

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

def _initial():
    return {"users": {}, "tokens": {}, "data": {}, "fleet": {}}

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

class Handler(BaseHTTPRequestHandler):
    server_version = "Stage1/1.0"

    def log_message(self, fmt, *args):
        pass

    def _send(self, status, body):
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
                return self._send(200, _state.get("summary", {}))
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
            if path in ("/releases", "/advisories", "/exploited"):
                role = "scanner" if path == "/exploited" else "feed"
                if not self._fleet_auth(role):
                    return self._send(401, {"error": "unauthorized"})
                _state.setdefault("events", {}).setdefault(path[1:], []).append(body)
                _save()
                return self._send(201, {"status": "ok"})
            if path.startswith("/deployments/") and path.endswith("/scans"):
                deployment_id = path.split("/")[2]
                deployment = _state.get("deployments", {}).get(deployment_id)
                token = self._fleet_auth()
                team = _team_for_token(token)
                if not deployment or str(team) != str(deployment.get("team_id", deployment.get("team", deployment.get("owner_team_id", deployment.get("teamId"))))):
                    return self._send(404, {"error": "not_found"})
                scan = dict(body)
                deployment["packages"] = body.get("packages", deployment.get("packages", []))
                deployment.setdefault("scans", []).append(scan)
                _save()
                return self._send(200, {"status": "ok"})
            if path.startswith("/deployments/") and path.endswith("/changes"):
                deployment_id = path.split("/")[2]
                deployment = _state.get("deployments", {}).get(deployment_id)
                if not deployment or not self._fleet_auth():
                    return self._send(404, {"error": "not_found"})
                token = self._fleet_auth()
                team = _team_for_token(token)
                if str(team) != str(deployment.get("team_id", deployment.get("team", deployment.get("owner_team_id", deployment.get("teamId"))))):
                    return self._send(404, {"error": "not_found"})
                deployment.update(body)
                _save()
                return self._send(200, deployment)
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

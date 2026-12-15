"""Two independent loopback web services, selected by private role-specific config."""
import hashlib
import hmac
import json
import secrets
import socket
import subprocess
import sys
import threading
import time
from html import escape
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, quote, urlsplit

from jobs import Jobs, KEY, LIMIT, TERM
from protocol import RemoteError, api, discover, encode, nonce, sign

STYLE = """
*{box-sizing:border-box}html{background:#f5f3ed;color:#1d3430;font:16px/1.55 system-ui,sans-serif}
body{max-width:780px;margin:auto;padding:32px 24px}header{display:flex;justify-content:space-between;
align-items:center;border-bottom:1px solid #b9c4bc;padding-bottom:14px}header strong{letter-spacing:.03em}
h1{font:clamp(32px,5vw,52px)/1.08 Georgia,serif;margin:32px 0 12px}h2{font:23px Georgia,serif;margin:0 0 8px}
article{background:white;border:1px solid #cbd2c9;border-radius:10px;padding:22px;margin:18px 0}
p{margin:8px 0 14px}button,.button{background:#174c41;color:white;padding:10px 16px;border-radius:6px;
border:0;font:inherit;cursor:pointer}input,select{display:block;font:inherit;margin:4px 0 14px;padding:8px;
width:100%;border:1px solid #788e82;border-radius:4px}a{color:#174c41}small{overflow-wrap:anywhere}
.state{color:#154f41;font-weight:650}.danger{background:#903d31}.quiet{font-size:14px;color:#52655d}
.row{display:flex;gap:10px;flex-wrap:wrap;align-items:center}.row form{margin:0}
.review-item{border-top:1px solid #e2e6df;padding-top:10px;margin-top:10px}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12.5px}
"""
# Fragments keep proofs out of request logs and referrers. Only same-origin forms carry session CSRF.
BRIDGE = """<script>
const packet = location.hash.slice(1);
if(packet) { sessionStorage.setItem('pending',decodeURIComponent(packet));history.replaceState(null,'',location.pathname); }
location.replace('/');
</script>"""
RESUME = """<script>const pending=sessionStorage.getItem('pending');if(pending){
sessionStorage.removeItem('pending');document.getElementById('packet').value=pending;
document.getElementById('resume').submit();}</script>"""


def fmt_ts(ts):
    return time.strftime("%H:%M:%S", time.localtime(ts))


class Web(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, body, code=200, headers=None):
        self.send_response(code)
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        peer = self.cfg["wallet_ui"] if self.app else self.cfg["app_origin"]
        self.send_header(
            "Content-Security-Policy",
            f"default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; form-action 'self' {peer}; frame-ancestors 'none'; base-uri 'none'",
        )
        if self.new_cookie:
            self.send_header("Set-Cookie", f"{self.cookie_name}={self.sid}; Path=/; HttpOnly; SameSite=Lax")
        self.end_headers()
        self.wfile.write(body.encode())

    def redirect(self, url="/"):
        self.reply("", 303, {"Location": url})

    def page(self, title, body, refresh=False, code=200):
        brand = "FinBrief" if self.app else "Signet Wallet"
        logout = self.form("logout", "Sign out") if self.user else ""
        refresh_tag = '<meta http-equiv="refresh" content="3">' if refresh else ""
        self.reply(
            f'<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            f'{refresh_tag}<title>{escape(title)} · {brand}</title><style>{STYLE}</style>'
            f'<header><strong>{brand}</strong>{logout}</header><main><h1>{escape(title)}</h1>{body}</main></html>',
            code,
        )

    def form(self, path, label, fields="", danger=False):
        return (
            f'<form method="post" action="/{path}"><input type="hidden" name="csrf" value="{self.session["csrf"]}">'
            f'{fields}<button class="{"danger" if danger else ""}">{escape(label)}</button></form>'
        )

    def handle_request(self, post):
        self.cfg = self.server.config
        self.app = self.cfg["role"] == "app"
        self.cookie_name = "finbrief" if self.app else "signetwallet"
        self.new_cookie = False
        if self.headers.get("Host") != urlsplit(self.cfg["origin"]).netloc:
            self.send_error(400)
            return
        jar = cookies.SimpleCookie()
        jar.load(self.headers.get("Cookie", ""))
        key = jar.get(self.cookie_name)
        self.sid = key.value if key else ""
        with self.server.lock:
            if self.sid not in self.server.sessions:
                self.rotate(None)
            self.session = self.server.sessions[self.sid]
        self.user = self.session["user"]
        try:
            if not post:
                if self.path == ("/connect/callback" if self.app else "/connect"):
                    return self.page("Connecting wallet", BRIDGE)
                if self.path != "/":
                    return self.send_error(404)
                return self.dashboard()
            if self.headers.get("Origin") != self.cfg["origin"]:
                return self.send_error(403)
            size = int(self.headers.get("Content-Length", 0))
            if not 0 < size <= 65536:
                return self.send_error(400)
            self.data = {k: v[0] for k, v in parse_qs(self.rfile.read(size).decode()).items() if len(v) == 1}
            if not hmac.compare_digest(self.data.get("csrf", ""), self.session["csrf"]):
                return self.send_error(403)
            if self.path == "/login":
                name = self.data.get("account", "")
                expected = self.cfg["passwords"].get(name)
                if not expected or not secrets.compare_digest(self.data.get("password", "").encode(), expected.encode()):
                    return self.page("Sign in failed", '<a href="/">Try again</a>', code=403)
                with self.server.lock:
                    self.rotate(name)
                return self.redirect()
            if not self.user:
                return self.send_error(403)
            if self.path == "/logout":
                with self.server.lock:
                    self.rotate(None)
                return self.redirect()
            if self.user == "ops":
                return self.send_error(403)
            return self.app_action() if self.app else self.wallet_action()
        except (ValueError, KeyError, OSError, RemoteError, subprocess.SubprocessError):
            self.page(
                "Request could not be verified",
                '<p>Return to the dashboard and start a fresh request.</p><a href="/">Dashboard</a>',
                code=400,
            )

    def rotate(self, user):
        self.server.sessions.pop(self.sid, None)
        self.new_cookie = True
        self.sid = nonce()
        self.server.sessions[self.sid] = {"csrf": nonce(), "user": user}

    def do_GET(self):
        self.handle_request(False)

    def do_POST(self):
        self.handle_request(True)

    def owner(self, path, body=None):
        wallet = self.cfg["accounts"][self.user]
        return api(wallet["owner"] + "/api/v1/" + path, body, Path(wallet["token_file"]).read_text().strip())

    def dashboard(self):
        if not self.user:
            options = "".join(
                f'<option value="{name}">{escape(label)}</option>'
                for name, label in self.cfg["labels"].items()
            )
            fields = (
                f'<label>Account<select name="account">{options}</select></label>'
                '<label>Password<input name="password" type="password" required autocomplete="current-password"></label>'
            )
            return self.page("Sign in", self.form("login", "Sign in", fields))
        if self.user == "ops":
            rows = ""
            for name in self.cfg["accounts"]:
                job = self.server.jobs.get(name)
                countdown = ""
                if job["status"] == "Scheduled" and job["due"] > 0:
                    rem = max(0, int(job["due"] - time.time()))
                    countdown = f" · next run in {rem}s"
                rows += (
                    f'<article><strong>{escape(self.cfg["labels"][name])}</strong> · '
                    f'{escape(job["status"])} · {job["issued"]}/{LIMIT} links issued{countdown}</article>'
                )
            return self.page("Scheduler activity", rows, True)

        account = self.cfg["accounts"][self.user]
        action = "/callback" if self.app else "/inspect"
        resume = (
            f'<form hidden id="resume" method="post" action="{action}">'
            f'<input name="csrf" value="{self.session["csrf"]}"><input name="packet" id="packet"></form>{RESUME}'
        )
        if self.app:
            job = self.server.jobs.get(self.user)
            controls = ""
            if not job["connected"]:
                controls = self.form("connect", "Connect Signet")
            elif job["status"] == "Connected":
                controls = self.form("enable", "Enable Weekly Close Review")
            elif job["status"] in ("Revoked", "Expired", "Limit reached", "Agent review failed", "Request closed", "Access denied"):
                controls = self.form("enable", "Request access again")
            elif job["status"] == "Awaiting approval":
                controls = f'<p class="quiet">Waiting for approval in <a href="{escape(self.cfg["wallet_ui"])}">your Signet wallet</a>.</p>'
            controls += f'<p><a href="{escape(self.cfg["wallet_ui"])}">Open my Signet wallet</a></p>'
            countdown = ""
            if job["status"] == "Scheduled" and job["due"] > 0:
                rem = max(0, int(job["due"] - time.time()))
                countdown = f' · next review in {rem}s'
            paused = "<p>Access revoked · 0 new links issued on the denied run.</p>" if job["status"] == "Revoked" else ""
            result = (
                f'<article><h2>Latest finding</h2><p>{escape(job["summary"])}</p>'
                '<p class="quiet">Retrieved directly via 60s single-object S3 link (FinBrief holds zero AWS keys).</p></article>'
                if job["summary"]
                else ""
            )
            reviews = self.server.jobs.reviews(self.user)
            history_html = ""
            if reviews:
                items = "".join(
                    f'<div class="review-item"><span class="mono">Run #{r["run_number"]} · {fmt_ts(r["created_at"])}</span>'
                    f'<p>{escape(r["summary"])}</p></div>'
                    for r in reviews
                )
                history_html = f'<article><h2>Review history</h2>{items}</article>'
            return self.page(
                "Weekly close review",
                f'{resume}<p>{escape(self.cfg["labels"][self.user])}</p>'
                f'<article><h2>{KEY}</h2><p class="state">{escape(job["status"])} · {job["issued"]}/{LIMIT} links issued{countdown}</p>'
                f'{paused}{controls}</article>{result}{history_html}',
                job["connected"] and job["status"] != "Connected",
            )

        # Wallet UI (:8789)
        body = resume + f'<p>{escape(self.cfg["labels"][self.user])}</p>'

        reviewing = False
        # Pending approvals (`TASK_STATE_AUTH_REQUIRED`)
        for task in self.owner("tasks?state=TASK_STATE_AUTH_REQUIRED")["tasks"]:
            if self.eligible(task):
                reviewing = True
                target = task["payload"]["args"]
                if task.get("grant_id"):
                    body += (f'<article><h2>Issue one more download link?</h2><p>{escape(target["bucket"])}/{escape(target["key"])}</p>'
                             + self.form("approve", "Issue one link", self.hidden("id", task["id"]))
                             + self.form("deny", "Deny", self.hidden("id", task["id"]), True) + "</article>")
                    continue
                body += (
                    '<article><h2>Weekly close review</h2>'
                    '<p>Issue one download link now for weekly-close.csv? This counts toward the total you choose for the next 30 days. Future links require approval by default.</p>'
                    f'<p class="mono">Operation: {escape(task.get("op") or "")} · Target: {escape(target["bucket"])}/{escape(target["key"])}</p>'
                    '<div class="row">'
                    + self.form(
                        "approve",
                        "Issue first link and grant access",
                        self.hidden("id", task["id"])
                        + self.hidden("reviewed_at", str(int(time.time())))
                        + '<label><input type="checkbox" name="unattended" value="yes"> Allow future background runs without asking again</label>'
                        + f'<label class="quiet">Max links (1–{LIMIT})<input type="number" name="limit" min="1" max="{LIMIT}" value="{LIMIT}"></label>',
                    )
                    + self.form("deny", "Deny", self.hidden("id", task["id"]), True)
                    + "</div></article>"
                )

        # Active & revoked grants
        grants = self.owner("grants")["grants"]
        for grant in grants:
            label = "Revoked" if grant["revoked"] else "Active"
            body += f'<article><h2>Recurring access</h2><p>{label} · {grant["used_calls"]}/{grant["limit_calls"]} links issued</p>'
            if not grant["revoked"]:
                body += self.form("revoke", "Revoke access", self.hidden("id", grant["id"]), True)
            body += "</article>"

        # Connected agents (proves Connect confers 0 implicit grants)
        agents = [a for a in self.owner("agents")["agents"] if a["connected"]]
        if agents:
            rows = "".join(
                f'<div class="review-item"><strong>{escape(a.get("account_label") or a["did"])}</strong> · '
                f'<span class="mono">{escape(a.get("app_origin") or "")}</span>'
                f'<br><small class="mono">{escape(a["did"])}</small></div>'
                for a in agents
            )
            body += f'<article><h2>Connected agents</h2><p class="quiet">Connecting creates 0 grants until you approve a request.</p>{rows}</article>'

        # Recent task audit trail
        recent_tasks = self.owner("tasks")["tasks"][:6]
        if recent_tasks:
            t_rows = "".join(
                f'<div class="review-item"><span class="mono">{escape(t["state"])} · {escape(t.get("op") or "")} · {fmt_ts(t["updated_at"])}</span>'
                + (f'<br><small class="quiet">reason: {escape(t["error"])}</small>' if t.get("error") else "")
                + "</div>"
                for t in recent_tasks
            )
            body += f'<article><h2>Recent wallet activity</h2>{t_rows}</article>'

        # Bounded OpenTelemetry connection story (in-memory ring; zero secrets/URLs)
        story_events = self.owner("events/recent?limit=12").get("events", [])
        if story_events:
            e_rows = "".join(
                f'<div class="review-item" data-event-type="{escape(e["event_type"])}" '
                f'data-trace-id="{escape(e["trace_id"])}" data-span-id="{escape(e["span_id"])}">'
                f'<span class="mono">{escape(e["event_type"])} · {escape(e["outcome"])} · {fmt_ts(e["occurred_at"])}</span>'
                + (
                    f'<br><small class="quiet">op: {escape(e["op"])}</small>'
                    if e.get("op")
                    else ""
                )
                + (
                    f'<br><small class="quiet">reason: {escape(e["reason_code"])}</small>'
                    if e.get("reason_code")
                    else ""
                )
                + f'<br><small class="mono quiet">trace: {escape(e["trace_id"][:12])}</small></div>'
                for e in story_events
            )
            body += f'<article><h2>Connection story</h2><p class="quiet">Recent sanitized lifecycle &amp; policy events (zero secrets or upstream payloads).</p>{e_rows}</article>'

        body += f'<p><a href="{escape(self.cfg["app_origin"])}">Return to FinBrief</a></p>'
        self.page("My wallet", body, not reviewing)

    @staticmethod
    def hidden(name, value):
        return f'<input type="hidden" name="{name}" value="{escape(value, quote=True)}">'

    def eligible(self, task):
        jit = task.get("jit_grant") or {}
        return (
            task["iss"] == self.cfg["agent_did"]
            and task["action"] == "invoke"
            and task["op"] == "s3.presign.get.v1"
            and task["payload"]["args"] == {"bucket": self.cfg["accounts"][self.user]["bucket"], "key": KEY}
            and task["approval_current"]
            and (task.get("credential_handle") == self.cfg["accounts"][self.user]["handle"] if task.get("grant_id")
                 else jit.get("requested_limit") == LIMIT and jit.get("requested_ttl_secs") == TERM
                 and jit["requested_budget_max"] is None)
        )

    def app_action(self):
        account = self.cfg["accounts"][self.user]
        account_hash = hashlib.sha256(account["account_id"].encode()).hexdigest()
        if self.path == "/connect":
            wallet = discover(self.cfg, self.user)
            challenge = nonce()
            self.session["attempt"] = (challenge, wallet["card_sha256"], time.time() + 150)
            payload = encode(
                {
                    "wallet_did": account["did"],
                    "app_origin": self.cfg["origin"],
                    "account_label": account["email"],
                    "account_id_hash": account_hash,
                    "challenge": challenge,
                    "callback_url": self.cfg["origin"] + "/connect/callback",
                }
            )
            envelope = {"payload_json": payload.decode(), "proof_jws": sign(self.cfg, account["did"], payload)}
            return self.redirect(self.cfg["wallet_ui"] + "/connect#" + quote(encode(envelope), safe=""))
        if self.path == "/callback":
            attempt = self.session.get("attempt")
            jwt = self.data["packet"]
            if not attempt or attempt[2] < time.time():
                raise ValueError("expired session challenge")
            verified = discover(self.cfg, self.user, jwt)
            claims = verified["claims"]
            expected = {
                "aud": self.cfg["agent_did"],
                "app_origin": self.cfg["origin"],
                "account_id_hash": account_hash,
                "challenge": attempt[0],
                "card_sha256": attempt[1],
            }
            if not all(claims[k] == v for k, v in expected.items()):
                raise ValueError("callback session mismatch")
            with self.server.lock:
                if self.server.sessions.get(self.sid) is not self.session or self.session.pop("attempt", None) != attempt:
                    raise ValueError("session changed")
                self.server.jobs.connect(self.user, verified["endpoint"], account["did"])
            return self.redirect()
        if self.path == "/enable":
            self.server.jobs.enable(self.user)
            return self.redirect(self.cfg["wallet_ui"] + "/")
        self.send_error(404)

    def wallet_action(self):
        if self.path == "/inspect":
            packet = json.loads(self.data["packet"])
            checked = self.owner("connect/inspect", packet)
            self.session["pending"] = (nonce(), packet)
            fields = self.hidden("id", self.session["pending"][0])
            return self.page(
                "Link this account?",
                f'<p>Link <strong>{escape(checked["account_label"])}</strong> on {escape(checked["app_origin"])} to the agent below?</p>'
                f'<small>{escape(checked["agent_did"])}</small><p>Connecting grants no access to your files.</p>'
                + self.form("confirm", "Confirm connection", fields),
            )
        if self.path == "/confirm":
            pending = self.session.pop("pending", None)
            if not pending or self.data["id"] != pending[0]:
                raise ValueError("stale confirmation")
            result = self.owner("connect/confirm", pending[1])
            return self.redirect(result["callback_url"] + "#" + quote(result["connect_proof"], safe=""))
        if self.path == "/approve":
            tasks = self.owner("tasks?state=TASK_STATE_AUTH_REQUIRED")["tasks"]
            task = next((t for t in tasks if t["id"] == self.data["id"] and self.eligible(t)), None)
            if not task:
                raise ValueError("unexpected request")
            if task.get("grant_id"):
                self.owner("tasks/" + task["id"] + "/approve", {})
                return self.redirect(self.cfg["app_origin"] + "/")
            limit = int(self.data["limit"])
            if not 1 <= limit <= LIMIT:
                raise ValueError("invalid limit")
            choices = {"credential_handle": self.cfg["accounts"][self.user]["handle"],
                       "limit_calls": limit, "expires_in": TERM, "step_up": self.data.get("unattended") != "yes"}
            if task["required_acknowledgements"]:
                raise ValueError("Expected finite limits")
            now = int(self.data["reviewed_at"])
            material = [task["id"], task["canonical_request_digest"], task["decision"]["decision_id"], now, [], choices]
            raw = json.dumps(material, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
            choices["consent"] = {"reviewed_at": now, "acknowledgements": [],
                                  "review_digest": hashlib.sha256(raw.encode()).hexdigest()}
            self.owner("tasks/" + task["id"] + "/approve", choices)
            return self.redirect(self.cfg["app_origin"] + "/")
        if self.path == "/deny":
            tasks = self.owner("tasks?state=TASK_STATE_AUTH_REQUIRED")["tasks"]
            task = next((t for t in tasks if t["id"] == self.data["id"]), None)
            if not task:
                raise ValueError("unexpected request")
            self.owner("tasks/" + task["id"] + "/deny", {})
            return self.redirect()
        if self.path == "/revoke":
            grant = next((g for g in self.owner("grants")["grants"] if g["id"] == self.data["id"]), None)
            if not grant:
                raise ValueError("unknown grant")
            self.owner("grants/" + grant["id"] + "/revoke", {})
            return self.redirect()
        self.send_error(404)


class ThreadingHTTPServerV6(ThreadingHTTPServer):
    address_family = socket.AF_INET6


if __name__ == "__main__":
    config = json.loads(Path(sys.argv[1]).read_text())
    parsed = urlsplit(config["origin"])
    port = parsed.port
    server = ThreadingHTTPServer(("127.0.0.1", port), Web)
    server.config = config
    server.sessions = {}
    server.lock = threading.Lock()
    if config["role"] == "app":
        server.jobs = Jobs(config)
    if parsed.hostname == "localhost":
        try:
            v6 = ThreadingHTTPServerV6(("::1", port), Web)
            v6.config = config
            v6.sessions = server.sessions
            v6.lock = server.lock
            if hasattr(server, "jobs"):
                v6.jobs = server.jobs
            threading.Thread(target=v6.serve_forever, daemon=True).start()
        except OSError:
            pass
    server.serve_forever()

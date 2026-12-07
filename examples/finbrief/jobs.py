"""A separate worker per customer. The SQLite job and dated review history survive browser logout."""
import contextlib
import sqlite3
import subprocess
import threading
import time
import uuid
from urllib.parse import urlsplit

from governed import governed_wallet_task
from protocol import RemoteError, ReviewFailed, analyze, fetch, nonce, wallet_call

KEY = "weekly-close.csv"
LIMIT = 4
TERM = 30 * 86400


class Jobs:
    def __init__(self, config):
        self.config = config
        self.locks = {account: threading.Lock() for account in config["accounts"]}
        with self.db() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS jobs
                (account TEXT PRIMARY KEY, connected INTEGER DEFAULT 0, status TEXT DEFAULT 'New',
                 issued INTEGER DEFAULT 0, grant_id TEXT, request_id TEXT, task_id TEXT,
                 due REAL DEFAULT 0, summary TEXT DEFAULT '', last_error TEXT DEFAULT '')""")
            db.execute("""CREATE TABLE IF NOT EXISTS reviews
                (id INTEGER PRIMARY KEY AUTOINCREMENT, account TEXT NOT NULL,
                 run_number INTEGER NOT NULL, request_id TEXT NOT NULL,
                 created_at REAL NOT NULL, summary TEXT NOT NULL)""")
            columns = {row["name"] for row in db.execute("PRAGMA table_info(jobs)")}
            for name, definition in (("peer_url", "TEXT"), ("peer_did", "TEXT"),
                                     ("parent_task_id", "TEXT"), ("parent_context_id", "TEXT"),
                                     ("parent_dispatching", "INTEGER DEFAULT 0"),
                                     ("next_wake", "REAL DEFAULT 0"), ("wake_id", "TEXT"),
                                     ("review_context", "TEXT"), ("analysis_context", "TEXT")):
                if name not in columns:
                    db.execute(f"ALTER TABLE jobs ADD COLUMN {name} {definition}")
            for account in config["accounts"]:
                db.execute("INSERT OR IGNORE INTO jobs(account) VALUES (?)", (account,))
                db.execute("""UPDATE jobs SET review_context=COALESCE(review_context,?),
                              analysis_context=COALESCE(analysis_context,?) WHERE account=?""",
                           (str(uuid.uuid4()), str(uuid.uuid4()), account))
        for account in config["accounts"]:
            threading.Thread(target=self.loop, args=(account,), daemon=True).start()

    @contextlib.contextmanager
    def db(self):
        with contextlib.closing(sqlite3.connect(self.config["database"], timeout=10)) as db, db:
            db.row_factory = sqlite3.Row
            yield db

    def get(self, account):
        with self.db() as db:
            return dict(db.execute("SELECT * FROM jobs WHERE account=?", (account,)).fetchone())

    def reviews(self, account):
        with self.db() as db:
            rows = db.execute(
                "SELECT run_number, request_id, created_at, summary FROM reviews WHERE account=? ORDER BY id DESC",
                (account,),
            ).fetchall()
            return [dict(r) for r in rows]

    def connect(self, account, endpoint, did):
        with self.db() as db:
            db.execute(
                "UPDATE jobs SET connected=1,status='Connected',peer_url=?,peer_did=?,last_error='' WHERE account=? AND connected=0",
                (endpoint, did, account),
            )

    def enable(self, account):
        with self.locks[account]:
            with self.db() as db:
                db.execute(
                    """UPDATE jobs SET status='Requesting', request_id=?, task_id=NULL, parent_task_id=NULL, parent_context_id=NULL, parent_dispatching=0, wake_id=NULL, grant_id=NULL, last_error=''
                       WHERE account=? AND connected=1 AND status IN ('Connected','Revoked','Expired','Limit reached','Agent review failed','Request closed','Access denied')""",
                    (nonce(), account),
                )
            try:
                self._tick_locked(account)
            except ReviewFailed as exc:
                self.update(account, status="Agent review failed", last_error=str(exc))
            except (RemoteError, ValueError, KeyError, OSError, RuntimeError, subprocess.SubprocessError):
                pass

    def update(self, account, **values):
        with self.db() as db:
            fields = ",".join(k + "=?" for k in values)
            db.execute("UPDATE jobs SET " + fields + " WHERE account=?", (*values.values(), account))

    def record_review(self, account, run_number, request_id, summary):
        with self.db() as db:
            updated = db.execute(
                """UPDATE jobs SET summary=?,last_error='',status=?,due=?,task_id=NULL
                   WHERE account=? AND request_id=? AND status='Reading close'""",
                (summary, "Limit reached" if run_number >= LIMIT else "Scheduled",
                 time.time() + self.config["week_seconds"], account, request_id),
            )
            if updated.rowcount != 1:
                return
            db.execute(
                "INSERT INTO reviews(account, run_number, request_id, created_at, summary) VALUES (?,?,?,?,?)",
                (account, run_number, request_id, time.time(), summary),
            )

    def loop(self, account):
        while True:
            try:
                with self.locks[account]:
                    self._tick_locked(account)
            except ReviewFailed:
                self.update(account, status="Agent review failed", last_error="Agent review failed")
            except RemoteError as exc:
                if exc.code == 403 and exc.reason in ("grant_revoked", "grant_expired", "grant_quota_exhausted", "access_denied"):
                    status = {
                        "grant_revoked": "Revoked",
                        "access_denied": "Access denied",
                        "grant_expired": "Expired",
                        "grant_quota_exhausted": "Limit reached",
                    }[exc.reason]
                    self.update(account, status=status, last_error=exc.reason)
                else:
                    self.retry(account, f"HTTP {exc.code}")
            except (ValueError, KeyError, OSError, RuntimeError, subprocess.SubprocessError) as exc:
                self.retry(account, type(exc).__name__)
            time.sleep(1)

    def retry(self, account, category):
        print(f"{account} review delayed ({category})", flush=True)
        self.update(account, last_error=category)
        time.sleep(2)

    def _tick_locked(self, account):
        job = self.get(account)
        if job["status"] == "Scheduled" and job["due"] <= time.time():
            self.update(account, status="Requesting", request_id=nonce(), task_id=None, parent_task_id=None, parent_context_id=None, parent_dispatching=0, wake_id=None, last_error="")
            job = self.get(account)
        if job["status"] not in ("Requesting", "Awaiting approval", "Reading close"):
            return
        wallet = self.config["accounts"][account]
        if job["task_id"] and "peer_agent" not in self.config:
            task = wallet_call(self.config, account, "GetTask", {"id": job["task_id"]})
        else:
            data = {
                "wallet_did": wallet["did"],
                "request_id": job["request_id"],
                "action": "invoke",
                "op": "s3.presign.get.v1",
                "args": {"bucket": wallet["bucket"], "key": KEY},
            }
            if job["grant_id"]:
                data["grant_id"] = job["grant_id"]
            else:
                data["jit_grant"] = {
                    "reason": "Weekly close review for weekly-close.csv",
                    "requested_limit": LIMIT,
                    "requested_ttl_secs": TERM,
                    "step_up": False,
                }
            if "peer_agent" in self.config:
                task = governed_wallet_task(self, account, job, data)
            else:
                result = wallet_call(
                    self.config,
                    account,
                    "SendMessage",
                    {"message": {"messageId": job["request_id"], "role": "ROLE_USER", "parts": [{"data": data}]}},
                )
                task = result["task"]
        state = task["status"]["state"]
        if state == "TASK_STATE_AUTH_REQUIRED":
            self.update(account, status="Awaiting approval", task_id=task["id"])
            return
        if state in ("TASK_STATE_WORKING", "TASK_STATE_SUBMITTED"):
            self.update(account, task_id=task["id"])
            return
        if state != "TASK_STATE_COMPLETED":
            self.update(account, status="Request closed", last_error=state)
            return
        capability = task["artifacts"][0]["parts"][0]["data"]
        if capability.get("expired"):
            self.update(account, status="Link expired before review", last_error="Link expired")
            return
        link = capability["presigned_url"]
        target = urlsplit(link)
        expected = urlsplit(wallet["object_url"])
        if target[:3] != expected[:3] or target.fragment:
            self.update(account, status="Unexpected storage target", last_error="Unexpected storage target")
            return
        content = fetch(link)
        run_number = job["issued"] + 1
        if job["status"] != "Reading close":
            self.update(
                account,
                issued=run_number,
                status="Reading close",
                grant_id=task["metadata"]["grant_id"],
                task_id=task["id"],
            )
        else:
            run_number = job["issued"]
        summary = analyze(self.config, content, job["request_id"], job["analysis_context"])
        self.record_review(account, run_number, job["request_id"], summary)

"""Fail-closed approval decisions for authenticated platform adapters."""

import asyncio
import hashlib
import json
import os
import secrets
import sqlite3
import stat
import time
from pathlib import Path
from typing import Any

PENDING = "TASK_STATE_AUTH_REQUIRED"


def fingerprint(task: dict[str, Any], grant: dict[str, Any] | None,
                agent: dict[str, Any] | None = None) -> str:
    """Bind the interaction to the complete wallet task and standing grant."""
    data = json.dumps([task, grant, agent], sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(data.encode()).hexdigest()


class BridgeError(Exception):
    pass


class Bridge:
    def __init__(self, client: Any, state_path: Path, mode: str | None = None):
        if mode is not None and mode not in {"readonly", "deny-only", "full"}:
            raise ValueError("Invalid bridge mode")
        state_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if state_path.exists() and (state_path.is_symlink() or not stat.S_ISREG(state_path.stat().st_mode)
                                    or state_path.stat().st_uid != os.getuid()
                                    or state_path.stat().st_mode & 0o077):
            raise ValueError("Bridge state must be an owner-only regular file")
        fd = os.open(state_path, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
        os.close(fd)
        self.db = sqlite3.connect(state_path)
        if self.db.execute("PRAGMA user_version").fetchone()[0] > 1:
            self.db.close()
            raise ValueError("Bridge state was created by a newer schema")
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS bindings (
                platform TEXT NOT NULL, channel TEXT NOT NULL, user_id TEXT NOT NULL,
                agent_did TEXT NOT NULL, credential_handle TEXT,
                PRIMARY KEY (platform, channel, user_id, agent_did));
            CREATE TABLE IF NOT EXISTS callbacks (
                token_hash TEXT PRIMARY KEY, platform TEXT NOT NULL, channel TEXT NOT NULL,
                user_id TEXT NOT NULL, agent_did TEXT NOT NULL, task_id TEXT NOT NULL,
                fingerprint TEXT NOT NULL, action TEXT NOT NULL, approval TEXT NOT NULL,
                expires_at INTEGER NOT NULL, status TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS decisions (
                task_id TEXT PRIMARY KEY, action TEXT NOT NULL, status TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS message_refs (
                platform TEXT NOT NULL, channel TEXT NOT NULL, task_id TEXT NOT NULL,
                message_id TEXT NOT NULL, PRIMARY KEY(platform, channel, task_id, message_id));
            CREATE TABLE IF NOT EXISTS card_snapshots (
                platform TEXT NOT NULL, task_id TEXT NOT NULL, fingerprint TEXT NOT NULL,
                refresh_at INTEGER NOT NULL, PRIMARY KEY(platform, task_id));
            PRAGMA user_version = 1;
        """)
        self.db.commit()
        self.client = client
        row = self.db.execute("SELECT value FROM settings WHERE key='mode'").fetchone()
        self.mode = mode if mode is not None else (row[0] if row else "readonly")
        if self.mode not in {"readonly", "deny-only", "full"}:
            raise ValueError("Invalid stored bridge mode")
        self.lock = asyncio.Lock()

    def set_mode(self, mode: str) -> None:
        if mode not in {"readonly", "deny-only", "full"}:
            raise ValueError("Invalid bridge mode")
        self.db.execute("INSERT OR REPLACE INTO settings VALUES ('mode', ?)", (mode,))
        self.db.commit()
        self.mode = mode

    def current_mode(self) -> str:
        row = self.db.execute("SELECT value FROM settings WHERE key='mode'").fetchone()
        mode = row[0] if row else self.mode
        if mode not in {"readonly", "deny-only", "full"}:
            raise BridgeError("Invalid bridge mode")
        return mode

    def close(self) -> None:
        self.db.close()

    def bind(self, platform: str, channel: str, user_id: str, agent_did: str, handle: str | None) -> None:
        if not all((platform, channel, user_id, agent_did)) or not agent_did.startswith("did:webvh:"):
            raise ValueError("A platform, channel, owner user ID, and agent DID are required")
        self.db.execute("INSERT OR REPLACE INTO bindings VALUES (?, ?, ?, ?, ?)",
                        (platform, channel, user_id, agent_did, handle))
        self.db.commit()

    def bindings(self) -> list[tuple[str, str, str, str, str | None]]:
        return self.db.execute("SELECT * FROM bindings ORDER BY platform, channel, user_id, agent_did").fetchall()

    def unbind(self, platform: str, channel: str, user_id: str, agent_did: str) -> None:
        self.db.execute("DELETE FROM bindings WHERE platform=? AND channel=? AND user_id=? AND agent_did=?",
                        (platform, channel, user_id, agent_did))
        self.db.commit()

    def record_ref(self, platform: str, channel: str, task_id: str, message_id: str) -> None:
        self.db.execute("INSERT OR IGNORE INTO message_refs VALUES (?, ?, ?, ?)",
                        (platform, channel, task_id, message_id))
        self.db.commit()

    def references(self, platform: str, task_id: str | None = None) -> list[tuple]:
        if task_id is None:
            return self.db.execute("SELECT channel, task_id, message_id FROM message_refs WHERE platform=?", (platform,)).fetchall()
        return self.db.execute("SELECT channel, task_id, message_id FROM message_refs WHERE platform=? AND task_id=?", (platform, task_id)).fetchall()

    def remove_ref(self, platform: str, channel: str, task_id: str, message_id: str) -> None:
        self.db.execute("DELETE FROM message_refs WHERE platform=? AND channel=? AND task_id=? AND message_id=?", (platform, channel, task_id, message_id))
        self.db.commit()

    def snapshots(self, platform: str) -> list[tuple]:
        return self.db.execute("SELECT task_id, fingerprint, refresh_at FROM card_snapshots WHERE platform=?", (platform,)).fetchall()

    def save_snapshot(self, platform: str, task_id: str, digest: str, refresh_at: int) -> None:
        self.db.execute("INSERT OR REPLACE INTO card_snapshots VALUES (?, ?, ?, ?)",
                        (platform, task_id, digest, refresh_at))
        self.db.commit()

    def remove_snapshot(self, platform: str, task_id: str) -> None:
        self.db.execute("DELETE FROM card_snapshots WHERE platform=? AND task_id=?", (platform, task_id))
        self.db.commit()

    async def _task_and_grant(self, task_id: str) -> tuple[dict[str, Any], dict[str, Any] | None]:
        tasks = await self.client.tasks(state=PENDING)
        task = next((t for t in tasks if t["id"] == task_id), None)
        if task is None:
            raise BridgeError("Task is no longer pending")
        grant = None
        if task.get("grant_id"):
            grant = next((g for g in await self.client.grants() if g["id"] == task["grant_id"]), None)
            if grant is None or grant.get("revoked"):
                raise BridgeError("Standing grant is unavailable")
        return task, grant

    async def issue(self, platform: str, channel: str, user_id: str, task_id: str,
                    action: str, *, _confirmed: bool = False, _limits: dict[str, int] | None = None) -> tuple:
        if action not in {"deny", "approve_one", "confirm_as_asked", "approve_as_asked", "request_narrow", "approve_narrow"}:
            raise BridgeError("Unsupported action")
        if action in {"approve_as_asked", "approve_narrow"} and not _confirmed:
            raise BridgeError("A second confirmation is required")
        mode = self.current_mode()
        if mode == "readonly" or (mode == "deny-only" and action != "deny"):
            raise BridgeError("Action disabled by bridge mode")
        task, grant = await self._task_and_grant(task_id)
        if action in {"request_narrow", "approve_narrow"} and grant:
            raise BridgeError("Standing grants do not accept overrides")
        agent = next((a for a in await self.client.agents() if a["did"] == task["iss"]), None)
        if action != "deny" and (agent is None or not agent.get("connected")):
            raise BridgeError("Agent is no longer connected")
        if action != "deny" and not task.get("approval_summary"):
            raise BridgeError("A wallet-provided approval summary is required")
        row = self.db.execute("SELECT credential_handle FROM bindings WHERE platform=? AND channel=? AND user_id=? AND agent_did=?",
                              (platform, channel, user_id, task["iss"])).fetchone()
        if row is None:
            raise BridgeError("Owner or channel is not bound to this agent")
        approval: dict[str, Any] = {}
        if action != "deny" and not grant:
            handle = row[0]
            if not handle:
                raise BridgeError("No credential handle is bound")
            accounts = await self.client.accounts()
            if not any(a["handle"] == handle and task.get("op") in a["operations"] for a in accounts):
                raise BridgeError("Bound credential is unavailable for this operation")
            approval["credential_handle"] = handle
            if action == "approve_one":
                approval["limit_calls"] = 1
            elif action == "approve_narrow":
                limits = _limits or {}
                requested = task.get("jit_grant") or task.get("payload", {}).get("jit_grant") or {}
                if not {"requested_limit", "requested_budget_max", "requested_ttl_secs"} <= requested.keys():
                    raise BridgeError("Incomplete grant request")
                bounds = {"limit_calls": requested["requested_limit"],
                          "budget_max": requested["requested_budget_max"],
                          "expires_in": requested["requested_ttl_secs"]}
                if "budget_max" in limits and bounds["budget_max"] is None and not task.get("metered"):
                    raise BridgeError("A budget override requires a requested budget")
                if not limits or any(k not in bounds or type(v) is not int or v < 1
                                     or (bounds[k] is not None and v > bounds[k]) for k, v in limits.items()):
                    raise BridgeError("Invalid or wider approval bounds")
                approval.update(limits)
            if action in {"approve_one", "approve_narrow", "approve_as_asked"}:
                dimensions = {"no_call_limit": "limit_calls", "no_budget_limit": "budget_max", "no_expiry": "expires_in"}
                if any(dimensions[key] not in approval for key in task.get("required_acknowledgements", [])):
                    raise BridgeError("Narrow all uncapped limits or review each one in Signet Owner")
        token = secrets.token_urlsafe(24)
        token_hash = hashlib.sha256(token.encode()).hexdigest()
        current_binding = self.db.execute("SELECT credential_handle FROM bindings WHERE platform=? AND channel=? AND user_id=? AND agent_did=?",
                                          (platform, channel, user_id, task["iss"])).fetchone()
        if current_binding is None or current_binding != row or self.current_mode() != mode:
            raise BridgeError("Binding or mode changed; review again")
        self.db.execute("INSERT INTO callbacks VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'issued')",
                        (token_hash, platform, channel, user_id, task["iss"], task_id,
                         fingerprint(task, grant, agent), action, json.dumps(approval), min(int(time.time()) + 300, task["expires_at"])))
        self.db.commit()
        return token, task, grant, agent, approval

    async def decide(self, token: str, platform: str, channel: str, user_id: str) -> str:
        """Consume before dispatch: an interrupted decision is never automatically repeated."""
        if not token.isascii() or len(token) > 128:
            raise BridgeError("Invalid callback")
        token_hash = hashlib.sha256(token.encode()).hexdigest()
        async with self.lock:
            row = self.db.execute("SELECT platform,channel,user_id,agent_did,task_id,fingerprint,action,approval,expires_at,status FROM callbacks WHERE token_hash=?", (token_hash,)).fetchone()
            if row is None or row[:3] != (platform, channel, user_id):
                raise BridgeError("Invalid callback")
            _, _, _, agent, task_id, expected, action, approval, expires, status = row
            if action in {"confirm_as_asked", "request_narrow"}:
                raise BridgeError("A second confirmation is required")
            if status != "issued":
                raise BridgeError("Callback already used or outcome unknown")
            mode = self.current_mode()
            if expires <= int(time.time()) or mode == "readonly" or (mode == "deny-only" and action != "deny"):
                raise BridgeError("Callback expired or action disabled")
            bound = self.db.execute("SELECT credential_handle FROM bindings WHERE platform=? AND channel=? AND user_id=? AND agent_did=?", (platform, channel, user_id, agent)).fetchone()
            if bound is None or (json.loads(approval).get("credential_handle") is not None
                                 and bound[0] != json.loads(approval)["credential_handle"]):
                raise BridgeError("Binding was removed or changed")
            task, grant = await self._task_and_grant(task_id)
            agent_row = next((a for a in await self.client.agents() if a["did"] == agent), None)
            if task["iss"] != agent or fingerprint(task, grant, agent_row) != expected:
                raise BridgeError("Task or grant changed; review it again")
            if action != "deny" and (agent_row is None or not agent_row.get("connected")):
                raise BridgeError("Agent is no longer connected")
            latest = self.db.execute("SELECT credential_handle FROM bindings WHERE platform=? AND channel=? AND user_id=? AND agent_did=?", (platform, channel, user_id, agent)).fetchone()
            if latest != bound or self.current_mode() != mode:
                raise BridgeError("Binding or mode changed; review again")
            self.db.execute("INSERT OR IGNORE INTO decisions VALUES (?, ?, 'dispatched')", (task_id, action))
            changed = self.db.execute("SELECT changes()").fetchone()[0]
            if not changed:
                self.db.rollback()
                raise BridgeError("A decision was already submitted or its outcome is unknown")
            self.db.execute("UPDATE callbacks SET status='dispatched' WHERE token_hash=? AND status='issued'", (token_hash,))
            self.db.commit()
            if action == "deny":
                await self.client.deny(task_id)
            else:
                await self.client.approve(task_id, json.loads(approval))
            self.db.execute("UPDATE callbacks SET status='complete' WHERE token_hash=?", (token_hash,))
            self.db.execute("UPDATE decisions SET status='complete' WHERE task_id=?", (task_id,))
            self.db.commit()
            return "Decision submitted"

    async def confirm(self, token: str, platform: str, channel: str, user_id: str,
                      limits: dict[str, int] | None = None) -> tuple:
        """Consume the first tap, then issue a fresh, separately bound approval callback."""
        if not isinstance(token, str) or not token.isascii() or len(token) > 128:
            raise BridgeError("Invalid callback")
        token_hash = hashlib.sha256(token.encode()).hexdigest()
        async with self.lock:
            row = self.db.execute("SELECT platform,channel,user_id,agent_did,task_id,fingerprint,action,expires_at,status,approval FROM callbacks WHERE token_hash=?", (token_hash,)).fetchone()
            if row is None or row[:3] != (platform, channel, user_id):
                raise BridgeError("Invalid callback")
            _, _, _, agent, task_id, expected, action, expires, status, original_approval = row
            if action not in {"confirm_as_asked", "request_narrow"} or status != "issued" or expires <= int(time.time()) or self.current_mode() != "full":
                raise BridgeError("Confirmation unavailable")
            if (action == "confirm_as_asked" and limits is not None) or (action == "request_narrow" and not limits):
                raise BridgeError("Invalid confirmation bounds")
            bound = self.db.execute("SELECT credential_handle FROM bindings WHERE platform=? AND channel=? AND user_id=? AND agent_did=?", (platform, channel, user_id, agent)).fetchone()
            task, grant = await self._task_and_grant(task_id)
            agent_row = next((a for a in await self.client.agents() if a["did"] == agent), None)
            if bound is None or fingerprint(task, grant, agent_row) != expected or self.current_mode() != "full":
                raise BridgeError("Task or binding changed; review it again")
            if json.loads(original_approval).get("credential_handle") not in (None, bound[0]):
                raise BridgeError("Credential binding changed")
            updated = self.db.execute("UPDATE callbacks SET status='confirmed' WHERE token_hash=? AND status='issued'", (token_hash,))
            if updated.rowcount != 1:
                raise BridgeError("Confirmation already used")
            self.db.commit()
            next_action = "approve_narrow" if action == "request_narrow" else "approve_as_asked"
            result = await self.issue(platform, channel, user_id, task_id, next_action, _confirmed=True, _limits=limits)
            new_token, new_task, new_grant, new_agent, new_approval = result
            if (fingerprint(new_task, new_grant, new_agent) != expected
                    or new_approval.get("credential_handle") != json.loads(original_approval).get("credential_handle")
                    or self.current_mode() != "full"):
                self.db.execute("DELETE FROM callbacks WHERE token_hash=?", (hashlib.sha256(new_token.encode()).hexdigest(),))
                self.db.commit()
                raise BridgeError("Task or credential changed; review it again")
            return result

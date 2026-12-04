"""FinBrief's client for a Kennel agent with a task-bound outbound peer."""
import json
import time

from protocol import RemoteError, ReviewFailed, bearer, call, nonce

EXTENSION = "https://cognicellai.com/extensions/outbound-peer/v1"
WAITING = {"TASK_STATE_SUBMITTED", "TASK_STATE_WORKING"}
DENIALS = {"grant_revoked", "grant_expired", "grant_quota_exhausted"}


def agent_rpc(config, method, params, *, declare=False):
    agent = config["kennel"]
    headers = {"A2A-Extensions": EXTENSION} if declare else {}
    return call(agent["url"], method, params, lambda _: "Bearer " + bearer(agent), headers)


def wallet_result(parent):
    """Decode the agent's reply. The caller must verify any link before using it."""
    texts = [part["text"] for artifact in parent.get("artifacts", [])
             for part in artifact.get("parts", []) if isinstance(part.get("text"), str)]
    try:
        reply = json.loads("".join(texts))
        if reply.get("error") in DENIALS:
            raise RemoteError(403, reply["error"])
        task = reply["task"]
        if not isinstance(task["id"], str) or not isinstance(task["status"]["state"], str):
            raise ValueError("missing wallet task identity")
        return task
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        raise ReviewFailed("Agent did not return a wallet result") from exc


def governed_wallet_task(jobs, account, job, data):
    parent_id = job["parent_task_id"]
    if not parent_id:
        if job["parent_dispatching"]:
            raise ReviewFailed("Unconfirmed agent task delivery")
        if not job["peer_url"] or not job["peer_did"]:
            raise ReviewFailed("Reconnect the wallet to bind this task")
        # Persist before dispatch. An ambiguous transport failure must not start a second task.
        jobs.update(account, parent_dispatching=1)
        prompt = (
            "Use a2a_peer_send with the supplied data object exactly once. "
            "Return only JSON with a task field containing result.task from the tool. "
            "Preserve its status, grant_id, and artifact verbatim. "
            "For a denied grant return only an error field containing the exact peer error code. "
            "Never manufacture a task or a download URL."
        )
        message = {"role": "ROLE_USER", "messageId": job["request_id"],
                   "extensions": [EXTENSION], "metadata": {EXTENSION: {
                       "url": job["peer_url"], "did": job["peer_did"], "idempotent_message_id": True}},
                   "parts": [{"text": prompt}, {"data": data}]}
        reply = agent_rpc(jobs.config, "SendMessage", {"message": message}, declare=True)
        parent = reply.get("task")
        if not isinstance(parent, dict) or not parent.get("id") or not parent.get("contextId"):
            raise ReviewFailed("Agent did not create a resumable task")
        jobs.update(account, parent_task_id=parent["id"], parent_context_id=parent["contextId"],
                    parent_dispatching=0, next_wake=time.time() + 10)
    else:
        parent = agent_rpc(jobs.config, "GetTask", {"id": parent_id})
        if parent.get("id") != parent_id or parent.get("contextId") != job["parent_context_id"]:
            raise ReviewFailed("Agent task identity changed")
        if parent["status"]["state"] == "TASK_STATE_AUTH_REQUIRED" and time.time() >= job["next_wake"]:
            wake_id = job["wake_id"] or nonce()
            jobs.update(account, wake_id=wake_id, next_wake=time.time() + 10)
            response = agent_rpc(jobs.config, "SendMessage", {"message": {
                "role": "ROLE_USER", "messageId": wake_id, "taskId": parent_id,
                "contextId": job["parent_context_id"], "parts": [{"text": "Check the pending peer task."}],
            }})
            parent = response.get("task", {})
            if parent.get("id") != parent_id or parent.get("contextId") != job["parent_context_id"]:
                raise ReviewFailed("Agent resumed a different task")
            jobs.update(account, wake_id=None)
    state = parent["status"]["state"]
    if state == "TASK_STATE_AUTH_REQUIRED" or state in WAITING:
        return {"id": parent["id"], "status": {"state": state}}
    if state == "TASK_STATE_COMPLETED":
        return wallet_result(parent)
    raise ReviewFailed("Governed agent task ended without an approved wallet result")

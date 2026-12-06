"""Ask a hosted agent a free-form question about a verified wallet connection."""
import argparse
import json
import os
import time
import uuid
from pathlib import Path

from governed import EXTENSION, WAITING, agent_rpc
from protocol import ReviewFailed, discover, nonce


def save(path, state):
    temp = path.with_suffix(".tmp")
    temp.write_text(json.dumps(state, indent=2))
    os.replace(temp, path)


def answer(config, dest, question, receipt):
    state = json.loads(receipt.read_text()) if receipt.exists() else {}
    if state and (state["wallet"] != dest or state["question"] != question):
        raise ReviewFailed("Receipt belongs to another request")
    if not state:
        message = {"role": "ROLE_USER", "messageId": nonce(), "contextId": str(uuid.uuid4()),
                   "parts": [{"text": question}], "extensions": [EXTENSION],
                   "metadata": {EXTENSION: {"did": dest["did"], "url": dest["url"],
                                             "idempotent_message_id": True}}}
        state = {"wallet": dest, "question": question, "submission": message}
        save(receipt, state)
        result = agent_rpc(config, "SendMessage", {"message": message}, declare=True, timeout=120)
        task = result["task"]
        if task.get("contextId") != message["contextId"] or not task.get("id"):
            raise ReviewFailed("Missing original agent task")
        state.update(task_id=task["id"], context_id=task["contextId"])
        save(receipt, state)
    if "task_id" not in state:
        raise ReviewFailed("Initial delivery was unconfirmed. Reconcile the original message before retrying.")
    if "answer" in state:
        return state["answer"]
    for _ in range(180):
        task = agent_rpc(config, "GetTask", {"id": state["task_id"]})
        if (task.get("id"), task.get("contextId")) != (state["task_id"], state["context_id"]):
            raise ReviewFailed("Received a different agent task")
        status = task["status"]["state"]
        if status == "TASK_STATE_COMPLETED":
            text = "\n".join(p["text"] for item in task.get("artifacts", [])
                             for p in item.get("parts", []) if p.get("text"))
            if not text:
                raise ReviewFailed("Completed agent task has no final answer")
            state.update(answer=text, status=status)
            save(receipt, state)
            return text
        if status == "TASK_STATE_AUTH_REQUIRED" and time.time() >= state.get("wake_after", 0):
            state["wake_id"] = state.get("wake_id") or nonce()
            state["wake_after"] = time.time() + 15
            save(receipt, state)
            agent_rpc(config, "SendMessage", {"message": {
                "role":"ROLE_USER", "messageId":state["wake_id"], "contextId":state["context_id"],
                "taskId":state["task_id"], "parts":[{"text":"Check the pending task."}]}}, timeout=120)
            state.pop("wake_id")
            save(receipt, state)
        elif status not in WAITING | {"TASK_STATE_AUTH_REQUIRED"}:
            raise ReviewFailed("Agent task ended with "+status)
        time.sleep(2)
    raise TimeoutError("Agent task is pending; rerun with the same receipt to collect it")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--account", required=True)
    parser.add_argument("--receipt", type=Path, required=True)
    parser.add_argument("question")
    args = parser.parse_args()
    os.umask(0o077)
    config = json.loads(args.config.read_text())
    peer = discover(config, args.account)
    print(answer(config, {"url":peer["endpoint"],"did":config["accounts"][args.account]["did"]},
                 args.question, args.receipt))

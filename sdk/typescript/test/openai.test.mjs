import { test } from "node:test";
import assert from "node:assert/strict";
import { RunContext } from "@openai/agents";
import { createSignetAgentTools } from "../dist/openai.js";

test("OpenAI agent tool validates current catalog and reuses call ID", async () => {
  const entry = {
    op: "status.read.v1",
    description: "Read status",
    input_schema: {
      type: "object",
      additionalProperties: false,
      properties: { name: { type: "string" } },
      required: ["name"],
    },
  };
  const calls = [];
  const client = {
    async discover() {
      return [entry];
    },
    async invoke(...args) {
      calls.push(args);
      return { id: "task-1", status: { state: "TASK_STATE_AUTH_REQUIRED" } };
    },
  };
  const [read] = await createSignetAgentTools(
    client,
    "history",
    async ({ toolCallId }) => ({ requestId: `session-${toolCallId}` }),
  );
  const details = {
    toolCall: {
      type: "function_call",
      name: read.name,
      callId: "call-1",
      arguments: '{"name":"x"}',
    },
  };
  const context = new RunContext();
  const result = await read.invoke(context, '{"name":"x"}', details);
  await read.invoke(context, '{"name":"x"}', details);
  assert.equal(JSON.parse(result).id, "task-1");
  assert.equal(calls[0][2], "session-call-1");
  assert.deepEqual(calls[0], calls[1]);
  await assert.rejects(
    read.invoke(context, '{"name":"x","extra":1}', details),
    /Invalid operation arguments/,
  );
  assert.equal(calls.length, 2);
});

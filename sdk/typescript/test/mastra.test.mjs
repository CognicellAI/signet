import { test } from "node:test";
import assert from "node:assert/strict";
import { createSignetMastraTools } from "../dist/mastra.js";

test("Mastra tools validate, refresh and reuse the stable call ID", async () => {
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
  const [read] = await createSignetMastraTools(
    client,
    "history",
    async ({ toolCallId }) => ({ requestId: `session-${toolCallId}` }),
  );
  const context = {
    agent: {
      agentId: "test",
      toolCallId: "call-1",
      messages: [],
      suspend: async () => {},
    },
  };
  assert.equal((await read.execute({ name: "x" }, context)).id, "task-1");
  await read.execute({ name: "x" }, context);
  assert.equal(calls[0][2], "session-call-1");
  assert.deepEqual(calls[0], calls[1]);
  const invalid = await read.execute({ name: "x", extra: 1 }, context);
  assert.ok(invalid);
  assert.equal(calls.length, 2);
});

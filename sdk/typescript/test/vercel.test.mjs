import { test } from "node:test";
import assert from "node:assert/strict";
import { createSignetTools } from "../dist/vercel.js";

test("Vercel tools refresh discovery, validate arguments and preserve retry IDs", async () => {
  let available = true;
  let discoveries = 0;
  const calls = [];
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
  const client = {
    async discover(history) {
      assert.equal(history, "verified history");
      discoveries++;
      return available ? [entry] : [];
    },
    async invoke(...args) {
      calls.push(args);
      return { id: "task-1", status: { state: "TASK_STATE_AUTH_REQUIRED" } };
    },
  };
  const tools = await createSignetTools(
    client,
    "verified history",
    async ({ toolCallId }) => ({ requestId: `session-${toolCallId}` }),
  );
  const read = tools.wallet_status_read_v1;
  const opts = { toolCallId: "call-1", messages: [] };
  assert.equal((await read.execute({ name: "test" }, opts)).id, "task-1");
  await read.execute({ name: "test" }, opts);
  assert.equal(calls[0][2], "session-call-1");
  assert.deepEqual(calls[0], calls[1]);
  await assert.rejects(
    read.execute({ name: "test", unexpected: true }, opts),
    /Invalid operation arguments/,
  );
  available = false;
  await assert.rejects(
    read.execute({ name: "test" }, opts),
    /no longer available/,
  );
  assert.equal(calls.length, 2);
  assert.equal(discoveries, 5);
});

/** No-model runtime tool contract probe against the disposable wallet fixture. */
import { spawn } from "node:child_process";
import { createInterface } from "node:readline";
import { randomUUID } from "node:crypto";
import {
  DirectA2aTransport,
  LocalKeySigner,
  RustCliVerifier,
  SignetClient,
} from "../dist/index.js";
import { createSignetTools } from "../dist/vercel.js";
import { createSignetAgentTools } from "../dist/openai.js";
import { createSignetMastraTools } from "../dist/mastra.js";
import { RunContext } from "@openai/agents";
const runtime = process.argv[2];
if (!["vercel", "openai", "mastra"].includes(runtime))
  throw new Error("Choose vercel, openai or mastra");
const host = spawn(
  process.env.PYTHON ?? "python3",
  ["sdk/typescript/examples/fixture_host.py"],
  {
    stdio: ["pipe", "pipe", "inherit"],
    env: { ...process.env, PYTHONPATH: `${process.cwd()}/sdk/python/src` },
  },
);
const lines = createInterface({ input: host.stdout })[Symbol.asyncIterator]();
const next = async () => {
  const line = await lines.next();
  if (line.done) throw new Error("Fixture exited");
  return JSON.parse(line.value);
};
try {
  const f = await next();
  const client = new SignetClient(
    f.endpoint,
    f.walletDid,
    f.agentDid,
    new DirectA2aTransport(new LocalKeySigner(f.agentDid, f.key)),
    new RustCliVerifier(f.core),
  );
  const history = await client.verifyLocalPeer();
  const ids = new Map();
  const invocation = async ({ toolCallId }) => {
    if (!ids.has(toolCallId))
      ids.set(toolCallId, {
        requestId: randomUUID(),
        options: {
          jitGrant: {
            reason: "Runtime fixture",
            requested_budget_max: null, requested_limit: 2,
            requested_ttl_secs: 300,
          },
        },
      });
    return ids.get(toolCallId);
  };
  let call;
  if (runtime === "vercel") {
    const tools = await createSignetTools(client, history, invocation);
    const read = Object.values(tools)[0];
    call = (id) => read.execute({ id: 7 }, { toolCallId: id, messages: [] });
  } else if (runtime === "openai") {
    const [read] = await createSignetAgentTools(client, history, invocation);
    const context = new RunContext();
    call = async (id) =>
      JSON.parse(
        await read.invoke(context, '{"id":7}', {
          toolCall: {
            type: "function_call",
            name: read.name,
            callId: id,
            arguments: '{"id":7}',
          },
        }),
      );
  } else {
    const [read] = await createSignetMastraTools(client, history, invocation);
    call = (id) =>
      read.execute(
        { id: 7 },
        {
          agent: {
            agentId: "fixture",
            toolCallId: id,
            messages: [],
            suspend: async () => {},
          },
        },
      );
  }
  const pending = await call("first");
  if (pending.status?.state !== "TASK_STATE_AUTH_REQUIRED")
    throw new Error("Expected paused task");
  host.stdin.write(
    JSON.stringify({ action: "approve", task_id: pending.id }) + "\n",
  );
  await next();
  const recovered = await call("first");
  const second = await call("second");
  if (
    recovered.id !== pending.id ||
    recovered.artifacts?.[0]?.parts?.[0]?.data?.reads !== 1 ||
    second.artifacts?.[0]?.parts?.[0]?.data?.reads !== 2
  )
    throw new Error("Unexpected results");
  console.log(
    JSON.stringify({
      runtime,
      paused: pending.id,
      retrySameTask: recovered.id === pending.id,
      reads: 2,
    }),
  );
} finally {
  host.stdin.end(JSON.stringify({ action: "close" }) + "\n");
}

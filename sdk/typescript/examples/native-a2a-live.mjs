/** Verify the wallet with Signet, then probe A2A JS request signing against it. */
import { spawn } from "node:child_process";
import { createInterface } from "node:readline";
import { randomUUID } from "node:crypto";
import { JsonRpcTransportFactory } from "@a2a-js/sdk/client";
import { TaskState } from "@a2a-js/sdk";
import {
  DirectA2aTransport,
  LocalKeySigner,
  RustCliVerifier,
  SignetClient,
} from "../dist/index.js";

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
  const f = await next(),
    signer = new LocalKeySigner(f.agentDid, f.key);
  const client = new SignetClient(
    f.endpoint,
    f.walletDid,
    f.agentDid,
    new DirectA2aTransport(signer),
    new RustCliVerifier(f.core),
  );
  const history = await client.verifyLocalPeer();
  const [operation] = await client.discover(history);
  const pending = await client.invoke(operation.op, { id: 7 }, randomUUID(), {
    jitGrant: {
      reason: "Native A2A probe",
      requested_budget_max: null, requested_limit: 1,
      requested_ttl_secs: 300,
    },
  });
  const signedFetch = async (url, init) => {
    const raw = Buffer.from(init.body);
    const proof = await signer.signHttpMessage(f.walletDid, raw);
    return fetch(url, {
      ...init,
      headers: { ...Object.fromEntries(new Headers(init.headers)), ...proof },
      redirect: "error",
    });
  };
  const transport = await new JsonRpcTransportFactory({
    fetchImpl: signedFetch,
  }).create(f.endpoint, {});
  const task = await transport.getTask({ id: pending.id });
  if (
    task.id !== pending.id ||
    task.status.state !== TaskState.TASK_STATE_AUTH_REQUIRED
  )
    throw new Error("Unexpected native task");
  console.log(
    JSON.stringify({
      sdk: "@a2a-js/sdk 1.3.0",
      method: "GetTask",
      state: TaskState[task.status.state],
      verifiedPeer: "signet CLI",
      proof: "RFC 9421",
    }),
  );
} finally {
  host.stdin.end(JSON.stringify({ action: "close" }) + "\n");
}

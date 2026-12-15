/** Disposable in-process Mode A gateway simulator; no external gateway is involved. */
import { spawn } from "node:child_process";
import { createInterface } from "node:readline";
import { createHash, randomUUID } from "node:crypto";
import {
  GatewayTransport,
  LocalKeySigner,
  RustCliVerifier,
  SignetClient,
  RpcError,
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
  let rewrites = 0;
  // Simulates a fixed-destination gateway reserializing before it signs.
  const gateway = async (_route, init) => {
    const final = Buffer.from(
      JSON.stringify(JSON.parse(Buffer.from(init.body).toString()), null, 1),
    );
    if (!final.equals(Buffer.from(init.body))) rewrites++;
    const proof = await signer.signHttpMessage(f.walletDid, final);
    const response = await fetch(f.endpoint, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "A2A-Version": "1.0",
        ...proof,
      },
      body: final,
      redirect: "error",
    });
    const headers = new Headers(response.headers);
    headers.set(
      "Signet-Request-SHA256",
      createHash("sha256").update(final).digest("hex"),
    );
    return new Response(response.body, { status: response.status, headers });
  };
  const transport = new GatewayTransport(
    "https://gateway.example/a2a",
    f.endpoint,
    f.walletDid,
    gateway,
  );
  const client = new SignetClient(
    f.endpoint,
    f.walletDid,
    f.agentDid,
    transport,
    new RustCliVerifier(f.core),
  );
  const history = await client.verifyLocalPeer();
  const [op] = await client.discover(history);
  const pending = await client.invoke(op.op, { id: 7 }, randomUUID(), {
    jitGrant: {
      reason: "Gateway simulator",
      requested_budget_max: null, requested_limit: 2,
      requested_ttl_secs: 300,
    },
  });
  if (pending.status.state !== "TASK_STATE_AUTH_REQUIRED")
    throw new Error("Expected approval");
  host.stdin.write(
    JSON.stringify({ action: "approve", task_id: pending.id }) + "\n",
  );
  await next();
  const done = await client.getTask(pending.id);
  const grantId = done.metadata.grant_id;
  host.stdin.write(
    JSON.stringify({ action: "revoke", grant_id: grantId }) + "\n",
  );
  await next();
  try {
    await client.invoke(op.op, { id: 7 }, randomUUID(), { grantId });
    throw new Error("Revoked grant succeeded");
  } catch (error) {
    if (!(error instanceof RpcError) || error.status !== 403) throw error;
  }
  if (!rewrites) throw new Error("Gateway did not reserialize");
  console.log(
    JSON.stringify({
      mode: "simulated gateway",
      rewrites,
      completed: done.status.state,
      revoked: "HTTP 403",
    }),
  );
} finally {
  host.stdin.end(JSON.stringify({ action: "close" }) + "\n");
}

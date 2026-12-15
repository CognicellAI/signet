/** Disposable fixture quickstart. Run from the repository root. */
import { spawn } from "node:child_process";
import { createInterface } from "node:readline";
import { randomUUID } from "node:crypto";
import {
  DirectA2aTransport,
  LocalKeySigner,
  RustCliVerifier,
  SignetClient,
} from "../dist/index.js";
import { WebCryptoSigner } from "../dist/webcrypto.js";

const python = spawn(
  process.env.PYTHON ?? "python3",
  ["sdk/typescript/examples/fixture_host.py"],
  {
    stdio: ["pipe", "pipe", "inherit"],
    env: { ...process.env, PYTHONPATH: `${process.cwd()}/sdk/python/src` },
  },
);
const lines = createInterface({ input: python.stdout })[Symbol.asyncIterator]();
const next = async () => {
  const line = await lines.next();
  if (line.done) throw new Error("Fixture exited");
  return JSON.parse(line.value);
};
try {
  const fixture = await next();
  const signer =
    process.env.SIGNET_WEBCRYPTO === "1"
      ? await WebCryptoSigner.fromJwk(fixture.agentDid, fixture.key)
      : new LocalKeySigner(fixture.agentDid, fixture.key);
  const client = new SignetClient(
    fixture.endpoint,
    fixture.walletDid,
    fixture.agentDid,
    new DirectA2aTransport(signer),
    new RustCliVerifier(fixture.core),
  );
  const history = await client.verifyLocalPeer();
  const [operation] = await client.discover(history);
  if (!operation) throw new Error("No operation discovered");
  console.log("Discovered", operation.op);
  const firstId = randomUUID();
  const jitGrant = {
    reason: "Check resource 7 twice",
    requested_limit: 2,
    requested_budget_max: null,
    requested_ttl_secs: 300,
  };
  const pending = await client.invoke(operation.op, { id: 7 }, firstId, {
    jitGrant,
  });
  if (pending.status.state !== "TASK_STATE_AUTH_REQUIRED")
    throw new Error("Expected approval pause");
  console.log("Approving disposable fixture task", pending.id);
  python.stdin.write(
    JSON.stringify({ action: "approve", task_id: pending.id }) + "\n",
  );
  await next();
  const first = await client.getTask(pending.id);
  const second = await client.invoke(operation.op, { id: 7 }, randomUUID());
  const artifact = (task: any) => task.artifacts[0].parts[0].data;
  if (artifact(first).reads !== 1 || artifact(second).reads !== 2)
    throw new Error("Unexpected provider result");
  console.log("Approved read:", artifact(first));
  console.log("Unattended read:", artifact(second));
} finally {
  python.stdin.end(JSON.stringify({ action: "close" }) + "\n");
}

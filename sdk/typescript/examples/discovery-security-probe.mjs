/** Signed catalog tamper/binding/expiry probe using the disposable fixture. */
import { spawn } from "node:child_process";
import { createInterface } from "node:readline";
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
    verifier = new RustCliVerifier(f.core),
    direct = new DirectA2aTransport(new LocalKeySigner(f.agentDid, f.key));
  let discovery;
  const transport = {
    async exchange(endpoint, wallet, raw) {
      const exchange = await direct.exchange(endpoint, wallet, raw);
      if (JSON.parse(Buffer.from(raw)).method === "GetExtendedAgentCard")
        discovery = exchange;
      return exchange;
    },
  };
  const client = new SignetClient(
      f.endpoint,
      f.walletDid,
      f.agentDid,
      transport,
      verifier,
    ),
    history = await client.verifyLocalPeer();
  await client.discover(history);
  const card = discovery.frame.result,
    hash = discovery.requestSha256;
  const verify = (candidate, digest) =>
    verifier.discovery(f.walletDid, f.agentDid, digest, history, candidate);
  async function mustReject(promise, label) {
    try {
      await promise;
    } catch {
      return;
    }
    throw new Error(`Accepted ${label}`);
  }
  const tampered = structuredClone(card);
  tampered.name = "tampered";
  await mustReject(verify(tampered, hash), "tampered card");
  await mustReject(verify(card, "0".repeat(64)), "wrong request digest");
  const extension = card.capabilities.extensions.find(
    (e) => e.uri === "urn:signet:operation-discovery:v1",
  );
  const wait = Math.max(
    0,
    extension.params.expires_at * 1000 - Date.now() + 100,
  );
  if (wait > 61000) throw new Error("Unexpected discovery TTL");
  console.log(`Waiting ${Math.ceil(wait / 1000)}s for signed catalog expiry`);
  await new Promise((resolve) => setTimeout(resolve, wait));
  await mustReject(verify(card, hash), "expired card");
  console.log(
    JSON.stringify({
      tamper: "rejected",
      wrongDigest: "rejected",
      expired: "rejected",
    }),
  );
} finally {
  host.stdin.end(JSON.stringify({ action: "close" }) + "\n");
}

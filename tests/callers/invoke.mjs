// Disposable fixture credentials arrive on stdin. The caller never receives the owner token.
import { readFileSync } from "node:fs";
import {
  DirectA2aTransport,
  LocalKeySigner,
  RpcError,
  RustCliVerifier,
  SignetClient,
} from "../../sdk/typescript/dist/index.js";

const fixture = JSON.parse(readFileSync(0, "utf8"));
const client = new SignetClient(
  fixture.endpoint,
  fixture.walletDid,
  fixture.agentDid,
  new DirectA2aTransport(new LocalKeySigner(fixture.agentDid, fixture.key)),
  new RustCliVerifier(fixture.core),
);
const history = await client.verifyLocalPeer();
const operations = await client.discover(history);
if (operations.length !== 1) throw new Error("Expected one listed operation");
try {
  const task = await client.invoke(
    operations[0].op,
    { id: fixture.resourceId },
    fixture.requestId,
    fixture.options,
  );
  console.log(JSON.stringify(task));
} catch (error) {
  if (!(error instanceof RpcError)) throw error;
  console.log(JSON.stringify({ httpStatus: error.status }));
}

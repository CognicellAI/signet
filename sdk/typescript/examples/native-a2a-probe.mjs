/** Offline probe of the stock A2A JS v1 JSON-RPC serialization seam. */
import { JsonRpcTransportFactory } from "@a2a-js/sdk/client";
import { createHash, generateKeyPairSync } from "node:crypto";
import { LocalKeySigner } from "../dist/index.js";

const { privateKey } = generateKeyPairSync("ed25519");
const signer = new LocalKeySigner(
  "did:webvh:agent",
  privateKey.export({ format: "jwk" }),
);
let seen;
const signedFetch = async (_url, init) => {
  const raw = Buffer.from(init.body);
  const request = JSON.parse(raw);
  const headers = await signer.signHttpMessage("did:webvh:wallet", raw);
  seen = {
    method: request.method,
    digest: createHash("sha256").update(raw).digest("hex"),
    header: headers["Content-Digest"],
  };
  return new Response(
    JSON.stringify({
      jsonrpc: "2.0",
      id: request.id,
      result: { name: "fixture", supportedInterfaces: [] },
    }),
    { headers: { "content-type": "application/json" } },
  );
};
const factory = new JsonRpcTransportFactory({ fetchImpl: signedFetch });
const transport = await factory.create("https://wallet.example/a2a", {});
await transport.getExtendedAgentCard({});
if (
  seen.method !== "GetExtendedAgentCard" ||
  !seen.header.startsWith("sha-256=:")
)
  throw new Error("Unexpected SDK wire shape");
console.log(
  JSON.stringify({
    sdk: "@a2a-js/sdk 1.3.0",
    ...seen,
    limitation:
      "stock client does not verify Signet DID history, signed discovery bindings or final gateway digest",
  }),
);

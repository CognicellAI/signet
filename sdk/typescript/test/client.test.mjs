import { test } from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync, verify, createHash } from "node:crypto";
import { LocalKeySigner, SignetClient } from "../dist/index.js";

test("proof binds the exact bytes and changes nonce", async () => {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const signer = new LocalKeySigner(
    "did:webvh:agent",
    privateKey.export({ format: "jwk" }),
  );
  const body = Buffer.from('{"x":1}');
  const proof = await signer.signRequest("did:webvh:wallet", body);
  const [h, c, s] = proof.split(".");
  const claims = JSON.parse(Buffer.from(c, "base64url"));
  assert.equal(
    claims.content_sha256,
    createHash("sha256").update(body).digest("hex"),
  );
  assert.equal(claims.aud, "did:webvh:wallet");
  assert.ok(
    verify(
      null,
      Buffer.from(`${h}.${c}`),
      publicKey,
      Buffer.from(s, "base64url"),
    ),
  );
  assert.notEqual(proof, await signer.signRequest("did:webvh:wallet", body));
});

test("verified peer required and stable business IDs survive retry", async () => {
  const bodies = [];
  const transport = {
    async exchange(_endpoint, _wallet, raw) {
      const body = JSON.parse(Buffer.from(raw));
      bodies.push(body);
      return {
        status: 200,
        requestSha256: "digest",
        frame: {
          jsonrpc: "2.0",
          id: body.id,
          result: {
            task: {
              id: "task-1",
              status: { state: "TASK_STATE_AUTH_REQUIRED" },
            },
          },
        },
      };
    },
  };
  const verifier = {
    async inspect() {
      return "history";
    },
  };
  const client = new SignetClient(
    "https://wallet.example/a2a",
    "did:webvh:wallet",
    "did:webvh:agent",
    transport,
    verifier,
  );
  await assert.rejects(client.invoke("op", {}, "stable"), /Verify wallet/);
  await client.verifyPeer();
  assert.equal((await client.invoke("op", { n: 1 }, "stable")).id, "task-1");
  await client.invoke("op", { n: 1 }, "stable");
  assert.equal(bodies[0].params.message.parts[0].data.request_id, "stable");
  assert.deepEqual(bodies[0].params, bodies[1].params);
  await assert.rejects(
    client.invoke("op", { n: Number.MAX_SAFE_INTEGER + 1 }, "x"),
    /Unsafe/,
  );
});

test("discovery rejects unsafe catalog after verifier", async () => {
  const card = {
    supportedInterfaces: [{ url: "https://wallet.example/a2a" }],
    capabilities: {
      extendedAgentCard: true,
      extensions: [{ uri: "urn:signet:operation-discovery:v1" }],
    },
  };
  const transport = {
    async exchange(_e, _w, raw) {
      const b = JSON.parse(Buffer.from(raw));
      return {
        status: 200,
        requestSha256: "hash",
        frame: { jsonrpc: "2.0", id: b.id, result: card },
      };
    },
  };
  const verifier = {
    async inspect() {
      return "history";
    },
    async discovery(_w, _a, hash) {
      assert.equal(hash, "hash");
      return [
        {
          op: "op",
          description: "bad\ntext",
          input_schema: { type: "object", additionalProperties: false },
          access_hint: "grant_present",
        },
      ];
    },
  };
  const c = new SignetClient(
    "https://wallet.example/a2a",
    "did:webvh:w",
    "did:webvh:a",
    transport,
    verifier,
  );
  await c.verifyPeer();
  await assert.rejects(c.discover("history"), /Invalid catalog/);
});

test("RFC 9421 covers digest and wallet DID", async () => {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const signer = new LocalKeySigner(
    "did:webvh:agent",
    privateKey.export({ format: "jwk" }),
  );
  const body = Buffer.from('{"x":1}');
  const headers = await signer.signHttpMessage("did:webvh:wallet", body);
  assert.equal(
    headers["Content-Digest"],
    `sha-256=:${createHash("sha256").update(body).digest("base64")}:`,
  );
  const params = headers["Signature-Input"].slice(5);
  const base = `"content-digest": ${headers["Content-Digest"]}\n"a2a-target-did": did:webvh:wallet\n"@signature-params": ${params}`;
  assert.ok(
    verify(
      null,
      Buffer.from(base),
      publicKey,
      Buffer.from(headers.Signature.slice(6, -1), "base64"),
    ),
  );
});

test("Connect challenge is bound and consumed once", async () => {
  const { ConnectAttempt } = await import("../dist/index.js");
  const { privateKey } = generateKeyPairSync("ed25519");
  const signer = new LocalKeySigner(
    "did:webvh:agent",
    privateKey.export({ format: "jwk" }),
  );
  const attempt = new ConnectAttempt(
    "did:webvh:wallet",
    "https://app.example",
    "alice",
    "https://app.example/callback",
    "did:webvh:agent",
  );
  const request = await attempt.signedRequest(signer);
  const payload = JSON.parse(request.payload_json);
  assert.equal(payload.challenge, attempt.challenge);
  const verifier = {
    async wallet(_w, _h, _c, proof) {
      assert.equal(proof, "proof");
      return {
        claims: {
          challenge: attempt.challenge,
          aud: "did:webvh:agent",
          app_origin: "https://app.example",
          account_id_hash: payload.account_id_hash,
        },
      };
    },
  };
  await attempt.verifyCallback(verifier, "history", {}, "proof");
  await assert.rejects(
    attempt.verifyCallback(verifier, "history", {}, "proof"),
    /consumed/,
  );
});

test("gateway binds destination and requires final digest", async () => {
  const { GatewayTransport } = await import("../dist/index.js");
  let count = 0;
  const gateway = new GatewayTransport(
    "https://gateway.example/a2a",
    "https://wallet.example/a2a",
    "did:webvh:wallet",
    async () => {
      count++;
      return new Response("{}", { status: 200 });
    },
  );
  await assert.rejects(
    gateway.exchange(
      "https://other.example/a2a",
      "did:webvh:wallet",
      Buffer.from("{}"),
    ),
    /different wallet/,
  );
  assert.equal(count, 0);
  await assert.rejects(
    gateway.exchange(
      "https://wallet.example/a2a",
      "did:webvh:wallet",
      Buffer.from("{}"),
    ),
    /digest/,
  );
});

test("subscribe parses bounded SSE and validates response IDs", async () => {
  const { DirectA2aTransport } = await import("../dist/index.js");
  const { privateKey } = generateKeyPairSync("ed25519");
  const signer = new LocalKeySigner(
    "did:webvh:agent",
    privateKey.export({ format: "jwk" }),
  );
  const fetcher = async (_url, opts) => {
    const request = JSON.parse(Buffer.from(opts.body));
    return new Response(
      `data: ${JSON.stringify({ jsonrpc: "2.0", id: request.id, result: { task: { id: "task-1" } } })}\n\ndata: ${JSON.stringify({ jsonrpc: "2.0", id: request.id, result: { statusUpdate: { state: "TASK_STATE_COMPLETED" } } })}\n\n`,
      { headers: { "content-type": "text/event-stream" } },
    );
  };
  const client = new SignetClient(
    "https://wallet.example/a2a",
    "did:webvh:wallet",
    "did:webvh:agent",
    new DirectA2aTransport(signer, fetcher),
    {
      async inspect() {
        return "history";
      },
    },
  );
  await client.verifyPeer();
  const events = [];
  for await (const event of client.subscribe("task-1")) events.push(event);
  assert.equal(events.length, 2);
  assert.equal(events[1].statusUpdate.state, "TASK_STATE_COMPLETED");
});

test("ES256 emits JOSE raw signature over exact body digest", async () => {
  const { privateKey, publicKey } = generateKeyPairSync("ec", {
    namedCurve: "prime256v1",
  });
  const signer = new LocalKeySigner(
    "did:webvh:agent",
    privateKey.export({ format: "jwk" }),
  );
  const body = Buffer.from('{"count":1}');
  const [header, claims, signature] = (
    await signer.signRequest("did:webvh:wallet", body)
  ).split(".");
  assert.equal(JSON.parse(Buffer.from(header, "base64url")).alg, "ES256");
  assert.equal(
    JSON.parse(Buffer.from(claims, "base64url")).content_sha256,
    createHash("sha256").update(body).digest("hex"),
  );
  assert.equal(Buffer.from(signature, "base64url").length, 64);
  assert.ok(
    verify(
      "sha256",
      Buffer.from(`${header}.${claims}`),
      { key: publicKey, dsaEncoding: "ieee-p1363" },
      Buffer.from(signature, "base64url"),
    ),
  );
});

test("signed request serializes i64 bigint exactly and rejects unsafe numbers", async () => {
  let bytes;
  const transport = {
    async exchange(_e, _w, raw) {
      bytes = Buffer.from(raw).toString();
      const rpc = JSON.parse(bytes);
      return {
        status: 200,
        requestSha256: "hash",
        frame: { jsonrpc: "2.0", id: rpc.id, result: { task: { id: "task" } } },
      };
    },
  };
  const client = new SignetClient(
    "https://wallet.example/a2a",
    "did:webvh:w",
    "did:webvh:a",
    transport,
    {
      async inspect() {
        return "history";
      },
    },
  );
  await client.verifyPeer();
  await client.invoke("op", { amount: 9223372036854775807n }, "id");
  assert.match(bytes, /"amount":9223372036854775807/);
  await assert.rejects(
    client.invoke("op", { amount: 9223372036854775808n }, "id"),
    /64-bit/,
  );
  await assert.rejects(
    client.invoke("op", { amount: 9007199254740992 }, "id"),
    /Unsafe/,
  );
});

test("invalid numbers and omitted limits cannot become standing requests", async () => {
  const client = new SignetClient("https://wallet.example/a2a", "did:webvh:w", "did:webvh:a", {}, {});
  for (const requested_limit of [NaN, Infinity, undefined, 0, 1.5, 100001]) {
    const jitGrant = { reason: "test", requested_limit, requested_ttl_secs: 600, requested_budget_max: null };
    await assert.rejects(client.invoke("op", {}, "id", { jitGrant }), /Invalid grant ceiling/);
    await assert.rejects(client.requestGrant("op", {}, "id", jitGrant), /Invalid grant ceiling/);
  }
});

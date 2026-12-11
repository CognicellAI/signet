import { test } from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync, verify, createHash } from "node:crypto";
import { WebCryptoSigner } from "../dist/webcrypto.js";

for (const kind of ["ed25519", "ec"])
  test(`WebCrypto ${kind} signs interoperable proofs`, async () => {
    const keys =
      kind === "ec"
        ? generateKeyPairSync("ec", { namedCurve: "prime256v1" })
        : generateKeyPairSync("ed25519");
    const signer = await WebCryptoSigner.fromJwk(
      "did:webvh:agent",
      keys.privateKey.export({ format: "jwk" }),
    );
    const body = new TextEncoder().encode('{"count":1}');
    const [h, c, s] = (
      await signer.signRequest("did:webvh:wallet", body)
    ).split(".");
    const claims = JSON.parse(Buffer.from(c, "base64url"));
    assert.equal(
      claims.content_sha256,
      createHash("sha256").update(body).digest("hex"),
    );
    assert.ok(
      verify(
        kind === "ec" ? "sha256" : null,
        Buffer.from(`${h}.${c}`),
        { key: keys.publicKey, dsaEncoding: "ieee-p1363" },
        Buffer.from(s, "base64url"),
      ),
    );
    const headers = await signer.signHttpMessage("did:webvh:wallet", body);
    const params = headers["Signature-Input"].slice(5);
    const signed = `"content-digest": ${headers["Content-Digest"]}\n"a2a-target-did": did:webvh:wallet\n"@signature-params": ${params}`;
    assert.ok(
      verify(
        kind === "ec" ? "sha256" : null,
        Buffer.from(signed),
        { key: keys.publicKey, dsaEncoding: "ieee-p1363" },
        Buffer.from(headers.Signature.slice(6, -1), "base64"),
      ),
    );
  });

test("browser Connect binds the challenge and consumes it once", async () => {
  const { WebConnectAttempt } = await import("../dist/webcrypto.js");
  const { privateKey } = generateKeyPairSync("ed25519");
  const signer = await WebCryptoSigner.fromJwk(
    "did:webvh:agent",
    privateKey.export({ format: "jwk" }),
  );
  const attempt = new WebConnectAttempt(
    "did:webvh:wallet",
    "https://app.example",
    "alice",
    "https://app.example/callback",
    "did:webvh:agent",
  );
  const payload = JSON.parse(
    (await attempt.signedRequest(signer)).payload_json,
  );
  const verifyCallback = async () => ({
    claims: {
      challenge: attempt.challenge,
      aud: "did:webvh:agent",
      app_origin: "https://app.example",
      account_id_hash: payload.account_id_hash,
    },
  });
  await attempt.verifyCallback(verifyCallback, "proof");
  await assert.rejects(
    attempt.verifyCallback(verifyCallback, "proof"),
    /consumed/,
  );
});

/** Browser-safe request proof signer. No Node imports or key persistence. */
const encoder = new TextEncoder();
function base64(bytes: Uint8Array): string {
  let value = "";
  for (const byte of bytes) value += String.fromCharCode(byte);
  return btoa(value);
}
function base64url(bytes: Uint8Array): string {
  return base64(bytes)
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replace(/=+$/, "");
}
function encoded(value: unknown): string {
  return base64url(encoder.encode(JSON.stringify(value)));
}
function nonce(): string {
  return base64url(globalThis.crypto.getRandomValues(new Uint8Array(16)));
}
function plain(bytes: Uint8Array): ArrayBuffer {
  return Uint8Array.from(bytes).buffer;
}
async function hash(bytes: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(
    await globalThis.crypto.subtle.digest("SHA-256", plain(bytes)),
  );
}
function hex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export class WebCryptoSigner {
  private constructor(
    readonly agentDid: string,
    private readonly key: CryptoKey,
    readonly algorithm: "EdDSA" | "ES256",
    readonly fragment: string,
  ) {}
  static async fromJwk(
    agentDid: string,
    jwk: JsonWebKey,
    fragment = "authentication",
  ): Promise<WebCryptoSigner> {
    if (
      !agentDid.startsWith("did:webvh:") ||
      !fragment ||
      fragment.includes("#") ||
      /["\\\x00-\x20\x7f]/.test(agentDid + fragment)
    )
      throw new Error("Invalid identity");
    const algorithm =
      jwk.kty === "OKP" && jwk.crv === "Ed25519"
        ? "EdDSA"
        : jwk.kty === "EC" && jwk.crv === "P-256"
          ? "ES256"
          : null;
    if (!algorithm) throw new Error("Expected Ed25519 or P-256 key");
    const key = await globalThis.crypto.subtle.importKey(
      "jwk",
      jwk,
      algorithm === "EdDSA"
        ? { name: "Ed25519" }
        : { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["sign"],
    );
    return new WebCryptoSigner(agentDid, key, algorithm, fragment);
  }
  private async sign(input: string): Promise<Uint8Array> {
    return new Uint8Array(
      await globalThis.crypto.subtle.sign(
        this.algorithm === "EdDSA"
          ? { name: "Ed25519" }
          : { name: "ECDSA", hash: "SHA-256" },
        this.key,
        encoder.encode(input),
      ),
    );
  }
  async signRequest(walletDid: string, body: Uint8Array): Promise<string> {
    const now = Math.floor(Date.now() / 1000);
    const header = encoded({
      alg: this.algorithm,
      typ: "request-proof+jwt",
      kid: `${this.agentDid}#${this.fragment}`,
    });
    const claims = encoded({
      iss: this.agentDid,
      aud: walletDid,
      purpose: "request-integrity",
      content_sha256: hex(await hash(body)),
      jti: nonce(),
      iat: now,
      exp: now + 120,
    });
    const input = `${header}.${claims}`;
    return `${input}.${base64url(await this.sign(input))}`;
  }
  async signHttpMessage(
    walletDid: string,
    body: Uint8Array,
  ): Promise<Record<string, string>> {
    if (
      !walletDid.startsWith("did:webvh:") ||
      /[\x00-\x20\x7f]/.test(walletDid)
    )
      throw new Error("Invalid wallet DID");
    const created = Math.floor(Date.now() / 1000),
      alg = this.algorithm === "EdDSA" ? "ed25519" : "ecdsa-p256-sha256";
    const contentDigest = `sha-256=:${base64(await hash(body))}:`;
    const params = `("content-digest" "a2a-target-did");created=${created};expires=${created + 120};nonce="${nonce()}";keyid="${this.agentDid}#${this.fragment}";alg="${alg}";tag="request-integrity"`;
    const signing = `"content-digest": ${contentDigest}\n"a2a-target-did": ${walletDid}\n"@signature-params": ${params}`;
    return {
      "Content-Digest": contentDigest,
      "A2A-Target-DID": walletDid,
      "Signature-Input": `sig1=${params}`,
      Signature: `sig1=:${base64(await this.sign(signing))}:`,
    };
  }
}

/** Browser Connect session; the supplied verifier must authenticate the wallet proof. */
export class WebConnectAttempt {
  readonly challenge = base64url(
    globalThis.crypto.getRandomValues(new Uint8Array(24)),
  );
  private consumed = false;
  constructor(
    readonly walletDid: string,
    readonly appOrigin: string,
    readonly accountLabel: string,
    readonly callbackUrl: string,
    readonly agentDid: string,
  ) {
    const origin = new URL(appOrigin),
      callback = new URL(callbackUrl);
    if (
      origin.origin !== appOrigin ||
      callback.origin !== origin.origin ||
      origin.username ||
      origin.password ||
      callback.username ||
      callback.password
    )
      throw new Error("Invalid Connect origin or callback");
  }
  async signedRequest(
    signer: WebCryptoSigner,
  ): Promise<{ payload_json: string; proof_jws: string }> {
    if (this.consumed || signer.agentDid !== this.agentDid)
      throw new Error("Invalid Connect signer or consumed session");
    const payload_json = JSON.stringify({
      wallet_did: this.walletDid,
      app_origin: this.appOrigin,
      account_label: this.accountLabel,
      account_id_hash: hex(await hash(encoder.encode(this.accountLabel))),
      callback_url: this.callbackUrl,
      challenge: this.challenge,
    });
    return {
      payload_json,
      proof_jws: await signer.signRequest(
        this.walletDid,
        encoder.encode(payload_json),
      ),
    };
  }
  async verifyCallback(
    verify: (
      walletDid: string,
      proof: string,
    ) => Promise<{ claims: Record<string, unknown> }>,
    proof: string,
  ) {
    if (this.consumed) throw new Error("Connect session consumed");
    const verified = await verify(this.walletDid, proof),
      accountHash = hex(await hash(encoder.encode(this.accountLabel))),
      claims = verified.claims;
    if (
      this.consumed ||
      claims.challenge !== this.challenge ||
      claims.aud !== this.agentDid ||
      claims.app_origin !== this.appOrigin ||
      claims.account_id_hash !== accountHash
    )
      throw new Error("Connect confirmation does not match session");
    this.consumed = true;
    return verified;
  }
}

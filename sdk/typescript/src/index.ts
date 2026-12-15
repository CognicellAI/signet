import { stringify as stringifyLossless } from "lossless-json";
import { Ajv2020 } from "ajv/dist/2020.js";
import {
  createHash,
  randomBytes,
  randomUUID,
  sign,
  createPrivateKey,
  type JsonWebKey,
} from "node:crypto";
import { spawn } from "node:child_process";

const digest = (body: Uint8Array) =>
  createHash("sha256").update(body).digest("hex");
const b64 = (value: string | Uint8Array) =>
  Buffer.from(value).toString("base64url");

export interface ProofSigner {
  readonly agentDid?: string;
  signRequest(walletDid: string, body: Uint8Array): Promise<string>;
  signHttpMessage?(
    walletDid: string,
    body: Uint8Array,
  ): Promise<Record<string, string>>;
}
export class LocalKeySigner implements ProofSigner {
  constructor(
    readonly agentDid: string,
    private readonly key: JsonWebKey,
    readonly fragment = "authentication",
  ) {
    if (
      !agentDid.startsWith("did:webvh:") ||
      !fragment ||
      fragment.includes("#") ||
      /["\\\x00-\x20\x7f]/.test(agentDid + fragment)
    )
      throw new Error("Invalid identity");
  }
  async signRequest(walletDid: string, body: Uint8Array): Promise<string> {
    const alg =
      this.key.kty === "OKP" && this.key.crv === "Ed25519"
        ? "EdDSA"
        : this.key.kty === "EC" && this.key.crv === "P-256"
          ? "ES256"
          : null;
    if (!alg) throw new Error("Expected Ed25519 or P-256 key");
    const now = Math.floor(Date.now() / 1000);
    const header = b64(
      JSON.stringify({
        alg,
        typ: "request-proof+jwt",
        kid: `${this.agentDid}#${this.fragment}`,
      }),
    );
    const claims = b64(
      JSON.stringify({
        iss: this.agentDid,
        aud: walletDid,
        purpose: "request-integrity",
        content_sha256: digest(body),
        jti: randomBytes(16).toString("base64url"),
        iat: now,
        exp: now + 120,
      }),
    );
    const input = `${header}.${claims}`;
    const key = createPrivateKey({ key: this.key, format: "jwk" });
    const signature = sign(
      alg === "EdDSA" ? null : "sha256",
      Buffer.from(input),
      { key, dsaEncoding: "ieee-p1363" },
    );
    return `${input}.${b64(signature)}`;
  }
  async signHttpMessage(
    walletDid: string,
    body: Uint8Array,
  ): Promise<Record<string, string>> {
    const alg =
      this.key.kty === "OKP" && this.key.crv === "Ed25519"
        ? "ed25519"
        : this.key.kty === "EC" && this.key.crv === "P-256"
          ? "ecdsa-p256-sha256"
          : null;
    if (!alg) throw new Error("Expected Ed25519 or P-256 key");
    if (
      !walletDid.startsWith("did:webvh:") ||
      /[\x00-\x20\x7f]/.test(walletDid)
    )
      throw new Error("Invalid wallet DID");
    const created = Math.floor(Date.now() / 1000);
    const contentDigest = `sha-256=:${createHash("sha256").update(body).digest("base64")}:`;
    const params = `("content-digest" "a2a-target-did");created=${created};expires=${created + 120};nonce="${randomBytes(16).toString("base64url")}";keyid="${this.agentDid}#${this.fragment}";alg="${alg}";tag="request-integrity"`;
    const base = `"content-digest": ${contentDigest}\n"a2a-target-did": ${walletDid}\n"@signature-params": ${params}`;
    const signature = sign(
      alg === "ed25519" ? null : "sha256",
      Buffer.from(base),
      {
        key: createPrivateKey({ key: this.key, format: "jwk" }),
        dsaEncoding: "ieee-p1363",
      },
    ).toString("base64");
    return {
      "Content-Digest": contentDigest,
      "A2A-Target-DID": walletDid,
      "Signature-Input": `sig1=${params}`,
      Signature: `sig1=:${signature}:`,
    };
  }
}
export interface Exchange {
  status: number;
  requestSha256: string;
  frame: unknown;
}
export interface A2aTransport {
  exchange(
    endpoint: string,
    walletDid: string,
    body: Uint8Array,
  ): Promise<Exchange>;
  stream?(
    endpoint: string,
    walletDid: string,
    body: Uint8Array,
  ): Promise<{
    status: number;
    requestSha256: string;
    messages: AsyncIterable<unknown>;
  }>;
}
export class DirectA2aTransport implements A2aTransport {
  constructor(
    readonly signer: ProofSigner,
    readonly fetcher: typeof fetch = fetch,
    readonly profile: "rfc9421" | "bearer" = "rfc9421",
  ) {}
  async exchange(
    endpoint: string,
    walletDid: string,
    body: Uint8Array,
  ): Promise<Exchange> {
    const headers = await this.headers(walletDid, body);
    const response = await this.fetcher(endpoint, {
      method: "POST",
      redirect: "error",
      headers: {
        "Content-Type": "application/json",
        "A2A-Version": "1.0",
        ...headers,
      },
      body: Buffer.from(body),
      signal: AbortSignal.timeout(15000),
    });
    const bytes = await bounded(response, 1024 * 1024);
    return {
      status: response.status,
      requestSha256: digest(body),
      frame: JSON.parse(bytes.toString("utf8")),
    };
  }
  private async headers(
    walletDid: string,
    body: Uint8Array,
  ): Promise<Record<string, string>> {
    if (this.profile === "bearer")
      return {
        Authorization: `Bearer ${await this.signer.signRequest(walletDid, body)}`,
      };
    if (!this.signer.signHttpMessage)
      throw new Error("Signer must support RFC 9421");
    return this.signer.signHttpMessage(walletDid, body);
  }
  async stream(endpoint: string, walletDid: string, body: Uint8Array) {
    const response = await this.fetcher(endpoint, {
      method: "POST",
      redirect: "error",
      headers: {
        "Content-Type": "application/json",
        "A2A-Version": "1.0",
        Accept: "text/event-stream, application/json",
        ...(await this.headers(walletDid, body)),
      },
      body: Buffer.from(body),
      signal: AbortSignal.timeout(30000),
    });
    return {
      status: response.status,
      requestSha256: digest(body),
      messages: rpcMessages(response),
    };
  }
}
async function bounded(response: Response, limit: number): Promise<Buffer> {
  if (!response.body) return Buffer.alloc(0);
  const reader = response.body.getReader();
  const chunks: Buffer[] = [];
  let size = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.length;
      if (size > limit) {
        await reader.cancel();
        throw new Error("Response too large");
      }
      chunks.push(Buffer.from(value));
    }
  } finally {
    reader.releaseLock();
  }
  return Buffer.concat(chunks);
}
async function* rpcMessages(response: Response): AsyncGenerator<unknown> {
  if (
    !response.headers
      .get("content-type")
      ?.toLowerCase()
      .startsWith("text/event-stream")
  ) {
    yield JSON.parse((await bounded(response, 1024 * 1024)).toString());
    return;
  }
  if (!response.body) return;
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let pending = "";
  let data: string[] = [];
  let size = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      pending += decoder.decode(value, { stream: !done });
      if (Buffer.byteLength(pending) > 1024 * 1024)
        throw new Error("SSE event too large");
      let newline: number;
      while ((newline = pending.indexOf("\n")) >= 0) {
        let line = pending.slice(0, newline);
        pending = pending.slice(newline + 1);
        if (line.endsWith("\r")) line = line.slice(0, -1);
        if (!line) {
          if (data.length) {
            yield JSON.parse(data.join("\n"));
            data = [];
            size = 0;
          }
        } else if (line.startsWith("data:")) {
          const part = line.slice(5).replace(/^ /, "");
          size += Buffer.byteLength(part) + 1;
          if (size > 1024 * 1024) throw new Error("SSE event too large");
          data.push(part);
        }
      }
      if (done) break;
    }
  } finally {
    await reader.cancel();
    reader.releaseLock();
  }
}

/** Delegate proof generation to a caller-configured HTTPS signer. */
export class HttpProofSigner implements ProofSigner {
  constructor(
    readonly agentDid: string,
    readonly build: (walletDid: string, sha256: string) => Request,
    readonly extract: (response: Response) => Promise<string>,
    readonly fetcher: typeof fetch = fetch,
  ) {}
  async signRequest(walletDid: string, body: Uint8Array): Promise<string> {
    const request = this.build(walletDid, digest(body));
    const url = new URL(request.url);
    if (url.protocol !== "https:" || url.username || url.password)
      throw new Error("Remote signer requires HTTPS");
    const response = await this.fetcher(request, {
      redirect: "error",
      signal: AbortSignal.timeout(15000),
    });
    if (!response.ok) throw new Error("Remote signer rejected request");
    return this.extract(response);
  }
}

/** Gateway receives a fixed endpoint and must report the exact signed digest. */
export class GatewayTransport implements A2aTransport {
  constructor(
    readonly route: string,
    readonly walletEndpoint: string,
    readonly walletDid: string,
    readonly fetcher: typeof fetch = fetch,
    readonly headers: Record<string, string> = {},
  ) {
    const url = new URL(route);
    if (url.protocol !== "https:" || url.username || url.password || url.hash)
      throw new Error("Gateway requires HTTPS");
  }
  async exchange(
    endpoint: string,
    walletDid: string,
    body: Uint8Array,
  ): Promise<Exchange> {
    if (endpoint !== this.walletEndpoint || walletDid !== this.walletDid)
      throw new Error("Gateway route is bound to a different wallet");
    const response = await this.fetcher(this.route, {
      method: "POST",
      redirect: "error",
      headers: {
        ...this.headers,
        "Content-Type": "application/json",
        "A2A-Version": "1.0",
      },
      body: Buffer.from(body),
      signal: AbortSignal.timeout(15000),
    });
    const requestSha256 = response.headers.get("Signet-Request-SHA256");
    if (!requestSha256 || !/^[0-9a-f]{64}$/.test(requestSha256))
      throw new Error("Gateway omitted final authenticated digest");
    return {
      status: response.status,
      requestSha256,
      frame: JSON.parse((await bounded(response, 1024 * 1024)).toString()),
    };
  }
  async stream(endpoint: string, walletDid: string, body: Uint8Array) {
    if (endpoint !== this.walletEndpoint || walletDid !== this.walletDid)
      throw new Error("Gateway route is bound to a different wallet");
    const response = await this.fetcher(this.route, {
      method: "POST",
      redirect: "error",
      headers: {
        ...this.headers,
        "Content-Type": "application/json",
        "A2A-Version": "1.0",
        Accept: "text/event-stream, application/json",
      },
      body: Buffer.from(body),
      signal: AbortSignal.timeout(30000),
    });
    const requestSha256 = response.headers.get("Signet-Request-SHA256");
    if (!requestSha256 || !/^[0-9a-f]{64}$/.test(requestSha256))
      throw new Error("Gateway omitted final authenticated digest");
    return {
      status: response.status,
      requestSha256,
      messages: rpcMessages(response),
    };
  }
}
type Obj = Record<string, any>;

export interface GrantRequest {
  reason: string;
  requested_limit: number | null;
  requested_budget_max: number | null;
  requested_ttl_secs: number | null;
  step_up?: boolean;
}
// JSON.stringify converts non-finite numbers to null. Never turn invalid
// input into a signed request for an uncapped grant.
function checkedGrant(request: GrantRequest): GrantRequest {
  if (typeof request?.reason !== "string" || !request.reason.trim())
    throw new Error("Grant reason required");
  for (const key of ["requested_limit", "requested_ttl_secs", "requested_budget_max"] as const) {
    const value = request[key];
    if (value !== null && (!Number.isSafeInteger(value) || value < 1 ||
        (key === "requested_limit" && value > 100000)))
      throw new Error("Invalid grant ceiling " + key);
  }
  return request;
}

export interface CardVerifier {
  inspect(wallet: string, endpoint: string): Promise<string>;
  wallet(
    wallet: string,
    history: string,
    card: Obj,
    proof?: string,
  ): Promise<Obj>;
  discovery(
    wallet: string,
    caller: string,
    requestSha256: string,
    history: string,
    card: Obj,
  ): Promise<Obj[]>;
}
export class RustCliVerifier implements CardVerifier {
  constructor(readonly binary = "signet") {}
  private run(args: string[], evidence?: Obj): Promise<any> {
    return new Promise((resolve, reject) => {
      const child = spawn(this.binary, ["--dir", ".", ...args], {
        stdio: ["pipe", "pipe", "ignore"],
      });
      const chunks: Buffer[] = [];
      let size = 0;
      const timer = setTimeout(() => child.kill(), 20000);
      child.stdout.on("data", (chunk: Buffer) => {
        size += chunk.length;
        if (size > 1024 * 1024) child.kill();
        else chunks.push(chunk);
      });
      child.on("error", reject);
      child.on("close", (code) => {
        clearTimeout(timer);
        if (code !== 0 || size > 1024 * 1024)
          return reject(new Error("Signet verifier failed"));
        try {
          resolve(JSON.parse(Buffer.concat(chunks).toString()));
        } catch (e) {
          reject(e);
        }
      });
      child.stdin.on("error", () => {});
      child.stdin.end(evidence === undefined ? "" : JSON.stringify(evidence));
    });
  }
  inspect(wallet: string, endpoint: string): Promise<string> {
    return this.run([
      "inspect-discovery-peer",
      "--wallet",
      wallet,
      "--endpoint",
      endpoint,
    ]);
  }
  wallet(
    wallet: string,
    history: string,
    card: Obj,
    proof?: string,
  ): Promise<Obj> {
    return this.run(["verify-wallet", "--wallet", wallet], {
      history,
      card,
      connect_proof: proof ?? null,
    });
  }
  discovery(
    wallet: string,
    caller: string,
    requestSha256: string,
    history: string,
    card: Obj,
  ): Promise<Obj[]> {
    return this.run(
      [
        "verify-discovery",
        "--wallet",
        wallet,
        "--caller",
        caller,
        "--request-sha256",
        requestSha256,
      ],
      { history, card },
    );
  }
}
function extension(card: Obj, endpoint: string) {
  if (
    card.supportedInterfaces?.[0]?.url !== endpoint ||
    card.capabilities?.extendedAgentCard !== true ||
    card.capabilities?.extensions?.filter(
      (x: Obj) => x.uri === "urn:signet:operation-discovery:v1",
    ).length !== 1
  )
    throw new Error("Invalid discovery endpoint");
}
function safeJson(value: unknown): string {
  const result = stringifyLossless(value, (_key, v) => {
    if (
      typeof v === "number" &&
      (!Number.isFinite(v) || (Number.isInteger(v) && !Number.isSafeInteger(v)))
    )
      throw new Error("Unsafe JSON number");
    if (typeof v === "bigint" && (v < -(1n << 63n) || v > (1n << 63n) - 1n))
      throw new Error("Integer outside signed 64-bit range");
    return v;
  });
  if (result === undefined) throw new Error("Invalid JSON value");
  return result;
}
/** Compact view of a wallet task. Raw task remains available from client methods. */
export interface TaskOutcome {
  taskId: string;
  contextId: string;
  state: string;
  grantId?: string;
  message?: string;
  artifact?: unknown;
  outcomeUnknown: boolean;
}
export function taskOutcome(task: Obj): TaskOutcome {
  if (
    typeof task?.id !== "string" ||
    typeof task?.contextId !== "string" ||
    typeof task?.status?.state !== "string"
  )
    throw new Error("Invalid wallet task");
  const message = task.status.message?.parts?.[0]?.text;
  const state = task.status.state;
  return {
    taskId: task.id,
    contextId: task.contextId,
    state,
    grantId: task.metadata?.grant_id,
    message,
    artifact: task.artifacts?.[0]?.parts?.[0]?.data,
    outcomeUnknown:
      state === "TASK_STATE_FAILED" && message === "outcome_unknown",
  };
}
export class RpcError extends Error {
  constructor(
    readonly status: number,
    readonly code: number,
  ) {
    super(`Signet returned HTTP ${status} / JSON-RPC ${code}`);
  }
}
export class SignetClient {
  private selected = false;
  constructor(
    readonly endpoint: string,
    readonly walletDid: string,
    readonly agentDid: string,
    readonly transport: A2aTransport,
    readonly verifier: CardVerifier = new RustCliVerifier(),
  ) {}
  async verifyPeer(): Promise<string> {
    const url = new URL(this.endpoint);
    if (
      url.protocol !== "https:" ||
      url.username ||
      url.password ||
      url.search ||
      url.hash
    )
      throw new Error("Expected HTTPS wallet endpoint");
    const history = await this.verifier.inspect(this.walletDid, this.endpoint);
    this.selected = true;
    return history;
  }
  async verifyLocalPeer(fetcher: typeof fetch = fetch): Promise<string> {
    const url = new URL(this.endpoint);
    if (
      url.protocol !== "http:" ||
      !["127.0.0.1", "[::1]"].includes(url.hostname) ||
      url.username ||
      url.password ||
      url.search ||
      url.hash
    )
      throw new Error("Expected numeric loopback wallet");
    const get = async (path: string, max: number) => {
      const r = await fetcher(new URL(path, url), {
        redirect: "error",
        signal: AbortSignal.timeout(15000),
      });
      if (!r.ok) throw new Error("Wallet fetch failed");
      const b = await bounded(r, max);
      return b.toString();
    };
    const history = await get("/.well-known/did.jsonl", 1024 * 1024);
    const card = JSON.parse(await get("/.well-known/agent-card.json", 65536));
    const verified = await this.verifier.wallet(this.walletDid, history, card);
    if (verified.endpoint !== this.endpoint)
      throw new Error("Wallet endpoint mismatch");
    extension(card, this.endpoint);
    this.selected = true;
    return history;
  }
  private async rpc(method: string, params: Obj): Promise<[any, string]> {
    if (!this.selected) throw new Error("Verify wallet first");
    const id = randomUUID();
    const body = Buffer.from(safeJson({ jsonrpc: "2.0", id, method, params }));
    const exchange = await this.transport.exchange(
      this.endpoint,
      this.walletDid,
      body,
    );
    const frame = exchange.frame as Obj;
    if (
      frame?.jsonrpc !== "2.0" ||
      (frame.id !== id &&
        !(exchange.status >= 400 && frame.id === null && frame.error))
    )
      throw new Error("Invalid JSON-RPC response");
    if (frame.error || exchange.status < 200 || exchange.status >= 300)
      throw new RpcError(exchange.status, frame.error?.code ?? -1);
    if (!("result" in frame)) throw new Error("Missing result");
    return [frame.result, exchange.requestSha256];
  }
  private async *streamRpc(method: string, params: Obj): AsyncGenerator<Obj> {
    if (!this.selected) throw new Error("Verify wallet first");
    if (!this.transport.stream)
      throw new Error("Transport does not support streaming");
    const rpcId = randomUUID();
    const body = Buffer.from(
      safeJson({
        jsonrpc: "2.0",
        id: rpcId,
        method,
        params,
      }),
    );
    const exchange = await this.transport.stream(
      this.endpoint,
      this.walletDid,
      body,
    );
    for await (const frameValue of exchange.messages) {
      const frame = frameValue as Obj;
      if (
        frame?.jsonrpc !== "2.0" ||
        (frame.id !== rpcId &&
          !(exchange.status >= 400 && frame.id === null && frame.error))
      )
        throw new Error("Invalid JSON-RPC response");
      if (frame.error || exchange.status < 200 || exchange.status >= 300)
        throw new RpcError(exchange.status, frame.error?.code ?? -1);
      if (!("result" in frame)) throw new Error("Missing result");
      yield frame.result;
    }
  }

  async *subscribe(id: string): AsyncGenerator<Obj> {
    yield* this.streamRpc("SubscribeToTask", { id });
  }
  async *invokeStreaming(
    op: string,
    args: Obj,
    requestId: string,
    options: { grantId?: string; jitGrant?: GrantRequest } = {},
  ): AsyncGenerator<Obj> {
    if (!requestId) throw new Error("requestId required");
    const data: Obj = {
      wallet_did: this.walletDid,
      request_id: requestId,
      action: "invoke",
      op,
      args,
    };
    if (options.grantId !== undefined) data.grant_id = options.grantId;
    if (options.jitGrant !== undefined) data.jit_grant = checkedGrant(options.jitGrant);
    yield* this.streamRpc("SendStreamingMessage", {
      message: { messageId: requestId, role: "ROLE_USER", parts: [{ data }] },
    });
  }

  async discover(history: string): Promise<Obj[]> {
    const [card, hash] = await this.rpc("GetExtendedAgentCard", {});
    const entries = await this.verifier.discovery(
      this.walletDid,
      this.agentDid,
      hash,
      history,
      card,
    );
    extension(card, this.endpoint);
    if (
      !Array.isArray(entries) ||
      entries.length > 32 ||
      new Set(entries.map((e) => e.op)).size !== entries.length
    )
      throw new Error("Invalid catalog");
    for (const e of entries)
      if (
        typeof e.op !== "string" ||
        !/^[a-zA-Z0-9_.-]{1,128}$/.test(e.op) ||
        typeof e.description !== "string" ||
        e.description.length > 256 ||
        /[\x00-\x1f\x7f-\x9f]/.test(e.description) ||
        e.input_schema?.type !== "object" ||
        e.input_schema?.additionalProperties !== false ||
        !["grant_present", "approval_required"].includes(e.access_hint)
      )
        throw new Error("Invalid catalog entry");
    const ajv = new Ajv2020({ strict: false, validateSchema: true });
    for (const entry of entries) {
      if (!ajv.validateSchema(entry.input_schema))
        throw new Error("Invalid operation schema");
      ajv.compile(entry.input_schema);
    }
    return entries;
  }
  async requestGrant(
    op: string, target: Obj, requestId: string, jitGrant: GrantRequest,
  ): Promise<Obj> {
    if (!requestId) throw new Error("requestId required");
    const data = { wallet_did: this.walletDid, request_id: requestId,
      action: "request_grant", op, args: target, jit_grant: checkedGrant(jitGrant) };
    const [result] = await this.rpc("SendMessage", {
      message: { messageId: requestId, role: "ROLE_USER", parts: [{ data }] },
    });
    return result.task;
  }
  async invoke(
    op: string,
    args: Obj,
    requestId: string,
    options: { grantId?: string; jitGrant?: GrantRequest } = {},
  ): Promise<Obj> {
    if (!requestId) throw new Error("requestId required");
    const data: Obj = {
      wallet_did: this.walletDid,
      request_id: requestId,
      action: "invoke",
      op,
      args,
    };
    if (options.grantId !== undefined) data.grant_id = options.grantId;
    if (options.jitGrant !== undefined) data.jit_grant = checkedGrant(options.jitGrant);
    const [result] = await this.rpc("SendMessage", {
      message: { messageId: requestId, role: "ROLE_USER", parts: [{ data }] },
    });
    return result.task;
  }
  async getTask(id: string): Promise<Obj> {
    return (await this.rpc("GetTask", { id }))[0];
  }
  async cancelTask(id: string): Promise<Obj> {
    return (await this.rpc("CancelTask", { id }))[0];
  }
}

/** One Connect challenge; persist and consume atomically for multi-worker apps. */
export class ConnectAttempt {
  readonly challenge = randomBytes(24).toString("base64url");
  private consumed = false;
  constructor(
    readonly walletDid: string,
    readonly appOrigin: string,
    readonly accountLabel: string,
    readonly callbackUrl: string,
    readonly agentDid: string,
  ) {
    const origin = new URL(appOrigin);
    const callback = new URL(callbackUrl);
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
  async signedRequest(signer: ProofSigner) {
    if (this.consumed || signer.agentDid !== this.agentDid)
      throw new Error("Invalid Connect signer or consumed session");
    const payload_json = safeJson({
      wallet_did: this.walletDid,
      app_origin: this.appOrigin,
      account_label: this.accountLabel,
      account_id_hash: digest(Buffer.from(this.accountLabel)),
      callback_url: this.callbackUrl,
      challenge: this.challenge,
    });
    return {
      payload_json,
      proof_jws: await signer.signRequest(
        this.walletDid,
        Buffer.from(payload_json),
      ),
    };
  }
  async verifyCallback(
    verifier: CardVerifier,
    history: string,
    card: Obj,
    proof: string,
  ): Promise<Obj> {
    if (this.consumed) throw new Error("Connect session consumed");
    const verified = await verifier.wallet(
      this.walletDid,
      history,
      card,
      proof,
    );
    const claims = verified.claims;
    if (
      this.consumed ||
      claims?.challenge !== this.challenge ||
      claims.aud !== this.agentDid ||
      claims.app_origin !== this.appOrigin ||
      claims.account_id_hash !== digest(Buffer.from(this.accountLabel))
    )
      throw new Error("Connect confirmation does not match session");
    this.consumed = true;
    return verified;
  }
}

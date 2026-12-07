# Affinidi Gateway and Signet interoperability

Tested on 6 December 2026 with Signet source `425d9a2`, Google ADK `2.16.0`, and the published Affinidi Agent Gateway `1.0.11` ARM64 image. The image was pinned to `ghcr.io/affinidi-ai/agent-gateway@sha256:281e686948ac5ca77de9c261f2be31fb69a9cd36125d6ea90b94550a8b26be7c` (source tag commit `bccd37db21c7c062bedf9bcfd7f69baff4ae1cbe`). ADK used a scripted model and the disposable SDK wallet and counted HTTP provider. Real-provider and public HTTPS acceptance are pending. [Affinidi release](https://github.com/affinidi-ai/agent-gateway/releases/tag/v1.0.11)

| Check | Direct ADK control | Affinidi Access Point |
| --- | --- | --- |
| Signed extended card, caller binding, digest and TTL | Pass | Fail. Signet returned HTTP 401 / JSON-RPC `-32001`. |
| Wallet authentication of the final request bytes | Pass | Unverified. Discovery failed at proof authentication. |
| Gateway issuance of a Signet-compatible proof | Direct SDK sends the proof | Unverified. The configured route forwarded the request without establishing a compatible proof. |
| Approval, task ID, SSE and ADK resume | Pass | Blocked at discovery |
| Explicit grant revoked before the next invocation | Pass, HTTP 403 | Blocked at discovery |
| End-to-end trace join | Outside the direct control | Unverified |

The gateway matched the A2A 1.0 route and forwarded `GetExtendedAgentCard` to Signet. Signet rejected it with `invalid or expired request proof`. The wallet's protected methods require a fresh JWS from the paired caller DID with purpose `request-integrity` and the SHA-256 of the final request bytes. Affinidi documents upstream bearer credentials and identity presentations. No stock setting for issuing this Signet proof profile was identified in the pinned version. A second potential incompatibility is Affinidi's documented rewrite of interface URLs on extended card responses. The live request never reached that response stage. Neither product was patched. [Signet wire contract](../contracts/a2a-v1.md) · [Affinidi protocol behavior at the tested tag](https://github.com/affinidi-ai/agent-gateway/blob/v1.0.11/docs/PROTOCOLS.md)

## Reproduce locally

Build the disposable wallet and install the SDK and ADK adapter in a Python virtual environment.

```sh
cargo build --locked --bin signet-core --example sdk_fixture
python -m pip install -e sdk/python -e adapters/google_adk 'google-adk==2.16.0'
python scripts/gateway-check.py
```

For the gateway run, start the probe with a pause so the fixture stays open while you bind the gateway route.

```sh
python scripts/gateway-check.py --gateway http://127.0.0.1:18080/signet --configure
```

1. Start the pinned Affinidi image using its Docker configuration, with the HTTP listener bound to port `8080` in Docker and published to `127.0.0.1:18080` on the host. Add `http://127.0.0.1:18080` to that listener's external URLs. For the `/signet` route, add `"signet_interop": {"type": "proxy", "prefix": ""}` to the gateway's `routes` map. [Affinidi Docker setup at the tested tag](https://github.com/affinidi-ai/agent-gateway/blob/v1.0.11/docker-compose.yml)
2. Make the fixture's public port reachable from the gateway container. The Docker Desktop run used an NGINX container named `signet-interop-upstream` on the same Docker network. It forwarded to `http://host.docker.internal:<fixture-port>`, set `Host` to `127.0.0.1:<fixture-port>`, and disabled proxy buffering. The relay only bridged to the host fixture, whose public listener checks the Host header. The owner API stayed on host loopback.
3. Set up a disposable A2A Agent Surface using the following values. The gateway picked up this JSON from `/app/_storage/agent_surfaces/<surface_id>.json` on restart. Use a fresh UUID if creating another surface.

   ```json
   {
     "surface_id": "fb950b4b-dac6-4870-8a13-d3e6f076d273",
     "name": "Signet interop",
     "access_point": {
       "listen_address": "http://127.0.0.1:18080",
       "route": "/signet",
       "protocol": "a2a",
       "a2a": {"accepted_versions": ["1.0"], "validation": "envelope"}
     },
     "target": {"endpoint": "http://signet-interop-upstream:8080/a2a"}
   }
   ```

4. Verify the gateway is live, then resume the probe. The loopback-only diagnostic used a fixed upstream and no gateway credentials. The run exited `1` and reported the wallet's 401. Any future proof-issuing setup should bind workload identity and the intended wallet DID before issuing a request proof, then rerun the matrix with independent trace collection.

## Decisions to resolve before a compatibility claim

Confirm whether Affinidi offers an egress mechanism for issuing the Signet proof after request enrichment and preserving the wallet-signed extended card. The [transport example](../../sdk/python/examples/gateway_transport.py) can exercise a gateway with those capabilities. It uses an explicit byte-preservation assertion or a digest from the trusted gateway's `Signet-Request-SHA256` response header. That header is an example contract for a compatible gateway.

## Second gateway control

A standalone NGINX 1.28.3 reverse proxy (`nginx@sha256:a8b39bd9cf0f83869a2162827a0caf6137ddf759d50a171451b335cecc87d236`) exposed the same fixture flow at `http://127.0.0.1:18081/a2a`. It forwarded only the A2A path with the fixture Host header and response buffering disabled. The same ADK probe failed at signed discovery with HTTP 401 / JSON-RPC `-32001`. The proxy had no dynamic request signer. This is a negative control. The second proof-signing gateway acceptance gate remains open.

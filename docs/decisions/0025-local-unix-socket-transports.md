# ADR-0025 · Unix domain sockets for local wallet management and isolated bridges

**Accepted**

Signet is an owner-controlled security boundary running as a lightweight unprivileged binary on Linux and macOS hosts, containers, and Kubernetes pods. Listening on a plaintext local TCP port by default introduces port-squatting risk on multi-user hosts, browser DNS-rebinding/CSRF surface, and shared-Pod `localhost` reachability from public edge or tunnel sidecars (such as Caddy, `cloudflared`, or Tailscale). At the same time, placing an untrusted bridge or Cloud Connector on the wallet's `0700` state directory exposes `wallet.age`, `policy.sqlite`, and `owner.token` to that connector.

## Decision

Adopt HTTP/1.1 over Unix domain sockets as the permanent local transport standard and HTTPS as the permanent remote transport standard, with one transport-independent cryptographic authorization model across both:

| Interface | Standard | Isolation boundary |
|---|---|---|
| **Local Owner Control API** (`signet` CLI, Owner Companion) | `$WALLET_DIR/owner.sock` (`0600` in `0700` dir) | Same-UID `peer_cred` verification before sending credentials, `owner.token`, and Proposal 34 Owner Key signatures. Zero listening admin TCP port. |
| **Production-isolated bridges and connectors** (`signet-connector`, chat/ITSM relays) | Dedicated opt-in `--bridge-socket <PATH>` outside `$WALLET_DIR` (Linux, see setup below) | Separate OS user/group or Kubernetes `emptyDir` volume with zero access to `$WALLET_DIR`. Mounts only the closed `src/owner/bridge.rs` router (`Bearer brg_*` only, rejects `owner.token`, zero admin routes). |
| **Single-user development onboarding** | `owner.sock` with `Bearer brg_*` | Existing `src/owner.rs` guard routes `brg_*` directly into `bridge::dispatch` without restarting listeners. Explicitly labeled development-only (same OS UID shares the owner trust boundary). |
| **Explicit loopback TCP** (`--owner 127.0.0.1:<port>`) | Opt-in exception only (never default, never fallback) | Reserved for Windows, OAuth 2.1 browser callbacks (until moved to an ephemeral per-flow RFC 8252 listener), and explicit test/dev harnesses. Disabled in production deployments. |
| **Remote A2A, connector-to-Cloud, wallet-to-provider** | HTTPS | TLS plus cryptographic request authentication (`did:webvh` signed proofs / signed transport). |

### Tradeoffs

- **Pros:** Zero listening admin TCP ports in production; kernel-enforced local access controls and peer UID verification; eliminates shared-Pod `localhost` reachability from public edge/tunnel sidecars in Kubernetes; clean migration path for connectors from `owner.sock` (development) to `--bridge-socket` (OS-isolated production) by changing one socket path with zero protocol changes.
- **Cons:** Local clients and connectors must support HTTP/1.1 over Unix sockets; OAuth 2.1 loopback callbacks and non-Unix hosts require explicit `--owner` TCP until an ephemeral OAuth callback listener is introduced; connectors targeting a cross-UID production `--bridge-socket` must pin cryptographic wallet identity (`wallet_did`/`wallet_scid` and wallet-signed envelopes) rather than assuming `peer_uid == geteuid()`.

## Verification

- Existing `src/local_owner.rs` unit tests and `sdk/owner/tests/test_live.py` (`test_local_socket_profile_and_companion`) verify `0700`/`0600` path checks, symlink rejection, stale socket recovery under `instance.lock`, and `peer_cred` mismatch rejection before credential transmission.
- `tests/owner_cli.rs` verifies `signet bridge create|list|describe|revoke` over the local owner listener, protected Owner Key consent, redacted bridge reads, denied admin routes, rejected unsigned decisions, and immediate post-revocation denial.
- Use `--bridge-socket` outside `$WALLET_DIR` and verify with an automated negative test that the isolated connector identity cannot read `wallet.age`, `policy.sqlite`, or `owner.token` and that public edge sidecars cannot reach either socket.

## Linux setup

Provision a different OS identity and private group per bridge installation. The wallet owns a canonical directory such as /run/bridges/alpha with mode 2750 and that group. The wallet account must be a member of the group. All ancestors must be root or wallet owned without group or other write permission. Keep the wallet home private. Start the protected wallet with `wallet start --bridge-socket /run/bridges/alpha/bridge.sock`. The optional socket uses 0660 and inherits the directory group. Give the worker only group access and a scoped bridge credential. Never grant the worker membership in the owner's private group. Do not use TCP owner mode with this listener. Provision the runtime directory on each boot. No new wallet state or exported credential is introduced.

The trusted owner issues and revokes bridge credentials locally. Treat the worker as able to read every field of each bridge response. It must not control any ancestor of the socket or any owner executable, storage or credential path. Keep owner and worker identities distinct even in single-host deployments. The bridge router has no administrative handlers. A valid owner bearer on it still reaches denial. No bridge credential permits direct changes to authority.

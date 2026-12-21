# Implement the interactive browser playground

Implement `localdocs/proposals/conformance-sandboxes-and-adoption-proof/interactive-browser-playground.md` and verify its acceptance gates. Run the real Signet engine with disposable demo credentials, preserve the hardened egress and wallet authorization boundaries, and replace the legacy JavaScript decision mirror with the cartridge-driven, three-pane playground.

Provide the specified scenarios as data-only cartridges with honest recorded/live labels, and confirm the real approval, narrowing, retry, replay, tampering, revocation, expiry, budget, prompt-injection and incident-switch behaviors in the proposal. Preserve exact signed evidence; verify recorded traces by behavior and cryptographic validity, never by byte-identical regeneration — signatures, timestamps and identifiers differ between recordings by design.

Run the production build and tests, enforce the binary-size and dependency constraints, and verify the playground in desktop Chrome, Firefox and Safari on a deployed preview. Observe three first-time visitors complete the required money and non-money scenarios unassisted within five minutes and answer the comprehension questions. Record the artifacts, hashes, commands, outcomes and any outstanding gates in [acceptance evidence](../operations/acceptance.md); do not claim a deployment, CI recording or human observation without it.

The [current Playground](../manual/playground-guide.md) supersedes the recorded walkthrough with four browser simulations. Native recordings remain test fixtures for conformance. Use the [local quickstart](../manual/wallet-owners/quickstart.md) to evaluate a real wallet. The original live-runtime and visitor study goals above remain separate from the simulator.

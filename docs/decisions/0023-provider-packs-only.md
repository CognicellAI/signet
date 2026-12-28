# ADR-0023 · Provider operations come from installed packs

**Accepted for development**

## Decision

A fresh wallet has no provider operations. Signet Registry maintains the reviewed example packs. Installing a pack adds a contract to the local wallet. It grants no authority, publishes no listing and creates no account. A missing operation or conflicting digest fails closed. Running an installed operation does not depend on registry availability.

The pack defines operation identifiers, provider identifiers, service names, origins or credential-bound destinations, schemas, paths, request bindings, preflight checks, response projections and optional examples. CLI, companion and bridge consume the same installed metadata. Test fixtures may mirror a reviewed pack. Runtime code must never import those fixtures.

Core implements transport protocols, custody, authorization, limits, replay protection and evidence. It has no provider-specific credential variants or fallback adapters. Extend the manifest contract for new capabilities. Keep host-specific integrations outside the wallet and bridge.

## Owner decisions

- Review pack provenance, disclosure and destination before installation. A digest identifies bytes. It does not establish publisher identity.
- Connect a credential under an owner-selected handle. Static connection seals the supplied credential locally. There is no account verification endpoint, stored environment claim or sandbox badge. Check the provider console before testing. If the account is uncertain, stop before granting access.
- OAuth, [private network trust](0020-provider-network-trust.md) and per-operation preflight remain separate. A pack can expose diagnostics as separately authorized read operations.
- Review grants against the installed operation. A pack may opt into signed remote review with `review_fields` for required identifiers or budget values. Missing disclosure metadata disables this review. Local task review remains available.
- For `sigv4_query`, the pack selects a service and pinned path. The credential binds the provider, service, region and endpoint. The wallet signs GET locally. Policy, grant lifetime and the manifest cap constrain issuance. Revocation prevents new signatures. Already issued URLs may remain usable until expiry.

## Transition

Keep the prior binary and an encrypted backup. Existing generic HTTP credentials retain their format. Legacy provider credential variants require disconnection with the previous binary before upgrading or a new wallet. Follow the [owner guide](../manual/wallet-owners/accounts-and-access.md#check-the-account-before-granting-access). No automatic credential conversion, operation replacement or grant migration occurs.

## Checks

The wallet suite starts disposable wallets, installs explicitly selected packs and exercises denial, signed review, preflight, projection, expiry and revocation. Registry tests pin the example bundles and reject unreviewed content. Neither suite establishes that a particular external account is a sandbox.

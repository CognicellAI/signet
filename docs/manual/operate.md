---
title: Operate a wallet
---

A shop owner lets Clara, a support assistant, refund one payment. As the wallet operator, you keep the service running and protect the keys it uses. You may also be the owner.

Before you invite Clara to connect, check what she can reach from her machine.

## Check a local wallet

If you’re starting from an empty machine, [start a disposable wallet on loopback](source-walkthroughs.md#start-a-wallet-on-loopback). That exercise uses an explicit owner port and includes its own status check. Stop it with Ctrl+C before starting another wallet on the same ports.

For a running wallet with the default Unix socket, open a second terminal on the wallet host. Use the same profile or wallet directory as the running process.

```sh
signet wallet status
signet agent list
signet grant list
```

Compare the wallet DID with the one recorded at creation. A new wallet can have empty agent and grant lists. If the commands can’t connect, [check the local listener](troubleshooting.md#before-a-request-reaches-the-wallet) before making changes.

These checks tell you whether the owner controls respond locally. To check what a caller can reach, [verify the public route from another machine](field-guides/expose-wallet.md#4-verify-the-public-route-and-approve-one-invocation).

## Bring a wallet online

For a first installation, see [install Signet](wallet-owners/quickstart.md#1-install-signet) and [create a wallet](wallet-owners/setup.md). For service and container layouts, review the [packaging examples](field-guides/hosting-packaged.md) on a disposable deployment first.

Check the [storage layout and listeners](wallet-owners/run-a-wallet.md) before publishing a route. A caller needs the public identity history, Agent Card and A2A endpoint. Keep the owner socket, token and any owner TCP listener private. The [HTTPS walkthrough](field-guides/expose-wallet.md) contains a second-machine check and still needs a live tunnel test.

## Investigate a denied refund

Ask the caller for the request ID. On the issuing wallet, run `signet activity list --request-id ID`. Match the caller and operation before looking up the grant. A caller might see only `policy_denied` while the owner can see that the budget ran out.

An empty recent activity list cannot tell you whether a refund happened. Check the payment service before trying again. For older events consult your configured collector. [Set up telemetry](wallet-owners/run-a-wallet.md#observability-and-telemetry) before you need historical records. Keep credentials, signed requests and download links out of incident reports.

If you suspect someone has taken control of the caller, have the wallet owner [withdraw access](wallet-owners/accounts-and-access.md). Check for other grants or direct provider credentials. Review requests already sent. See [troubleshooting](troubleshooting.md) for authentication errors and uncertain results.

## Choose a recovery path

Stop the wallet before export. Preserve its private directory and passphrase. If you see an [interrupted account change](wallet-owners/setup.md#interrupted-account-changes), resolve that condition first. Never initialize over existing data.

| Situation | What to do | What to check before resuming |
| --- | --- | --- |
| Planned move with the original host available | Use handoff export and resume it in a new location. | Source is retired. Active grants retain their counters. Revoked grants still fail. |
| Original host lost | Keep the old instance offline and restore a compatible backup into a directory that doesn’t exist yet. | Restored grants are revoked and listings cleared. Review accounts and network trust before restoring listings and issuing new grants. |
| Changing a URL or domain | Follow the service or domain migration procedure and publish the updated identity history. | A service move keeps the wallet DID. A domain rename keeps the identity anchor and changes the DID. Verify callers use the new address. |
| Incompatible database or archive | Stop. Keep the old wallet and compatible executable intact. Review [storage requirements](wallet-owners/policies.md#storage-and-transfer). | If the schema requires a fresh wallet, reconnect accounts, review packs and explicitly reissue access. |

Both handoff and backup recovery invalidate pending approvals. Review any outstanding work again. See [transfer commands](wallet-owners/run-a-wallet.md#backup-handoff-and-identity-migration) and [upgrade notes](reference/cli.md#upgrade-from-earlier-builds).

## Rehearse before moving a live wallet

Use disposable accounts. Record the IDs of two grants, one active with calls left and one already revoked. Save the remaining allowance for each.

1. After a planned handoff, verify that the old host can no longer serve requests. On the destination, compare the counters with your notes before making a fresh call. The active grant should work and the revoked grant should fail.
2. In a separate backup recovery exercise, try both grants again. This time both should fail.

If either result differs, keep the old host offline and investigate before reconnecting callers.

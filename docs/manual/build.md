---
title: Build with Signet
---

Suppose you’re building a reporting app. A user asks whether issue 42 is still open. Your app needs a way to request that one read, and the wallet owner needs a way to approve it.

Use the caller interface for the reporting app. If you’re building the screen where the owner reviews the request, see [Build the other side](#build-the-other-side).

## Make your first call

For a runnable example with disposable data, follow the [Python exercise](source-walkthroughs.md#try-the-python-client). It reads resource 7 twice. The first read waits for permission. The second uses the same grant and gets its own task ID. Watch for the read counter to change from 1 to 2.

To bring that flow into your app, pick one read operation and a test resource the wallet owner can verify.

1. [Pair the caller](app-developers/first-call.md) with the wallet the user selected. Save that binding for this user. Keep owner credentials on the wallet host.
2. [Discover the available operations](app-developers/discovery.md). Find the read in the signed catalog and build the arguments from its input schema. If it’s missing, ask the owner to check the listing. A listing does not authorize the read.
3. [Send the request](app-developers/continuation.md) with a request ID saved alongside the user’s task. If approval is required, show the user that you’re waiting. Keep the wallet task ID.
4. Follow that same task until it finishes. On completion, deliver the allowed fields to the originating user. If the owner declines, show the outcome and stop.

What if the read succeeds but the reply never reaches your app? For the same logical read, keep the original request ID and inputs and sign again. Expect the same task.

In the Python exercise the second read is deliberate, so it gets a new ID and consumes a second use.

## Build the other side

- [Build an owner review screen](app-developers/owner-app.md) if your application runs on the owner’s machine and helps them decide.
- [Create a provider pack](pack-maintainers/first-pack.md) if Signet needs a new operation. [Review its boundaries](pack-maintainers/review.md), then [check the release](pack-maintainers/releases.md). Try the [sample specification](source-walkthroughs.md#build-a-pack-from-a-sample-specification) in a checkout.

Callers use signed A2A requests. A provider can use HTTP or MCP behind the wallet. The separate [local MCP client bridge](app-developers/local-mcp-bridge.md) is experimental.

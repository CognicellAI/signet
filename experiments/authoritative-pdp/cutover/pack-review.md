# Pack review · 14 December 2026

All checks used mock providers and the checked-in fixtures. Slack and Linear are catalog packs. GitHub and Stripe are test fixtures. Discovery settings describe metadata visibility. They grant no execution rights.

Only projected fields reach the caller. All other response fields are discarded. Caller choices remain subject to grant ceilings and policy restrictions.

## Slack

0 of 3 operations live-verified.

| Operation | Manifest SHA-256 | Discovery safe | Fixture result | Cases |
|---|---|---|---|---|
| slack.chat.post.v1 | `2b8a8768a314070d995afd54b665657a689c3430abc6b6b301b60a996f78ad89` | True | pass | 4 |
| slack.chat.update.v1 | `18b4e243f76923c8a209cee41b25c9f8172208cf6a1f242d086fe2f62a96705e` | True | pass | 2 |
| slack.conversations.history.v1 | `534b94a8d155056b6ebc246e5b8277ba3fdbcb1f17a4ec1a4cb716943e2ded05` | True | pass | 3 |

| Operation | Argument | Authority | Input constraints |
|---|---|---|---|
| slack.chat.post.v1 | channel | Pinned by owner | `{"type":"string","minLength":1,"maxLength":80,"asciiClass":"slug"}` |
| slack.chat.post.v1 | text | Caller | `{"type":"string","minLength":1,"maxLength":3000}` |
| slack.chat.update.v1 | channel | Pinned by owner | `{"type":"string","minLength":1,"maxLength":80,"asciiClass":"slug"}` |
| slack.chat.update.v1 | ts | Caller | `{"type":"string","minLength":1,"maxLength":64}` |
| slack.chat.update.v1 | text | Caller | `{"type":"string","minLength":1,"maxLength":3000}` |
| slack.conversations.history.v1 | channel | Pinned by owner | `{"type":"string","minLength":1,"maxLength":80,"asciiClass":"slug"}` |
| slack.conversations.history.v1 | limit | Caller | `{"type":"integer","minimum":1,"maximum":200}` |

Output of `signet manifest inspect --plain` for each file in pack order

```text
You are authorizing: POST https://slack.com/api/chat.postMessage.
Credential: a bearer token — supplied by the wallet from sealed custody; it is never an argument.
The agent must send:
- channel (1 to 80 characters) — exactly the value pinned in the grant, sent as form field "channel"
The agent freely chooses:
- text (1 to 3000 characters) — the agent picks the value, sent as form field "text"
The provider response is filtered to only: channel, ts — every other response field is discarded.
This summary is computed from manifest digest 2b8a8768a314070d995afd54b665657a689c3430abc6b6b301b60a996f78ad89; changing anything in the manifest changes the digest and requires new authorization.
You are authorizing: POST https://slack.com/api/chat.update.
Credential: a bearer token — supplied by the wallet from sealed custody; it is never an argument.
The agent must send:
- channel (1 to 80 characters) — exactly the value pinned in the grant, sent as form field "channel"
The agent freely chooses:
- text (1 to 3000 characters) — the agent picks the value, sent as form field "text"
- ts (1 to 64 characters) — the agent picks the value, sent as form field "ts"
The provider response is filtered to only: channel, ts — every other response field is discarded.
This summary is computed from manifest digest 18b4e243f76923c8a209cee41b25c9f8172208cf6a1f242d086fe2f62a96705e; changing anything in the manifest changes the digest and requires new authorization.
You are authorizing: GET https://slack.com/api/conversations.history.
Credential: a bearer token — supplied by the wallet from sealed custody; it is never an argument.
The agent must send:
- channel (1 to 80 characters) — exactly the value pinned in the grant, sent as query parameter "channel"
The agent freely chooses:
- limit (optional) (between 1 and 200) — the agent picks the value, sent as query parameter "limit"
The provider response is filtered to only: messages — at most 20 items, each disclosing text, ts, user — every other response field is discarded.
This summary is computed from manifest digest 534b94a8d155056b6ebc246e5b8277ba3fdbcb1f17a4ec1a4cb716943e2ded05; changing anything in the manifest changes the digest and requires new authorization.
```

## Linear

0 of 2 operations live-verified.

| Operation | Manifest SHA-256 | Discovery safe | Fixture result | Cases |
|---|---|---|---|---|
| linear.issue.create.v2 | `ca34ab983d865ed9afd0da866da123bd909abf5d7c845185debe8a2f94008e8c` | True | pass | 1 |
| linear.issue.read.v3 | `b47bdd63589d66bb98f67afa3d0e26785416b0ff9743476084f734322f1bdc3f` | True | pass | 2 |

| Operation | Argument | Authority | Input constraints |
|---|---|---|---|
| linear.issue.create.v2 | team | Pinned by owner | `{"type":"string","minLength":1,"maxLength":120,"asciiClass":"slug"}` |
| linear.issue.create.v2 | title | Pinned by owner | `{"type":"string","minLength":1,"maxLength":200}` |
| linear.issue.read.v3 | id | Pinned by owner | `{"type":"string","minLength":1,"maxLength":100,"asciiClass":"slug"}` |

Output of `signet manifest inspect --plain` for each file in pack order

```text
You are authorizing: an MCP tool call "save_issue" at https://mcp.linear.app/mcp (MCP protocol 2025-11-25, with session negotiation).
Credential: an OAuth 2.0 credential the wallet refreshes — supplied by the wallet from sealed custody; it is never an argument.
The agent must send:
- team (1 to 120 characters) — exactly the value pinned in the grant, sent as mcp tool argument
- title (1 to 200 characters) — exactly the value pinned in the grant, sent as mcp tool argument
The agent chooses nothing freely — every argument is pinned by the grant.
The provider response is filtered to only: id, title, url — every other response field is discarded.
This summary is computed from manifest digest ca34ab983d865ed9afd0da866da123bd909abf5d7c845185debe8a2f94008e8c; changing anything in the manifest changes the digest and requires new authorization.
You are authorizing: an MCP tool call "get_issue" at https://mcp.linear.app/mcp (MCP protocol 2025-11-25, with session negotiation).
Credential: an OAuth 2.0 credential the wallet refreshes — supplied by the wallet from sealed custody; it is never an argument.
The agent must send:
- id (1 to 100 characters) — exactly the value pinned in the grant, sent as mcp tool argument
The agent chooses nothing freely — every argument is pinned by the grant.
The provider response is filtered to only: id, title, url — every other response field is discarded.
This summary is computed from manifest digest b47bdd63589d66bb98f67afa3d0e26785416b0ff9743476084f734322f1bdc3f; changing anything in the manifest changes the digest and requires new authorization.
```

## Github

0 of 2 operations live-verified.

| Operation | Manifest SHA-256 | Discovery safe | Fixture result | Cases |
|---|---|---|---|---|
| github.issue.read.v1 | `ff8c7e802853c368e4b689aca2259d40d4d14ec9259c46b47016a7e9abb712e0` | True | pass | 2 |
| github.issue.comment.v1 | `f22a213c807580d9adda5dea3e5ad08f7c566ea04875a488a44618478de48b82` | True | pass | 3 |

| Operation | Argument | Authority | Input constraints |
|---|---|---|---|
| github.issue.read.v1 | owner | Pinned by owner | `{"type":"string","minLength":1,"maxLength":100,"asciiClass":"slug"}` |
| github.issue.read.v1 | repo | Pinned by owner | `{"type":"string","minLength":1,"maxLength":100,"asciiClass":"slug"}` |
| github.issue.read.v1 | issue | Pinned by owner | `{"type":"integer","minimum":1,"maximum":100000000}` |
| github.issue.comment.v1 | owner | Pinned by owner | `{"type":"string","minLength":1,"maxLength":100,"asciiClass":"slug"}` |
| github.issue.comment.v1 | repo | Pinned by owner | `{"type":"string","minLength":1,"maxLength":100,"asciiClass":"slug"}` |
| github.issue.comment.v1 | issue | Pinned by owner | `{"type":"integer","minimum":1,"maximum":100000000}` |
| github.issue.comment.v1 | body | Caller | `{"type":"string","minLength":1,"maxLength":3000}` |

Output of `signet manifest inspect --plain` for each file in pack order

```text
You are authorizing: GET https://api.github.com/repos/{owner}/{repo}/issues/{issue}.
Credential: a bearer token — supplied by the wallet from sealed custody; it is never an argument.
The agent must send:
- issue (between 1 and 100000000) — exactly the value pinned in the grant, sent as the URL path
- owner (1 to 100 characters) — exactly the value pinned in the grant, sent as the URL path
- repo (1 to 100 characters) — exactly the value pinned in the grant, sent as the URL path
The agent chooses nothing freely — every argument is pinned by the grant.
The provider response is filtered to only: state — every other response field is discarded.
This summary is computed from manifest digest ff8c7e802853c368e4b689aca2259d40d4d14ec9259c46b47016a7e9abb712e0; changing anything in the manifest changes the digest and requires new authorization.
You are authorizing: POST https://api.github.com/repos/{owner}/{repo}/issues/{issue}/comments.
Credential: a bearer token — supplied by the wallet from sealed custody; it is never an argument.
The agent must send:
- issue (between 1 and 100000000) — exactly the value pinned in the grant, sent as the URL path
- owner (1 to 100 characters) — exactly the value pinned in the grant, sent as the URL path
- repo (1 to 100 characters) — exactly the value pinned in the grant, sent as the URL path
The agent freely chooses:
- body (1 to 3000 characters) — the agent picks the value, sent as the JSON body at "/body"
The provider response is filtered to only: comment_id, url — every other response field is discarded.
This summary is computed from manifest digest f22a213c807580d9adda5dea3e5ad08f7c566ea04875a488a44618478de48b82; changing anything in the manifest changes the digest and requires new authorization.
```

## Stripe

0 of 1 operations live-verified.

| Operation | Manifest SHA-256 | Discovery safe | Fixture result | Cases |
|---|---|---|---|---|
| stripe.refund.create.v1 | `1a65289e0b3b624bfc66f486cbee33136b5fe8ad84c37604321ec1d920575989` | False | pass | 3 |

| Operation | Argument | Authority | Input constraints |
|---|---|---|---|
| stripe.refund.create.v1 | charge | Caller | `{"type":"string","asciiClass":"slug","maxLength":255}` |
| stripe.refund.create.v1 | amount_cents | Caller, metered | `{"type":"integer","minimum":1,"maximum":100000000}` |
| stripe.refund.create.v1 | currency | Pinned by owner | `{"type":"string","asciiClass":"slug","minLength":3,"maxLength":3}` |
| stripe.refund.create.v1 | reason | Caller | `{"type":"string","enum":["duplicate","fraudulent","requested_by_customer"]}` |

Output of `signet manifest inspect --plain` for each file in pack order

```text
You are authorizing: POST https://api.stripe.com/v1/refunds.
Credential: a bearer token — supplied by the wallet from sealed custody; it is never an argument.
The agent must send:
- currency (exactly 3 characters) — exactly the value pinned in the grant, sent as the preflight check only (never sent with the call)
The agent freely chooses:
- amount_cents (between 1 and 100000000) — the agent picks the value, sent as form field "amount"
- charge (up to 255 characters) — the agent picks the value, sent as form field "charge"
- reason (optional) (one of: duplicate, fraudulent, requested_by_customer) — the agent picks the value, sent as form field "reason"
Before the call, Signet first sends GET /v1/charges/{charge} and asserts:
"id" must equal the charge argument
"currency" must equal the currency argument
"amount_refunded" plus the amount_cents argument must stay within the grant's max_amount_cents
The provider response is filtered to only: amount_cents, charge, currency, refund_id, status — every other response field is discarded.
This summary is computed from manifest digest 1a65289e0b3b624bfc66f486cbee33136b5fe8ad84c37604321ec1d920575989; changing anything in the manifest changes the digest and requires new authorization.
```

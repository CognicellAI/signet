# Slack pack source contract

- Spec: [slackapi/slack-api-specs](https://github.com/slackapi/slack-api-specs) `web-api/slack_web_openapi_v2_without_examples.json` (Swagger 2.0), converted to OpenAPI 3.0 with `swagger2openapi` after patching 32 `type: [...]` schemas.
- Auth: bearer token (`xoxb-…` bot token with `chat:write`, `channels:history`, `reactions:write`-class scopes as applicable).
- Envelope: Slack replies `200` with `{"ok":true,…}`; errors also return `200` with `{"ok":false,"error":"…"}` — fail-closed happens because required projected fields are then missing from the response.
- Curation notes (trial findings):
  - `token` appears as a required *parameter* in the spec; it is removed — credentials are injected by the wallet, never passed as arguments.
  - `conversations.history` timestamps are typed `number` in the spec, outside the closed schema dialect; `latest`/`oldest`/`cursor` pagination refinement was dropped and the manifest re-authored from the documented contract.
  - `chat.post`/`chat.update` blocks/attachments (JSON-in-string) are out of scope for v1; text-only.

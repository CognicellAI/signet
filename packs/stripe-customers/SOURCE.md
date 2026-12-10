# Stripe customer lookup

Drafted from `GetCustomersCustomer` in [Stripe’s pinned OpenAPI document](https://github.com/stripe/openapi/blob/12f4cf9a32a3ae183b749e49bd2d3b0fbac7d336/openapi/spec3.json). The operation reads one customer and returns only `id` and `object`. The wallet supplies the bearer credential.

## Squeeze for `stripe.customer.read.v1` (2 → 1)

| Original parameter | Disposition | Reason |
|---|---|---|
| `customer` (required path) | Grant-pinned | Exact match to one owner-selected customer. The agent supplies the pinned ID, limited to 1–128 slug characters. |
| `expand` (optional query) | Dropped | Related objects are unnecessary for checking a customer identifier and would broaden the upstream response. |

Before scaffolding, remove the explicit `style: simple` from the scalar path parameter in a local spec copy. Simple is the OpenAPI default for path parameters. The importer skips the optional deep-object query parameter. The fixture uses synthetic customer data and verifies that email and other unlisted fields are stripped.

Fixture-verified digest: `bf8152b4a79215fbd3c1e467dac58e5cceb08b4826eb37e062744a36a355c063`.

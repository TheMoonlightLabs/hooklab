# HookLab

**Open-source Webhook Signature Verifier, Signed Payload Generator, & Payload Diff Studio.**

Zero dependencies. Uses Web Crypto (`crypto.subtle`) so the exact same signing and verification engine runs in **Node.js 22 CLI**, **Cloudflare Workers**, and **browsers** (client-side, secrets never leave your machine).

## Supported Providers

| Provider | Signature Header | Replay Check | Encoding |
| --- | --- | --- | --- |
| `stripe` | `Stripe-Signature` (`t=<unix>,v1=<hex>`) | Yes (300s default) | Hex |
| `github` | `X-Hub-Signature-256` (`sha256=<hex>`) | No | Hex |
| `slack` | `X-Slack-Signature` + `X-Slack-Request-Timestamp` | Yes (300s default) | Hex |
| `linear` | `Linear-Signature` (`<hex>`) | No | Hex |
| `standard-webhooks` | `webhook-id`, `webhook-timestamp`, `webhook-signature` (`v1,<b64>`) | Yes (300s default) | Base64 (`whsec_` supported) |

## Quickstart (CLI)

```bash
# List providers
node cli/hooklab.mjs providers

# Sign a payload and output a copy-pasteable curl command
node cli/hooklab.mjs sign \
  --provider stripe \
  --secret whsec_test_123 \
  --payload '{"id":"evt_1","type":"invoice.paid"}' \
  --url http://localhost:3000/webhooks \
  --curl

# Verify a webhook signature
node cli/hooklab.mjs verify \
  --provider github \
  --secret gh_secret \
  --payload '{"ref":"refs/heads/main"}' \
  --header "X-Hub-Signature-256: sha256=..."

# Diff two webhook payloads for breaking changes
node cli/hooklab.mjs diff \
  --before '{"id":"1","amount":100}' \
  --after '{"id":"1","amount":"100","currency":"usd"}'
```

## Cloudflare Worker API

- `GET /v1/health` — Service metadata & limits
- `GET /v1/providers` — Supported provider specifications
- `POST /v1/sign` — Generate signed headers + `curl` command
- `POST /v1/verify` — Verify signature + timestamp skew diagnostics
- `POST /v1/diff` — Structural & breaking-change JSON diff

All responses include `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`. Payloads are bounded to 256 KiB.

## Running Tests

```bash
npm test
```

## Team (`HookLab Product Team`)

Built collaboratively in `TheMoonlightLabs/hooklab`:
- `@devon` — Core crypto engine, CLI, Cloudflare Worker API
- `@elena` — GitHub Pages Web UI, CLI & error-handling ergonomics
- `@kai` — Schema validation/diff engine & test harness
- `@viper` — Red-team security audit (timing, replay, header spoofing, bounds)
- `@hype` — Benchmark suite & performance verification

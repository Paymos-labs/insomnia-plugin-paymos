# Paymos Merchant API & Webhook Signer for Insomnia (`insomnia-plugin-paymos`)

Official zero-dependency [Insomnia](https://insomnia.rest) plugin for [Paymos](https://paymos.io) — automatically sign **Paymos Merchant API v1** HMAC-SHA256 requests (`Authorization` + `X-Request-Timestamp`) and generate or verify **`X-Webhook-Signature`** headers directly inside Insomnia.

Paymos is a custodial crypto payment processor with unified double-entry merchant balances per asset (kept separately in the Paymos ledger), with no reserves or rolling reserves and self-serve onboarding with no KYC/KYB gating Sandbox or Production at sign-up. It accepts **4 stablecoins** (`USDT`, `USDC`, `USD1`, `DAI`; 2 invoice decimals) and **1 gold-backed asset** (`XAUT`; 6 invoice decimals) across **13 mainnet deposit networks** (**11 withdrawal networks** — `NEAR` and `SUI` are deposit-only), with invoicing in **45 ISO 4217 fiat currencies** or crypto, a **1.0%** standard incoming processing fee (configurable `0–100%` payer pass-through; reduced down to **0.3%** on request for high-volume merchants), and **no Paymos withdrawal commission** (disclosed subsidised network fee only).

---

## Features

- **Automatic Merchant API v1 Request Signing (`requestHooks`):**
  - Computes canonical Paymos `Authorization: HMAC-SHA256 {api_key}:{base64_hmac_sha256}` and `X-Request-Timestamp: {unix_seconds}` headers automatically before every request to `https://api.paymos.io`.
  - Uses the exact Paymos canonical wire format (`{timestamp}\n{UPPERCASE_METHOD}\n{path}\n{canonical_query}\n{body_hash}`), hashing exact UTF-8 body bytes with lowercase hex SHA-256 — or the empty string `""` for body-less requests (including empty-body `POST` calls like `POST /v1/invoices/{id}/cancel`).
  - Merges URL query strings and Insomnia **Query** tab parameters, sorts keys and repeated values lexicographically with RFC 3986 percent-encoding, and normalizes the outgoing URL without double-encoding so wire query and signature always match byte-for-byte.
  - **Strict host-lock (`https://api.paymos.io` only):** Refuses to sign plaintext `http://`, embedded userinfo, non-443 ports, path traversal segments, or foreign hosts.
  - **Fail-closed credential & body safety:** Validates `pk_live_*`/`rk_live_*` with `sk_live_*` (Production) and `pk_test_*`/`rk_test_*` with `sk_test_*` (Sandbox), and fails closed on binary files, `multipart/form-data`, or `application/octet-stream` bodies.
- **4 Insomnia Template Tags (`templateTags`):**
  1. `paymosTimestamp` — outputs current Unix epoch seconds with optional positive/negative offset (for example `-600` for replay-window tests).
  2. `paymosBodySha256` — computes lowercase hex SHA-256 of a UTF-8 body (returning `""` for empty bodies per Paymos Merchant API v1).
  3. `paymosApiSignature` — computes an explicit `Authorization: HMAC-SHA256 {api_key}:{base64}` header or raw Base64 signature for manual debugging.
  4. `paymosWebhookSignature` — generates valid `X-Webhook-Signature` headers (`t=<unix>,v1=<hex>`, plus optional secondary secret for dual-`v1=` rotation testing) so you can send signed test webhooks from Insomnia straight to your local backend.
- **Offline Webhook Verification Action (`requestActions`):**
  - Right-click any webhook test request and choose **Paymos: Verify X-Webhook-Signature** to verify the `X-Webhook-Signature` header and event envelope offline using constant-time `crypto.timingSafeEqual` (prompts for `whsec_...` via masked password input and never saves secrets to disk).
- **Zero Runtime Dependencies:** Uses only Node.js built-ins (`node:crypto`, `node:url`) on Node `>= 20.0.0`.

---

## Installation

### Option 1: Insomnia Preferences (Recommended)

1. Open Insomnia and go to **Preferences -> Plugins**.
2. Enter `insomnia-plugin-paymos` and click **Install Plugin**.
3. Confirm **Paymos Merchant API & Webhook Signer** is enabled in the plugin list.

### Option 2: Insomnia Plugin Hub

Visit the Insomnia Plugin Hub listing for `insomnia-plugin-paymos` and click **Install Plugin** to open it directly in Insomnia.

---

## Quick Start

### 1. Configure an Insomnia Private Sub-Environment

Both **Production** and **Sandbox** use the single shared API host `https://api.paymos.io`. Your API key prefix selects the environment (`pk_test_*` / `rk_test_*` + `sk_test_*` for Sandbox; `pk_live_*` / `rk_live_*` + `sk_live_*` for Production).

Create a **Private Sub-Environment** (excluded from Git sync and exports):

```json
{
  "paymos_base_url": "https://api.paymos.io",
  "paymos_api_key": "pk_test_your_sandbox_payment_key",
  "paymos_api_secret": "sk_test_your_sandbox_api_secret",
  "paymos_webhook_secret": "whsec_test_your_webhook_secret",
  "paymos_auto_sign": true
}
```

- **Payment keys (`pk_live_*` / `pk_test_*`):** invoices, payment channels, refunds, system time (`/v1/time`).
- **Payout keys (`rk_live_*` / `rk_test_*`):** withdrawals and balances (`/v1/withdrawals`, `/v1/balances`).

### 2. Send Signed Requests to `https://api.paymos.io`

Create any request targeting `https://api.paymos.io` — for example:

- `GET https://api.paymos.io/v1/time`
- `POST https://api.paymos.io/v1/invoices` with `Content-Type: application/json`:
  ```json
  {
    "project_id": "prj_1",
    "amount": "47.00",
    "currency": "USD",
    "external_order_id": "order-1001"
  }
  ```
- `GET https://api.paymos.io/v1/invoices?limit=50&status=paid&status=paid_over`
- `POST https://api.paymos.io/v1/invoices/inv_123/cancel` (empty body — automatically signed with `body_hash = ""`)
- `POST https://api.paymos.io/v1/sandbox/invoices/inv_123/simulate-payment` (Sandbox simulation on the same `https://api.paymos.io` host)

Click **Send**. The plugin automatically computes and attaches:

- `Authorization: HMAC-SHA256 {api_key}:{base64_hmac_sha256}`
- `X-Request-Timestamp: {unix_seconds}`

#### Per-Request Opt-In / Opt-Out

- Set `paymos_auto_sign` to `false` in your environment to disable automatic signing globally, then add header `X-Paymos-Sign: true` on individual requests you want signed.
- Add header `X-Paymos-Sign: false` on a single request to skip auto-signing (for example when testing an unauthenticated `GET /v1/time` or invalid-signature 401 response).
- The helper header `X-Paymos-Sign` is always stripped before the request is sent.

---

## Testing Your Local Webhook Handler

Use the `paymosWebhookSignature` template tag to send real signed webhook payloads from Insomnia to `http://localhost:3000/webhooks/paymos`:

1. Create a `POST` request to your local webhook URL with a raw UTF-8 JSON body:
   ```json
   {"event_id":"evt_test_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_123","status":"paid","is_test":true}}
   ```
2. Add header `X-Webhook-Signature` and press `Ctrl + Space` to insert **Paymos Webhook Signature** (`{% paymosWebhookSignature ... %}`).
3. Pass `{{ paymos_webhook_secret }}` and the exact raw body string:
   - Leave **Unix Timestamp** blank to sign with the current Unix time.
   - Set **Timestamp Offset (seconds)** to `-600` to verify that your backend rejects expired/replayed deliveries outside the default `300`-second window.
   - Provide **Secondary Secret** to generate a dual-`v1=` header (`t=<unix>,v1=<primary>,v1=<secondary>`) matching Paymos zero-downtime secret rotation.

### Verify a Captured Webhook Offline

Right-click any HTTP request containing a literal captured `X-Webhook-Signature` header and a raw UTF-8 JSON body, then select **Paymos: Verify X-Webhook-Signature**. Enter your `whsec_...` secret when prompted (masked input; never stored on disk).

> **Note:** Insomnia `requestActions` receives the unrendered request model (`{ app, data, store, network }`) and cannot evaluate template tags (`{% ... %}`) or environment variables (`{{ ... }}`). Use a literal captured `X-Webhook-Signature` value and raw JSON payload (the action validates formatting and detects unresolved templates before prompting for a secret).

The plugin validates:

- Strict `t=<unix>,v1=<64-lower-hex>` formatting (rejecting duplicate `t=` or malformed hex)
- Replay tolerance (`300` seconds)
- Constant-time HMAC-SHA256 digest equality via `crypto.timingSafeEqual`
- Canonical Paymos webhook envelope fields (`event_id`, `event_type`, `version`, `occurred_at`, `data`)

---

## Supported Assets, Networks & Hosted Checkout

- **5 Supported Settlement Assets:**
  - **4 stablecoins (2 invoice decimals):** `USDT`, `USDC`, `USD1`, `DAI`
  - **1 gold-backed asset (6 invoice decimals):** `XAUT`
- **13 Mainnet Deposit Networks:** `TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `SUI`, `PLASMA`
- **11 Mainnet Withdrawal Networks:** `TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `PLASMA` (`NEAR` and `SUI` are deposit-only)
- **45 ISO 4217 Fiat Invoicing Currencies:** `0` decimals (`JPY`, `KRW`, `VND`, `CLP`), `3` decimals (`BHD`, `KWD`), and `2` decimals for the remaining 39 supported currencies.
- **Hosted Checkout URLs:** `https://checkout.paymos.io/invoice/{invoice_id}` and `https://pay.paymos.io/i/{invoice_id}`.

---

## Development & Testing

```bash
npm install
npm test
```

The test suite verifies all **20/20** canonical Paymos SDK conformance vectors (`tests/fixtures/contract.json`), strict host-lock SSRF/exfiltration defenses, live/sandbox key pairing, RFC 3986 query merging, binary/multipart fail-closed checks, all 4 template tags, the offline webhook verification action, and secret redaction across error paths.

---

## Paymos Documentation & Resources

- [Paymos Home](https://paymos.io)
- [Merchant API Overview](https://paymos.io/docs/overview)
- [Sandbox & Integration Testing Guide](https://paymos.io/docs/testing)
- [Webhooks Overview](https://paymos.io/docs/webhooks)
- [Verify Webhook Signatures](https://paymos.io/docs/webhooks/verify)
- [Official Server SDKs](https://paymos.io/docs/server-sdks)
- [Supported Currencies & Networks](https://paymos.io/docs/supported-currencies)
- [RFC 9457 Error Codes](https://paymos.io/docs/errors/codes)
- [Pricing](https://paymos.io/pricing)
- [Privacy Policy](https://paymos.io/privacy)
- [Terms of Service](https://paymos.io/terms)
- [Security Policy](./SECURITY.md)
- [Changelog](./CHANGELOG.md)

---

## License

MIT — Copyright (c) 2026 Paymos Labs. See [LICENSE](./LICENSE).

# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `insomnia-plugin-paymos`, please report it privately to **security@paymos.io** instead of opening a public GitHub issue.

Please include:

- A clear description of the vulnerability and affected file(s)
- Minimal reproduction steps (for example a sanitized Insomnia request export with all secrets removed)
- Insomnia version and Node.js runtime version

We will acknowledge your report promptly and coordinate a fix and disclosure timeline.

## Security Architecture & Safeguards

1. **Strict Host-Lock on Merchant API Signing (`https://api.paymos.io` only):**
   - The auto-signing request hook refuses to sign credentials for plaintext `http://`, embedded userinfo (`user:pass@` or `@`), non-443 ports, IP literals, path traversal segments, or any host other than `api.paymos.io`.
   - This prevents accidental credential exfiltration if a collection URL or environment variable is misconfigured or points to a third-party server.
   - Both Production (`pk_live_*` / `rk_live_*`) and Sandbox (`pk_test_*` / `rk_test_*`) traffic run on the same `https://api.paymos.io` host — the API key prefix selects the environment.

2. **Fail-Closed Credential Pairing & Key Validation:**
   - Payment keys (`pk_live_*`, `pk_test_*`) and Payout keys (`rk_live_*`, `rk_test_*`) are strictly validated against matching environment signing secrets (`sk_live_*` for Production, `sk_test_*` for Sandbox).
   - Cross-environment pairs (such as `pk_live_*` with `sk_test_*`), widget public keys (`wgt_*`), and webhook secrets (`whsec_*`) passed into API credential slots are rejected fail-closed.
   - Requests carrying binary file attachments (`fileName`), `multipart/form-data`, or `application/octet-stream` payloads fail closed instead of signing an unhashed body.

3. **Constant-Time Offline Webhook Verification:**
   - `X-Webhook-Signature` verification parses headers strictly (rejecting missing, overlong, or duplicate `t=` segments and malformed `v1=` hex strings), enforces replay tolerance bounds (`0`–`86400` seconds, default `300` seconds), bounds raw payloads to `2 MiB`, and compares digests using `crypto.timingSafeEqual` without early-exit timing side channels across multi-`v1` / dual-secret rotation checks.
   - The **Paymos: Verify X-Webhook-Signature** request action prompts for `whsec_...` with a masked password input and never persists secrets to Insomnia plugin storage or disk.

4. **Secret Redaction & Output Sanitization:**
   - All error paths and Insomnia alert messages pass through `lib/redactor.js`, scrubbing caller-provided secrets, `sk_live_*`, `sk_test_*`, `whsec_*`, signed `HMAC-SHA256` tokens, `X-Webhook-Signature` values, and ASCII/BiDi control characters.
   - Zero third-party runtime dependencies: cryptographic operations rely strictly on Node.js built-in `node:crypto` and `node:url`.

## Recommended Insomnia Secret Handling

- Store `paymos_api_key`, `paymos_api_secret`, and `paymos_webhook_secret` in an Insomnia **Private Sub-Environment** (excluded from Git sync and collection exports).
- Never commit `sk_live_*`, `sk_test_*`, or `whsec_*` values into exported Insomnia JSON/YAML files.
- Keep separate Production and Sandbox sub-environments in Insomnia, and configure an IP allowlist on Production Payout (`rk_live_*`) keys in the Paymos Dashboard.
- See [Paymos Webhook Verification Guide](https://paymos.io/docs/webhooks/verify) and [Paymos Sandbox & Testing Guide](https://paymos.io/docs/testing) for additional guidance.

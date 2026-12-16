# Changelog

All notable changes to `insomnia-plugin-paymos` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-16

### Added

- Automatic Paymos Merchant API v1 HMAC-SHA256 request signing hook (`Authorization: HMAC-SHA256 {api_key}:{base64}` and `X-Request-Timestamp`) strictly host-locked to `https://api.paymos.io`.
- RFC 3986 canonical query parameter merging and sorting across URL query strings and Insomnia request parameters without double-encoding.
- Fail-closed credential environment pairing (`pk_live_*`/`rk_live_*` with `sk_live_*`, `pk_test_*`/`rk_test_*` with `sk_test_*`) and binary/multipart body rejection.
- Four Insomnia template tags: `paymosTimestamp`, `paymosBodySha256`, `paymosApiSignature`, and `paymosWebhookSignature` (with dual-`v1=` secret rotation support).
- Request action **Paymos: Verify X-Webhook-Signature** for offline constant-time verification of `X-Webhook-Signature` headers and payload envelopes against raw request bodies without persisting secrets to disk.
- Full 20/20 Paymos SDK conformance test vector verification (`contract.json`) and zero-runtime-dependency Node.js implementation.

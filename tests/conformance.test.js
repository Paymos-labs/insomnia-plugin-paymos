import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

const require = createRequire(import.meta.url);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const { constants, signer, webhook } = require('../index.js');

const contract = JSON.parse(
  fs.readFileSync(path.join(__dirname, 'fixtures', 'contract.json'), 'utf8')
);

function getNestedValue(obj, segments) {
  return segments.reduce((acc, key) => (acc == null ? undefined : acc[key]), obj);
}

describe('Paymos SDK Conformance Vectors (20/20)', () => {
  it('vector 1/20: post_signing matches contract.json exactly', () => {
    const vec = contract.vectors.post_signing;
    const result = signer.signCanonicalRequest({
      apiKey: vec.api_key,
      apiSecret: vec.api_secret,
      timestamp: vec.timestamp,
      method: vec.method,
      path: vec.path,
      query: vec.query,
      body: vec.body,
    });

    expect(result.bodyHash).toBe(vec.body_sha256);
    expect(result.signature).toBe('AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=');
    expect(result.signature).toBe(vec.signature);
    expect(result.authorization).toBe(vec.authorization);
    expect(result.headers.Authorization).toBe(
      'HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak='
    );
    expect(result.headers['X-Request-Timestamp']).toBe('1700000000');
  });

  it('vector 2/20: post_empty_body_signing uses empty string body_hash', () => {
    const vec = contract.vectors.post_empty_body_signing;
    const result = signer.signCanonicalRequest({
      apiKey: vec.api_key,
      apiSecret: vec.api_secret,
      timestamp: vec.timestamp,
      method: vec.method,
      path: vec.path,
      query: vec.query,
      body: vec.body,
    });

    expect(result.bodyHash).toBe('');
    expect(result.bodyHash).toBe(vec.body_sha256);
    expect(result.signature).toBe('3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=');
    expect(result.signature).toBe(vec.signature);
    expect(result.authorization).toBe(vec.authorization);
  });

  it('vector 3/20: get_query_signing matches RFC 3986 sorted query vector', () => {
    const vec = contract.vectors.get_query_signing;
    const builtQuery = signer.buildQuery({
      status: ['paid_over', 'paid'],
      project_id: 'prj/a',
      limit: 50,
    });
    expect(builtQuery).toBe(vec.query);

    const result = signer.signCanonicalRequest({
      apiKey: vec.api_key,
      apiSecret: vec.api_secret,
      timestamp: vec.timestamp,
      method: vec.method,
      path: vec.path,
      query: builtQuery,
      body: vec.body,
    });

    expect(result.bodyHash).toBe('');
    expect(result.signature).toBe('O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=');
    expect(result.signature).toBe(vec.signature);
  });

  it('vector 4/20: webhook dual-v1 verification and replay boundary checks', () => {
    const vec = contract.vectors.webhook;
    const computedHex = webhook.computeWebhookSignatureHex(
      vec.secret,
      vec.raw_body,
      vec.timestamp
    );
    expect(computedHex).toBe(
      '8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b'
    );
    expect(computedHex).toBe(vec.signature);

    const ok = webhook.verifyWebhookSignature({
      secret: vec.secret,
      signatureHeader: vec.header,
      rawBody: vec.raw_body,
      now: vec.now,
      toleranceSeconds: vec.tolerance_seconds,
      validateEnvelope: true,
    });
    expect(ok.valid).toBe(true);
    expect(ok.timestamp).toBe(vec.timestamp);
    expect(ok.matchedSecretIndex).toBe(0);
    expect(ok.matchedSignatureIndex).toBe(1);
    expect(ok.event.event_id).toBe('evt_123');
    expect(ok.event.event_type).toBe('invoice.paid');

    // Exact tolerance boundary (+/-300s) passes; +/-301s fails.
    expect(
      webhook.verifyWebhookSignature({
        secret: vec.secret,
        signatureHeader: vec.header,
        rawBody: vec.raw_body,
        now: vec.now + 300,
        toleranceSeconds: 300,
      }).valid
    ).toBe(true);
    expect(
      webhook.verifyWebhookSignature({
        secret: vec.secret,
        signatureHeader: vec.header,
        rawBody: vec.raw_body,
        now: vec.now - 300,
        toleranceSeconds: 300,
      }).valid
    ).toBe(true);
    expect(
      webhook.verifyWebhookSignature({
        secret: vec.secret,
        signatureHeader: vec.header,
        rawBody: vec.raw_body,
        now: vec.now + 301,
        toleranceSeconds: 300,
      }).reason
    ).toBe('timestamp_skew');
    expect(
      webhook.verifyWebhookSignature({
        secret: vec.secret,
        signatureHeader: vec.header,
        rawBody: vec.raw_body,
        now: vec.now - 301,
        toleranceSeconds: 300,
      }).reason
    ).toBe('timestamp_skew');

    // Tampered body and wrong secret fail.
    expect(
      webhook.verifyWebhookSignature({
        secret: vec.secret,
        signatureHeader: vec.header,
        rawBody: `${vec.raw_body} `,
        now: vec.now,
        toleranceSeconds: 300,
      }).reason
    ).toBe('signature_mismatch');
    expect(
      webhook.verifyWebhookSignature({
        secret: 'whsec_wrong_secret',
        signatureHeader: vec.header,
        rawBody: vec.raw_body,
        now: vec.now,
        toleranceSeconds: 300,
      }).reason
    ).toBe('signature_mismatch');
  });

  describe('vectors 5-20/20: all 16 TON webhook conformance vectors', () => {
    const tonSuite = contract.vectors.ton_webhooks;

    it('contains exactly 16 TON webhook vectors (20 total with request + base webhook)', () => {
      expect(tonSuite.vectors).toHaveLength(16);
    });

    for (const vec of tonSuite.vectors) {
      it(`verifies TON vector "${vec.name}" (${vec.event_type} v${vec.version})`, () => {
        const res = webhook.verifyWebhookSignature({
          secret: tonSuite.secret,
          signatureHeader: vec.header,
          rawBody: vec.raw_body,
          now: tonSuite.now,
          toleranceSeconds: 300,
          validateEnvelope: true,
        });

        expect(res.valid).toBe(true);
        expect(res.event.event_id).toBe(vec.event_id);
        expect(res.event.event_type).toBe(vec.event_type);
        expect(res.event.version).toBe(vec.version);

        for (const assertion of vec.expect) {
          expect(getNestedValue(res.event.data, assertion.path)).toEqual(
            assertion.value
          );
        }
      });
    }
  });

  describe('Canonical product constants integrity', () => {
    it('enforces exact assets, networks, fiat precision, and checkout hosts', () => {
      expect(constants.DEFAULT_API_BASE_URL).toBe('https://api.paymos.io');
      expect(constants.STABLECOINS).toEqual(['USDT', 'USDC', 'USD1', 'DAI']);
      expect(constants.GOLD_BACKED_ASSETS).toEqual(['XAUT']);
      expect(constants.CRYPTO_ASSET_DECIMALS.XAUT).toBe(6);
      expect(constants.DEPOSIT_NETWORKS).toHaveLength(13);
      expect(constants.WITHDRAWAL_NETWORKS).toHaveLength(11);
      expect(constants.DEPOSIT_ONLY_NETWORKS).toEqual(['NEAR', 'SUI']);
      expect(constants.WITHDRAWAL_NETWORKS).not.toContain('NEAR');
      expect(constants.WITHDRAWAL_NETWORKS).not.toContain('SUI');
      expect(Object.keys(constants.FIAT_CURRENCIES)).toHaveLength(45);
      expect(constants.FIAT_CURRENCIES.JPY).toBe(0);
      expect(constants.FIAT_CURRENCIES.KRW).toBe(0);
      expect(constants.FIAT_CURRENCIES.VND).toBe(0);
      expect(constants.FIAT_CURRENCIES.CLP).toBe(0);
      expect(constants.FIAT_CURRENCIES.BHD).toBe(3);
      expect(constants.FIAT_CURRENCIES.KWD).toBe(3);
      expect(constants.FIAT_CURRENCIES.USD).toBe(2);
      expect(constants.CHECKOUT_HOSTS).toEqual([
        'checkout.paymos.io',
        'pay.paymos.io',
      ]);
      expect(
        constants.validateCheckoutUrl('https://checkout.paymos.io/invoice/inv_1')
          .hostname
      ).toBe('checkout.paymos.io');
      expect(
        constants.validateCheckoutUrl('https://pay.paymos.io/i/inv_1').hostname
      ).toBe('pay.paymos.io');
      expect(() =>
        constants.validateCheckoutUrl('https://evil.example/invoice/inv_1')
      ).toThrow();
      expect(() =>
        constants.validateCheckoutUrl('http://checkout.paymos.io/invoice/inv_1')
      ).toThrow();
    });
  });
});

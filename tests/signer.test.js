import { createRequire } from 'node:module';
import { describe, expect, it } from 'vitest';

const require = createRequire(import.meta.url);
const { signer } = require('../index.js');

describe('Paymos Merchant API v1 Signer & Host-Lock', () => {
  describe('Strict host-lock against credential exfiltration / SSRF', () => {
    it('accepts canonical https://api.paymos.io URLs', () => {
      const ok1 = signer.validateApiUrl('https://api.paymos.io/v1/invoices');
      expect(ok1.origin).toBe('https://api.paymos.io');
      expect(ok1.path).toBe('/v1/invoices');
      expect(ok1.rawQuery).toBe('');

      const ok2 = signer.validateApiUrl(
        'https://API.PAYMOS.IO:443/v1/time?b=2&a=1'
      );
      expect(ok2.origin).toBe('https://api.paymos.io');
      expect(ok2.path).toBe('/v1/time');
      expect(ok2.rawQuery).toBe('?b=2&a=1');
    });

    const forbiddenUrls = [
      ['plaintext HTTP', 'http://api.paymos.io/v1/invoices'],
      ['foreign host', 'https://evil.example/v1/invoices'],
      ['subdomain suffix spoof', 'https://api.paymos.io.evil.example/v1/invoices'],
      ['prefix spoof', 'https://not-api.paymos.io/v1/invoices'],
      ['checkout host (not API host)', 'https://checkout.paymos.io/v1/invoices'],
      ['userinfo credentials', 'https://user:pass@api.paymos.io/v1/invoices'],
      ['empty userinfo @ bypass', 'https://@api.paymos.io/v1/invoices'],
      ['non-443 port 8443', 'https://api.paymos.io:8443/v1/invoices'],
      ['port 80 over https', 'https://api.paymos.io:80/v1/invoices'],
      ['leading-zero port', 'https://api.paymos.io:0443/v1/invoices'],
      ['empty trailing port colon', 'https://api.paymos.io:/v1/invoices'],
      ['trailing DNS dot', 'https://api.paymos.io./v1/invoices'],
      ['IPv4 loopback', 'https://127.0.0.1/v1/invoices'],
      ['IPv6 loopback', 'https://[::1]/v1/invoices'],
      ['dot-dot path traversal', 'https://api.paymos.io/v1/invoices/../balances'],
      ['encoded dot traversal', 'https://api.paymos.io/v1/invoices/%2e%2e/balances'],
      ['empty path segment', 'https://api.paymos.io/v1//invoices'],
      ['backslash injection', 'https://api.paymos.io\\@evil.example/v1/invoices'],
      ['fragment in API URL', 'https://api.paymos.io/v1/invoices#section'],
      ['CRLF injection', 'https://api.paymos.io/v1/invoices\r\nX-Injected: 1'],
      ['unresolved template in path', 'https://api.paymos.io/v1/invoices/{{_.id}}'],
      ['unresolved template in query', 'https://api.paymos.io/v1/invoices?id={{inv_id}}'],
      ['unencoded braces in path', 'https://api.paymos.io/v1/invoices/{id}'],
      ['non-ASCII Unicode in path', 'https://api.paymos.io/v1/café'],
    ];

    for (const [label, badUrl] of forbiddenUrls) {
      it(`refuses to sign ${label}`, () => {
        expect(signer.isOfficialApiUrl(badUrl)).toBe(false);
        expect(() =>
          signer.signApiRequest({
            apiKey: 'pk_test_key',
            apiSecret: 'sk_test_secret',
            method: 'GET',
            url: badUrl,
            timestamp: '1700000000',
          })
        ).toThrow();
      });
    }
  });

  describe('API key & secret environment pairing (fail-closed)', () => {
    it('accepts matching payment and payout live/sandbox pairs', () => {
      const pairs = [
        ['pk_live_abc123', 'sk_live_secret123', 'payment', 'live'],
        ['rk_live_abc123', 'sk_live_secret123', 'payout', 'live'],
        ['pk_test_abc123', 'sk_test_secret123', 'payment', 'sandbox'],
        ['rk_test_abc123', 'sk_test_secret123', 'payout', 'sandbox'],
      ];
      for (const [apiKey, apiSecret, role, environment] of pairs) {
        const res = signer.signApiRequest({
          apiKey,
          apiSecret,
          method: 'GET',
          url: 'https://api.paymos.io/v1/time',
          timestamp: '1700000000',
        });
        expect(res.keyMeta.role).toBe(role);
        expect(res.keyMeta.environment).toBe(environment);
        expect(res.authorization.startsWith(`HMAC-SHA256 ${apiKey}:`)).toBe(true);
      }
    });

    it('rejects live/sandbox mismatches and wrong credential prefixes', () => {
      const invalidPairs = [
        ['pk_live_abc123', 'sk_test_secret123'],
        ['pk_test_abc123', 'sk_live_secret123'],
        ['rk_live_abc123', 'sk_test_secret123'],
        ['rk_test_abc123', 'sk_live_secret123'],
        ['wgt_public_key', 'sk_test_secret123'],
        ['whsec_test_1234', 'sk_test_secret123'],
        ['sk_test_secret123', 'sk_test_secret123'],
        ['pk_test_abc123', 'whsec_test_1234'],
        ['pk_test_abc123', 'pk_test_abc123'],
        ['pk_test_abc123', 'not_a_paymos_secret'],
        ['xx_test_abc123', 'sk_test_secret123'],
        ['{{ paymos_api_key }}', 'sk_test_secret123'],
        ['pk_test_abc123', '{{ paymos_api_secret }}'],
      ];
      for (const [apiKey, apiSecret] of invalidPairs) {
        expect(() =>
          signer.signApiRequest({
            apiKey,
            apiSecret,
            method: 'GET',
            url: 'https://api.paymos.io/v1/time',
            timestamp: '1700000000',
          })
        ).toThrow();
      }
    });
  });

  describe('RFC 3986 query canonicalization & UTF-8 body hashing', () => {
    it('merges URL query and structured params without double-encoding and preserves literal +', () => {
      const signed = signer.signApiRequest({
        apiKey: 'pk_test_key',
        apiSecret: 'sk_test_secret',
        method: 'GET',
        url: 'https://api.paymos.io/v1/invoices?status=paid_over&project_id=prj%2Fa',
        queryParams: [
          { name: 'limit', value: '50' },
          { name: 'status', value: 'paid' },
          { name: 'ignored', value: 'x', disabled: true },
        ],
        timestamp: '1700000000',
      });

      expect(signed.canonicalQuery).toBe(
        '?limit=50&project_id=prj%2Fa&status=paid&status=paid_over'
      );
      expect(signed.canonicalUrl).toBe(
        'https://api.paymos.io/v1/invoices?limit=50&project_id=prj%2Fa&status=paid&status=paid_over'
      );
      expect(signed.signature).toBe(
        'O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0='
      );

      // Literal '+' in query parameter must remain '+' -> '%2B', never space '%20'.
      expect(signer.canonicalizeRawQuery('?note=a+b&sym=!()*\'')).toBe(
        '?note=a%2Bb&sym=%21%28%29%2A%27'
      );
    });

    it('hashes raw UTF-8 strings and Buffers identically and returns empty string for empty body', () => {
      const text = '{"memo":"Paymos €10.00 — тест"}';
      const buf = Buffer.from(text, 'utf8');
      expect(signer.computeBodyHash(text)).toBe(signer.computeBodyHash(buf));
      expect(signer.computeBodyHash(text)).toMatch(/^[0-9a-f]{64}$/);
      expect(signer.computeBodyHash('')).toBe('');
      expect(signer.computeBodyHash(Buffer.alloc(0))).toBe('');
      expect(signer.computeBodyHash(null)).toBe('');
      expect(signer.computeBodyHash(undefined)).toBe('');
    });

    it('rejects leading-zero timestamps and unresolved template query parameters (MEDIUM-1 & LOW-2)', () => {
      expect(signer.normalizeTimestamp('0')).toBe('0');
      expect(signer.normalizeTimestamp('1700000000')).toBe('1700000000');
      expect(() => signer.normalizeTimestamp('01700000000')).toThrow();
      expect(() => signer.normalizeTimestamp('00')).toThrow();

      expect(() =>
        signer.signApiRequest({
          apiKey: 'pk_test_key',
          apiSecret: 'sk_test_secret',
          method: 'GET',
          url: 'https://api.paymos.io/v1/invoices',
          queryParams: [{ name: 'invoice_id', value: '{{ _.invoice_id }}' }],
          timestamp: '1700000000',
        })
      ).toThrow(/unresolved/i);

      expect(() =>
        signer.signApiRequest({
          apiKey: 'pk_test_key',
          apiSecret: 'sk_test_secret',
          method: 'GET',
          url: 'https://api.paymos.io/v1/invoices',
          queryParams: [{ name: '{{ param_key }}', value: 'paid' }],
          timestamp: '1700000000',
        })
      ).toThrow(/unresolved/i);
    });
  });
});

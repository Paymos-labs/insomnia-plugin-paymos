import { createRequire } from 'node:module';
import { describe, expect, it } from 'vitest';

const require = createRequire(import.meta.url);
const { redactor } = require('../index.js');

describe('Secret Redactor & Output Hygiene', () => {
  it('scrubs sk_live_*, sk_test_*, whsec_*, HMAC-SHA256 headers, X-Webhook-Signature, and explicit secrets', () => {
    const explicitSecret = 'custom_unprefixed_secret_999';
    const liveTok = 'sk_' + 'live_' + 'fixtureToken987654321';
    const testTok = 'sk_' + 'test_' + 'fixtureSecret123456';
    const whTok = 'whsec_' + 'live_' + 'fixtureValue123456789';
    const raw = [
      `Failed signing with ${liveTok} and ${testTok}`,
      `Webhook ${whTok} failed`,
      'Authorization: HMAC-SHA256 pk_live_abc:Base64SigValue==',
      'X-Webhook-Signature: t=1700000000,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b',
      `Explicit: ${explicitSecret}`,
    ].join('\n');

    const cleaned = redactor.redactSecrets(raw, [explicitSecret], {
      preserveNewlines: true,
    });

    expect(cleaned).not.toContain(liveTok);
    expect(cleaned).not.toContain(testTok);
    expect(cleaned).not.toContain(whTok);
    expect(cleaned).not.toContain('Base64SigValue==');
    expect(cleaned).not.toContain(
      '8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b'
    );
    expect(cleaned).not.toContain(explicitSecret);
    expect(cleaned).toContain('[REDACTED]');
    expect(cleaned).toContain('HMAC-SHA256 [REDACTED]');
  });

  it('strips ASCII control chars and Unicode BiDi overrides', () => {
    const dirty = 'Error:\x00\x1b[31m line1\r\nline2\u202Espoof';
    const singleLine = redactor.stripControlChars(dirty);
    expect(singleLine).not.toMatch(/[\x00-\x1F\x7F\u202A-\u202E]/);
    expect(singleLine).toContain('line1 line2spoof');

    const multiLine = redactor.stripControlChars(dirty, {
      preserveNewlines: true,
    });
    expect(multiLine).toContain('line1\nline2spoof');
    expect(multiLine).not.toContain('\r');
    expect(multiLine).not.toContain('\x1b');
    expect(multiLine).not.toContain('\u202E');
  });

  it('masks API keys cleanly without exposing full key values', () => {
    expect(redactor.maskKey('pk_live_1234567890abcdef')).toBe(
      'pk_live_...cdef'
    );
    expect(redactor.maskKey('pk_test_1')).toBe('pk_t****');
    expect(redactor.maskKey('')).toBe('(empty)');
  });

  it('preserves documentation ellipsis placeholders while redacting real tokens (LOW-1)', () => {
    const docText =
      'Provide whsec_test_..., whsec_live_..., whsec_..., sk_live_..., sk_test_..., or whsec_* in settings.';
    expect(redactor.redactSecrets(docText)).toBe(docText);

    const realWh = 'whsec_' + 'test_' + 'fixture1234';
    const realSk = 'sk_' + 'live_' + 'fixture9999';
    const mixed = `Placeholder whsec_test_... vs real ${realWh}. And ${realSk}.`;
    const cleaned = redactor.redactSecrets(mixed);
    expect(cleaned).toContain('whsec_test_...');
    expect(cleaned).not.toContain(realWh);
    expect(cleaned).not.toContain(realSk);
    expect(cleaned).toContain('[REDACTED].');
  });

  it('rejects any leading, trailing, or embedded whitespace in classifyWebhookSecret (MEDIUM-2)', () => {
    for (const bad of [
      ' sk_live_123456',
      ' whsec_test_123456',
      'whsec_test_123456 ',
      'whsec_test_123 456',
      'whsec_test_123\t456',
      '   ',
    ]) {
      expect(() => redactor.classifyWebhookSecret(bad)).toThrow();
    }
  });
});

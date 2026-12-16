import { createRequire } from 'node:module';
import { describe, expect, it } from 'vitest';

const require = createRequire(import.meta.url);
const { constants, webhook } = require('../index.js');

const SAMPLE_BODY = JSON.stringify({
  event_id: 'evt_unit_1',
  event_type: 'invoice.paid',
  version: 1,
  occurred_at: 1700000000,
  data: { invoice_id: 'inv_unit_1', status: 'paid' },
});

describe('Paymos X-Webhook-Signature Generator & Constant-Time Verifier', () => {
  it('generates and verifies single-secret and dual-secret rotation headers', () => {
    const primary = 'whsec_test_primary_secret_001';
    const secondary = 'whsec_test_secondary_secret_002';

    const singleHeader = webhook.generateWebhookSignatureHeader({
      secret: primary,
      rawBody: SAMPLE_BODY,
      timestamp: 1700000000,
    });
    expect(singleHeader).toMatch(/^t=1700000000,v1=[0-9a-f]{64}$/);
    expect(
      webhook.verifyWebhookSignature({
        secret: primary,
        signatureHeader: singleHeader,
        rawBody: SAMPLE_BODY,
        now: 1700000010,
      }).valid
    ).toBe(true);

    const dualHeader = webhook.generateWebhookSignatureHeader({
      secret: primary,
      secondarySecret: secondary,
      rawBody: SAMPLE_BODY,
      timestamp: 1700000000,
    });
    expect(dualHeader).toMatch(
      /^t=1700000000,v1=[0-9a-f]{64},v1=[0-9a-f]{64}$/
    );

    const matchPrimary = webhook.verifyWebhookSignature({
      secret: primary,
      signatureHeader: dualHeader,
      rawBody: SAMPLE_BODY,
      now: 1700000000,
    });
    expect(matchPrimary.valid).toBe(true);
    expect(matchPrimary.matchedSignatureIndex).toBe(0);

    const matchSecondary = webhook.verifyWebhookSignature({
      secret: secondary,
      signatureHeader: dualHeader,
      rawBody: SAMPLE_BODY,
      now: 1700000000,
    });
    expect(matchSecondary.valid).toBe(true);
    expect(matchSecondary.matchedSignatureIndex).toBe(1);

    // Multi-secret verifier with secondary secret matching single header.
    const multiSecret = webhook.verifyWebhookSignature({
      secrets: ['whsec_test_unmatched_000', primary],
      signatureHeader: singleHeader,
      rawBody: SAMPLE_BODY,
      now: 1700000000,
    });
    expect(multiSecret.valid).toBe(true);
    expect(multiSecret.matchedSecretIndex).toBe(1);
  });

  it('ignores forward-compatible v2=... hex segments while verifying v1', () => {
    const secret = 'whsec_test_forward_compat';
    const sigHex = webhook.computeWebhookSignatureHex(
      secret,
      SAMPLE_BODY,
      1700000000
    );
    const header = `t=1700000000,v2=deadbeef,v1=${sigHex}`;
    const res = webhook.verifyWebhookSignature({
      secret,
      signatureHeader: header,
      rawBody: SAMPLE_BODY,
      now: 1700000000,
    });
    expect(res.valid).toBe(true);
  });

  it('rejects malformed, duplicate-t, uppercase-v1, and overlong headers', () => {
    const secret = 'whsec_test_malformed_check';
    const sigHex = webhook.computeWebhookSignatureHex(
      secret,
      SAMPLE_BODY,
      1700000000
    );
    const badHeaders = [
      '',
      null,
      `t=1700000000,t=1700000000,v1=${sigHex}`,
      `t=01700000000,v1=${sigHex}`,
      `t=-1,v1=${sigHex}`,
      `t=1700000000,v1=${sigHex.toUpperCase()}`,
      `t=1700000000,v1=${sigHex.slice(0, 62)}`,
      `t=1700000000,v1=${sigHex},`,
      `v1=${sigHex}`,
      `t=1700000000`,
      `t=1700000000,foo=bar,v1=${sigHex}`,
      `t=1700000000,v1=${sigHex}\r\n`,
      `t=1700000000,${Array.from({ length: 17 }, () => `v1=${sigHex}`).join(',')}`,
      `t=1700000000,v1=${'a'.repeat(5000)}`,
    ];

    for (const header of badHeaders) {
      const res = webhook.verifyWebhookSignature({
        secret,
        signatureHeader: header,
        rawBody: SAMPLE_BODY,
        now: 1700000000,
      });
      expect(res.valid).toBe(false);
      expect(res.reason).toBe('malformed_header');
    }
  });

  it('enforces replay tolerance bounds (0..86400) and 2 MiB payload size limit', () => {
    const secret = 'whsec_test_bounds_secret';
    const header = webhook.generateWebhookSignatureHeader({
      secret,
      rawBody: SAMPLE_BODY,
      timestamp: 1700000000,
    });

    // Tolerance 0 allows exact timestamp only.
    expect(
      webhook.verifyWebhookSignature({
        secret,
        signatureHeader: header,
        rawBody: SAMPLE_BODY,
        now: 1700000000,
        toleranceSeconds: 0,
      }).valid
    ).toBe(true);
    expect(
      webhook.verifyWebhookSignature({
        secret,
        signatureHeader: header,
        rawBody: SAMPLE_BODY,
        now: 1700000001,
        toleranceSeconds: 0,
      }).reason
    ).toBe('timestamp_skew');

    // Out-of-bounds tolerances fail closed.
    expect(
      webhook.verifyWebhookSignature({
        secret,
        signatureHeader: header,
        rawBody: SAMPLE_BODY,
        now: 1700000000,
        toleranceSeconds: -1,
      }).reason
    ).toBe('invalid_tolerance');
    expect(
      webhook.verifyWebhookSignature({
        secret,
        signatureHeader: header,
        rawBody: SAMPLE_BODY,
        now: 1700000000,
        toleranceSeconds: 86401,
      }).reason
    ).toBe('invalid_tolerance');

    // 2 MiB + 1 byte payload fails closed.
    const oversized = Buffer.alloc(constants.MAX_WEBHOOK_BODY_BYTES + 1, 0x61);
    const oversizedRes = webhook.verifyWebhookSignature({
      secret,
      signatureHeader: header,
      rawBody: oversized,
      now: 1700000000,
    });
    expect(oversizedRes.valid).toBe(false);
    expect(oversizedRes.reason).toBe('payload_too_large');
  });

  it('rejects API keys/secrets and whitespace-padded secrets in webhook secret slot and validates event envelopes', () => {
    for (const wrongSecret of [
      'sk_test_1234',
      ' sk_live_1234',
      'whsec_test_trailing ',
      'pk_live_1234',
      'rk_test_1234',
      'wgt_1234',
    ]) {
      expect(() =>
        webhook.generateWebhookSignatureHeader({
          secret: wrongSecret,
          rawBody: SAMPLE_BODY,
          timestamp: 1700000000,
        })
      ).toThrow();
    }

    const secret = 'whsec_test_envelope';
    const badEnvelopeBody = JSON.stringify({ event_id: 'evt_1', data: {} });
    const header = webhook.generateWebhookSignatureHeader({
      secret,
      rawBody: badEnvelopeBody,
      timestamp: 1700000000,
    });
    const res = webhook.verifyWebhookSignature({
      secret,
      signatureHeader: header,
      rawBody: badEnvelopeBody,
      now: 1700000000,
      validateEnvelope: true,
    });
    expect(res.valid).toBe(false);
    expect(res.reason).toBe('invalid_payload');
    expect(res.message).not.toContain(secret);
  });
});

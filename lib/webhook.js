'use strict';

const crypto = require('node:crypto');
const {
  DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
  MAX_WEBHOOK_BODY_BYTES,
  MAX_WEBHOOK_HEADER_LENGTH,
  MAX_WEBHOOK_HEADER_SEGMENTS,
  MAX_WEBHOOK_SECRETS,
  MAX_WEBHOOK_V1_SIGNATURES,
  MAX_WEBHOOK_TOLERANCE_SECONDS,
  MIN_WEBHOOK_TOLERANCE_SECONDS,
  WEBHOOK_SIGNATURE_HEADER,
} = require('./constants');
const { classifyWebhookSecret } = require('./redactor');

const CANONICAL_UNIX_TS_RE = /^(?:0|[1-9]\d{0,18})$/;
const SIXTY_FOUR_LOWER_HEX_RE = /^[0-9a-f]{64}$/;
const FUTURE_VERSION_KEY_RE = /^v[1-9]\d*$/;
const EVEN_HEX_RE = /^(?:[0-9a-fA-F]{2})+$/;

function toWebhookBodyBuffer(rawBody) {
  if (rawBody === null || rawBody === undefined) {
    return Buffer.alloc(0);
  }
  if (Buffer.isBuffer(rawBody)) {
    return rawBody;
  }
  if (rawBody instanceof Uint8Array) {
    return Buffer.from(rawBody.buffer, rawBody.byteOffset, rawBody.byteLength);
  }
  if (typeof rawBody === 'string') {
    return Buffer.from(rawBody, 'utf8');
  }
  throw new TypeError(
    'Webhook payload must be a raw UTF-8 string, Buffer, or Uint8Array.'
  );
}

function normalizeWebhookTimestamp(timestamp) {
  if (typeof timestamp === 'number') {
    if (!Number.isSafeInteger(timestamp) || timestamp < 0) {
      throw new TypeError(
        'Webhook timestamp must be a non-negative integer Unix epoch in seconds.'
      );
    }
    return timestamp;
  }
  if (typeof timestamp === 'string') {
    const trimmed = timestamp.trim();
    if (!CANONICAL_UNIX_TS_RE.test(trimmed)) {
      throw new TypeError(
        'Webhook timestamp must be a canonical non-negative integer Unix epoch in seconds.'
      );
    }
    const parsed = Number(trimmed);
    if (!Number.isSafeInteger(parsed)) {
      throw new RangeError('Webhook timestamp exceeds safe integer range.');
    }
    return parsed;
  }
  throw new TypeError(
    'Webhook timestamp must be a non-negative integer Unix epoch in seconds.'
  );
}

function computeHmacBuffer(secret, timestampSeconds, bodyBuffer) {
  return crypto
    .createHmac('sha256', secret)
    .update(`${timestampSeconds}.`, 'ascii')
    .update(bodyBuffer)
    .digest();
}

function computeWebhookSignatureHex(secret, rawBody, timestampSeconds) {
  classifyWebhookSecret(secret);
  const ts = normalizeWebhookTimestamp(timestampSeconds);
  const buf = toWebhookBodyBuffer(rawBody);
  if (buf.length > MAX_WEBHOOK_BODY_BYTES) {
    throw new RangeError(
      `Webhook payload exceeds maximum allowed size (${MAX_WEBHOOK_BODY_BYTES} bytes).`
    );
  }
  return computeHmacBuffer(secret, ts, buf).toString('hex');
}

function collectSecrets(secret, secondarySecret, secrets) {
  const rawList = [];
  if (Array.isArray(secrets)) {
    for (const s of secrets) {
      if (typeof s === 'string' && s.trim().length > 0) {
        rawList.push(s);
      }
    }
  }
  if (typeof secret === 'string' && secret.trim().length > 0) {
    rawList.push(secret);
  }
  if (typeof secondarySecret === 'string' && secondarySecret.trim().length > 0) {
    rawList.push(secondarySecret);
  }
  return rawList;
}

function generateWebhookSignatureHeader({
  secret,
  secondarySecret,
  secrets,
  rawBody = '',
  timestamp,
} = {}) {
  const activeSecrets = collectSecrets(secret, secondarySecret, secrets);
  if (activeSecrets.length === 0) {
    throw new TypeError('At least one non-empty webhook signing secret is required.');
  }
  if (activeSecrets.length > MAX_WEBHOOK_SECRETS) {
    throw new RangeError(
      `Too many webhook signing secrets configured (maximum ${MAX_WEBHOOK_SECRETS}).`
    );
  }
  for (const s of activeSecrets) {
    classifyWebhookSecret(s);
  }
  const ts =
    timestamp !== undefined && timestamp !== null && String(timestamp) !== ''
      ? normalizeWebhookTimestamp(timestamp)
      : Math.floor(Date.now() / 1000);

  const buf = toWebhookBodyBuffer(rawBody);
  if (buf.length > MAX_WEBHOOK_BODY_BYTES) {
    throw new RangeError(
      `Webhook payload exceeds maximum allowed size (${MAX_WEBHOOK_BODY_BYTES} bytes).`
    );
  }

  const v1Parts = activeSecrets.map(
    (s) => `v1=${computeHmacBuffer(s, ts, buf).toString('hex')}`
  );
  return `t=${ts},${v1Parts.join(',')}`;
}

function trimAsciiSpaces(str) {
  let start = 0;
  let end = str.length;
  while (start < end && str.charCodeAt(start) === 0x20) {
    start++;
  }
  while (end > start && str.charCodeAt(end - 1) === 0x20) {
    end--;
  }
  return str.slice(start, end);
}

function parseWebhookSignatureHeader(header) {
  if (
    typeof header !== 'string' ||
    header.length === 0 ||
    header.length > MAX_WEBHOOK_HEADER_LENGTH
  ) {
    return null;
  }
  for (let i = 0; i < header.length; i++) {
    const code = header.charCodeAt(i);
    if (code < 0x20 || code >= 0x7f) {
      return null;
    }
  }
  const segments = header.split(',');
  if (segments.length > MAX_WEBHOOK_HEADER_SEGMENTS) {
    return null;
  }

  let timestamp = null;
  let timestampCount = 0;
  const digests = [];

  for (const rawPart of segments) {
    const trimmed = trimAsciiSpaces(rawPart);
    if (trimmed.length === 0) {
      return null;
    }
    const eq = trimmed.indexOf('=');
    if (eq < 1 || eq === trimmed.length - 1) {
      return null;
    }
    const key = trimmed.slice(0, eq);
    const value = trimmed.slice(eq + 1);
    if (key.includes(' ') || value.includes(' ')) {
      return null;
    }

    if (key === 't') {
      timestampCount += 1;
      if (timestampCount > 1 || !CANONICAL_UNIX_TS_RE.test(value)) {
        return null;
      }
      const parsedTs = Number(value);
      if (!Number.isSafeInteger(parsedTs)) {
        return null;
      }
      timestamp = parsedTs;
    } else if (key === 'v1') {
      if (
        digests.length >= MAX_WEBHOOK_V1_SIGNATURES ||
        !SIXTY_FOUR_LOWER_HEX_RE.test(value)
      ) {
        return null;
      }
      digests.push(Buffer.from(value, 'hex'));
    } else if (!FUTURE_VERSION_KEY_RE.test(key) || !EVEN_HEX_RE.test(value)) {
      return null;
    }
  }

  if (timestamp === null || timestampCount !== 1 || digests.length === 0) {
    return null;
  }
  return { timestamp, digests };
}

function parseWebhookEventEnvelope(rawBody) {
  const buf = toWebhookBodyBuffer(rawBody);
  let parsed;
  try {
    parsed = JSON.parse(buf.toString('utf8'));
  } catch {
    return { valid: false, reason: 'Webhook body is not valid JSON.' };
  }
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return { valid: false, reason: 'Webhook payload must be a JSON object.' };
  }
  if (typeof parsed.event_id !== 'string' || parsed.event_id.trim().length === 0) {
    return {
      valid: false,
      reason: 'Webhook payload is missing required non-empty string field "event_id".',
    };
  }
  if (
    typeof parsed.event_type !== 'string' ||
    parsed.event_type.trim().length === 0
  ) {
    return {
      valid: false,
      reason: 'Webhook payload is missing required non-empty string field "event_type".',
    };
  }
  if (!Number.isSafeInteger(parsed.version) || parsed.version < 1) {
    return {
      valid: false,
      reason: 'Webhook payload field "version" must be a positive integer.',
    };
  }
  if (!Number.isSafeInteger(parsed.occurred_at) || parsed.occurred_at < 0) {
    return {
      valid: false,
      reason: 'Webhook payload field "occurred_at" must be a non-negative Unix timestamp.',
    };
  }
  if (
    parsed.data === null ||
    typeof parsed.data !== 'object' ||
    Array.isArray(parsed.data)
  ) {
    return {
      valid: false,
      reason: 'Webhook payload field "data" must be a JSON object.',
    };
  }
  return { valid: true, event: parsed };
}

function verifyWebhookSignature({
  secret,
  secondarySecret,
  secrets,
  signatureHeader,
  rawBody = '',
  now = Math.floor(Date.now() / 1000),
  toleranceSeconds = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
  validateEnvelope = false,
} = {}) {
  const activeSecrets = collectSecrets(secret, secondarySecret, secrets);
  if (activeSecrets.length === 0) {
    return {
      valid: false,
      reason: 'empty_secret',
      message: 'At least one non-empty webhook signing secret is required.',
      timestamp: null,
      matchedSecretIndex: null,
      matchedSignatureIndex: null,
    };
  }
  if (activeSecrets.length > MAX_WEBHOOK_SECRETS) {
    return {
      valid: false,
      reason: 'too_many_secrets',
      message: `Too many webhook signing secrets configured (maximum ${MAX_WEBHOOK_SECRETS}).`,
      timestamp: null,
      matchedSecretIndex: null,
      matchedSignatureIndex: null,
    };
  }
  for (const s of activeSecrets) {
    try {
      classifyWebhookSecret(s);
    } catch (err) {
      return {
        valid: false,
        reason: 'invalid_secret',
        message: err.message,
        timestamp: null,
        matchedSecretIndex: null,
        matchedSignatureIndex: null,
      };
    }
  }

  if (
    !Number.isSafeInteger(toleranceSeconds) ||
    toleranceSeconds < MIN_WEBHOOK_TOLERANCE_SECONDS ||
    toleranceSeconds > MAX_WEBHOOK_TOLERANCE_SECONDS
  ) {
    return {
      valid: false,
      reason: 'invalid_tolerance',
      message: `Webhook replay tolerance must be an integer between ${MIN_WEBHOOK_TOLERANCE_SECONDS} and ${MAX_WEBHOOK_TOLERANCE_SECONDS} seconds.`,
      timestamp: null,
      matchedSecretIndex: null,
      matchedSignatureIndex: null,
    };
  }

  if (!Number.isSafeInteger(now) || now < 0) {
    return {
      valid: false,
      reason: 'invalid_clock',
      message: 'Verification clock timestamp must be a non-negative integer.',
      timestamp: null,
      matchedSecretIndex: null,
      matchedSignatureIndex: null,
    };
  }

  let bodyBuffer;
  try {
    bodyBuffer = toWebhookBodyBuffer(rawBody);
  } catch (err) {
    return {
      valid: false,
      reason: 'invalid_payload',
      message: err.message,
      timestamp: null,
      matchedSecretIndex: null,
      matchedSignatureIndex: null,
    };
  }
  if (bodyBuffer.length > MAX_WEBHOOK_BODY_BYTES) {
    return {
      valid: false,
      reason: 'payload_too_large',
      message: `Webhook payload exceeds maximum allowed size (${MAX_WEBHOOK_BODY_BYTES} bytes).`,
      timestamp: null,
      matchedSecretIndex: null,
      matchedSignatureIndex: null,
    };
  }

  const parsed = parseWebhookSignatureHeader(signatureHeader);
  if (!parsed) {
    return {
      valid: false,
      reason: 'malformed_header',
      message: `Header ${WEBHOOK_SIGNATURE_HEADER} must contain exactly one t=<unix> timestamp and at least one v1=<64-lower-hex> signature.`,
      timestamp: null,
      matchedSecretIndex: null,
      matchedSignatureIndex: null,
    };
  }

  const skew =
    BigInt(now) >= BigInt(parsed.timestamp)
      ? BigInt(now) - BigInt(parsed.timestamp)
      : BigInt(parsed.timestamp) - BigInt(now);
  if (skew > BigInt(toleranceSeconds)) {
    return {
      valid: false,
      reason: 'timestamp_skew',
      message: `Webhook timestamp ${parsed.timestamp} is outside the allowed tolerance window (${toleranceSeconds}s).`,
      timestamp: parsed.timestamp,
      matchedSecretIndex: null,
      matchedSignatureIndex: null,
    };
  }

  // Constant-time evaluation over all candidate secrets and v1 digests without early exit.
  let matchedSecretIndex = -1;
  let matchedSignatureIndex = -1;
  for (let sIdx = 0; sIdx < activeSecrets.length; sIdx++) {
    const expected = computeHmacBuffer(
      activeSecrets[sIdx],
      parsed.timestamp,
      bodyBuffer
    );
    for (let vIdx = 0; vIdx < parsed.digests.length; vIdx++) {
      const candidate = parsed.digests[vIdx];
      const equal =
        candidate.length === expected.length &&
        crypto.timingSafeEqual(candidate, expected);
      if (equal && matchedSecretIndex < 0) {
        matchedSecretIndex = sIdx;
        matchedSignatureIndex = vIdx;
      }
    }
  }

  if (matchedSecretIndex < 0) {
    return {
      valid: false,
      reason: 'signature_mismatch',
      message: `None of the v1 signatures in ${WEBHOOK_SIGNATURE_HEADER} matched the raw payload.`,
      timestamp: parsed.timestamp,
      matchedSecretIndex: null,
      matchedSignatureIndex: null,
    };
  }

  let event = null;
  if (validateEnvelope) {
    const envelopeCheck = parseWebhookEventEnvelope(bodyBuffer);
    if (!envelopeCheck.valid) {
      return {
        valid: false,
        reason: 'invalid_payload',
        message: envelopeCheck.reason,
        timestamp: parsed.timestamp,
        matchedSecretIndex: null,
        matchedSignatureIndex: null,
      };
    }
    event = envelopeCheck.event;
  }

  return {
    valid: true,
    reason: null,
    message: `Valid ${WEBHOOK_SIGNATURE_HEADER} (t=${parsed.timestamp}, matched secret #${matchedSecretIndex + 1}, v1 #${matchedSignatureIndex + 1}).`,
    timestamp: parsed.timestamp,
    matchedSecretIndex,
    matchedSignatureIndex,
    ...(event ? { event } : {}),
  };
}

module.exports = {
  computeWebhookSignatureHex,
  generateWebhookSignatureHeader,
  parseWebhookSignatureHeader,
  parseWebhookEventEnvelope,
  verifyWebhookSignature,
};

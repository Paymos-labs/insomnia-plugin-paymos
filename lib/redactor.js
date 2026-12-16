'use strict';

const { MAX_CREDENTIAL_LENGTH } = require('./constants');

const API_KEY_PATTERN = /^(pk|rk)_(live|test)_[A-Za-z0-9_-]+$/;
const API_SECRET_PATTERN = /^sk_(live|test)_[A-Za-z0-9_+\-/=.]+$/;
const AUTH_SCHEME_REDACT_RE = /\bHMAC-SHA256\s+[^\s,;'"`]+/gi;
const WEBHOOK_HEADER_REDACT_RE = /(X-Webhook-Signature\s*[:=]\s*)[^\r\n;]+/gi;
const WEBHOOK_VALUE_REDACT_RE = /\bt=\d+(?:\s*,\s*v\d+=[0-9a-fA-F]+)+/g;
const SECRET_TOKEN_REDACT_RE =
  /(?:sk_live_|sk_test_|whsec_live_|whsec_test_|whsec_(?!(?:live|test)_(?:\.{2,}|…|\*)(?![A-Za-z0-9_+\-/=])))(?!(?:\.{2,}|…|\*)(?![A-Za-z0-9_+\-/=]))[A-Za-z0-9_+\-/=](?:[A-Za-z0-9_+\-/=]|\.(?=[A-Za-z0-9_+\-/=])){3,}/g;
const UNRESOLVED_TEMPLATE_RE = /\{\{[\s\S]*?\}\}|\{%[\s\S]*?%\}/;

const CONTROL_CHARS_ALL_RE = /[\x00-\x1F\x7F\u202A-\u202E\u2066-\u2069]/g;
const CONTROL_CHARS_KEEP_NL_RE =
  /[\x00-\x09\x0B-\x1F\x7F\u202A-\u202E\u2066-\u2069]/g;

function containsControlChar(value) {
  if (typeof value !== 'string') {
    return false;
  }
  return /[\x00-\x1F\x7F]/.test(value);
}

function containsWhitespaceOrControl(value) {
  if (typeof value !== 'string') {
    return false;
  }
  return /[\x00-\x20\x7F\s]/.test(value);
}

function isUnresolvedTemplate(value) {
  return typeof value === 'string' && UNRESOLVED_TEMPLATE_RE.test(value);
}

function stripControlChars(text, options = {}) {
  if (text === null || text === undefined) {
    return '';
  }
  const str = String(text);
  const preserveNewlines = Boolean(options.preserveNewlines);
  if (preserveNewlines) {
    return str.replace(/\r\n?/g, '\n').replace(CONTROL_CHARS_KEEP_NL_RE, '');
  }
  return str.replace(/[\r\n\t]+/g, ' ').replace(CONTROL_CHARS_ALL_RE, '');
}

function maskKey(key) {
  if (typeof key !== 'string' || key.trim().length === 0) {
    return '(empty)';
  }
  if (key.length <= 12) {
    const prefixLen = Math.min(4, key.length);
    return `${key.slice(0, prefixLen)}****`;
  }
  return `${key.slice(0, 8)}...${key.slice(-4)}`;
}

function redactSecrets(text, explicitSecrets = [], options = {}) {
  if (text === null || text === undefined) {
    return '';
  }
  let sanitized = String(text);
  const candidates = Array.isArray(explicitSecrets)
    ? explicitSecrets
    : explicitSecrets
      ? [explicitSecrets]
      : [];

  const uniqueSecrets = new Set();
  for (const item of candidates) {
    if (typeof item !== 'string' || item.length === 0) {
      continue;
    }
    uniqueSecrets.add(item);
    const trimmed = item.trim();
    if (trimmed.length > 0) {
      uniqueSecrets.add(trimmed);
    }
  }

  const ordered = [...uniqueSecrets].sort((a, b) => b.length - a.length);
  for (const secret of ordered) {
    sanitized = sanitized.split(secret).join('[REDACTED]');
  }

  sanitized = sanitized.replace(AUTH_SCHEME_REDACT_RE, 'HMAC-SHA256 [REDACTED]');
  sanitized = sanitized.replace(WEBHOOK_HEADER_REDACT_RE, '$1[REDACTED]');
  sanitized = sanitized.replace(
    WEBHOOK_VALUE_REDACT_RE,
    '[REDACTED_WEBHOOK_SIGNATURE]'
  );
  sanitized = sanitized.replace(SECRET_TOKEN_REDACT_RE, '[REDACTED]');

  return stripControlChars(sanitized, options);
}

function sanitizeErrorMessage(error, explicitSecrets = [], options = {}) {
  const raw =
    error && typeof error === 'object' && typeof error.message === 'string'
      ? error.message
      : String(error || 'Unknown error');
  return redactSecrets(raw, explicitSecrets, options);
}

function classifyApiKey(apiKey) {
  if (typeof apiKey !== 'string' || apiKey.length === 0) {
    throw new TypeError('Paymos API key is required.');
  }
  if (apiKey.length > MAX_CREDENTIAL_LENGTH) {
    throw new TypeError('Paymos API key exceeds maximum allowed length.');
  }
  if (isUnresolvedTemplate(apiKey)) {
    throw new TypeError(
      'Paymos API key contains an unresolved Insomnia template variable.'
    );
  }
  if (containsWhitespaceOrControl(apiKey)) {
    throw new TypeError(
      'Paymos API key must not contain whitespace or control characters.'
    );
  }
  if (apiKey.startsWith('wgt_')) {
    throw new TypeError(
      'Widget keys (wgt_*) are public client keys and cannot sign Merchant API requests. Use pk_live_*, pk_test_*, rk_live_*, or rk_test_*.'
    );
  }
  if (apiKey.startsWith('sk_') || apiKey.startsWith('whsec_')) {
    throw new TypeError(
      'A secret value was supplied in the API key slot. Provide pk_live_*, pk_test_*, rk_live_*, or rk_test_*.'
    );
  }
  const match = API_KEY_PATTERN.exec(apiKey);
  if (!match) {
    throw new TypeError(
      'Paymos API key must start with pk_live_, pk_test_, rk_live_, or rk_test_ followed by ASCII identifier characters.'
    );
  }
  const role = match[1] === 'pk' ? 'payment' : 'payout';
  const environment = match[2] === 'live' ? 'live' : 'sandbox';
  return {
    role,
    environment,
    maskedKey: maskKey(apiKey),
  };
}

function classifyApiSecret(apiSecret) {
  if (typeof apiSecret !== 'string' || apiSecret.length === 0) {
    throw new TypeError('Paymos API secret is required.');
  }
  if (apiSecret.length > MAX_CREDENTIAL_LENGTH) {
    throw new TypeError('Paymos API secret exceeds maximum allowed length.');
  }
  if (isUnresolvedTemplate(apiSecret)) {
    throw new TypeError(
      'Paymos API secret contains an unresolved Insomnia template variable.'
    );
  }
  if (containsWhitespaceOrControl(apiSecret)) {
    throw new TypeError(
      'Paymos API secret must not contain whitespace or control characters.'
    );
  }
  if (apiSecret.startsWith('whsec_')) {
    throw new TypeError(
      'Webhook signing secrets (whsec_*) cannot sign Merchant API requests. Use sk_live_* or sk_test_*.'
    );
  }
  if (
    apiSecret.startsWith('pk_') ||
    apiSecret.startsWith('rk_') ||
    apiSecret.startsWith('wgt_')
  ) {
    throw new TypeError(
      'A public API key was supplied in the API secret slot. Use sk_live_* or sk_test_*.'
    );
  }
  const match = API_SECRET_PATTERN.exec(apiSecret);
  if (!match) {
    throw new TypeError(
      'Paymos API secret must start with sk_live_ or sk_test_ followed by valid secret characters.'
    );
  }
  return {
    environment: match[1] === 'live' ? 'live' : 'sandbox',
  };
}

function validateCredentialPair(apiKey, apiSecret) {
  const keyMeta = classifyApiKey(apiKey);
  const secretMeta = classifyApiSecret(apiSecret);
  if (keyMeta.environment !== secretMeta.environment) {
    throw new TypeError(
      'Paymos API key and API secret environments do not match (live and sandbox credentials cannot be paired).'
    );
  }
  return keyMeta;
}

function classifyWebhookSecret(secret) {
  if (typeof secret !== 'string' || secret.length === 0) {
    throw new TypeError('Paymos webhook signing secret is required.');
  }
  if (secret.length > MAX_CREDENTIAL_LENGTH) {
    throw new TypeError(
      'Paymos webhook signing secret exceeds maximum allowed length.'
    );
  }
  if (isUnresolvedTemplate(secret)) {
    throw new TypeError(
      'Paymos webhook signing secret contains an unresolved Insomnia template variable.'
    );
  }
  if (containsWhitespaceOrControl(secret)) {
    throw new TypeError(
      'Paymos webhook signing secret must not contain whitespace or control characters.'
    );
  }
  if (
    secret.startsWith('pk_live_') ||
    secret.startsWith('pk_test_') ||
    secret.startsWith('rk_live_') ||
    secret.startsWith('rk_test_') ||
    secret.startsWith('sk_live_') ||
    secret.startsWith('sk_test_') ||
    secret.startsWith('wgt_')
  ) {
    throw new TypeError(
      'Merchant API credentials cannot be used as webhook signing secrets. Provide a whsec_* secret.'
    );
  }
  let environment = 'custom';
  if (secret.startsWith('whsec_live_')) {
    environment = 'live';
  } else if (secret.startsWith('whsec_test_')) {
    environment = 'sandbox';
  } else if (secret.startsWith('whsec_')) {
    environment = 'fixture';
  }
  return { environment };
}

module.exports = {
  containsControlChar,
  containsWhitespaceOrControl,
  isUnresolvedTemplate,
  stripControlChars,
  maskKey,
  redactSecrets,
  sanitizeErrorMessage,
  classifyApiKey,
  classifyApiSecret,
  validateCredentialPair,
  classifyWebhookSecret,
};

'use strict';

const crypto = require('node:crypto');
const { URL } = require('node:url');
const {
  API_HOST,
  AUTHORIZATION_HEADER,
  AUTHORIZATION_SCHEME_PREFIX,
  DEFAULT_API_BASE_URL,
  MAX_REQUEST_BODY_BYTES,
  MAX_URL_LENGTH,
  REQUEST_TIMESTAMP_HEADER,
} = require('./constants');
const {
  classifyApiSecret,
  containsWhitespaceOrControl,
  isUnresolvedTemplate,
  validateCredentialPair,
} = require('./redactor');

const TIMESTAMP_PATTERN = /^(?:0|[1-9]\d{0,18})$/;
const HTTP_METHOD_PATTERN = /^[A-Za-z]+$/;
const NON_VISIBLE_ASCII_RE = /[^\x21-\x7E]/;
const DISALLOWED_RAW_PATH_CHAR_RE = /[{}<>"`^|]/;

function rfc3986Encode(value) {
  return encodeURIComponent(String(value)).replace(
    /[!'()*]/g,
    (ch) => `%${ch.charCodeAt(0).toString(16).toUpperCase()}`
  );
}

function hexDigitValue(code) {
  if (code >= 0x30 && code <= 0x39) return code - 0x30;
  if (code >= 0x61 && code <= 0x66) return code - 0x61 + 10;
  if (code >= 0x41 && code <= 0x46) return code - 0x41 + 10;
  return -1;
}

/**
 * Percent-decodes UTF-8 %XX sequences without turning '+' into space.
 */
function percentDecodeUtf8(encoded) {
  if (typeof encoded !== 'string' || encoded.length === 0) {
    return '';
  }
  const bytes = [];
  let i = 0;
  while (i < encoded.length) {
    if (encoded.charCodeAt(i) === 0x25 && i + 2 < encoded.length) {
      const hi = hexDigitValue(encoded.charCodeAt(i + 1));
      const lo = hexDigitValue(encoded.charCodeAt(i + 2));
      if (hi >= 0 && lo >= 0) {
        bytes.push((hi << 4) | lo);
        i += 3;
        continue;
      }
    }
    const cp = encoded.codePointAt(i);
    const charStr = String.fromCodePoint(cp);
    const utf8 = Buffer.from(charStr, 'utf8');
    for (const b of utf8) {
      bytes.push(b);
    }
    i += charStr.length;
  }
  return Buffer.from(bytes).toString('utf8');
}

function parseRawQuery(rawQuery) {
  if (typeof rawQuery !== 'string' || rawQuery.length === 0) {
    return [];
  }
  const trimmed = rawQuery.startsWith('?') ? rawQuery.slice(1) : rawQuery;
  if (trimmed.length === 0) {
    return [];
  }
  const params = [];
  for (const token of trimmed.split('&')) {
    if (token.length === 0) {
      continue;
    }
    const eq = token.indexOf('=');
    if (eq < 0) {
      params.push({
        name: percentDecodeUtf8(token),
        value: '',
        hasEquals: false,
      });
    } else {
      params.push({
        name: percentDecodeUtf8(token.slice(0, eq)),
        value: percentDecodeUtf8(token.slice(eq + 1)),
        hasEquals: true,
      });
    }
  }
  return params;
}

function compareCodePointOrder(a, b) {
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}

function canonicalizeQueryParams(params) {
  if (!Array.isArray(params) || params.length === 0) {
    return '';
  }
  const active = [];
  for (const param of params) {
    if (!param || typeof param !== 'object' || param.disabled === true) {
      continue;
    }
    const name =
      param.name === null || param.name === undefined ? '' : String(param.name);
    if (name.length === 0) {
      continue;
    }
    const value =
      param.value === null || param.value === undefined
        ? ''
        : String(param.value);
    const hasEquals = param.hasEquals !== undefined ? Boolean(param.hasEquals) : true;
    active.push({ name, value, hasEquals });
  }
  if (active.length === 0) {
    return '';
  }
  active.sort(
    (a, b) =>
      compareCodePointOrder(a.name, b.name) ||
      compareCodePointOrder(a.value, b.value)
  );
  const encodedPairs = active.map((entry) => {
    const encodedKey = rfc3986Encode(entry.name);
    if (entry.hasEquals || entry.value.length > 0) {
      return `${encodedKey}=${rfc3986Encode(entry.value)}`;
    }
    return encodedKey;
  });
  return `?${encodedPairs.join('&')}`;
}

function canonicalizeRawQuery(rawQuery) {
  return canonicalizeQueryParams(parseRawQuery(rawQuery));
}

function buildQuery(filters) {
  if (!filters || typeof filters !== 'object' || Array.isArray(filters)) {
    return '';
  }
  const pairs = [];
  for (const key of Object.keys(filters)) {
    if (key.trim().length === 0) {
      throw new TypeError('Query parameter key must be non-empty.');
    }
    const raw = filters[key];
    if (raw === undefined || raw === null) {
      continue;
    }
    const values = Array.isArray(raw) ? raw : [raw];
    for (const item of values) {
      if (item === undefined || item === null) {
        continue;
      }
      if (typeof item !== 'string' && typeof item !== 'number' && typeof item !== 'boolean') {
        throw new TypeError(`Unsupported query parameter value for "${key}".`);
      }
      const str = String(item);
      if (str.length === 0) {
        continue;
      }
      pairs.push({ name: key, value: str, hasEquals: true });
    }
  }
  return canonicalizeQueryParams(pairs);
}

function normalizeTimestamp(timestamp) {
  if (typeof timestamp === 'number') {
    if (!Number.isSafeInteger(timestamp) || timestamp < 0) {
      throw new TypeError(
        'Request timestamp must be a non-negative integer Unix epoch in seconds.'
      );
    }
    return String(timestamp);
  }
  if (typeof timestamp === 'string') {
    const trimmed = timestamp.trim();
    if (!TIMESTAMP_PATTERN.test(trimmed)) {
      throw new TypeError(
        'Request timestamp must be a canonical non-negative Unix epoch in seconds (1 to 19 ASCII digits, no leading zeros).'
      );
    }
    return trimmed;
  }
  throw new TypeError(
    'Request timestamp must be a Unix epoch integer or numeric string.'
  );
}

function toRawBodyBuffer(body) {
  if (body === null || body === undefined || body === '') {
    return Buffer.alloc(0);
  }
  if (Buffer.isBuffer(body)) {
    if (body.length > MAX_REQUEST_BODY_BYTES) {
      throw new RangeError('Request body exceeds maximum signable size.');
    }
    return body;
  }
  if (body instanceof Uint8Array) {
    if (body.byteLength > MAX_REQUEST_BODY_BYTES) {
      throw new RangeError('Request body exceeds maximum signable size.');
    }
    return Buffer.from(body.buffer, body.byteOffset, body.byteLength);
  }
  if (typeof body === 'string') {
    const buf = Buffer.from(body, 'utf8');
    if (buf.length > MAX_REQUEST_BODY_BYTES) {
      throw new RangeError('Request body exceeds maximum signable size.');
    }
    return buf;
  }
  throw new TypeError(
    'Request body must be a UTF-8 string, Buffer, Uint8Array, or empty.'
  );
}

/**
 * Computes Paymos canonical body_hash: lowercase hex SHA-256 of exact body bytes,
 * or the empty string "" when there is no body (never sha256("")).
 */
function computeBodyHash(body) {
  const buf = toRawBodyBuffer(body);
  if (buf.length === 0) {
    return '';
  }
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function validatePath(rawPath) {
  if (typeof rawPath === 'string' && isUnresolvedTemplate(rawPath)) {
    throw new TypeError(
      'Request path must not contain unresolved Insomnia template variables.'
    );
  }
  if (
    typeof rawPath !== 'string' ||
    !rawPath.startsWith('/') ||
    containsWhitespaceOrControl(rawPath) ||
    NON_VISIBLE_ASCII_RE.test(rawPath) ||
    DISALLOWED_RAW_PATH_CHAR_RE.test(rawPath) ||
    rawPath.includes('?') ||
    rawPath.includes('#') ||
    rawPath.includes('\\') ||
    rawPath.includes('//')
  ) {
    throw new TypeError(
      'Request path must start with "/" and contain only canonical visible ASCII URL characters without query, fragment, empty segments, whitespace, or control characters.'
    );
  }
  if (/%2e|%2f|%5c|%00/i.test(rawPath)) {
    throw new TypeError(
      'Request path must not contain encoded traversal or control sequences.'
    );
  }
  for (const segment of rawPath.split('/')) {
    if (segment === '.' || segment === '..') {
      throw new TypeError(
        'Request path must not contain dot traversal segments ("." or "..").'
      );
    }
  }
  return rawPath;
}

/**
 * Strict host-lock validator for Paymos Merchant API v1 requests.
 * Accepts only https://api.paymos.io (default port 443) with zero userinfo,
 * no non-443 ports, no fragments, and no path traversal.
 */
function validateApiUrl(rawUrl) {
  if (
    typeof rawUrl !== 'string' ||
    rawUrl.length === 0 ||
    rawUrl.length > MAX_URL_LENGTH
  ) {
    throw new TypeError(
      'API URL must be a non-empty string up to 2048 characters.'
    );
  }
  if (isUnresolvedTemplate(rawUrl)) {
    throw new TypeError(
      'API URL must not contain unresolved Insomnia template variables.'
    );
  }
  if (containsWhitespaceOrControl(rawUrl) || rawUrl.includes('\\')) {
    throw new TypeError(
      'API URL must not contain whitespace, backslashes, or control characters.'
    );
  }
  if (!/^https:\/\//i.test(rawUrl)) {
    throw new TypeError(
      `Refusing to sign non-HTTPS request. Only ${DEFAULT_API_BASE_URL} is allowed.`
    );
  }

  const afterScheme = rawUrl.slice('https://'.length);
  const authorityEnd = afterScheme.search(/[/?#]/);
  const rawAuthority =
    authorityEnd === -1 ? afterScheme : afterScheme.slice(0, authorityEnd);

  if (rawAuthority.length === 0) {
    throw new TypeError('API URL is missing a host.');
  }
  if (rawAuthority.includes('@')) {
    throw new TypeError(
      'Refusing to sign API URL containing embedded userinfo credentials.'
    );
  }

  const lowerAuthority = rawAuthority.toLowerCase();
  if (lowerAuthority !== API_HOST && lowerAuthority !== `${API_HOST}:443`) {
    if (lowerAuthority.includes(':')) {
      throw new TypeError(
        `Refusing to sign request with non-443 port or foreign authority. Only ${DEFAULT_API_BASE_URL} is allowed.`
      );
    }
    throw new TypeError(
      `Refusing to sign request to foreign host. Only ${DEFAULT_API_BASE_URL} is allowed.`
    );
  }

  const rest = authorityEnd === -1 ? '/' : afterScheme.slice(authorityEnd);
  if (rest.includes('#')) {
    throw new TypeError(
      'API URL must not contain a fragment ("#") when signing.'
    );
  }

  const queryIndex = rest.indexOf('?');
  const rawPath = queryIndex === -1 ? rest : rest.slice(0, queryIndex) || '/';
  const rawQuery = queryIndex === -1 ? '' : rest.slice(queryIndex);
  validatePath(rawPath);

  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new TypeError('API URL is malformed.');
  }

  if (
    parsed.protocol !== 'https:' ||
    parsed.hostname !== API_HOST ||
    parsed.port !== '' ||
    parsed.username !== '' ||
    parsed.password !== ''
  ) {
    throw new TypeError(
      `Refusing to sign request outside ${DEFAULT_API_BASE_URL}.`
    );
  }
  if (parsed.pathname !== rawPath) {
    throw new TypeError(
      'API URL path must be in canonical percent-encoded ASCII form matching its wire pathname.'
    );
  }

  return {
    url: parsed,
    origin: DEFAULT_API_BASE_URL,
    host: API_HOST,
    path: rawPath,
    rawQuery,
  };
}

function isOfficialApiUrl(rawUrl) {
  try {
    validateApiUrl(rawUrl);
    return true;
  } catch {
    return false;
  }
}

function buildCanonicalString({ timestamp, method, path, query = '', body = '' }) {
  const ts = normalizeTimestamp(timestamp);
  if (typeof method !== 'string' || !HTTP_METHOD_PATTERN.test(method.trim())) {
    throw new TypeError('HTTP method must be an ASCII alphabetic token.');
  }
  const upperMethod = method.trim().toUpperCase();
  const safePath = validatePath(path);
  const safeQuery = query === null || query === undefined ? '' : String(query);
  if (containsWhitespaceOrControl(safeQuery)) {
    throw new TypeError(
      'Query string must not contain whitespace or control characters.'
    );
  }
  if (
    safeQuery.length > 0 &&
    (!safeQuery.startsWith('?') || safeQuery.includes('#'))
  ) {
    throw new TypeError(
      'Non-empty canonical query string must start with "?" and contain no "#".'
    );
  }
  const bodyHash = computeBodyHash(body);
  return `${ts}\n${upperMethod}\n${safePath}\n${safeQuery}\n${bodyHash}`;
}

function signCanonicalString(apiSecret, canonicalString) {
  classifyApiSecret(apiSecret);
  if (typeof canonicalString !== 'string') {
    throw new TypeError('Canonical string must be a string.');
  }
  return crypto
    .createHmac('sha256', apiSecret)
    .update(canonicalString, 'utf8')
    .digest('base64');
}

function signCanonicalRequest({
  apiKey,
  apiSecret,
  timestamp,
  method,
  path,
  query = '',
  body = '',
}) {
  const keyMeta = validateCredentialPair(apiKey, apiSecret);
  const ts = normalizeTimestamp(timestamp);
  const bodyHash = computeBodyHash(body);
  const canonicalString = buildCanonicalString({
    timestamp: ts,
    method,
    path,
    query,
    body,
  });
  const signature = signCanonicalString(apiSecret, canonicalString);
  const authorization = `${AUTHORIZATION_SCHEME_PREFIX}${apiKey}:${signature}`;
  return {
    authorization,
    timestamp: ts,
    signature,
    bodyHash,
    canonicalString,
    headers: {
      [AUTHORIZATION_HEADER]: authorization,
      [REQUEST_TIMESTAMP_HEADER]: ts,
    },
    keyMeta,
  };
}

function signApiRequest({
  apiKey,
  apiSecret,
  method,
  url,
  queryParams = [],
  body = '',
  timestamp,
}) {
  const keyMeta = validateCredentialPair(apiKey, apiSecret);
  const validated = validateApiUrl(url);
  const extraParams = Array.isArray(queryParams) ? queryParams : [];
  for (const param of extraParams) {
    if (!param || typeof param !== 'object' || param.disabled === true) {
      continue;
    }
    const nameStr =
      param.name === null || param.name === undefined ? '' : String(param.name);
    const valueStr =
      param.value === null || param.value === undefined ? '' : String(param.value);
    if (isUnresolvedTemplate(nameStr) || isUnresolvedTemplate(valueStr)) {
      throw new TypeError(
        'Query parameters must not contain unresolved Insomnia template variables.'
      );
    }
  }
  const combinedParams = [
    ...parseRawQuery(validated.rawQuery),
    ...extraParams,
  ];
  const canonicalQuery = canonicalizeQueryParams(combinedParams);
  const canonicalUrl = `${validated.origin}${validated.path}${canonicalQuery}`;
  const ts =
    timestamp !== undefined && timestamp !== null && String(timestamp) !== ''
      ? normalizeTimestamp(timestamp)
      : String(Math.floor(Date.now() / 1000));

  const signed = signCanonicalRequest({
    apiKey,
    apiSecret,
    timestamp: ts,
    method,
    path: validated.path,
    query: canonicalQuery,
    body,
  });

  return {
    ...signed,
    path: validated.path,
    canonicalQuery,
    canonicalUrl,
    keyMeta,
  };
}

module.exports = {
  rfc3986Encode,
  percentDecodeUtf8,
  parseRawQuery,
  canonicalizeQueryParams,
  canonicalizeRawQuery,
  buildQuery,
  normalizeTimestamp,
  computeBodyHash,
  validateApiUrl,
  isOfficialApiUrl,
  buildCanonicalString,
  signCanonicalString,
  signCanonicalRequest,
  signApiRequest,
};

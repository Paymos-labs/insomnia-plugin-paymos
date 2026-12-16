'use strict';

const crypto = require('node:crypto');
const {
  AUTHORIZATION_HEADER,
  AUTHORIZATION_SCHEME_PREFIX,
  DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
  INSOMNIA_OPT_IN_HEADER,
  REQUEST_TIMESTAMP_HEADER,
  WEBHOOK_SIGNATURE_HEADER,
} = require('./constants');
const {
  classifyApiSecret,
  isUnresolvedTemplate,
  redactSecrets,
  sanitizeErrorMessage,
  validateCredentialPair,
} = require('./redactor');
const {
  buildCanonicalString,
  canonicalizeRawQuery,
  computeBodyHash,
  isOfficialApiUrl,
  normalizeTimestamp,
  signApiRequest,
  signCanonicalString,
  validateApiUrl,
} = require('./signer');
const {
  generateWebhookSignatureHeader,
  parseWebhookEventEnvelope,
  parseWebhookSignatureHeader,
  verifyWebhookSignature,
} = require('./webhook');

const TRUE_VALUES = new Set(['true', '1', 'yes', 'on']);
const FALSE_VALUES = new Set(['false', '0', 'no', 'off']);
const BODY_CAPABLE_METHODS = new Set(['POST', 'PUT', 'PATCH', 'QUERY']);
const MAX_ALERT_FIELD_LENGTH = 256;

function defaultNowSeconds() {
  return Math.floor(Date.now() / 1000);
}

function getEnvVar(request, name) {
  if (!request || typeof request.getEnvironmentVariable !== 'function') {
    return undefined;
  }
  return request.getEnvironmentVariable(name);
}

function readAndStripOptInHeader(request) {
  let rawValue;
  const targetLower = INSOMNIA_OPT_IN_HEADER.toLowerCase();

  if (typeof request.getHeaders === 'function') {
    const headers = request.getHeaders();
    if (Array.isArray(headers)) {
      const namesToRemove = new Set();
      for (const h of headers) {
        if (!h || typeof h.name !== 'string' || h.disabled === true) {
          continue;
        }
        if (h.name.toLowerCase() === targetLower) {
          rawValue = h.value;
          namesToRemove.add(h.name);
        }
      }
      if (typeof request.removeHeader === 'function') {
        for (const headerName of namesToRemove) {
          request.removeHeader(headerName);
        }
      }
    }
  }

  if (rawValue === undefined && typeof request.getHeader === 'function') {
    const fetched = request.getHeader(INSOMNIA_OPT_IN_HEADER);
    if (fetched !== null && fetched !== undefined) {
      rawValue = fetched;
      if (typeof request.removeHeader === 'function') {
        request.removeHeader(INSOMNIA_OPT_IN_HEADER);
      }
    }
  }

  if (rawValue === undefined || rawValue === null || String(rawValue).trim() === '') {
    return null;
  }
  const normalized = String(rawValue).trim().toLowerCase();
  if (TRUE_VALUES.has(normalized)) {
    return true;
  }
  if (FALSE_VALUES.has(normalized)) {
    return false;
  }
  throw new TypeError(
    `Header ${INSOMNIA_OPT_IN_HEADER} must be "true" or "false".`
  );
}

function isAutoSignDisabled(request) {
  const value = getEnvVar(request, 'paymos_auto_sign');
  if (value === undefined || value === null || value === '') {
    return false;
  }
  if (typeof value === 'boolean') {
    return value === false;
  }
  return FALSE_VALUES.has(String(value).trim().toLowerCase());
}

/**
 * Extracts exact UTF-8 request body string from an Insomnia RequestBody object.
 * Fails closed on binary files, multipart/form-data, application/octet-stream,
 * and structured form-urlencoded payloads so unhashed bodies are never signed.
 * Matches Insomnia's libcurl behavior for body-less HTTP methods without a mimeType.
 */
function extractInsomniaBodyText(body, method) {
  if (!body || typeof body !== 'object') {
    return '';
  }

  const hasMimeType = typeof body.mimeType === 'string';
  const baseMimeType = hasMimeType
    ? body.mimeType.split(';')[0].trim().toLowerCase()
    : '';

  if (typeof body.fileName === 'string' && body.fileName.trim().length > 0) {
    throw new TypeError(
      'Paymos signing fails closed on binary/file request bodies because file contents cannot be hashed safely in Insomnia request hooks. Use a raw UTF-8 JSON body instead.'
    );
  }

  if (
    baseMimeType.startsWith('multipart/') ||
    baseMimeType === 'application/octet-stream'
  ) {
    throw new TypeError(
      `Paymos signing does not support "${baseMimeType}" request bodies. Paymos Merchant API v1 expects UTF-8 JSON or empty request bodies.`
    );
  }

  if (baseMimeType === 'application/x-www-form-urlencoded') {
    const activeParams = Array.isArray(body.params)
      ? body.params.filter((p) => p && p.disabled !== true && p.name)
      : [];
    if (activeParams.length > 0) {
      throw new TypeError(
        'Paymos signing does not support application/x-www-form-urlencoded form parameters. Send a raw UTF-8 application/json body instead.'
      );
    }
    return '';
  }

  if (
    method !== undefined &&
    method !== null &&
    String(method).trim() !== '' &&
    !hasMimeType &&
    !BODY_CAPABLE_METHODS.has(String(method).trim().toUpperCase())
  ) {
    return '';
  }

  if (body.text === undefined || body.text === null) {
    return '';
  }
  if (typeof body.text !== 'string') {
    throw new TypeError('Insomnia request body text must be a UTF-8 string.');
  }
  return body.text;
}

function assertNoConflictingAuthentication(request) {
  if (!request || typeof request.getAuthentication !== 'function') {
    return;
  }
  const auth = request.getAuthentication();
  if (!auth || typeof auth !== 'object' || auth.disabled === true) {
    return;
  }
  const authType =
    typeof auth.type === 'string' ? auth.type.trim().toLowerCase() : '';
  if (authType.length > 0 && authType !== 'none') {
    throw new TypeError(
      `Conflicting Insomnia authentication mode "${authType.slice(0, 32)}" is active on this request. Set Auth to "No Auth" so Paymos HMAC-SHA256 headers and query parameters are not overwritten after signing.`
    );
  }
}

function removeAllHeaderOccurrences(request, canonicalHeaderName) {
  if (!request || typeof request.removeHeader !== 'function') {
    return;
  }
  const targetLower = canonicalHeaderName.toLowerCase();
  const namesToRemove = new Set([canonicalHeaderName]);
  if (typeof request.getHeaders === 'function') {
    const headers = request.getHeaders();
    if (Array.isArray(headers)) {
      for (const h of headers) {
        if (h && typeof h.name === 'string' && h.name.toLowerCase() === targetLower) {
          namesToRemove.add(h.name);
        }
      }
    }
  }
  for (const name of namesToRemove) {
    request.removeHeader(name);
  }
}

function createPaymosRequestHook(options = {}) {
  const nowFn = typeof options.now === 'function' ? options.now : defaultNowSeconds;

  return async function paymosRequestHook(context) {
    if (!context || !context.request) {
      return;
    }
    const request = context.request;
    const explicitOptIn = readAndStripOptInHeader(request);

    if (explicitOptIn === false) {
      return;
    }

    const autoDisabled = isAutoSignDisabled(request);
    if (autoDisabled && explicitOptIn !== true) {
      return;
    }

    const rawUrl =
      typeof request.getUrl === 'function' ? request.getUrl() : '';

    if (!isOfficialApiUrl(rawUrl)) {
      if (explicitOptIn === true) {
        // Trigger canonical fail-closed host-lock error.
        validateApiUrl(rawUrl);
      }
      return;
    }

    const apiKey = getEnvVar(request, 'paymos_api_key');
    const apiSecret = getEnvVar(request, 'paymos_api_secret');

    const hasKey =
      apiKey !== undefined && apiKey !== null && String(apiKey).trim() !== '';
    const hasSecret =
      apiSecret !== undefined &&
      apiSecret !== null &&
      String(apiSecret).trim() !== '';

    if (!hasKey && !hasSecret) {
      if (explicitOptIn === true) {
        throw new Error(
          'Paymos signing requested, but environment variables "paymos_api_key" and "paymos_api_secret" are not configured.'
        );
      }
      return;
    }

    if (!hasKey || !hasSecret) {
      throw new Error(
        'Both "paymos_api_key" and "paymos_api_secret" environment variables must be set to sign Paymos Merchant API v1 requests.'
      );
    }

    const keyStr = String(apiKey);
    const secretStr = String(apiSecret);

    try {
      assertNoConflictingAuthentication(request);

      const method =
        typeof request.getMethod === 'function' ? request.getMethod() : 'GET';
      const bodyObj =
        typeof request.getBody === 'function' ? request.getBody() : null;
      const bodyText = extractInsomniaBodyText(bodyObj, method);
      const rawParams =
        typeof request.getParameters === 'function'
          ? request.getParameters()
          : [];
      const structuredParams = Array.isArray(rawParams)
        ? rawParams.filter((p) => p && p.disabled !== true)
        : [];

      const signed = signApiRequest({
        apiKey: keyStr,
        apiSecret: secretStr,
        method,
        url: rawUrl,
        queryParams: structuredParams,
        body: bodyText,
        timestamp: nowFn(),
      });

      // Normalize the wire URL and remove separate parameters so Insomnia
      // sends the exact RFC 3986 canonical query string that was signed.
      if (
        structuredParams.length > 0 &&
        typeof request.removeParameter === 'function'
      ) {
        const removedNames = new Set();
        for (const param of structuredParams) {
          if (typeof param.name === 'string' && !removedNames.has(param.name)) {
            request.removeParameter(param.name);
            removedNames.add(param.name);
          }
        }
      }
      if (typeof request.setUrl === 'function') {
        request.setUrl(signed.canonicalUrl);
      }
      if (typeof request.settingEncodeUrl === 'function') {
        request.settingEncodeUrl(false);
      }

      removeAllHeaderOccurrences(request, AUTHORIZATION_HEADER);
      removeAllHeaderOccurrences(request, REQUEST_TIMESTAMP_HEADER);
      request.setHeader(AUTHORIZATION_HEADER, signed.authorization);
      request.setHeader(REQUEST_TIMESTAMP_HEADER, signed.timestamp);
    } catch (err) {
      throw new Error(sanitizeErrorMessage(err, [secretStr, keyStr]));
    }
  };
}

function parseOffsetSeconds(rawOffset) {
  if (rawOffset === undefined || rawOffset === null || rawOffset === '') {
    return 0;
  }
  const num = Number(rawOffset);
  if (!Number.isSafeInteger(num)) {
    throw new TypeError('Timestamp offset must be a safe integer in seconds.');
  }
  return num;
}

function createTemplateTags(options = {}) {
  const nowFn = typeof options.now === 'function' ? options.now : defaultNowSeconds;

  const paymosTimestamp = {
    name: 'paymosTimestamp',
    displayName: 'Paymos Timestamp',
    description:
      'Generate a Unix epoch timestamp in seconds for Paymos X-Request-Timestamp or webhook testing.',
    liveDisplayName(args) {
      const rawOffset = args && args[0] ? args[0].value : 0;
      const offset = Number(rawOffset);
      if (Number.isFinite(offset) && offset !== 0) {
        const sign = offset > 0 ? '+' : '';
        return `Paymos Timestamp (${sign}${offset}s)`;
      }
      return 'Paymos Timestamp';
    },
    args: [
      {
        displayName: 'Offset (seconds)',
        description:
          'Optional offset in seconds from current time (e.g. -600 to test replay rejection)',
        type: 'number',
        defaultValue: 0,
      },
    ],
    async run(_context, offsetSeconds = 0) {
      const offset = parseOffsetSeconds(offsetSeconds);
      const value = nowFn() + offset;
      if (!Number.isSafeInteger(value) || value < 0) {
        throw new RangeError('Computed Unix timestamp must be non-negative.');
      }
      return String(value);
    },
  };

  const paymosBodySha256 = {
    name: 'paymosBodySha256',
    displayName: 'Paymos Body SHA-256',
    description:
      'Compute lowercase hex SHA-256 of a UTF-8 request body (empty string "" for empty bodies per Paymos Merchant API v1).',
    liveDisplayName(args) {
      const canonicalEmpty =
        args && args[1] && args[1].value !== undefined
          ? Boolean(args[1].value)
          : true;
      return canonicalEmpty
        ? 'Paymos Body SHA-256'
        : 'Paymos Body SHA-256 (raw)';
    },
    args: [
      {
        displayName: 'Request Body',
        description: 'Exact UTF-8 request body string',
        type: 'string',
        defaultValue: '',
      },
      {
        displayName: 'Canonical Empty Body',
        description:
          'Return empty string "" for empty bodies as required by Paymos Merchant API v1 canonical signing',
        type: 'boolean',
        defaultValue: true,
      },
    ],
    async run(_context, body = '', canonicalEmpty = true) {
      const bodyStr = body === null || body === undefined ? '' : String(body);
      if (bodyStr.length === 0) {
        return canonicalEmpty === false
          ? crypto.createHash('sha256').update(Buffer.alloc(0)).digest('hex')
          : '';
      }
      return computeBodyHash(bodyStr);
    },
  };

  const paymosApiSignature = {
    name: 'paymosApiSignature',
    displayName: 'Paymos API Signature',
    description:
      'Compute a Paymos Merchant API v1 Authorization header (HMAC-SHA256 key:sig) or Base64 signature.',
    liveDisplayName(args) {
      const rawMethod = (args && args[2] && args[2].value) || 'POST';
      const rawPath = (args && args[3] && args[3].value) || '/v1/invoices';
      const fmt = (args && args[7] && args[7].value) || 'authorization';
      const safeMethod =
        redactSecrets(String(rawMethod)).trim().toUpperCase().slice(0, 16) ||
        'POST';
      const safePath =
        redactSecrets(String(rawPath)).trim().slice(0, 64) || '/v1/invoices';
      const label =
        fmt === 'signature' ? 'Paymos API Signature' : 'Paymos API Auth';
      return `${label} (${safeMethod} ${safePath})`;
    },
    args: [
      {
        displayName: 'API Key',
        description:
          'Paymos API key (pk_live_*, pk_test_*, rk_live_*, or rk_test_*). Required for Authorization header output.',
        type: 'string',
        placeholder: 'pk_test_... or {{ paymos_api_key }}',
        defaultValue: '',
      },
      {
        displayName: 'API Secret',
        description: 'Paymos API signing secret (sk_live_* or sk_test_*)',
        type: 'string',
        placeholder: 'sk_test_... or {{ paymos_api_secret }}',
        defaultValue: '',
      },
      {
        displayName: 'HTTP Method',
        type: 'enum',
        defaultValue: 'POST',
        options: [
          { displayName: 'GET', value: 'GET' },
          { displayName: 'POST', value: 'POST' },
          { displayName: 'PUT', value: 'PUT' },
          { displayName: 'PATCH', value: 'PATCH' },
          { displayName: 'DELETE', value: 'DELETE' },
          { displayName: 'HEAD', value: 'HEAD' },
          { displayName: 'OPTIONS', value: 'OPTIONS' },
        ],
      },
      {
        displayName: 'Request Path',
        description: 'Canonical request path starting with / (e.g. /v1/invoices)',
        type: 'string',
        defaultValue: '/v1/invoices',
      },
      {
        displayName: 'Query String (optional)',
        description:
          'Optional query string (canonicalized via RFC 3986 with sorted keys and leading ?)',
        type: 'string',
        placeholder: '?limit=50&status=paid',
        defaultValue: '',
      },
      {
        displayName: 'Request Body (optional)',
        description: 'Exact UTF-8 request body string (leave blank for body-less requests)',
        type: 'string',
        defaultValue: '',
      },
      {
        displayName: 'Unix Timestamp (optional)',
        description: 'Leave blank to use the current Unix timestamp in seconds',
        type: 'string',
        placeholder: '1700000000',
        defaultValue: '',
      },
      {
        displayName: 'Output Format',
        type: 'enum',
        defaultValue: 'authorization',
        options: [
          {
            displayName: 'Authorization header (HMAC-SHA256 {api_key}:{sig})',
            value: 'authorization',
          },
          {
            displayName: 'Base64 HMAC-SHA256 signature only',
            value: 'signature',
          },
        ],
      },
    ],
    async run(
      _context,
      apiKey = '',
      apiSecret = '',
      method = 'POST',
      reqPath = '/v1/invoices',
      query = '',
      body = '',
      timestamp = '',
      outputFormat = 'authorization'
    ) {
      const keyStr = apiKey === null || apiKey === undefined ? '' : String(apiKey);
      const secretStr =
        apiSecret === null || apiSecret === undefined ? '' : String(apiSecret);

      try {
        const format = outputFormat === 'signature' ? 'signature' : 'authorization';
        if (format === 'authorization') {
          validateCredentialPair(keyStr, secretStr);
        } else if (keyStr.trim().length > 0) {
          validateCredentialPair(keyStr, secretStr);
        } else {
          classifyApiSecret(secretStr);
        }

        const ts =
          timestamp !== undefined &&
          timestamp !== null &&
          String(timestamp).trim() !== ''
            ? normalizeTimestamp(String(timestamp).trim())
            : String(nowFn());

        const rawQueryStr =
          query === null || query === undefined ? '' : String(query).trim();
        if (rawQueryStr.includes('#')) {
          throw new TypeError(
            'Query string must not contain a fragment ("#").'
          );
        }
        if (isUnresolvedTemplate(rawQueryStr)) {
          throw new TypeError(
            'Query string must not contain unresolved Insomnia template variables.'
          );
        }
        const canonicalQuery =
          rawQueryStr.length === 0 ? '' : canonicalizeRawQuery(rawQueryStr);

        const bodyStr = body === null || body === undefined ? '' : String(body);
        const canonicalString = buildCanonicalString({
          timestamp: ts,
          method,
          path: reqPath,
          query: canonicalQuery,
          body: bodyStr,
        });
        const signature = signCanonicalString(secretStr, canonicalString);

        if (format === 'signature') {
          return signature;
        }
        return `${AUTHORIZATION_SCHEME_PREFIX}${keyStr}:${signature}`;
      } catch (err) {
        throw new Error(sanitizeErrorMessage(err, [secretStr, keyStr]));
      }
    },
  };

  const paymosWebhookSignature = {
    name: 'paymosWebhookSignature',
    displayName: 'Paymos Webhook Signature',
    description:
      'Generate a Paymos X-Webhook-Signature header (t=<unix>,v1=<hex>, optional dual-v1 rotation) to test local webhook handlers.',
    liveDisplayName(args) {
      const secondary = args && args[4] ? String(args[4].value || '').trim() : '';
      return secondary.length > 0
        ? 'Paymos Webhook Signature (dual-v1)'
        : 'Paymos Webhook Signature';
    },
    args: [
      {
        displayName: 'Webhook Secret',
        description: 'Primary webhook signing secret (whsec_...)',
        type: 'string',
        placeholder: 'whsec_test_... or {{ paymos_webhook_secret }}',
        defaultValue: '',
      },
      {
        displayName: 'Raw Webhook Body',
        description: 'Exact raw UTF-8 JSON webhook payload string',
        type: 'string',
        defaultValue: '',
      },
      {
        displayName: 'Unix Timestamp (optional)',
        description: 'Explicit Unix seconds (leave blank to use current time + offset)',
        type: 'string',
        placeholder: '1700000000',
        defaultValue: '',
      },
      {
        displayName: 'Timestamp Offset (seconds)',
        description: 'Offset applied when Unix Timestamp is blank (e.g. -600 for replay test)',
        type: 'number',
        defaultValue: 0,
      },
      {
        displayName: 'Secondary Secret (optional rotation)',
        description:
          'Optional secondary webhook signing secret to emit a dual-v1 header for rotation testing',
        type: 'string',
        placeholder: 'Optional second whsec_...',
        defaultValue: '',
      },
    ],
    async run(
      _context,
      secret = '',
      body = '',
      timestamp = '',
      offsetSeconds = 0,
      secondarySecret = ''
    ) {
      const secretStr = secret === null || secret === undefined ? '' : String(secret);
      const secondaryStr =
        secondarySecret === null || secondarySecret === undefined
          ? ''
          : String(secondarySecret);
      try {
        let ts;
        if (
          timestamp !== undefined &&
          timestamp !== null &&
          String(timestamp).trim() !== ''
        ) {
          ts = String(timestamp).trim();
        } else {
          const offset = parseOffsetSeconds(offsetSeconds);
          const computed = nowFn() + offset;
          if (!Number.isSafeInteger(computed) || computed < 0) {
            throw new RangeError('Computed webhook timestamp must be non-negative.');
          }
          ts = computed;
        }
        const bodyStr = body === null || body === undefined ? '' : String(body);
        return generateWebhookSignatureHeader({
          secret: secretStr,
          secondarySecret: secondaryStr.trim().length > 0 ? secondaryStr : undefined,
          rawBody: bodyStr,
          timestamp: ts,
        });
      } catch (err) {
        throw new Error(sanitizeErrorMessage(err, [secretStr, secondaryStr]));
      }
    },
  };

  return [
    paymosTimestamp,
    paymosBodySha256,
    paymosApiSignature,
    paymosWebhookSignature,
  ];
}

function findWebhookSignatureHeaders(headers) {
  if (!Array.isArray(headers)) {
    return [];
  }
  const targetLower = WEBHOOK_SIGNATURE_HEADER.toLowerCase();
  const matches = [];
  for (const h of headers) {
    if (!h || typeof h.name !== 'string' || h.disabled === true) {
      continue;
    }
    if (h.name.toLowerCase() === targetLower) {
      matches.push(h.value === null || h.value === undefined ? '' : String(h.value));
    }
  }
  return matches;
}

function createRequestActions(options = {}) {
  const nowFn = typeof options.now === 'function' ? options.now : defaultNowSeconds;

  const verifyWebhookAction = {
    label: 'Paymos: Verify X-Webhook-Signature',
    icon: 'fa-shield',
    async action(context, data) {
      const title = 'Paymos: Verify X-Webhook-Signature';
      const alertSafe = async (msg, secrets = []) => {
        const clean = redactSecrets(msg, secrets, { preserveNewlines: true });
        if (context && context.app && typeof context.app.alert === 'function') {
          await context.app.alert(title, clean);
        }
        return clean;
      };

      const rawRequest = data && data.request ? data.request : null;
      if (!rawRequest || typeof rawRequest !== 'object') {
        return alertSafe('No Insomnia request was provided for verification.');
      }
      if (rawRequest.type && rawRequest.type !== 'Request') {
        return alertSafe(
          `Unsupported request type "${String(rawRequest.type).slice(0, 64)}". Paymos webhook verification supports HTTP requests only.`
        );
      }

      const sigHeaders = findWebhookSignatureHeaders(rawRequest.headers);
      if (sigHeaders.length === 0 || sigHeaders[0].trim().length === 0) {
        return alertSafe(
          `No enabled ${WEBHOOK_SIGNATURE_HEADER} header found on this request.`
        );
      }
      if (sigHeaders.length > 1) {
        return alertSafe(
          `Multiple enabled ${WEBHOOK_SIGNATURE_HEADER} headers found (${sigHeaders.length}). Exactly one canonical header is required.`
        );
      }

      let rawBody;
      try {
        rawBody = extractInsomniaBodyText(rawRequest.body);
      } catch (err) {
        return alertSafe(sanitizeErrorMessage(err));
      }

      if (isUnresolvedTemplate(sigHeaders[0]) || isUnresolvedTemplate(rawBody)) {
        return alertSafe(
          `Insomnia request actions receive the unrendered request model and cannot evaluate template tags or environment variables. Paste a literal captured ${WEBHOOK_SIGNATURE_HEADER} header and raw UTF-8 JSON body before verifying.`
        );
      }

      if (!parseWebhookSignatureHeader(sigHeaders[0])) {
        return alertSafe(
          `Verification failed (malformed_header): Header ${WEBHOOK_SIGNATURE_HEADER} must contain exactly one t=<unix> timestamp and at least one v1=<64-lower-hex> signature.`
        );
      }

      if (!context || !context.app || typeof context.app.prompt !== 'function') {
        return alertSafe('Insomnia prompt dialog API is unavailable.');
      }

      let enteredSecret;
      try {
        enteredSecret = await context.app.prompt(title, {
          label: 'Webhook signing secret (whsec_..., not saved to disk)',
          inputType: 'password',
          placeholder: 'whsec_test_...',
          submitName: 'Verify',
          cancelable: true,
        });
      } catch {
        // User cancelled the prompt dialog.
        return null;
      }

      if (typeof enteredSecret !== 'string' || enteredSecret.trim().length === 0) {
        return null;
      }

      const result = verifyWebhookSignature({
        secret: enteredSecret,
        signatureHeader: sigHeaders[0],
        rawBody,
        now: nowFn(),
        toleranceSeconds: DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
      });

      if (!result.valid) {
        return alertSafe(
          `Verification failed (${result.reason}): ${result.message}`,
          [enteredSecret]
        );
      }

      const envelope = parseWebhookEventEnvelope(rawBody);
      if (envelope.valid) {
        const evt = envelope.event;
        const safeEventType = String(evt.event_type).slice(
          0,
          MAX_ALERT_FIELD_LENGTH
        );
        const safeEventId = String(evt.event_id).slice(
          0,
          MAX_ALERT_FIELD_LENGTH
        );
        const lines = [
          'Signature VALID.',
          `Header timestamp (t): ${result.timestamp}`,
          `Matched v1 entry: #${result.matchedSignatureIndex + 1}`,
          `Event type: ${safeEventType}`,
          `Event ID: ${safeEventId}`,
          `Schema version: ${evt.version}`,
        ];
        return alertSafe(lines.join('\n'), [enteredSecret]);
      }

      const lines = [
        'Cryptographic signature VALID.',
        `Header timestamp (t): ${result.timestamp}`,
        `Matched v1 entry: #${result.matchedSignatureIndex + 1}`,
        `Payload note: ${envelope.reason}`,
      ];
      return alertSafe(lines.join('\n'), [enteredSecret]);
    },
  };

  return [verifyWebhookAction];
}

module.exports = {
  extractInsomniaBodyText,
  createPaymosRequestHook,
  createTemplateTags,
  createRequestActions,
};

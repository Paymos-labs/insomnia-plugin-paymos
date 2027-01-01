import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { describe, expect, it, vi } from 'vitest';

const require = createRequire(import.meta.url);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const plugin = require('../index.js');
const {
  createPaymosRequestHook,
  createRequestActions,
  createTemplateTags,
  extractInsomniaBodyText,
} = require('../lib/insomnia-hooks.js');

const contract = JSON.parse(
  fs.readFileSync(path.join(__dirname, 'fixtures', 'contract.json'), 'utf8')
);

function createMockRequestContext({
  url = 'https://api.paymos.io/v1/invoices',
  method = 'POST',
  body = {},
  headers = [],
  parameters = [],
  env = {},
  authentication = undefined,
} = {}) {
  let currentUrl = url;
  const headerList = headers.map((h) => ({ ...h }));
  let paramList = parameters.map((p) => ({ ...p }));
  let encodeUrlSetting = true;
  const settingEncodeUrl = vi.fn((enabled) => {
    encodeUrlSetting = enabled;
  });

  const request = {
    getUrl: () => currentUrl,
    setUrl: (nextUrl) => {
      currentUrl = nextUrl;
    },
    settingEncodeUrl,
    getMethod: () => method,
    getBody: () => body,
    getAuthentication: () => authentication,
    getParameters: () => paramList.map((p) => ({ ...p })),
    removeParameter: (name) => {
      paramList = paramList.filter((p) => p.name !== name);
    },
    getHeaders: () => headerList.map((h) => ({ ...h })),
    getHeader: (name) => {
      const lower = name.toLowerCase();
      const found = headerList.find(
        (h) => !h.disabled && h.name.toLowerCase() === lower
      );
      return found ? found.value : null;
    },
    setHeader: (name, value) => {
      const lower = name.toLowerCase();
      const idx = headerList.findIndex((h) => h.name.toLowerCase() === lower);
      if (idx >= 0) {
        headerList[idx] = { name, value };
      } else {
        headerList.push({ name, value });
      }
    },
    removeHeader: (name) => {
      const lower = name.toLowerCase();
      for (let i = headerList.length - 1; i >= 0; i--) {
        if (headerList[i].name.toLowerCase() === lower) {
          headerList.splice(i, 1);
        }
      }
    },
    getEnvironmentVariable: (name) =>
      Object.prototype.hasOwnProperty.call(env, name) ? env[name] : undefined,
  };

  return {
    context: { request },
    state: {
      getUrl: () => currentUrl,
      getHeaders: () => headerList,
      getParameters: () => paramList,
      getEncodeUrlSetting: () => encodeUrlSetting,
      settingEncodeUrl,
    },
  };
}

describe('Insomnia Plugin Entry Point & Package Schema', () => {
  it('exports exact CommonJS Insomnia plugin shape and valid package.json metadata', () => {
    expect(Array.isArray(plugin.requestHooks)).toBe(true);
    expect(plugin.requestHooks).toHaveLength(1);
    expect(typeof plugin.requestHooks[0]).toBe('function');

    expect(Array.isArray(plugin.templateTags)).toBe(true);
    expect(plugin.templateTags.map((t) => t.name)).toEqual([
      'paymosTimestamp',
      'paymosBodySha256',
      'paymosApiSignature',
      'paymosWebhookSignature',
    ]);

    expect(Array.isArray(plugin.requestActions)).toBe(true);
    expect(plugin.requestActions).toHaveLength(1);
    expect(plugin.requestActions[0].label).toBe(
      'Paymos: Verify X-Webhook-Signature'
    );
    expect(typeof plugin.requestActions[0].action).toBe('function');

    const pkg = JSON.parse(
      fs.readFileSync(path.join(__dirname, '..', 'package.json'), 'utf8')
    );
    expect(pkg.name).toBe('insomnia-plugin-paymos');
    expect(pkg.version).toMatch(/^\d+\.\d+\.\d+$/);
    expect(pkg.main).toBe('index.js');
    expect(pkg.license).toBe('MIT');
    expect(pkg.homepage).toBe('https://paymos.io/docs/testing');
    expect(pkg.dependencies).toEqual({});
    expect(pkg.insomnia).toEqual({
      name: 'paymos',
      displayName: 'Paymos Merchant API & Webhook Signer',
      description:
        'Sign Paymos Merchant API v1 HMAC-SHA256 requests automatically and generate or verify X-Webhook-Signature headers inside Insomnia.',
      publisher: {
        name: 'Paymos Labs',
      },
    });
  });
});

describe('Insomnia requestHooks auto-signer', () => {
  const fixedHook = createPaymosRequestHook({ now: () => 1700000000 });

  it('auto-signs POST JSON requests matching contract post_signing vector', async () => {
    const vec = contract.vectors.post_signing;
    const { context, state } = createMockRequestContext({
      url: `https://api.paymos.io${vec.path}`,
      method: vec.method,
      body: { mimeType: 'application/json', text: vec.body },
      env: {
        paymos_api_key: vec.api_key,
        paymos_api_secret: vec.api_secret,
      },
    });

    await fixedHook(context);

    expect(context.request.getHeader('Authorization')).toBe(vec.authorization);
    expect(context.request.getHeader('X-Request-Timestamp')).toBe('1700000000');
    expect(state.getUrl()).toBe('https://api.paymos.io/v1/invoices');
  });

  it('auto-signs empty-body POST requests matching contract post_empty_body_signing vector', async () => {
    const vec = contract.vectors.post_empty_body_signing;
    const { context } = createMockRequestContext({
      url: `https://api.paymos.io${vec.path}`,
      method: vec.method,
      body: {},
      env: {
        paymos_api_key: vec.api_key,
        paymos_api_secret: vec.api_secret,
      },
    });

    await fixedHook(context);

    expect(context.request.getHeader('Authorization')).toBe(vec.authorization);
    expect(context.request.getHeader('X-Request-Timestamp')).toBe('1700000000');
  });

  it('merges URL query and getParameters() without double-encoding and clears separate params', async () => {
    const vec = contract.vectors.get_query_signing;
    const { context, state } = createMockRequestContext({
      url: 'https://api.paymos.io/v1/invoices?status=paid_over&project_id=prj%2Fa',
      method: 'GET',
      parameters: [
        { name: 'limit', value: '50' },
        { name: 'status', value: 'paid' },
        { name: 'disabled_key', value: 'skip', disabled: true },
      ],
      env: {
        paymos_api_key: vec.api_key,
        paymos_api_secret: vec.api_secret,
      },
    });

    await fixedHook(context);

    expect(state.getUrl()).toBe(
      'https://api.paymos.io/v1/invoices?limit=50&project_id=prj%2Fa&status=paid&status=paid_over'
    );
    expect(state.settingEncodeUrl).toHaveBeenCalledWith(false);
    expect(state.getEncodeUrlSetting()).toBe(false);
    expect(state.getParameters().filter((p) => !p.disabled)).toHaveLength(0);
    expect(context.request.getHeader('Authorization')).toBe(
      `HMAC-SHA256 ${vec.api_key}:${vec.signature}`
    );
  });

  it('calls settingEncodeUrl(false) to preserve %2C encoding and strips duplicate auth/timestamp headers (HIGH-1 & HIGH-3)', async () => {
    const { context, state } = createMockRequestContext({
      url: 'https://api.paymos.io/v1/invoices',
      method: 'GET',
      parameters: [{ name: 'statuses', value: 'paid,paid_over' }],
      headers: [
        { name: 'authorization', value: 'stale-1' },
        { name: 'Authorization', value: 'stale-2' },
        { name: 'x-request-timestamp', value: '111' },
        { name: 'X-Request-Timestamp', value: '222' },
        { name: 'Accept', value: 'application/json' },
      ],
      env: {
        paymos_api_key: 'pk_test_key',
        paymos_api_secret: 'sk_test_secret',
      },
    });

    await fixedHook(context);

    expect(state.getUrl()).toBe(
      'https://api.paymos.io/v1/invoices?statuses=paid%2Cpaid_over'
    );
    expect(state.settingEncodeUrl).toHaveBeenCalledWith(false);
    const authHeaders = state
      .getHeaders()
      .filter((h) => h.name.toLowerCase() === 'authorization');
    const tsHeaders = state
      .getHeaders()
      .filter((h) => h.name.toLowerCase() === 'x-request-timestamp');
    expect(authHeaders).toHaveLength(1);
    expect(tsHeaders).toHaveLength(1);
    expect(tsHeaders[0].value).toBe('1700000000');
  });

  it('handles MIME parameters, form-urlencoded with stale body.text, and body-less HTTP methods (HIGH-2)', async () => {
    // Parameterized binary/multipart MIME types fail closed.
    const unsupportedWithParams = [
      { mimeType: 'application/octet-stream; charset=binary', text: 'raw' },
      {
        mimeType: 'multipart/form-data; boundary=----Boundary',
        params: [{ name: 'a', value: 'b' }],
      },
      {
        mimeType: 'application/x-www-form-urlencoded; charset=utf-8',
        params: [{ name: 'amount', value: '10.00' }],
        text: '{"stale":"json"}',
      },
    ];
    for (const badBody of unsupportedWithParams) {
      expect(() => extractInsomniaBodyText(badBody, 'POST')).toThrow();
    }

    // Empty form-urlencoded params with stale body.text returns "" instead of signing stale text.
    expect(
      extractInsomniaBodyText(
        {
          mimeType: 'application/x-www-form-urlencoded',
          params: [{ name: 'amount', value: '10.00', disabled: true }],
          text: '{"stale":"ignored"}',
        },
        'POST'
      )
    ).toBe('');

    // GET/DELETE/HEAD/OPTIONS without mimeType ignore stale body.text (matching libcurl-promise.ts).
    expect(
      extractInsomniaBodyText({ text: '{"stale":"get-body"}' }, 'GET')
    ).toBe('');
    expect(
      extractInsomniaBodyText({ text: '{"stale":"del-body"}' }, 'DELETE')
    ).toBe('');
    expect(
      extractInsomniaBodyText({ text: '{"active":"post-body"}' }, 'POST')
    ).toBe('{"active":"post-body"}');

    // End-to-end hook on GET with stale body.text and no mimeType signs empty body hash.
    const vec = contract.vectors.get_query_signing;
    const { context } = createMockRequestContext({
      url: `https://api.paymos.io${vec.path}${vec.query}`,
      method: 'GET',
      body: { text: '{"stale":"leftover"}' },
      env: {
        paymos_api_key: vec.api_key,
        paymos_api_secret: vec.api_secret,
      },
    });
    await fixedHook(context);
    expect(context.request.getHeader('Authorization')).toBe(
      `HMAC-SHA256 ${vec.api_key}:${vec.signature}`
    );
  });

  it('fails closed on conflicting active Insomnia authentication modes and unresolved params (MEDIUM-1 & LOW-2)', async () => {
    for (const authType of ['apikey', 'iam', 'bearer', 'basic', 'oauth2']) {
      const { context } = createMockRequestContext({
        url: 'https://api.paymos.io/v1/invoices',
        method: 'GET',
        authentication: { type: authType, disabled: false },
        env: {
          paymos_api_key: 'pk_test_key',
          paymos_api_secret: 'sk_test_secret',
        },
      });
      await expect(fixedHook(context)).rejects.toThrow(/Conflicting Insomnia authentication/i);
    }

    // Disabled or "none" auth modes are allowed cleanly.
    const okDisabledAuth = createMockRequestContext({
      url: 'https://api.paymos.io/v1/time',
      method: 'GET',
      authentication: { type: 'bearer', disabled: true },
      env: {
        paymos_api_key: 'pk_test_key',
        paymos_api_secret: 'sk_test_secret',
      },
    });
    await fixedHook(okDisabledAuth.context);
    expect(okDisabledAuth.context.request.getHeader('Authorization')).toMatch(
      /^HMAC-SHA256 pk_test_key:/
    );

    const okNoneAuth = createMockRequestContext({
      url: 'https://api.paymos.io/v1/time',
      method: 'GET',
      authentication: { type: 'none' },
      env: {
        paymos_api_key: 'pk_test_key',
        paymos_api_secret: 'sk_test_secret',
      },
    });
    await fixedHook(okNoneAuth.context);
    expect(okNoneAuth.context.request.getHeader('Authorization')).toMatch(
      /^HMAC-SHA256 pk_test_key:/
    );

    // Unresolved template in Insomnia structured parameter fails closed.
    const unresolvedParam = createMockRequestContext({
      url: 'https://api.paymos.io/v1/invoices',
      method: 'GET',
      parameters: [{ name: 'project_id', value: '{{ _.project_id }}' }],
      env: {
        paymos_api_key: 'pk_test_key',
        paymos_api_secret: 'sk_test_secret',
      },
    });
    await expect(fixedHook(unresolvedParam.context)).rejects.toThrow(
      /unresolved/i
    );
  });

  it('supports GraphQL JSON bodies and fails closed on binary/multipart/form bodies', async () => {
    const gql = createMockRequestContext({
      url: 'https://api.paymos.io/v1/invoices',
      method: 'POST',
      body: {
        mimeType: 'application/graphql',
        text: '{"query":"{ viewer { id } }"}',
      },
      env: {
        paymos_api_key: 'pk_test_key',
        paymos_api_secret: 'sk_test_secret',
      },
    });
    await fixedHook(gql.context);
    expect(gql.context.request.getHeader('Authorization')).toMatch(
      /^HMAC-SHA256 pk_test_key:/
    );

    const unsupportedBodies = [
      { mimeType: 'application/octet-stream', fileName: '/tmp/receipt.bin' },
      { mimeType: 'multipart/form-data', params: [{ name: 'file', value: 'x' }] },
      { mimeType: 'application/octet-stream', text: 'raw' },
      {
        mimeType: 'application/x-www-form-urlencoded',
        params: [{ name: 'amount', value: '10.00' }],
      },
    ];

    for (const badBody of unsupportedBodies) {
      const { context } = createMockRequestContext({
        url: 'https://api.paymos.io/v1/invoices',
        method: 'POST',
        body: badBody,
        env: {
          paymos_api_key: 'pk_test_key',
          paymos_api_secret: 'sk_test_secret',
        },
      });
      await expect(fixedHook(context)).rejects.toThrow();
    }
  });

  it('respects paymos_auto_sign, X-Paymos-Sign opt-in/opt-out, and strips helper header', async () => {
    // Auto-sign disabled skips signing unless X-Paymos-Sign: true.
    const disabledRun = createMockRequestContext({
      url: 'https://api.paymos.io/v1/time',
      method: 'GET',
      env: {
        paymos_api_key: 'pk_test_key',
        paymos_api_secret: 'sk_test_secret',
        paymos_auto_sign: false,
      },
    });
    await fixedHook(disabledRun.context);
    expect(disabledRun.context.request.getHeader('Authorization')).toBeNull();

    // Explicit opt-in overrides paymos_auto_sign: false and strips X-Paymos-Sign.
    const optInRun = createMockRequestContext({
      url: 'https://api.paymos.io/v1/time',
      method: 'GET',
      headers: [{ name: 'X-Paymos-Sign', value: 'true' }],
      env: {
        paymos_api_key: 'pk_test_key',
        paymos_api_secret: 'sk_test_secret',
        paymos_auto_sign: false,
      },
    });
    await fixedHook(optInRun.context);
    expect(optInRun.context.request.getHeader('X-Paymos-Sign')).toBeNull();
    expect(optInRun.context.request.getHeader('Authorization')).toMatch(
      /^HMAC-SHA256 pk_test_key:/
    );

    // Explicit opt-out skips signing and still strips X-Paymos-Sign.
    const optOutRun = createMockRequestContext({
      url: 'https://api.paymos.io/v1/time',
      method: 'GET',
      headers: [{ name: 'X-Paymos-Sign', value: 'false' }],
      env: {
        paymos_api_key: 'pk_test_key',
        paymos_api_secret: 'sk_test_secret',
        paymos_auto_sign: true,
      },
    });
    await fixedHook(optOutRun.context);
    expect(optOutRun.context.request.getHeader('X-Paymos-Sign')).toBeNull();
    expect(optOutRun.context.request.getHeader('Authorization')).toBeNull();
  });

  it('ignores foreign hosts silently without opt-in and fails closed with X-Paymos-Sign: true', async () => {
    const foreignSilent = createMockRequestContext({
      url: 'https://httpbin.org/post',
      method: 'POST',
      env: {
        paymos_api_key: 'pk_live_abc',
        paymos_api_secret: 'sk_live_secret',
      },
    });
    await fixedHook(foreignSilent.context);
    expect(foreignSilent.context.request.getHeader('Authorization')).toBeNull();

    for (const badUrl of [
      'http://api.paymos.io/v1/invoices',
      'https://evil.example/v1/invoices',
      'https://user:pass@api.paymos.io/v1/invoices',
      'https://api.paymos.io:8443/v1/invoices',
      'https://api.paymos.io.evil.example/v1/invoices',
    ]) {
      const foreignOptIn = createMockRequestContext({
        url: badUrl,
        method: 'POST',
        headers: [{ name: 'X-Paymos-Sign', value: 'true' }],
        env: {
          paymos_api_key: 'pk_live_abc',
          paymos_api_secret: 'sk_' + 'live_' + 'fixture_do_not_leak',
        },
      });
      await expect(fixedHook(foreignOptIn.context)).rejects.toThrow();
      expect(foreignOptIn.context.request.getHeader('X-Paymos-Sign')).toBeNull();
      expect(foreignOptIn.context.request.getHeader('Authorization')).toBeNull();
    }
  });

  it('redacts secrets if signing fails on credential mismatch', async () => {
    const secret = 'sk_' + 'live_' + 'fixtureNeverLeak999';
    const { context } = createMockRequestContext({
      url: 'https://api.paymos.io/v1/invoices',
      method: 'POST',
      env: {
        paymos_api_key: 'pk_test_key',
        paymos_api_secret: secret,
      },
    });

    let caught;
    try {
      await fixedHook(context);
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(Error);
    expect(caught.message).toContain('do not match');
    expect(caught.message).not.toContain(secret);
  });
});

describe('Insomnia templateTags (4 tags)', () => {
  const tags = createTemplateTags({ now: () => 1700000000 });
  const byName = Object.fromEntries(tags.map((t) => [t.name, t]));

  it('paymosTimestamp returns Unix seconds and applies positive/negative offsets', async () => {
    expect(await byName.paymosTimestamp.run({}, 0)).toBe('1700000000');
    expect(await byName.paymosTimestamp.run({}, -600)).toBe('1699999400');
    expect(await byName.paymosTimestamp.run({}, 120)).toBe('1700000120');
    expect(byName.paymosTimestamp.liveDisplayName([{ value: -600 }])).toBe(
      'Paymos Timestamp (-600s)'
    );
    await expect(byName.paymosTimestamp.run({}, -2000000000)).rejects.toThrow();
  });

  it('paymosBodySha256 matches contract body hash, handles null args in liveDisplayName (MEDIUM-3)', async () => {
    const vec = contract.vectors.post_signing;
    expect(await byName.paymosBodySha256.run({}, vec.body, true)).toBe(
      vec.body_sha256
    );
    expect(await byName.paymosBodySha256.run({}, '', true)).toBe('');
    expect(await byName.paymosBodySha256.run({}, '', false)).toMatch(
      /^[0-9a-f]{64}$/
    );
    expect(byName.paymosBodySha256.liveDisplayName([null, null])).toBe(
      'Paymos Body SHA-256'
    );
    expect(
      byName.paymosBodySha256.liveDisplayName([{}, { value: undefined }])
    ).toBe('Paymos Body SHA-256');
    expect(
      byName.paymosBodySha256.liveDisplayName([{}, { value: false }])
    ).toBe('Paymos Body SHA-256 (raw)');
  });

  it('paymosApiSignature reproduces contract headers, sanitizes liveDisplayName, and rejects # fragments (MEDIUM-3 & LOW-2)', async () => {
    const postVec = contract.vectors.post_signing;
    const authVal = await byName.paymosApiSignature.run(
      {},
      postVec.api_key,
      postVec.api_secret,
      postVec.method,
      postVec.path,
      postVec.query,
      postVec.body,
      postVec.timestamp,
      'authorization'
    );
    expect(authVal).toBe(postVec.authorization);

    const getVec = contract.vectors.get_query_signing;
    const sigOnly = await byName.paymosApiSignature.run(
      {},
      getVec.api_key,
      getVec.api_secret,
      getVec.method,
      getVec.path,
      '?status=paid_over&limit=50&project_id=prj%2Fa&status=paid',
      '',
      getVec.timestamp,
      'signature'
    );
    expect(sigOnly).toBe(getVec.signature);

    // Reject '#' fragment in query string.
    await expect(
      byName.paymosApiSignature.run(
        {},
        getVec.api_key,
        getVec.api_secret,
        'GET',
        '/v1/invoices',
        '?limit=50#section',
        '',
        getVec.timestamp,
        'signature'
      )
    ).rejects.toThrow(/fragment/i);

    // liveDisplayName never displays credentials, scrubs secrets/control chars, and caps lengths.
    const longMethod = 'POST_SUPER_LONG_METHOD_NAME_1234567890';
    const leakAttempt = 'sk_' + 'live_' + 'LeakAttempt12345';
    const hiddenArg = 'sk_' + 'live_' + 'never_show_me';
    const longPath = `/v1/invoices/${leakAttempt}/${'a'.repeat(120)}\r\n`;
    const label = byName.paymosApiSignature.liveDisplayName([
      { value: 'pk_live_secret_id' },
      { value: hiddenArg },
      { value: longMethod },
      { value: longPath },
      { value: '' },
      { value: '' },
      { value: '' },
      { value: 'authorization' },
    ]);
    expect(label).not.toContain(hiddenArg);
    expect(label).not.toContain(leakAttempt);
    expect(label).not.toMatch(/[\r\n]/);
    // Method capped to 16 chars, path capped to 64 chars.
    const inner = label.slice('Paymos API Auth ('.length, -1);
    const spaceIdx = inner.indexOf(' ');
    expect(inner.slice(0, spaceIdx).length).toBeLessThanOrEqual(16);
    expect(inner.slice(spaceIdx + 1).length).toBeLessThanOrEqual(64);
  });

  it('paymosWebhookSignature generates single and dual-v1 rotation headers', async () => {
    const vec = contract.vectors.webhook;
    const single = await byName.paymosWebhookSignature.run(
      {},
      vec.secret,
      vec.raw_body,
      String(vec.timestamp),
      0,
      ''
    );
    expect(single).toBe(`t=${vec.timestamp},v1=${vec.signature}`);

    const dual = await byName.paymosWebhookSignature.run(
      {},
      vec.secret,
      vec.raw_body,
      '',
      -600,
      'whsec_test_secondary_rotation'
    );
    expect(dual).toMatch(/^t=1699999400,v1=[0-9a-f]{64},v1=[0-9a-f]{64}$/);
    expect(
      byName.paymosWebhookSignature.liveDisplayName([
        { value: vec.secret },
        { value: '' },
        { value: '' },
        { value: 0 },
        { value: 'whsec_test_secondary_rotation' },
      ])
    ).toBe('Paymos Webhook Signature (dual-v1)');
  });
});

describe('Insomnia requestActions: Paymos: Verify X-Webhook-Signature', () => {
  const [verifyAction] = createRequestActions({ now: () => 1700000000 });

  it('verifies a literal captured webhook using real Insomnia context ({ app, data, store, network }, NO util) (CRITICAL-1)', async () => {
    const vec = contract.vectors.webhook;
    const alertSpy = vi.fn().mockResolvedValue(undefined);
    const promptSpy = vi.fn().mockResolvedValue(vec.secret);
    const storeSetSpy = vi.fn();

    // Real Insomnia requestActions context has ONLY { app, data, store, network } (no context.util).
    const realInsomniaContext = {
      app: { alert: alertSpy, prompt: promptSpy },
      data: { export: {}, import: {} },
      store: { setItem: storeSetSpy },
      network: { sendRequest: vi.fn() },
    };

    const output = await verifyAction.action(realInsomniaContext, {
      request: {
        type: 'Request',
        headers: [{ name: 'X-Webhook-Signature', value: vec.header }],
        body: { mimeType: 'application/json', text: vec.raw_body },
      },
    });

    expect(promptSpy).toHaveBeenCalledWith(
      'Paymos: Verify X-Webhook-Signature',
      expect.objectContaining({ inputType: 'password', cancelable: true })
    );
    expect(storeSetSpy).not.toHaveBeenCalled();
    expect(alertSpy).toHaveBeenCalledTimes(1);
    expect(output).toContain('Signature VALID.');
    expect(output).toContain('Event type: invoice.paid');
    expect(output).toContain('Event ID: evt_123');
    expect(output).not.toContain(vec.secret);
  });

  it('rejects non-HTTP requests, unresolved templates, and malformed headers BEFORE prompting (CRITICAL-1)', async () => {
    const vec = contract.vectors.webhook;

    // Non-HTTP request (e.g. GrpcRequest / WebSocketRequest) fails before prompting.
    const promptNonHttp = vi.fn();
    const alertNonHttp = vi.fn();
    const resNonHttp = await verifyAction.action(
      { app: { alert: alertNonHttp, prompt: promptNonHttp }, data: {}, store: {}, network: {} },
      {
        request: {
          type: 'GrpcRequest',
          headers: [{ name: 'X-Webhook-Signature', value: vec.header }],
          body: { text: vec.raw_body },
        },
      }
    );
    expect(promptNonHttp).not.toHaveBeenCalled();
    expect(resNonHttp).toContain('HTTP requests only');

    // Unresolved template tag in X-Webhook-Signature alerts clearly without prompting
    // (and never calls context.util.render on the request object even if a host passes util).
    const hostileStringRender = vi.fn().mockResolvedValue('string-not-object');
    const promptTplHeader = vi.fn();
    const alertTplHeader = vi.fn();
    const resTplHeader = await verifyAction.action(
      {
        app: { alert: alertTplHeader, prompt: promptTplHeader },
        util: { render: hostileStringRender },
      },
      {
        request: {
          type: 'Request',
          headers: [
            {
              name: 'X-Webhook-Signature',
              value: '{% paymosWebhookSignature %}',
            },
          ],
          body: { mimeType: 'application/json', text: vec.raw_body },
        },
      }
    );
    expect(hostileStringRender).not.toHaveBeenCalled();
    expect(promptTplHeader).not.toHaveBeenCalled();
    expect(resTplHeader).toContain('unrendered request model');

    // Unresolved template variable in raw body alerts clearly without prompting.
    const promptTplBody = vi.fn();
    const resTplBody = await verifyAction.action(
      { app: { alert: vi.fn(), prompt: promptTplBody } },
      {
        request: {
          type: 'Request',
          headers: [{ name: 'X-Webhook-Signature', value: vec.header }],
          body: {
            mimeType: 'application/json',
            text: '{"event_id":"{{ _.evt_id }}"}',
          },
        },
      }
    );
    expect(promptTplBody).not.toHaveBeenCalled();
    expect(resTplBody).toContain('unrendered request model');

    // Malformed header pre-validates and alerts BEFORE prompting for secret.
    const promptMalformed = vi.fn();
    const resMalformed = await verifyAction.action(
      { app: { alert: vi.fn(), prompt: promptMalformed } },
      {
        request: {
          type: 'Request',
          headers: [{ name: 'X-Webhook-Signature', value: 't=1700000000,v1=nothex' }],
          body: { mimeType: 'application/json', text: vec.raw_body },
        },
      }
    );
    expect(promptMalformed).not.toHaveBeenCalled();
    expect(resMalformed).toContain('malformed_header');
  });

  it('caps overlong event_type and event_id in alert output (LOW-2)', async () => {
    const secret = 'whsec_test_cap_alert_fields';
    const longType = `invoice.${'x'.repeat(400)}`;
    const longId = `evt_${'y'.repeat(400)}`;
    const body = JSON.stringify({
      event_id: longId,
      event_type: longType,
      version: 1,
      occurred_at: 1700000000,
      data: { invoice_id: 'inv_1' },
    });
    const header = plugin.webhook.generateWebhookSignatureHeader({
      secret,
      rawBody: body,
      timestamp: 1700000000,
    });

    const out = await verifyAction.action(
      {
        app: {
          alert: vi.fn(),
          prompt: vi.fn().mockResolvedValue(secret),
        },
      },
      {
        request: {
          type: 'Request',
          headers: [{ name: 'X-Webhook-Signature', value: header }],
          body: { mimeType: 'application/json', text: body },
        },
      }
    );
    const typeLine = out.split('\n').find((l) => l.startsWith('Event type: '));
    const idLine = out.split('\n').find((l) => l.startsWith('Event ID: '));
    expect(typeLine.slice('Event type: '.length)).toHaveLength(256);
    expect(idLine.slice('Event ID: '.length)).toHaveLength(256);
  });

  it('alerts cleanly on signature mismatch, duplicate headers, and silently exits on cancel', async () => {
    const vec = contract.vectors.webhook;

    // Signature mismatch with wrong secret (secret must not appear in alert).
    const wrongSecret = 'whsec_test_wrong_secret_12345';
    const alertMismatch = vi.fn();
    const resMismatch = await verifyAction.action(
      {
        app: {
          alert: alertMismatch,
          prompt: vi.fn().mockResolvedValue(wrongSecret),
        },
      },
      {
        request: {
          headers: [{ name: 'X-Webhook-Signature', value: vec.header }],
          body: { mimeType: 'application/json', text: vec.raw_body },
        },
      }
    );
    expect(resMismatch).toContain('signature_mismatch');
    expect(resMismatch).not.toContain(wrongSecret);

    // Duplicate X-Webhook-Signature headers fail closed before prompting.
    const promptDup = vi.fn();
    const alertDup = vi.fn();
    const resDup = await verifyAction.action(
      { app: { alert: alertDup, prompt: promptDup } },
      {
        request: {
          headers: [
            { name: 'X-Webhook-Signature', value: vec.header },
            { name: 'x-webhook-signature', value: vec.header },
          ],
          body: { mimeType: 'application/json', text: vec.raw_body },
        },
      }
    );
    expect(promptDup).not.toHaveBeenCalled();
    expect(resDup).toContain('Multiple enabled X-Webhook-Signature headers');

    // User cancel exits cleanly with zero alert.
    const alertCancel = vi.fn();
    const resCancel = await verifyAction.action(
      {
        app: {
          alert: alertCancel,
          prompt: vi.fn().mockRejectedValue(new Error('cancelled')),
        },
      },
      {
        request: {
          headers: [{ name: 'X-Webhook-Signature', value: vec.header }],
          body: { mimeType: 'application/json', text: vec.raw_body },
        },
      }
    );
    expect(resCancel).toBeNull();
    expect(alertCancel).not.toHaveBeenCalled();

    // Valid cryptographic signature on a non-envelope UTF-8 JSON body reports both status and note.
    const utf8Secret = 'whsec_test_utf8_roundtrip';
    const utf8Body = '{"note":"Paymos €10.00 — тест"}';
    const utf8Header = plugin.webhook.generateWebhookSignatureHeader({
      secret: utf8Secret,
      rawBody: utf8Body,
      timestamp: 1700000000,
    });
    const alertUtf8 = vi.fn();
    const resUtf8 = await verifyAction.action(
      {
        app: {
          alert: alertUtf8,
          prompt: vi.fn().mockResolvedValue(utf8Secret),
        },
      },
      {
        request: {
          headers: [{ name: 'X-Webhook-Signature', value: utf8Header }],
          body: { mimeType: 'application/json', text: utf8Body },
        },
      }
    );
    expect(alertUtf8).toHaveBeenCalledTimes(1);
    expect(resUtf8).toContain('Cryptographic signature VALID.');
    expect(resUtf8).toContain('Payload note:');
    expect(resUtf8).not.toContain(utf8Secret);
  });
});

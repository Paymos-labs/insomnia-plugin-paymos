'use strict';

const { URL } = require('node:url');

/**
 * Canonical Paymos Merchant API v1 constants, asset/network/fiat registries,
 * webhook event catalog, and checkout URL validators.
 *
 * Paymos is a custodial crypto payment processor with unified double-entry
 * merchant balances per asset. It accepts 4 stablecoins (USDT, USDC, USD1, DAI;
 * 2 invoice decimals) and 1 gold-backed asset (XAUT; 6 invoice decimals) across
 * 13 mainnet deposit networks (11 withdrawal networks; NEAR and SUI are
 * deposit-only), with invoicing in 45 ISO 4217 fiat currencies or crypto.
 */

const DEFAULT_API_BASE_URL = 'https://api.paymos.io';
const API_HOST = 'api.paymos.io';
const DASHBOARD_URL = 'https://app.paymos.io';
const CHECKOUT_BASE_URL = 'https://checkout.paymos.io/invoice/';
const CHECKOUT_HOSTS = Object.freeze(['checkout.paymos.io', 'pay.paymos.io']);

const AUTHORIZATION_HEADER = 'Authorization';
const AUTHORIZATION_SCHEME_PREFIX = 'HMAC-SHA256 ';
const REQUEST_TIMESTAMP_HEADER = 'X-Request-Timestamp';
const WEBHOOK_SIGNATURE_HEADER = 'X-Webhook-Signature';
const INSOMNIA_OPT_IN_HEADER = 'X-Paymos-Sign';

const MAX_WEBHOOK_BODY_BYTES = 2 * 1024 * 1024;
const MAX_REQUEST_BODY_BYTES = 16 * 1024 * 1024;
const MAX_WEBHOOK_HEADER_LENGTH = 4096;
const MAX_WEBHOOK_HEADER_SEGMENTS = 32;
const MAX_WEBHOOK_V1_SIGNATURES = 16;
const MAX_WEBHOOK_SECRETS = 16;

const DEFAULT_WEBHOOK_TOLERANCE_SECONDS = 300;
const MIN_WEBHOOK_TOLERANCE_SECONDS = 0;
const MAX_WEBHOOK_TOLERANCE_SECONDS = 86400;

const MAX_CREDENTIAL_LENGTH = 256;
const MAX_URL_LENGTH = 2048;

const STANDARD_INCOMING_FEE_PERCENT = '1.0';
const HIGH_VOLUME_INCOMING_FEE_PERCENT = '0.3';

const KEY_PREFIXES = Object.freeze({
  PAYMENT_LIVE: 'pk_live_',
  PAYMENT_TEST: 'pk_test_',
  PAYOUT_LIVE: 'rk_live_',
  PAYOUT_TEST: 'rk_test_',
  SECRET_LIVE: 'sk_live_',
  SECRET_TEST: 'sk_test_',
  WEBHOOK_SECRET: 'whsec_',
  WEBHOOK_SECRET_LIVE: 'whsec_live_',
  WEBHOOK_SECRET_TEST: 'whsec_test_',
});

const STABLECOINS = Object.freeze(['USDT', 'USDC', 'USD1', 'DAI']);
const GOLD_BACKED_ASSETS = Object.freeze(['XAUT']);

const CRYPTO_ASSET_DECIMALS = Object.freeze({
  USDT: 2,
  USDC: 2,
  USD1: 2,
  DAI: 2,
  XAUT: 6,
});

const DEPOSIT_NETWORKS = Object.freeze([
  'TRC20',
  'ERC20',
  'BEP20',
  'POLYGON',
  'ARBITRUM',
  'OPTIMISM',
  'BASE',
  'TON',
  'AVAX',
  'SOL',
  'NEAR',
  'SUI',
  'PLASMA',
]);

const WITHDRAWAL_NETWORKS = Object.freeze([
  'TRC20',
  'ERC20',
  'BEP20',
  'POLYGON',
  'ARBITRUM',
  'OPTIMISM',
  'BASE',
  'TON',
  'AVAX',
  'SOL',
  'PLASMA',
]);

const DEPOSIT_ONLY_NETWORKS = Object.freeze(['NEAR', 'SUI']);

const FIAT_CURRENCIES = Object.freeze({
  USD: 2,
  EUR: 2,
  GBP: 2,
  CHF: 2,
  CAD: 2,
  AUD: 2,
  NZD: 2,
  PLN: 2,
  CZK: 2,
  DKK: 2,
  SEK: 2,
  NOK: 2,
  HUF: 2,
  RUB: 2,
  UAH: 2,
  GEL: 2,
  CNY: 2,
  HKD: 2,
  INR: 2,
  IDR: 2,
  MYR: 2,
  PHP: 2,
  THB: 2,
  PKR: 2,
  SGD: 2,
  BRL: 2,
  MXN: 2,
  ARS: 2,
  TRY: 2,
  AED: 2,
  ILS: 2,
  NGN: 2,
  ZAR: 2,
  BDT: 2,
  BMD: 2,
  LKR: 2,
  MMK: 2,
  SAR: 2,
  TWD: 2,
  JPY: 0,
  KRW: 0,
  VND: 0,
  CLP: 0,
  BHD: 3,
  KWD: 3,
});

const WEBHOOK_EVENTS = Object.freeze([
  'invoice.awaiting_payment',
  'invoice.confirming',
  'invoice.underpaid_waiting',
  'invoice.paid',
  'invoice.paid_over',
  'invoice.underpaid',
  'invoice.expired',
  'invoice.cancelled',
  'invoice.paid_late',
  'withdrawal.created',
  'withdrawal.processing',
  'withdrawal.completed',
  'withdrawal.failed',
  'withdrawal.cancelled',
  'withdrawal.completion_rewound',
  'payment_channel.deposit.confirming',
  'payment_channel.deposit.reorged',
  'payment_channel.deposit.confirmed',
]);

const CHECKOUT_HOST_SET = new Set(CHECKOUT_HOSTS);

function isAllowedCheckoutHost(host) {
  if (typeof host !== 'string') {
    return false;
  }
  return CHECKOUT_HOST_SET.has(host.trim().toLowerCase());
}

function isAllowedPaymosHost(host) {
  if (typeof host !== 'string' || host.length === 0) {
    return false;
  }
  const lower = host.trim().toLowerCase();
  if (lower.startsWith('.') || lower.endsWith('.') || lower.includes('..')) {
    return false;
  }
  if (!/^[a-z0-9.-]+$/.test(lower)) {
    return false;
  }
  for (const label of lower.split('.')) {
    if (
      label.length === 0 ||
      label.length > 63 ||
      label.startsWith('-') ||
      label.endsWith('-')
    ) {
      return false;
    }
  }
  return lower === 'paymos.io' || lower.endsWith('.paymos.io');
}

function validateCheckoutUrl(rawUrl) {
  if (
    typeof rawUrl !== 'string' ||
    rawUrl.length === 0 ||
    rawUrl.length > MAX_URL_LENGTH
  ) {
    throw new TypeError(
      'Checkout URL must be a non-empty string up to 2048 characters.'
    );
  }
  if (/[\x00-\x20\x7F\\]/.test(rawUrl)) {
    throw new TypeError('Checkout URL contains disallowed characters.');
  }
  if (!/^https:\/\//i.test(rawUrl)) {
    throw new TypeError('Checkout URL must use https://.');
  }
  const rest = rawUrl.slice('https://'.length);
  const authorityEnd = rest.search(/[/?#]/);
  const rawAuthority = authorityEnd === -1 ? rest : rest.slice(0, authorityEnd);
  if (rawAuthority.includes('@')) {
    throw new TypeError('Checkout URL must not contain credentials.');
  }
  if (rawAuthority.includes(':')) {
    throw new TypeError('Checkout URL must not specify an explicit port.');
  }

  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new TypeError('Checkout URL is not a valid URL.');
  }

  if (parsed.protocol !== 'https:') {
    throw new TypeError('Checkout URL must use https://.');
  }
  if (!isAllowedCheckoutHost(parsed.hostname)) {
    throw new TypeError(
      'Checkout URL host must be checkout.paymos.io or pay.paymos.io.'
    );
  }
  const rawPathAndTail = authorityEnd === -1 ? '' : rest.slice(authorityEnd);
  const pathEnd = rawPathAndTail.search(/[?#]/);
  const rawPath =
    pathEnd === -1 ? rawPathAndTail : rawPathAndTail.slice(0, pathEnd);
  if (
    rawPath.length === 0 ||
    rawPath === '/' ||
    rawPath.includes('//') ||
    /(?:^|\/)\.\.?(?:\/|$)/.test(rawPath) ||
    /%2e|%2f|%5c|%00/i.test(rawPath)
  ) {
    throw new TypeError(
      'Checkout URL must include a valid non-traversal checkout path.'
    );
  }
  return parsed;
}

module.exports = {
  DEFAULT_API_BASE_URL,
  API_HOST,
  DASHBOARD_URL,
  CHECKOUT_BASE_URL,
  CHECKOUT_HOSTS,
  AUTHORIZATION_HEADER,
  AUTHORIZATION_SCHEME_PREFIX,
  REQUEST_TIMESTAMP_HEADER,
  WEBHOOK_SIGNATURE_HEADER,
  INSOMNIA_OPT_IN_HEADER,
  MAX_WEBHOOK_BODY_BYTES,
  MAX_REQUEST_BODY_BYTES,
  MAX_WEBHOOK_HEADER_LENGTH,
  MAX_WEBHOOK_HEADER_SEGMENTS,
  MAX_WEBHOOK_V1_SIGNATURES,
  MAX_WEBHOOK_SECRETS,
  DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
  MIN_WEBHOOK_TOLERANCE_SECONDS,
  MAX_WEBHOOK_TOLERANCE_SECONDS,
  MAX_CREDENTIAL_LENGTH,
  MAX_URL_LENGTH,
  STANDARD_INCOMING_FEE_PERCENT,
  HIGH_VOLUME_INCOMING_FEE_PERCENT,
  KEY_PREFIXES,
  STABLECOINS,
  GOLD_BACKED_ASSETS,
  CRYPTO_ASSET_DECIMALS,
  DEPOSIT_NETWORKS,
  WITHDRAWAL_NETWORKS,
  DEPOSIT_ONLY_NETWORKS,
  FIAT_CURRENCIES,
  WEBHOOK_EVENTS,
  isAllowedCheckoutHost,
  isAllowedPaymosHost,
  validateCheckoutUrl,
};

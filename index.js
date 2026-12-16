'use strict';

const constants = require('./lib/constants');
const redactor = require('./lib/redactor');
const signer = require('./lib/signer');
const webhook = require('./lib/webhook');
const {
  createPaymosRequestHook,
  createRequestActions,
  createTemplateTags,
} = require('./lib/insomnia-hooks');

module.exports = {
  requestHooks: [createPaymosRequestHook()],
  templateTags: createTemplateTags(),
  requestActions: createRequestActions(),
  // Programmatic helpers exposed for testing and advanced scripting.
  constants,
  redactor,
  signer,
  webhook,
};

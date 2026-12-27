#!/usr/bin/env node
'use strict';
/**
 * EUDI Wallet presentation request validator.
 *
 * Checks an OpenID4VP authorization request (deeplink, request_uri, Request Object
 * or bare DCQL query) against OpenID4VP 1.0, HAIP 1.0, the ETSI certificate
 * specifications and the rules of the German EUDI Wallet. See VALIDATOR.md.
 *
 * No dependencies, Node.js >= 18.
 */
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const x = require('./eudi-x509');
const { checkDcql, pathText } = require('./eudi-dcql-check');
const trust = require('./eudi-trust-check');

const PROFILES = { oid4vp: ['OID4VP'], haip: ['OID4VP', 'HAIP'], de: ['OID4VP', 'HAIP', 'ETSI', 'DE'] };
const LAYER_NAMES = { OID4VP: 'OpenID4VP 1.0', HAIP: 'HAIP 1.0', ETSI: 'ETSI certificates', DE: 'German wallet' };
const JAR_TYPE = 'application/oauth-authz-req+jwt';
const JAR_TYP = 'oauth-authz-req+jwt';
const STATIC_AUD = 'https://self-issued.me/v2';
const VP = 'OpenID4VP 1.0';
const WALLET_SCHEMES = ['eu-eaap', 'haip-vp', 'openid4vp'];
const PREFIXES = ['x509_hash', 'x509_san_dns', 'verifier_attestation', 'decentralized_identifier', 'openid_federation', 'redirect_uri', 'origin'];
const URL_SAFE = /^[A-Za-z0-9\-._~]+$/;
const isObj = x.isPlainObject;
const nonEmptyStrings = (v) => Array.isArray(v) && v.length > 0 && v.every((s) => typeof s === 'string' && s);
const sha256 = (buf) => crypto.createHash('sha256').update(buf).digest('base64url');

// ------------------------------------------------------------------ report -----

class Report {
  constructor(profile) {
    this.profile = profile;
    this.layers = PROFILES[profile];
    this.findings = [];
    this.passed = [];
    this.skipped = [];
    this.facts = {};
  }

  add(severity, layer, code, message, extra = {}) {
    if (!this.layers.includes(layer)) return;
    if (this.findings.some((f) => f.code === code && f.message === message && f.at === extra.at)) return;
    this.findings.push({ severity, layer, code, message, ...extra });
  }

  error(layer, code, message, extra) { this.add('error', layer, code, message, extra); }

  warn(layer, code, message, extra) { this.add('warning', layer, code, message, extra); }

  info(layer, code, message, extra) { this.add('info', layer, code, message, extra); }

  ok(layer, code, message) { if (this.layers.includes(layer)) this.passed.push({ layer, code, message }); }

  skip(layer, code, message) { if (this.layers.includes(layer)) this.skipped.push({ layer, code, message }); }

  /** ok if condition holds, otherwise an error */
  expect(condition, layer, code, okText, failText, extra) {
    if (condition) this.ok(layer, code, okText);
    else this.error(layer, code, failText, extra);
    return condition;
  }

  count(severity, layer) { return this.findings.filter((f) => f.severity === severity && (!layer || f.layer === layer)).length; }

  get valid() { return this.count('error') === 0; }

  toJSON() {
    return {
      valid: this.valid,
      profile: this.profile,
      errors: this.count('error'),
      warnings: this.count('warning'),
      findings: this.findings,
      passed: this.passed,
      notChecked: this.skipped,
      facts: this.facts,
    };
  }
}

// ------------------------------------------------------------------ network ----

async function httpFetch(url, { method = 'GET', headers = {}, body, timeout = 10000 } = {}) {
  let res;
  try {
    res = await fetch(url, { method, headers, body, redirect: 'manual', signal: AbortSignal.timeout(timeout) });
  } catch (e) {
    throw new Error(e.cause?.message || e.cause?.code || e.message);
  }
  const chunks = [];
  let size = 0;
  for await (const chunk of res.body || []) {
    size += chunk.length;
    if (size > 5 * 1024 * 1024) throw new Error('response larger than 5 MB');
    chunks.push(chunk);
  }
  return { status: res.status, headers: res.headers, body: Buffer.concat(chunks) };
}

/** Fetches the Request Object the way a wallet would. Returns the JWT or null. */
async function fetchRequestObject(uri, method, r, ctx) {
  const ref = `${VP} §5.10; RFC 9101 §5.2`;
  const E = (code, msg, layer = 'OID4VP') => r.error(layer, code, msg, { at: 'request_uri', ref });
  let url;
  try { url = new URL(uri); } catch { E('URI-INVALID', `request_uri is not a valid URL: ${uri}`); return null; }
  if (url.protocol !== 'https:') E('URI-HTTPS', `request_uri must use https (got ${url.protocol}//)`);
  else r.ok('OID4VP', 'URI-HTTPS', 'request_uri uses https');
  if (url.hash) r.warn('OID4VP', 'URI-FRAGMENT', 'request_uri contains a fragment', { at: 'request_uri' });
  if (!/^https?:$/.test(url.protocol)) return null;

  const options = { method: method.toUpperCase(), headers: { accept: JAR_TYPE } };
  let walletNonce;
  if (method === 'post') {
    walletNonce = crypto.randomBytes(16).toString('base64url');
    options.headers['content-type'] = 'application/x-www-form-urlencoded';
    options.body = new URLSearchParams({
      wallet_nonce: walletNonce,
      wallet_metadata: JSON.stringify({
        vp_formats_supported: { 'dc+sd-jwt': { 'sd-jwt_alg_values': ['ES256'], 'kb-jwt_alg_values': ['ES256'] }, mso_mdoc: {} },
        request_object_signing_alg_values_supported: ['ES256'],
        authorization_encryption_alg_values_supported: ['ECDH-ES'],
        authorization_encryption_enc_values_supported: ['A256GCM', 'A128GCM'],
      }),
    }).toString();
  }
  let res;
  try { res = await ctx.fetch(uri, options); } catch (e) {
    E('URI-FETCH', `request_uri cannot be retrieved: ${e.message}`);
    return null;
  }
  if (res.status !== 200) {
    E('URI-STATUS', `request_uri answered HTTP ${res.status}${res.status >= 300 && res.status < 400 ? ' (wallets should not follow redirects)' : ''}`);
    return null;
  }
  r.ok('OID4VP', 'URI-STATUS', `request_uri answered HTTP 200 to ${options.method}`);
  const type = (res.headers.get('content-type') || '').split(';')[0].trim().toLowerCase();
  r.expect(type === JAR_TYPE, 'OID4VP', 'URI-CONTENT-TYPE', `content type is ${JAR_TYPE}`,
    `content type is "${type || 'missing'}", must be ${JAR_TYPE}`, { at: 'request_uri', ref });
  const body = res.body.toString('utf8');
  if (body !== body.trim()) r.warn('OID4VP', 'URI-WHITESPACE', 'response body has leading/trailing whitespace', { at: 'request_uri' });

  if (ctx.probeReuse) {
    try {
      const again = await ctx.fetch(uri, options);
      if (again.status !== 200) r.ok('DE', 'URI-SINGLE-USE', `second retrieval is rejected (HTTP ${again.status})`);
      else {
        r.warn('DE', 'URI-SINGLE-USE', 'request_uri delivers the Request Object more than once; it should be single use', { at: 'request_uri', ref: 'PID verifier guidelines V-15' });
        compareRequests(body, again.body.toString('utf8'), r);
      }
    } catch (e) { r.info('DE', 'URI-SINGLE-USE', `second retrieval failed: ${e.message}`); }
  } else r.skip('DE', 'URI-SINGLE-USE', 'whether request_uri is single use (--probe-reuse fetches it a second time)');

  return { jwt: body.trim(), walletNonce };
}

function compareRequests(first, second, r) {
  if (first.trim() === second.trim()) return;
  try {
    const a = x.decodeJws(first).payload;
    const b = x.decodeJws(second).payload;
    if (a.nonce === b.nonce) r.info('DE', 'URI-SAME-NONCE', 'both retrievals carry the same nonce', { at: 'request_uri' });
  } catch { /* second response is not a JWT */ }
}

// ------------------------------------------------------------------ client id --

function parseClientId(clientId) {
  const i = clientId.indexOf(':');
  const prefix = i > 0 ? clientId.slice(0, i) : null;
  return PREFIXES.includes(prefix) ? { prefix, value: clientId.slice(i + 1) } : { prefix: null, value: clientId };
}

function checkClientId(payload, certs, signed, r) {
  const at = 'client_id';
  const ref = `${VP} §5.9`;
  const E = (code, msg, layer = 'OID4VP') => r.error(layer, code, msg, { at, ref });
  const id = payload.client_id;
  if (typeof id !== 'string' || !id) { E('CID-MISSING', '"client_id" is required'); return; }
  const { prefix, value } = parseClientId(id);
  r.facts.clientId = id;
  if (prefix === 'origin') { E('CID-ORIGIN', 'the "origin:" prefix is reserved and must not be sent'); return; }
  if (!prefix) r.warn('OID4VP', 'CID-PREREGISTERED', `"${id}" has no known client identifier prefix, so the wallet must already know this client`, { at, ref });

  if (prefix !== 'x509_hash') {
    r.error('HAIP', 'CID-HAIP', `signed requests must use the x509_hash client identifier prefix (got "${prefix || 'none'}")`, { at, ref: 'HAIP 1.0 §5' });
  }
  if (prefix === 'x509_hash') {
    if (!certs.length) { E('CID-NO-CERT', 'x509_hash needs the certificate in the x5c header of a signed Request Object'); return; }
    const expected = sha256(certs[0].raw);
    if (value === expected) r.ok('OID4VP', 'CID-HASH', 'client_id matches the SHA-256 hash of the access certificate');
    else {
      const der = crypto.createHash('sha256').update(certs[0].raw).digest();
      const mistake = value.replace(/=+$/, '').replace(/\+/g, '-').replace(/\//g, '_') === expected ? ' (encoded as base64 instead of unpadded base64url)'
        : value.replace(/:/g, '').toLowerCase() === der.toString('hex') ? ' (hex encoded instead of base64url)'
          : certs.slice(1).some((c) => sha256(c.raw) === value) ? ' (it is the hash of another certificate in x5c, not the leaf)' : '';
      E('CID-HASH', `client_id hash does not match x5c[0]${mistake}; expected x509_hash:${expected}`);
    }
  } else if (prefix === 'x509_san_dns') {
    const names = certs[0]?.san.filter((s) => s.type === 'dns').map((s) => s.value) || [];
    r.expect(names.includes(value), 'OID4VP', 'CID-SAN', 'client_id is a dNSName of the certificate',
      `"${value}" is not a dNSName SAN of the signing certificate (${names.join(', ') || 'none'})`, { at, ref });
    const target = payload.response_uri || payload.redirect_uri;
    if (target && safeHost(target) !== value) r.warn('OID4VP', 'CID-SAN-HOST', `host of ${target} differs from "${value}"; only allowed if the wallet trusts this client`, { at, ref });
  } else if (prefix === 'redirect_uri') {
    if (signed) E('CID-REDIRECT-SIGNED', 'requests with the redirect_uri prefix cannot be signed');
    const target = payload.response_uri || payload.redirect_uri;
    if (target && target !== value) E('CID-REDIRECT', `client_id must equal the response_uri/redirect_uri "${target}"`);
  } else if (prefix) r.skip('OID4VP', 'CID-PREFIX', `prefix specific rules of "${prefix}" are not checked`);
}

const safeHost = (u) => { try { return new URL(u).hostname; } catch { return null; } };

// ------------------------------------------------------------------ payload ----

function checkPayload(payload, r, ctx, { signed }) {
  const E = (code, msg, at, ref = `${VP} §5`, layer = 'OID4VP') => r.error(layer, code, msg, { at, ref });
  const W = (code, msg, at, ref = `${VP} §5`, layer = 'OID4VP') => r.warn(layer, code, msg, { at, ref });
  const now = Math.floor(ctx.now / 1000);
  const mode = payload.response_mode;
  const dcApi = typeof mode === 'string' && mode.startsWith('dc_api');
  const hasDcql = payload.dcql_query !== undefined;

  // response type / mode
  const types = typeof payload.response_type === 'string' ? payload.response_type.split(' ') : [];
  if (!types.includes('vp_token')) E('RESPONSE-TYPE', `response_type must be "vp_token" (got ${JSON.stringify(payload.response_type)})`, 'response_type');
  else {
    r.ok('OID4VP', 'RESPONSE-TYPE', 'response_type contains vp_token');
    if (payload.response_type !== 'vp_token') E('RESPONSE-TYPE-HAIP', 'HAIP requires response_type to be exactly "vp_token"', 'response_type', 'HAIP 1.0 §5', 'HAIP');
  }
  if (typeof mode !== 'string') E('RESPONSE-MODE', '"response_mode" is required', 'response_mode', `${VP} §5.2`);
  else {
    if (!['fragment', 'query', 'direct_post', 'direct_post.jwt', 'dc_api', 'dc_api.jwt'].includes(mode)) W('RESPONSE-MODE-UNKNOWN', `unknown response_mode "${mode}"`, 'response_mode');
    const required = dcApi ? 'dc_api.jwt' : 'direct_post.jwt';
    r.expect(mode === required, 'HAIP', 'RESPONSE-ENCRYPTED', `response_mode is ${required}`,
      `response_mode must be "${required}" (encrypted response), got "${mode}"`, { at: 'response_mode', ref: 'HAIP 1.0 §5.1/5.2' });
    if (dcApi) W('DC-API-DE', 'Digital Credentials API flow: check that the targeted German wallet supports it; this tool covers it only partly', 'response_mode', 'German wallet documentation', 'DE');
  }

  // response_uri / redirect_uri
  if (mode === 'direct_post' || mode === 'direct_post.jwt') {
    const uri = payload.response_uri;
    if (typeof uri !== 'string' || !uri) E('RESPONSE-URI', `"response_uri" is required for ${mode}`, 'response_uri', `${VP} §8.2`);
    else {
      let url = null;
      try { url = new URL(uri); } catch { E('RESPONSE-URI', `response_uri is not an absolute URL: ${uri}`, 'response_uri', `${VP} §8.2`); }
      if (url) {
        r.expect(url.protocol === 'https:', 'OID4VP', 'RESPONSE-URI-HTTPS', 'response_uri uses https',
          `response_uri must use https: ${uri}`, { at: 'response_uri', ref: 'RFC 9700 §2.6' });
        if (url.hash) E('RESPONSE-URI-FRAGMENT', 'response_uri must not contain a fragment', 'response_uri', 'RFC 6749 §3.1.2');
        if (url.username || url.password) W('RESPONSE-URI-USERINFO', 'response_uri contains user info', 'response_uri');
        r.facts.responseUri = uri;
      }
    }
    if (payload.redirect_uri !== undefined) E('REDIRECT-URI', `redirect_uri must not be present with ${mode}`, 'redirect_uri', `${VP} §8.2`);
  } else if (dcApi) {
    if (payload.response_uri !== undefined) W('RESPONSE-URI-DCAPI', 'response_uri has no meaning with the DC API', 'response_uri', `${VP} appendix A`);
    if (signed && !nonEmptyStrings(payload.expected_origins)) E('EXPECTED-ORIGINS', 'signed DC API requests require "expected_origins"', 'expected_origins', `${VP} appendix A.2`);
  }

  // nonce / state
  if (typeof payload.nonce !== 'string' || !payload.nonce) E('NONCE', '"nonce" is required and must be a string', 'nonce', `${VP} §5.2`);
  else {
    r.expect(URL_SAFE.test(payload.nonce), 'OID4VP', 'NONCE-CHARS', 'nonce uses URL safe characters only',
      'nonce may only contain A-Z a-z 0-9 - . _ ~', { at: 'nonce', ref: `${VP} §5.2` });
    const bits = /^[0-9a-f]+$/i.test(payload.nonce) ? payload.nonce.length * 4 : payload.nonce.length * 6;
    if (bits < 128) W('NONCE-ENTROPY', `nonce of ${payload.nonce.length} characters cannot carry 128 bits of entropy`, 'nonce', `${VP} §5.2; PID verifier guidelines V-12`);
  }
  if (payload.state !== undefined) {
    r.expect(typeof payload.state === 'string' && URL_SAFE.test(payload.state), 'OID4VP', 'STATE-CHARS', 'state uses URL safe characters only',
      'state may only contain A-Z a-z 0-9 - . _ ~', { at: 'state', ref: `${VP} §5.2` });
  }
  const unbound = payload.dcql_query?.credentials?.some?.((c) => c?.require_cryptographic_holder_binding === false);
  if (payload.state === undefined && !dcApi) {
    if (unbound) E('STATE-REQUIRED', 'state is required when a credential is requested without holder binding', 'state', `${VP} §5.3`);
    else {
      W('STATE-MISSING', 'no "state": recommended to bind the response to the session', 'state', `${VP} §5.2; PID verifier guidelines V-13`, 'DE');
    }
  }

  // audience and lifetime (Request Object only)
  if (signed) {
    r.expect(payload.aud === STATIC_AUD || [].concat(payload.aud).includes(STATIC_AUD), 'OID4VP', 'AUD', `aud is ${STATIC_AUD}`,
      `aud must be "${STATIC_AUD}" (got ${JSON.stringify(payload.aud)})`, { at: 'aud', ref: `${VP} §5.8` });
    if (payload.iss !== undefined && payload.iss !== payload.client_id) r.info('OID4VP', 'ISS', 'the wallet ignores "iss"; it differs from client_id', { at: 'iss' });
    for (const claim of ['exp', 'iat', 'nbf']) {
      if (payload[claim] !== undefined && typeof payload[claim] !== 'number') E('JWT-TIME', `"${claim}" must be a number (seconds since epoch)`, claim, 'RFC 7519 §2');
    }
    const skew = 60;
    if (typeof payload.exp === 'number') {
      if (payload.exp <= now) E('EXPIRED', `Request Object expired ${x.isoSeconds(payload.exp)}${payload.exp > now * 100 ? ' (milliseconds instead of seconds?)' : ''}`, 'exp', 'RFC 9101 / RFC 7519 §4.1.4');
      else {
        r.ok('OID4VP', 'EXPIRY', 'Request Object is not expired');
        const lifetime = payload.exp - (typeof payload.iat === 'number' ? payload.iat : now);
        if (lifetime > 600) W('LIFETIME', `lifetime of ${lifetime} s exceeds 10 minutes (5 minutes recommended at LoA high)`, 'exp', 'PID verifier guidelines V-15', 'DE');
        else if (lifetime > 300) r.info('DE', 'LIFETIME', `lifetime of ${lifetime} s exceeds the 5 minutes recommended at LoA high`, { at: 'exp', ref: 'PID verifier guidelines V-15' });
      }
    } else if (payload.exp === undefined) W('EXP-MISSING', 'no "exp": the Request Object never expires', 'exp', 'PID verifier guidelines V-15', 'DE');
    if (typeof payload.iat === 'number' && payload.iat > now + skew) W('IAT-FUTURE', '"iat" lies in the future (server clock?)', 'iat');
    if (typeof payload.nbf === 'number' && payload.nbf > now + skew) E('NBF', 'Request Object is not valid yet (nbf)', 'nbf', 'RFC 7519 §4.1.5');
    for (const nested of ['request', 'request_uri']) {
      if (payload[nested] !== undefined) E('NESTED-REQUEST', `"${nested}" must not appear inside a Request Object`, nested, 'RFC 9101 §4');
    }
    if (ctx.walletNonce !== undefined) {
      r.expect(payload.wallet_nonce === ctx.walletNonce, 'OID4VP', 'WALLET-NONCE', 'wallet_nonce is echoed',
        'wallet_nonce sent with the POST request is not echoed in the Request Object', { at: 'wallet_nonce', ref: `${VP} §5.10` });
    }
  }

  // query parameter
  if (hasDcql && payload.scope !== undefined) E('QUERY-BOTH', 'dcql_query and scope must not be used together', 'scope', `${VP} §5.1`);
  if (!hasDcql) {
    if (payload.scope === undefined) E('QUERY-MISSING', 'either "dcql_query" or "scope" is required', 'dcql_query', `${VP} §5.1`);
    r.error('HAIP', 'QUERY-HAIP', 'HAIP requires the dcql_query parameter', { at: 'dcql_query', ref: 'HAIP 1.0 §5' });
  }
  for (const legacy of ['presentation_definition', 'presentation_definition_uri']) {
    if (payload[legacy] !== undefined) E('PEX', `"${legacy}" (Presentation Exchange) was removed in OpenID4VP 1.0; use dcql_query`, legacy);
  }
  if (payload.client_id_scheme !== undefined) W('CLIENT-ID-SCHEME', '"client_id_scheme" is a draft parameter and ignored; use a client_id prefix', 'client_id_scheme');

  const known = ['client_id', 'response_type', 'response_mode', 'response_uri', 'redirect_uri', 'nonce', 'state', 'aud', 'iss', 'exp', 'iat', 'nbf',
    'jti', 'dcql_query', 'scope', 'client_metadata', 'verifier_info', 'transaction_data', 'wallet_nonce', 'expected_origins', 'request', 'request_uri',
    'request_uri_method', 'presentation_definition', 'presentation_definition_uri', 'client_id_scheme'];
  const unknown = Object.keys(payload).filter((k) => !known.includes(k));
  if (unknown.length) r.info('OID4VP', 'UNKNOWN-PARAMS', `ignored by wallets: ${unknown.join(', ')}`);
}

// ------------------------------------------------------------- client_metadata -

function checkClientMetadata(payload, model, r) {
  const meta = payload.client_metadata;
  const at = 'client_metadata';
  const E = (code, msg, where = at, ref = `${VP} §5.1, §8.3, §11`, layer = 'OID4VP') => r.error(layer, code, msg, { at: where, ref });
  const W = (code, msg, where = at, ref = `${VP} §11`, layer = 'OID4VP') => r.warn(layer, code, msg, { at: where, ref });
  const encrypted = typeof payload.response_mode === 'string' && payload.response_mode.endsWith('.jwt');

  if (meta === undefined) {
    E('CM-MISSING', 'client_metadata is missing (vp_formats_supported is required, plus the encryption key for encrypted responses)');
    return;
  }
  if (!isObj(meta)) { E('CM-TYPE', 'client_metadata must be a JSON object, not a string or array'); return; }

  // formats
  const formats = meta.vp_formats_supported;
  if (!isObj(formats) || !Object.keys(formats).length) E('CM-FORMATS', 'vp_formats_supported is required and must be a non-empty object', `${at}.vp_formats_supported`);
  else {
    for (const format of new Set(model.credentials.map((c) => c.format))) {
      if (format && !formats[format]) E('CM-FORMAT-MISSING', `the query asks for ${format}, but vp_formats_supported does not list it`, `${at}.vp_formats_supported`);
    }
    for (const [format, value] of Object.entries(formats)) {
      const where = `${at}.vp_formats_supported.${format}`;
      if (!isObj(value)) { E('CM-FORMAT-TYPE', 'format entry must be an object', where); continue; }
      if (format === 'dc+sd-jwt') {
        for (const key of ['sd-jwt_alg_values', 'kb-jwt_alg_values']) {
          if (value[key] === undefined) continue;
          if (!nonEmptyStrings(value[key])) E('CM-ALGS', `${key} must be a non-empty string array`, where, `${VP} appendix B.3.4`);
          else if (!value[key].includes('ES256')) E('CM-ES256', `${key} lacks ES256, which PID and wallet use`, where, 'HAIP 1.0 §7', 'HAIP');
        }
      } else if (format === 'mso_mdoc') {
        for (const key of ['issuerauth_alg_values', 'deviceauth_alg_values']) {
          if (value[key] === undefined) continue;
          if (!Array.isArray(value[key]) || !value[key].length || !value[key].every(Number.isInteger)) E('CM-ALGS', `${key} must be a non-empty array of COSE algorithm numbers`, where, `${VP} appendix B.2.2`);
          else if (!value[key].some((a) => a === -7 || a === -9)) E('CM-ES256', `${key} lacks -7 / -9 (ES256), which PID and wallet use`, where, 'HAIP 1.0 §7', 'HAIP');
        }
      } else if (format === 'vc+sd-jwt') W('CM-LEGACY-FORMAT', '"vc+sd-jwt" is the outdated format identifier', where);
    }
  }

  for (const legacy of ['vp_formats', 'authorization_encrypted_response_alg', 'authorization_encrypted_response_enc', 'authorization_signed_response_alg']) {
    if (meta[legacy] !== undefined) W('CM-LEGACY', `"${legacy}" belongs to an older draft and is ignored`, `${at}.${legacy}`);
  }

  if (!encrypted) return;
  // encryption keys
  const keys = meta.jwks?.keys;
  if (!Array.isArray(keys) || !keys.length) E('ENC-JWKS', 'jwks.keys with an encryption key is required for an encrypted response', `${at}.jwks`);
  else {
    const kids = new Set();
    let usable = 0;
    keys.forEach((key, i) => {
      const where = `${at}.jwks.keys[${i}]`;
      if (!isObj(key)) { E('ENC-KEY', 'JWK must be an object', where); return; }
      if (key.d !== undefined || key.k !== undefined) E('ENC-PRIVATE-KEY', 'the JWK contains PRIVATE key material - rotate this key immediately', where, 'RFC 7517');
      if (typeof key.kid !== 'string' || !key.kid) E('ENC-KID', 'every JWK needs a "kid"', where);
      else if (kids.has(key.kid)) E('ENC-KID-DUP', `kid "${key.kid}" is not unique`, where);
      else kids.add(key.kid);
      if (key.use !== undefined && key.use !== 'enc') { r.info('OID4VP', 'ENC-USE', `key with use="${key.use}" is not used for encryption`, { at: where }); return; }
      if (typeof key.alg !== 'string') { E('ENC-ALG', '"alg" is required in the JWK (e.g. ECDH-ES)', where, `${VP} §8.3`); return; }
      try { crypto.createPublicKey({ key: { kty: key.kty, crv: key.crv, x: key.x, y: key.y, n: key.n, e: key.e }, format: 'jwk' }); } catch (e) {
        if (key.kty !== 'OKP' || ['X25519', 'X448'].includes(key.crv)) { E('ENC-KEY-INVALID', `not a valid public key: ${e.message}`, where, 'RFC 7517'); return; }
      }
      if (key.alg === 'ECDH-ES' && key.kty === 'EC' && key.crv === 'P-256') usable++;
    });
    r.expect(usable > 0, 'HAIP', 'ENC-P256', 'an ECDH-ES P-256 encryption key is offered',
      'no usable encryption key with kty EC, crv P-256, alg ECDH-ES', { at: `${at}.jwks`, ref: 'HAIP 1.0 §5' });
    r.skip('HAIP', 'ENC-EPHEMERAL', 'whether the encryption key is freshly generated per request (compare two requests)');
  }

  const enc = meta.encrypted_response_enc_values_supported;
  if (enc !== undefined && !nonEmptyStrings(enc)) E('ENC-VALUES', 'encrypted_response_enc_values_supported must be a non-empty string array', `${at}.encrypted_response_enc_values_supported`);
  else {
    if (enc === undefined) r.info('OID4VP', 'ENC-VALUES-DEFAULT', 'encrypted_response_enc_values_supported is absent, so only the default A128GCM applies', { at });
    else if (!enc.some((v) => /^A(128|192|256)GCM$|^A(128|192|256)CBC-HS(256|384|512)$/.test(v))) E('ENC-VALUES-UNKNOWN', `no registered JWE content encryption algorithm in ${JSON.stringify(enc)}`, `${at}.encrypted_response_enc_values_supported`, 'RFC 7518 §5.1');
    const list = enc || ['A128GCM'];
    r.expect(list.includes('A128GCM') && list.includes('A256GCM'), 'HAIP', 'ENC-BOTH', 'A128GCM and A256GCM are both listed',
      `HAIP requires verifiers to list both A128GCM and A256GCM (got ${JSON.stringify(list)})`, { at: `${at}.encrypted_response_enc_values_supported`, ref: 'HAIP 1.0 §5' });
  }
}

// ------------------------------------------- transaction_data / verifier_info --

function checkTransactionData(payload, model, r) {
  const data = payload.transaction_data;
  if (data === undefined) return;
  const at = 'transaction_data';
  const E = (msg, where = at) => r.error('OID4VP', 'TXDATA', msg, { at: where, ref: `${VP} §5.1, §8.4` });
  if (!nonEmptyStrings(data)) { E('transaction_data must be a non-empty array of base64url strings'); return; }
  data.forEach((entry, i) => {
    const where = `${at}[${i}]`;
    let obj;
    try {
      if (!/^[A-Za-z0-9_-]+$/.test(entry)) throw new Error('not unpadded base64url');
      obj = x.parseJson(Buffer.from(entry, 'base64url').toString('utf8'));
      if (!isObj(obj)) throw new Error('not a JSON object');
    } catch (e) { E(`entry cannot be decoded: ${e.message}`, where); return; }
    if (typeof obj.type !== 'string' || !obj.type) E('"type" is required', where);
    if (!nonEmptyStrings(obj.credential_ids)) E('"credential_ids" must be a non-empty string array', where);
    else obj.credential_ids.filter((id) => !model.ids.has(id)).forEach((id) => E(`credential_ids references unknown id "${id}"`, where));
  });
  r.warn('DE', 'TXDATA-SUPPORT', 'a wallet rejects the whole request if it does not support the transaction data type; confirm support in the German wallet', { at, ref: `${VP} §8.4` });
}

async function checkVerifierInfo(payload, model, r, ctx, accessCert) {
  const info = payload.verifier_info;
  const at = 'verifier_info';
  const E = (msg, where = at) => r.error('OID4VP', 'VERIFIER-INFO', msg, { at: where, ref: `${VP} §5.1` });
  const found = [];
  if (info !== undefined) {
    if (!Array.isArray(info) || !info.length) E('verifier_info must be a non-empty array');
    else info.forEach((entry, i) => {
      const where = `${at}[${i}]`;
      if (!isObj(entry)) { E('entry must be an object', where); return; }
      if (typeof entry.format !== 'string' || !entry.format) E('"format" is required', where);
      if (typeof entry.data !== 'string' && !isObj(entry.data)) E('"data" is required (string or object)', where);
      if (entry.credential_ids !== undefined) {
        if (!nonEmptyStrings(entry.credential_ids)) E('"credential_ids" must be a non-empty string array', where);
        else entry.credential_ids.filter((id) => !model.ids.has(id)).forEach((id) => E(`credential_ids references unknown id "${id}"`, where));
      }
      if (typeof entry.data !== 'string') return;
      let typ;
      try { typ = x.decodeJws(entry.data).header.typ; } catch { /* not a JWT */ }
      if (entry.format === 'registration_cert' || typ === 'rc-wrp+jwt') {
        if (entry.format !== 'registration_cert') r.warn('DE', 'RC-ENTRY-FORMAT', `the German wallet expects format "registration_cert", got "${entry.format}"`, { at: where, ref: 'Developer guide, registrar certificate' });
        found.push({ token: entry.data, credentialIds: entry.credential_ids, at: `${where}.data` });
      }
    });
  }
  if (ctx.regCert) found.push({ token: ctx.regCert, at: '--regcert' });
  if (!found.length) {
    r.error('DE', 'RC-MISSING', 'no registration certificate in verifier_info (format "registration_cert"); the wallet cannot verify what you are allowed to ask for', { at, ref: 'Developer guide, registrar certificate' });
    r.skip('DE', 'OVERASK', 'over-asking (no registration certificate)');
    return;
  }
  const certs = [];
  for (const entry of found) {
    const regPayload = await trust.checkRegCert(entry.token, r, ctx, accessCert, entry.at);
    if (regPayload) certs.push({ payload: regPayload, credentialIds: entry.credentialIds });
  }
  if (certs.length) trust.checkOverAsking(model, certs, r);
}

// ------------------------------------------------------------------ request ----

function checkQuery(payload, r) {
  let query = payload.dcql_query;
  if (typeof query === 'string') {
    try { query = x.parseJson(query); } catch { /* reported by checkDcql */ }
    if (typeof query === 'object' && payload.aud !== undefined) r.error('OID4VP', 'DCQL-STRING', 'inside a Request Object dcql_query must be a JSON object, not a string', { at: 'dcql_query', ref: 'RFC 9101 §4' });
  }
  if (query === undefined) return { credentials: [], ids: new Set() };
  const model = checkDcql(query, r);
  r.facts.requested = model.credentials.map((c) => ({ id: c.id, format: c.format, type: c.types.join(' | '), claims: c.claims.map((cl) => pathText(cl.path)) }));
  return model;
}

async function checkRequest(payload, r, ctx, { certs, signed }) {
  checkClientId(payload, certs, signed, r);
  checkPayload(payload, r, ctx, { signed });
  const model = checkQuery(payload, r);
  checkClientMetadata(payload, model, r);
  checkTransactionData(payload, model, r);
  await checkVerifierInfo(payload, model, r, ctx, certs[0]);
}

async function checkRequestObject(token, r, ctx) {
  if (token.split('.').length === 5) {
    r.error('OID4VP', 'JAR-ENCRYPTED', 'the Request Object is encrypted (JWE); this tool cannot decrypt it, and a wallet only accepts that if it asked for it', { ref: `${VP} §5.10` });
    return;
  }
  let jws;
  try { jws = x.decodeJws(token); } catch (e) {
    r.error('OID4VP', 'JAR-FORMAT', `not a valid Request Object: ${e.message}`, { ref: 'RFC 9101 §4; RFC 7515' });
    return;
  }
  const { header, payload } = jws;
  r.facts.header = { ...header, x5c: Array.isArray(header.x5c) ? `[${header.x5c.length} certificate(s)]` : header.x5c };
  r.facts.payload = payload;
  jws.duplicates.forEach((k) => r.error('OID4VP', 'JAR-DUPLICATE', `duplicate JSON member ${k}`, { ref: 'RFC 7515 §4; RFC 7519 §4' }));

  const E = (code, msg, at, ref, layer = 'OID4VP') => r.error(layer, code, msg, { at, ref });
  r.expect(header.typ === JAR_TYP, 'OID4VP', 'JAR-TYP', `typ is ${JAR_TYP}`, `header typ must be "${JAR_TYP}" (got ${JSON.stringify(header.typ)}); wallets refuse the request otherwise`, { at: 'header.typ', ref: `${VP} §5` });

  const unsigned = header.alg === 'none';
  const clientId = typeof payload.client_id === 'string' ? payload.client_id : '';
  const redirectPrefix = clientId.startsWith('redirect_uri:');
  if (!header.alg) E('JAR-ALG', 'header "alg" is missing', 'header.alg', 'RFC 7515 §4.1.1');
  else if (unsigned && !redirectPrefix) E('JAR-UNSIGNED', 'the Request Object is unsigned (alg "none"); only the redirect_uri client identifier prefix allows that', 'header.alg', `${VP} §5.10.1`);
  else if (/^HS/.test(header.alg)) E('JAR-ALG-HMAC', 'symmetric algorithms cannot authenticate the verifier', 'header.alg', `${VP} §5.9`);
  else if (!unsigned && header.alg !== 'ES256') r.warn('HAIP', 'JAR-ALG-ES256', `${header.alg}: wallets are only required to support ES256`, { at: 'header.alg', ref: 'HAIP 1.0 §7' });
  if (unsigned) r.error('HAIP', 'JAR-SIGNED', 'HAIP requires signed Request Objects', { at: 'header.alg', ref: 'HAIP 1.0 §5.1' });
  if (header.crit !== undefined) E('JAR-CRIT', `critical header parameters ${JSON.stringify(header.crit)} are not understood`, 'header.crit', 'RFC 7515 §4.1.11');

  let certs = [];
  if (header.x5c !== undefined) {
    const parsed = x.parseX5c(header.x5c);
    parsed.problems.forEach((p) => E('JAR-X5C', p, 'header.x5c', 'RFC 7515 §4.1.6'));
    certs = parsed.certs;
  } else if (!unsigned && clientId.startsWith('x509_')) E('JAR-X5C-MISSING', 'header "x5c" is required for x509 client identifiers', 'header.x5c', `${VP} §5.9.3`);

  if (!unsigned && certs.length) {
    const reason = x.verifyJws(jws, certs[0].publicKey);
    r.expect(!reason, 'OID4VP', 'JAR-SIGNATURE', `signature verifies with the key of x5c[0] (${header.alg})`, `Request Object signature: ${reason}`, { at: 'signature', ref: `${VP} §5.9.3` });
  } else if (!unsigned) r.skip('OID4VP', 'JAR-SIGNATURE', 'signature of the Request Object (no usable certificate)');

  if (certs.length) {
    trust.checkAccessCert(certs[0], r, ctx.now);
    if (certs.length > 1) r.warn('DE', 'X5C-LENGTH', 'the developer guide asks to send only the access certificate in x5c', { at: 'header.x5c', ref: 'Developer guide, request object' });
    const chain = trust.checkChain(certs, ctx.anchors, r, ctx.now, { code: 'AC', label: 'access certificate', at: 'header.x5c', option: '--trust-anchor' });
    await trust.checkRevocation(certs[0], (chain || certs).concat(ctx.anchors), r, ctx, { code: 'AC', label: 'access certificate', at: 'header.x5c' });
  }
  await checkRequest(payload, r, ctx, { certs, signed: !unsigned });
}

// ------------------------------------------------------------------ deeplink ---

async function checkLink(input, r, ctx) {
  let url;
  try { url = new URL(input); } catch (e) { r.error('OID4VP', 'LINK', `not a parsable URL: ${e.message}`); return; }
  const scheme = url.protocol.replace(':', '');
  const q = url.searchParams;
  const E = (code, msg, at, ref = 'RFC 9101 §5', layer = 'OID4VP') => r.error(layer, code, msg, { at, ref });
  r.facts.input = `deeplink (${scheme}://)`;

  if (scheme === 'http') E('LINK-HTTP', 'the invocation link uses http', 'scheme');
  if (!WALLET_SCHEMES.includes(scheme)) {
    r.warn('DE', 'LINK-SCHEME', `the German wallet documents the schemes ${WALLET_SCHEMES.map((s) => `${s}://`).join(', ')}; "${scheme}" may not open it`, { at: 'scheme', ref: 'German wallet architecture, PID presentation' });
  } else r.ok('DE', 'LINK-SCHEME', `${scheme}:// is a documented wallet scheme`);
  for (const key of new Set(q.keys())) if (q.getAll(key).length > 1) E('LINK-DUPLICATE', `parameter "${key}" appears more than once`, key, 'RFC 6749 §3.1');

  const clientId = q.get('client_id');
  const requestUri = q.get('request_uri');
  const byValue = q.get('request');
  if (requestUri && byValue) E('LINK-BOTH', 'request and request_uri must not be used together', 'request');
  let method = q.get('request_uri_method');
  if (method !== null) {
    if (!requestUri) E('METHOD-NO-URI', 'request_uri_method must not be present without request_uri', 'request_uri_method', `${VP} §5.1`);
    if (!['get', 'post'].includes(method)) E('METHOD-VALUE', `request_uri_method must be "get" or "post" (case sensitive), got "${method}"`, 'request_uri_method', `${VP} §5.1`);
  }
  method = method === 'post' && !ctx.forceGet ? 'post' : 'get';

  if (!requestUri && !byValue) {
    r.error('HAIP', 'LINK-NO-JAR', 'HAIP requires a signed Request Object passed by request_uri', { ref: 'HAIP 1.0 §5.1' });
    const params = Object.fromEntries(q);
    for (const key of ['dcql_query', 'client_metadata', 'transaction_data', 'verifier_info']) {
      if (params[key] === undefined) continue;
      try { params[key] = x.parseJson(params[key]); } catch { E('LINK-JSON', `"${key}" is not valid JSON`, key, `${VP} §5.1`); delete params[key]; }
    }
    if (params.client_id && !params.client_id.startsWith('redirect_uri:')) E('LINK-UNSIGNED', 'unsigned requests are only possible with the redirect_uri client identifier prefix', 'client_id', `${VP} §5.9.3`);
    await checkRequest(params, r, ctx, { certs: [], signed: false });
    return;
  }
  if (!clientId) E('LINK-CLIENT-ID', 'client_id is required in the invocation link', 'client_id');
  const extra = [...q.keys()].filter((k) => !['client_id', 'request_uri', 'request', 'request_uri_method'].includes(k));
  if (extra.length) r.info('OID4VP', 'LINK-EXTRA', `parameters outside the Request Object are ignored: ${extra.join(', ')}`);

  let token = byValue;
  if (byValue) r.error('HAIP', 'LINK-BY-VALUE', 'HAIP requires request_uri, not the request parameter', { at: 'request', ref: 'HAIP 1.0 §5.1' });
  else {
    const fetched = await fetchRequestObject(requestUri, method, r, ctx);
    if (!fetched) return;
    token = fetched.jwt;
    ctx.walletNonce = fetched.walletNonce;
  }
  ctx.linkClientId = ctx.linkClientId || clientId;
  await checkRequestObject(token, r, ctx);
}

// ------------------------------------------------------------------ entry ------

function loadCertFiles(files) {
  return [].concat(files || []).flatMap((file) => x.pemOrDerToDers(Buffer.isBuffer(file) ? file : fs.readFileSync(file)).map(x.parseCertificate));
}

function buildContext(options) {
  const anchors = loadCertFiles(options.trustAnchors);
  return {
    now: options.now ? new Date(options.now) : new Date(),
    online: !!options.online,
    probeReuse: !!options.probeReuse,
    forceGet: !!options.forceGet,
    anchors,
    regAnchors: options.regTrustAnchors ? loadCertFiles(options.regTrustAnchors) : anchors,
    crls: [].concat(options.crls || []).map((f) => x.parseCrl(Buffer.isBuffer(f) ? f : fs.readFileSync(f))),
    regCert: options.regCert || null,
    linkClientId: options.clientId || null,
    fetch: (url, o = {}) => httpFetch(url, { ...o, timeout: options.timeout || 10000 }),
  };
}

/**
 * Validates a presentation request.
 * @param {string|object} input deeplink, request_uri, Request Object (JWT), payload object or DCQL query object
 * @param {object} options profile ('de'|'haip'|'oid4vp'), trustAnchors, regTrustAnchors, crls, online,
 *                         probeReuse, forceGet, clientId, regCert (JWT), timeout, now
 */
async function validate(input, options = {}) {
  const profile = options.profile || 'de';
  if (!PROFILES[profile]) throw new Error(`unknown profile "${profile}" (use ${Object.keys(PROFILES).join(', ')})`);
  const r = new Report(profile);
  const ctx = buildContext(options);
  let value = typeof input === 'string' ? input.trim().replace(/^["']|["']$/g, '') : input;

  if (typeof value === 'string' && value.startsWith('{')) {
    try { value = x.parseJson(value); } catch (e) { r.error('OID4VP', 'INPUT', `input looks like JSON but cannot be parsed: ${e.message}`); return r; }
  }
  if (isObj(value) && typeof value.request === 'string' && value.credentials === undefined && value.client_id === undefined) value = value.request; // {"request": "<JWT>"}

  if (isObj(value)) {
    if (value.credentials) {
      r.facts.input = 'DCQL query';
      const model = checkDcql(value, r);
      r.facts.requested = model.credentials.map((c) => ({ id: c.id, format: c.format, type: c.types.join(' | '), claims: c.claims.map((cl) => pathText(cl.path)) }));
      if (ctx.regCert) await checkVerifierInfo({}, model, r, ctx, undefined);
      else r.skip('DE', 'OVERASK', 'over-asking (pass the registration certificate with --regcert)');
      r.skip('OID4VP', 'REQUEST', 'everything except the DCQL query (only a query was given)');
    } else {
      r.facts.input = 'request parameters (unsigned JSON)';
      r.skip('OID4VP', 'JAR', 'JOSE header, signature and certificates (only the parameters were given)');
      r.facts.payload = value;
      await checkRequest(value, r, ctx, { certs: [], signed: value.aud !== undefined });
      // Without a certificate the hash cannot be compared.
      r.findings = r.findings.filter((f) => f.code !== 'CID-NO-CERT');
    }
  } else if (typeof value === 'string' && /^[a-z][a-z0-9+.-]*:/i.test(value)) {
    const url = safeUrl(value);
    const isInvocation = url && ['client_id', 'request_uri', 'request'].some((k) => url.searchParams.has(k));
    if (url && /^https?:$/.test(url.protocol) && !isInvocation) {
      r.facts.input = 'request_uri';
      r.skip('OID4VP', 'LINK', 'the invocation link (only the request_uri was given)');
      const fetched = await fetchRequestObject(value, 'get', r, ctx);
      if (fetched) await checkRequestObject(fetched.jwt, r, ctx);
    } else await checkLink(value, r, ctx);
  } else if (typeof value === 'string' && /^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]*){2,4}$/.test(value)) {
    r.facts.input = 'Request Object (JWT)';
    r.skip('OID4VP', 'LINK', 'the invocation link and HTTP delivery (only the JWT was given)');
    await checkRequestObject(value, r, ctx);
  } else {
    r.error('OID4VP', 'INPUT', 'input is neither a deeplink, a URL, a JWT nor JSON');
    return r;
  }

  const requestId = r.facts.payload?.client_id;
  if (ctx.linkClientId && requestId !== undefined) {
    r.expect(ctx.linkClientId === requestId, 'OID4VP', 'CID-LINK', 'client_id in link and Request Object are identical',
      `client_id of the link ("${ctx.linkClientId}") differs from the Request Object ("${requestId}")`, { at: 'client_id', ref: `${VP} §5.10` });
  }
  return r;
}

function safeUrl(value) { try { return new URL(value); } catch { return null; } }

// ------------------------------------------------------------------ batch ------

/** Checks the DCQL query (and over-asking) of every scenario in a scenarios.json. */
async function validateScenarios(file, options = {}) {
  const data = JSON.parse(fs.readFileSync(file, 'utf8'));
  const scenarios = data.scenarios || data;
  const base = options.certsBase || path.dirname(path.resolve(file));
  const results = [];
  for (const [name, scenario] of Object.entries(scenarios)) {
    const query = scenario.dcqlQuery || scenario.dcql_query || scenario.payloadOverrides?.dcql_query;
    if (!query) continue;
    const r = new Report(options.profile || 'de');
    if (!scenario.dcqlQuery && scenario.dcql_query) r.warn('OID4VP', 'SCENARIO-KEY', 'scenario uses the key "dcql_query" instead of "dcqlQuery"');
    const model = checkDcql(query, r);
    const regFile = scenario.certs?.registrationCertificate;
    if (regFile) {
      const full = path.resolve(base, regFile);
      if (!fs.existsSync(full)) r.skip('DE', 'OVERASK', `over-asking: ${regFile} not found`);
      else {
        try {
          const { payload } = x.decodeJws(fs.readFileSync(full, 'utf8'));
          trust.checkOverAsking(model, [{ payload }], r);
        } catch (e) { r.error('ETSI', 'RC-FORMAT', `${regFile}: ${e.message}`); }
      }
    }
    results.push({ name, expected: scenario.expectedOutcome || null, report: r });
  }
  return results;
}

// ------------------------------------------------------------------ output -----

const paint = (on) => (code, s) => (on ? `\x1b[${code}m${s}\x1b[0m` : s);

function formatReport(r, { verbose = false, color = false } = {}) {
  const c = paint(color);
  const lines = [c(1, `EUDI presentation request validation (profile: ${r.profile})`)];
  if (r.facts.input) lines.push(`Input: ${r.facts.input}`);
  for (const [severity, title, mark, col] of [['error', 'ERRORS', '✖', 31], ['warning', 'WARNINGS', '!', 33], ['info', 'NOTES', 'i', 36]]) {
    const list = r.findings.filter((f) => f.severity === severity);
    if (!list.length) continue;
    lines.push('', c(col, `${title} (${list.length})`));
    for (const f of list) {
      lines.push(`  ${c(col, mark)} [${f.layer}] ${f.code}: ${f.message}`);
      const where = [f.at, f.ref].filter(Boolean).join('  |  ');
      if (where) lines.push(c(90, `      ${where}`));
    }
  }
  if (verbose && r.passed.length) {
    lines.push('', c(32, `PASSED (${r.passed.length})`));
    for (const p of r.passed) lines.push(`  ${c(32, '✔')} [${p.layer}] ${p.code}: ${p.message}`);
  }
  if (r.skipped.length) {
    lines.push('', `NOT CHECKED (${r.skipped.length})`);
    for (const s of r.skipped) lines.push(`  - ${s.message}`);
  }
  if (r.facts.requested?.length) {
    lines.push('', 'REQUESTED DATA');
    for (const q of r.facts.requested) lines.push(`  ${q.id}  ${q.format}  ${q.type}\n      ${q.claims.join(', ') || '(no claims listed)'}`);
  }
  const ac = r.facts.accessCertificate;
  if (ac) lines.push('', 'ACCESS CERTIFICATE', `  ${ac.subject}`, `  issued by ${ac.issuer}`, `  valid ${ac.notBefore} .. ${ac.notAfter}`);
  for (const rc of r.facts.registrationCertificates || []) lines.push('', 'REGISTRATION CERTIFICATE', `  ${rc.name || '(no name)'}  sub=${rc.sub}  expires ${rc.expires || 'never'}`);

  lines.push('', 'SUMMARY');
  for (const layer of r.layers) {
    const errors = r.count('error', layer);
    const passed = r.passed.filter((p) => p.layer === layer).length;
    lines.push(`  ${LAYER_NAMES[layer].padEnd(18)} ${errors ? c(31, 'FAIL') : c(32, 'ok  ')}  ${errors} error(s), ${r.count('warning', layer)} warning(s), ${passed} passed`);
  }
  lines.push('', r.valid ? c(32, 'RESULT: VALID (no errors in the checks that ran)') : c(31, 'RESULT: INVALID'));
  return lines.join('\n');
}

function formatScenarios(results, { verbose = false, color = false } = {}) {
  const c = paint(color);
  const lines = [];
  const unexpected = [];
  let bad = 0;
  for (const { name, expected, report } of results) {
    const list = report.findings.filter((f) => f.severity === 'error' || (verbose && f.severity === 'warning'));
    if (report.count('error')) bad++;
    if (report.count('error') && expected === 'success') unexpected.push(name);
    if (!list.length) continue;
    lines.push(`${report.count('error') ? c(31, '✖') : c(33, '!')} ${name}${expected ? `  (expected: ${expected})` : ''}`);
    for (const f of list) lines.push(`    [${f.layer}] ${f.code}: ${f.message}${f.at ? `  @ ${f.at}` : ''}`);
  }
  lines.push('', `${results.length} scenarios checked (DCQL and over-asking only), ${bad} with errors.`);
  lines.push(`${unexpected.length} scenario(s) expect "success" although the query has errors${unexpected.length ? ':' : '.'}`);
  if (unexpected.length) lines.push(...unexpected.map((n) => `  - ${n}`));
  const skipped = results.filter((x2) => x2.report.skipped.length).length;
  if (skipped) lines.push(`Over-asking not checked for ${skipped} scenario(s): registration certificate file not found.`);
  return lines.join('\n');
}

// ------------------------------------------------------------------ CLI --------

const USAGE = `Usage: node eudi-request-validator.js <input> [options]

<input>  deeplink (eu-eaap://, haip-vp://, openid4vp://, https://...?request_uri=),
         request_uri, Request Object (JWT), a file containing one of these or the
         request parameters / DCQL query as JSON, or "-" for stdin

  --profile de|haip|oid4vp   rule sets to apply (default: de = all)
  --trust-anchor <file>      root of the access certificate (PEM/DER, repeatable)
  --reg-trust-anchor <file>  root of the registration certificate (default: --trust-anchor)
  --crl <file>               CRL of the access certificate CA (repeatable)
  --online                   fetch CRL and status list
  --regcert <file>           registration certificate to check against (if not in the request)
  --client-id <id>           client_id of the invocation link (when only a JWT is given)
  --probe-reuse              fetch request_uri twice to test single use
  --get                      use GET even if the link says request_uri_method=post
  --scenarios <file>         check all DCQL queries of a scenarios.json
  --strict                   warnings also make the result fail
  --verbose                  list passed checks (scenarios: also warnings)
  --json                     machine readable output
  --timeout <ms>             network timeout (default 10000)

Exit code: 0 valid, 1 invalid, 2 usage error.
Note: retrieving a single-use request_uri consumes it.`;

function parseArgs(argv) {
  const options = { trustAnchors: [], regTrustAnchors: [], crls: [] };
  const flags = { '--online': 'online', '--probe-reuse': 'probeReuse', '--get': 'forceGet', '--strict': 'strict', '--verbose': 'verbose', '--json': 'json', '--help': 'help', '-h': 'help' };
  const values = { '--profile': 'profile', '--trust-anchor': 'trustAnchors', '--reg-trust-anchor': 'regTrustAnchors', '--crl': 'crls', '--regcert': 'regCertFile', '--client-id': 'clientId', '--scenarios': 'scenarios', '--timeout': 'timeout' };
  const rest = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (flags[a]) options[flags[a]] = true;
    else if (values[a]) {
      const v = argv[++i];
      if (v === undefined) throw new Error(`${a} needs a value`);
      if (Array.isArray(options[values[a]])) options[values[a]].push(v);
      else options[values[a]] = v;
    } else if (a.startsWith('--')) throw new Error(`unknown option ${a}`);
    else rest.push(a);
  }
  if (!options.regTrustAnchors.length) delete options.regTrustAnchors;
  if (options.timeout) options.timeout = Number(options.timeout);
  if (options.regCertFile) options.regCert = fs.readFileSync(options.regCertFile, 'utf8').trim();
  return { options, rest };
}

async function main(argv) {
  const { options, rest } = parseArgs(argv);
  const color = process.stdout.isTTY && !process.env.NO_COLOR;
  if (options.scenarios) {
    const results = await validateScenarios(options.scenarios, options);
    if (options.json) console.log(JSON.stringify(results.map((x2) => ({ name: x2.name, expected: x2.expected, ...x2.report.toJSON() })), null, 2));
    else console.log(formatScenarios(results, { verbose: options.verbose, color }));
    return results.some((x2) => !x2.report.valid) ? 1 : 0;
  }
  if (options.help || rest.length !== 1) {
    console.log(USAGE);
    return options.help ? 0 : 2;
  }
  let input = rest[0];
  if (input === '-') input = fs.readFileSync(0, 'utf8');
  else if (input.length < 1024 && fs.existsSync(input) && fs.statSync(input).isFile()) input = fs.readFileSync(input, 'utf8');
  const report = await validate(input, options);
  if (options.json) console.log(JSON.stringify(report, null, 2));
  else console.log(formatReport(report, { verbose: options.verbose, color }));
  return !report.valid || (options.strict && report.count('warning')) ? 1 : 0;
}

module.exports = { validate, validateScenarios, formatReport, Report };

if (require.main === module) {
  main(process.argv.slice(2)).then((code) => { process.exitCode = code; }, (e) => {
    console.error(`Error: ${e.message}`);
    process.exitCode = 2;
  });
}

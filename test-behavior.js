/**
 * Scenario-driven misbehaviour for testing how the wallet reacts.
 * Everything is opt-in through `testBehavior` in scenarios.json:
 *
 *   urlScheme        launch link scheme (default "openid4vp")
 *   linkClientId     client_id in the launch link only
 *   clientId         client_id in the launch link AND the request object
 *   requestUri       { status, contentType, body }; without status only the content type changes
 *   requestSignature "broken" corrupts the signature of the request object
 *   registrationCert "badSignature" | "unknownIssuer"
 *   clientMetadata   merged into client_metadata; null removes a member
 *   encryptionCurve  curve of the response encryption key (default "P-256")
 *   responseUri      { status, body } sent to the wallet instead of the server's reply
 */

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const behavior = (scenario) => scenario?.testBehavior || {};
const encode = (obj) => Buffer.from(JSON.stringify(obj)).toString('base64url');

// The server replaces missing files with random bytes, which would make negative tests "pass"
function missingCertFiles(scenario, baseDir) {
  return ['accessCertificate', 'accessPrivateKey', 'registrationCertificate']
    .map(key => scenario?.certs?.[key])
    .filter(file => file && !fs.existsSync(path.resolve(baseDir, file)));
}

function encryptionCurve(scenario) {
  return behavior(scenario).encryptionCurve || 'P-256';
}

function launchUrl(scenario, clientId, requestUri) {
  const b = behavior(scenario);
  const id = b.linkClientId || b.clientId || clientId;
  return `${b.urlScheme || 'openid4vp'}://?client_id=${encodeURIComponent(id)}&request_uri=${encodeURIComponent(requestUri)}`;
}

// Returns true if the request_uri call has been answered here
function replaceRequestUriReply(scenario, res) {
  const reply = behavior(scenario).requestUri;
  if (!reply?.status) return false;
  console.log(`[TEST] request_uri answers with HTTP ${reply.status}`);
  res.status(reply.status).type(reply.contentType || 'application/json').send(reply.body ?? '');
  return true;
}

function requestContentType(scenario) {
  return behavior(scenario).requestUri?.contentType || 'application/oauth-authz-req+jwt';
}

function breakSignature(jwt) {
  const [header, payload, signature] = jwt.split('.');
  const bytes = Buffer.from(signature, 'base64url');
  bytes[bytes.length - 1] ^= 0x01;
  return `${header}.${payload}.${bytes.toString('base64url')}`;
}

// Same content, but signed with the self-signed RP key, so no trust anchor matches
function signAsUnknownIssuer(jwt, privateKey, certBase64) {
  if (!privateKey || !certBase64) {
    throw new Error('unknownIssuer test needs rp-private-key.pem and rp-cert.pem');
  }
  const [headerB64, payloadB64] = jwt.split('.');
  const header = JSON.parse(Buffer.from(headerB64, 'base64url').toString('utf8'));
  for (const key of ['jwk', 'kid', 'x5u', 'x5t', 'x5t#S256']) delete header[key];
  const input = `${encode({ ...header, alg: 'ES256', x5c: [certBase64] })}.${payloadB64}`;
  const signature = crypto.sign('SHA256', Buffer.from(input), { key: privateKey, dsaEncoding: 'ieee-p1363' });
  return `${input}.${signature.toString('base64url')}`;
}

// Modifies the request object before it gets signed
function mutateRequest(scenario, payload, { rpPrivateKey, rpCertBase64 }) {
  const b = behavior(scenario);

  if (b.clientId) {
    payload.client_id = b.clientId;
    payload.iss = b.clientId;
  }

  if (b.clientMetadata && payload.client_metadata) {
    const merged = { ...payload.client_metadata, ...b.clientMetadata };
    for (const key of Object.keys(merged)) {
      if (merged[key] === null) delete merged[key];
    }
    payload.client_metadata = merged;
  }

  if (b.registrationCert) {
    const entry = payload.verifier_info?.[0];
    if (entry?.data?.split('.').length !== 3) {
      throw new Error('registrationCert test needs a registration certificate in JWT form');
    }
    let data;
    if (b.registrationCert === 'badSignature') {
      data = breakSignature(entry.data);
    } else if (b.registrationCert === 'unknownIssuer') {
      data = signAsUnknownIssuer(entry.data, rpPrivateKey, rpCertBase64);
    } else {
      throw new Error(`unknown registrationCert mode: ${b.registrationCert}`);
    }
    // new array: verifier_info points to the server's global certificate list
    payload.verifier_info = [{ ...entry, data }];
  }
}

function finalizeRequest(scenario, signedJwt) {
  return behavior(scenario).requestSignature === 'broken' ? breakSignature(signedJwt) : signedJwt;
}

// Middleware: the presentation is still processed, only the reply to the wallet changes
function replaceResponseUriReply(getScenario) {
  return (req, res, next) => {
    const reply = behavior(getScenario()).responseUri;
    if (reply) {
      const json = res.json.bind(res);
      res.json = (original) => {
        console.log(`[TEST] response_uri: replacing ${JSON.stringify(original)} with test reply`);
        res.status(reply.status || 200);
        return json(reply.body ?? {});
      };
    }
    next();
  };
}

module.exports = {
  missingCertFiles,
  encryptionCurve,
  launchUrl,
  replaceRequestUriReply,
  requestContentType,
  mutateRequest,
  finalizeRequest,
  replaceResponseUriReply
};

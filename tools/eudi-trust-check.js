'use strict';
/**
 * Trust related checks: access certificate (WRPAC), certificate chains, CRL,
 * registration certificate (WRPRC), Token Status List and over-asking.
 */
const zlib = require('zlib');
const x = require('./eudi-x509');
const { pathText } = require('./eudi-dcql-check');

const RC = 'ETSI TS 119 475';
const AC = 'ETSI TS 119 411-8';
const DE_FLOW = 'German wallet architecture, PID presentation step 13';
const WRPAC_POLICIES = ['0.4.0.194118.1.1', '0.4.0.194118.1.2', '0.4.0.194118.1.3', '0.4.0.194118.1.4'];
const isObj = x.isPlainObject;
const iso = (d) => d.toISOString().replace('.000Z', 'Z');

// ------------------------------------------------------------ certificates -----

function checkAccessCert(cert, r, now) {
  const at = 'header.x5c[0]';
  r.facts.accessCertificate = {
    subject: cert.subjectText,
    issuer: cert.issuerText,
    notBefore: iso(cert.notBefore),
    notAfter: iso(cert.notAfter),
    crl: cert.crlUrls,
    policies: cert.policies,
  };
  if (now < cert.notBefore) r.error('ETSI', 'AC-NOT-YET-VALID', `access certificate is not valid before ${iso(cert.notBefore)}`, { at, ref: 'RFC 5280' });
  else if (now > cert.notAfter) r.error('ETSI', 'AC-EXPIRED', `access certificate expired ${iso(cert.notAfter)}`, { at, ref: 'RFC 5280' });
  else {
    r.ok('ETSI', 'AC-VALIDITY', 'access certificate is within its validity period');
    const days = Math.floor((cert.notAfter - now) / 864e5);
    if (days < 30) r.warn('ETSI', 'AC-EXPIRES-SOON', `access certificate expires in ${days} days`, { at });
  }
  if (cert.isCA) r.error('ETSI', 'AC-IS-CA', 'the request signing certificate is a CA certificate', { at, ref: AC });
  if (!cert.keyUsage) r.warn('ETSI', 'AC-KEYUSAGE', 'no keyUsage extension', { at, ref: 'ETSI EN 319 412-2/-3' });
  else if (!cert.keyUsage.includes('digitalSignature')) {
    const commitmentOnly = cert.keyUsage.includes('contentCommitment');
    r[commitmentOnly ? 'warn' : 'error']('ETSI', 'AC-KEYUSAGE', `keyUsage [${cert.keyUsage.join(', ')}] lacks digitalSignature`, { at, ref: 'RFC 5280 §4.2.1.3' });
  }
  if (cert.unknownCritical.length) r.warn('ETSI', 'AC-CRITICAL-EXT', `unrecognised critical extensions: ${cert.unknownCritical.join(', ')}`, { at, ref: 'RFC 5280 §4.2' });
  if (/^1\.2\.840\.(113549\.1\.1\.5|10045\.4\.1)$/.test(cert.sigAlgOid)) r.error('ETSI', 'AC-SHA1', 'access certificate is signed with SHA-1', { at });
  if (!cert.crlUrls.length) r.warn('DE', 'AC-NO-CRL', 'no CRL distribution point; the German wallet checks revocation of the access certificate by CRL', { at, ref: DE_FLOW });
  if (!cert.selfSigned && !cert.aki) r.warn('ETSI', 'AC-AKI', 'no authorityKeyIdentifier extension', { at, ref: 'RFC 5280 §4.2.1.1' });
  if (!cert.subject.organizationIdentifier && !cert.subject.serialNumber) {
    r.warn('ETSI', 'AC-IDENTIFIER', 'subject has neither organizationIdentifier (legal person) nor serialNumber (natural person), so it cannot be linked to a registration', { at, ref: `${AC} GEN-6.6.1-05` });
  }
  if (!cert.policies.some((p) => WRPAC_POLICIES.includes(p))) {
    r.info('ETSI', 'AC-POLICY', `no ETSI access certificate policy OID (0.4.0.194118.1.x); found: ${cert.policies.join(', ') || 'none'} (a provider specific OID is permitted)`, { at, ref: `${AC} GEN-6.6.1-03` });
  }
  if (!cert.san.some((s) => ['uri', 'email', 'otherName'].includes(s.type))) r.warn('ETSI', 'AC-SAN', 'no contact information (URI, e-mail or phone) in subjectAltName', { at, ref: `${AC} GEN-6.6.1-07` });
}

function checkChain(certs, anchors, r, now, { code, label, at, option }) {
  for (let i = 0; i + 1 < certs.length; i++) {
    if (!x.issuedBy(certs[i], certs[i + 1])) r.error('OID4VP', `${code}-ORDER`, `${label}: x5c[${i}] is not signed by x5c[${i + 1}] (order must be leaf first, each followed by its issuer)`, { at, ref: 'RFC 7515 §4.1.6' });
  }
  if (certs[0].selfSigned) r.error('HAIP', `${code}-SELFSIGNED`, `${label}: the signing certificate is self-signed`, { at, ref: 'HAIP 1.0 §5' });
  if (certs.slice(1).some((c) => c.selfSigned)) r.error('HAIP', `${code}-ANCHOR-IN-X5C`, `${label}: x5c contains a self-signed certificate (the trust anchor must not be included)`, { at, ref: 'HAIP 1.0 §5' });
  if (!anchors.length) {
    r.skip('DE', `${code}-CHAIN`, `${label}: trust chain not validated - pass the root certificate with ${option}`);
    return null;
  }
  const chain = x.buildChain(certs[0], certs.slice(1), anchors, now);
  if (chain.ok) r.ok('DE', `${code}-CHAIN`, `${label}: chains to trust anchor "${chain.path[chain.path.length - 1].subjectText}"`);
  else r.error('DE', `${code}-CHAIN`, `${label}: no valid path to a trust anchor - ${chain.reason}`, { at, ref: DE_FLOW });
  return chain.ok ? chain.path : null;
}

async function checkRevocation(cert, issuerCandidates, r, ctx, { code, label, at }) {
  const issuer = issuerCandidates.find((c) => c !== cert && x.issuedBy(cert, c));
  const crls = ctx.crls.filter((c) => c.issuerDer.equals(cert.issuerDer));
  if (!crls.length && ctx.online && cert.crlUrls.length) {
    for (const url of cert.crlUrls.filter((u) => /^https?:/i.test(u))) {
      try {
        const res = await ctx.fetch(url);
        if (res.status !== 200) throw new Error(`HTTP ${res.status}`);
        crls.push(x.parseCrl(res.body));
        break;
      } catch (e) {
        r.warn('DE', `${code}-CRL-FETCH`, `${label}: CRL ${url} could not be loaded (${e.message})`, { at, ref: DE_FLOW });
      }
    }
  }
  if (!crls.length) {
    r.skip('DE', `${code}-CRL`, `${label}: revocation not checked (${cert.crlUrls.length ? (ctx.online ? 'no CRL available' : 'use --online or --crl') : 'certificate names no CRL'})`);
    return;
  }
  for (const crl of crls) {
    if (!crl.issuerDer.equals(cert.issuerDer)) { r.error('DE', `${code}-CRL-ISSUER`, `${label}: CRL was issued by a different CA than the certificate`, { at }); continue; }
    if (!issuer) r.warn('DE', `${code}-CRL-SIG`, `${label}: CRL signature not verified (issuer certificate unknown, add it to the trust anchors)`, { at });
    else if (!crl.verify(issuer.publicKey)) r.error('DE', `${code}-CRL-SIG`, `${label}: CRL signature is invalid`, { at });
    if (crl.nextUpdate && crl.nextUpdate < ctx.now) r.warn('DE', `${code}-CRL-STALE`, `${label}: CRL is outdated (nextUpdate ${iso(crl.nextUpdate)})`, { at });
    const revokedAt = crl.revoked.get(cert.serialHex);
    if (revokedAt) r.error('DE', `${code}-REVOKED`, `${label}: certificate ${cert.serialHex} was revoked on ${iso(revokedAt)}`, { at, ref: DE_FLOW });
    else r.ok('DE', `${code}-CRL`, `${label}: not listed on the CRL`);
  }
}

// ------------------------------------------------------------ status list ------

async function checkStatusList(status, anchors, r, ctx, at) {
  const ref = 'IETF Token Status List';
  const list = status && status.status_list;
  const idx = list && Number(list.idx);
  if (!isObj(list) || typeof list.uri !== 'string' || !Number.isInteger(idx) || idx < 0) {
    r.error('ETSI', 'RC-STATUS', 'status.status_list with "idx" (non-negative integer) and "uri" is required', { at, ref: `${RC} GEN-6.2.6.1-04` });
    return;
  }
  if (typeof list.idx !== 'number') r.warn('ETSI', 'RC-STATUS-IDX', 'status_list.idx should be a JSON number', { at, ref });
  if (!ctx.online) { r.skip('DE', 'RC-STATUS', `revocation status of the registration certificate not checked (use --online; list: ${list.uri}, idx ${idx})`); return; }
  try {
    const res = await ctx.fetch(list.uri, { headers: { accept: 'application/statuslist+jwt' } });
    if (res.status !== 200) throw new Error(`HTTP ${res.status}`);
    const jws = x.decodeJws(res.body.toString('utf8'));
    const { header, payload } = jws;
    if (header.typ !== 'statuslist+jwt') r.error('DE', 'SL-TYP', `status list token typ is "${header.typ}", expected "statuslist+jwt"`, { at: list.uri, ref });
    if (header.x5c) {
      const { certs, problems } = x.parseX5c(header.x5c);
      problems.forEach((p) => r.error('DE', 'SL-X5C', p, { at: list.uri, ref }));
      if (certs.length) {
        const reason = x.verifyJws(jws, certs[0].publicKey);
        if (reason) r.error('DE', 'SL-SIGNATURE', `status list token: ${reason}`, { at: list.uri, ref });
        if (anchors.length && !x.buildChain(certs[0], certs.slice(1), anchors, ctx.now).ok) r.warn('DE', 'SL-CHAIN', 'status list signer does not chain to the registrar trust anchor', { at: list.uri, ref });
      }
    } else r.warn('DE', 'SL-SIGNATURE', 'status list token has no x5c; signature not verified', { at: list.uri, ref });
    if (payload.sub !== list.uri) r.error('DE', 'SL-SUB', 'status list "sub" does not equal the uri of the reference', { at: list.uri, ref });
    if (payload.exp && payload.exp * 1000 < ctx.now) r.error('DE', 'SL-EXPIRED', 'status list token is expired', { at: list.uri, ref });
    const { bits, lst } = payload.status_list || {};
    if (![1, 2, 4, 8].includes(bits) || typeof lst !== 'string') throw new Error('status_list.bits/lst missing or invalid');
    const bytes = zlib.inflateSync(Buffer.from(lst, 'base64url'), { maxOutputLength: 16 * 1024 * 1024 });
    const byte = bytes[Math.floor((idx * bits) / 8)];
    if (byte === undefined) throw new Error(`index ${idx} is outside the list`);
    const value = (byte >> ((idx * bits) % 8)) & ((1 << bits) - 1);
    if (value === 0) r.ok('DE', 'RC-STATUS', 'registration certificate status is VALID');
    else r.error('DE', 'RC-REVOKED', `registration certificate status is ${value === 1 ? 'INVALID (revoked)' : value === 2 ? 'SUSPENDED' : value}`, { at, ref: DE_FLOW });
  } catch (e) {
    r.error('DE', 'RC-STATUS-FETCH', `status list ${list.uri} could not be evaluated (${e.message})`, { at, ref });
  }
}

// ------------------------------------------------------------ WRPRC ------------

const text = (v) => typeof v === 'string' && v.length > 0;

function checkIdentifierBinding(payload, accessCert, r, at) {
  const ref = `${RC} §5.2.4; developer guide, registrar certificate`;
  const intermediary = payload.intermediary || payload.act;
  const subject = isObj(payload.sub) ? payload.sub.id : payload.sub;
  const bound = intermediary ? (isObj(intermediary.sub) ? intermediary.sub.id : intermediary.sub) : subject;
  if (intermediary) r.info('ETSI', 'RC-INTERMEDIARY', `issued for use through an intermediary: relying party "${subject}", intermediary "${bound}"`, { at, ref });
  if (!accessCert) return;
  const ids = [accessCert.subject.organizationIdentifier, accessCert.subject.serialNumber].filter(Boolean);
  if (!ids.length) { r.error('ETSI', 'RC-BINDING', 'cannot link registration and access certificate: the access certificate has no organizationIdentifier/serialNumber', { at, ref }); return; }
  if (!ids.includes(bound)) {
    r.error('ETSI', 'RC-BINDING', `registration certificate belongs to "${bound}", the access certificate to "${ids.join('" / "')}"`, { at, ref });
  } else r.ok('ETSI', 'RC-BINDING', `registration and access certificate belong to the same party (${bound})`);
}

/** Decodes and checks one registration certificate. Returns its payload or null. */
async function checkRegCert(token, r, ctx, accessCert, at) {
  let jws;
  try { jws = x.decodeJws(token); } catch (e) {
    r.error('ETSI', 'RC-FORMAT', `registration certificate is not a JWT: ${e.message}`, { at, ref: RC });
    return null;
  }
  const { header, payload } = jws;
  const E = (code, msg, ref = RC) => r.error('ETSI', code, msg, { at, ref });
  const W = (code, msg, ref = RC) => r.warn('ETSI', code, msg, { at, ref });
  jws.duplicates.forEach((k) => E('RC-DUPLICATE', `duplicate JSON member ${k}`, 'RFC 7519 §4'));

  if (header.typ !== 'rc-wrp+jwt') E('RC-TYP', `header typ is ${JSON.stringify(header.typ)}, expected "rc-wrp+jwt"`, `${RC} GEN-5.2.2-01`);
  let certs = [];
  if (!header.alg || header.alg === 'none' || /^HS/.test(header.alg)) E('RC-ALG', `header alg "${header.alg}" is not an asymmetric signature algorithm`);
  if (!header.x5c) E('RC-X5C', 'header x5c is missing, the signature cannot be verified', `${RC} GEN-5.2.2-01`);
  else {
    const parsed = x.parseX5c(header.x5c);
    parsed.problems.forEach((p) => E('RC-X5C', p, 'RFC 7515 §4.1.6'));
    certs = parsed.certs;
  }
  if (certs.length) {
    const reason = x.verifyJws(jws, certs[0].publicKey);
    if (reason) E('RC-SIGNATURE', `signature: ${reason}`, DE_FLOW);
    else r.ok('ETSI', 'RC-SIGNATURE', 'registration certificate signature verifies');
    if (ctx.now < certs[0].notBefore || ctx.now > certs[0].notAfter) E('RC-SIGNER-VALIDITY', 'the certificate that signed the registration certificate is expired or not yet valid', 'RFC 5280');
    // Trust anchors are frequently part of x5c here; that is allowed for WRPRC.
    if (!ctx.regAnchors.length) r.skip('DE', 'RC-CHAIN', 'registrar trust chain not validated - pass the root certificate with --reg-trust-anchor');
    else {
      const chain = x.buildChain(certs[0], certs.slice(1), ctx.regAnchors, ctx.now);
      if (chain.ok) r.ok('DE', 'RC-CHAIN', 'registration certificate chains to the registrar trust anchor');
      else r.error('DE', 'RC-CHAIN', `no valid path to the registrar trust anchor - ${chain.reason}`, { at, ref: DE_FLOW });
    }
  }

  // ---- times
  const now = Math.floor(ctx.now / 1000);
  if (!Number.isInteger(payload.iat)) E('RC-IAT', '"iat" is required (seconds since epoch)', `${RC} table 7`);
  else if (payload.iat > now + 60) W('RC-IAT-FUTURE', '"iat" lies in the future');
  if (payload.nbf !== undefined && !(payload.nbf <= now + 60)) E('RC-NBF', `not valid before ${x.isoSeconds(payload.nbf)}`, 'RFC 7519 §4.1.5');
  if (payload.exp === undefined) W('RC-EXP-MISSING', 'no "exp" claim', `${RC} GEN-5.2.4-08`);
  else if (typeof payload.exp !== 'number') E('RC-EXP-TYPE', '"exp" must be a number (seconds since epoch)', 'RFC 7519 §2');
  else if (payload.exp <= now) E('RC-EXPIRED', `registration certificate expired ${x.isoSeconds(payload.exp)}`, 'RFC 7519 §4.1.4');
  else if (Number.isInteger(payload.iat) && payload.exp - payload.iat > 366 * 86400) W('RC-LIFETIME', 'lifetime exceeds 12 months', `${RC} GEN-5.2.4-08`);

  // ---- identity and descriptive claims
  const subject = isObj(payload.sub) ? payload.sub.id : payload.sub;
  if (!text(subject)) E('RC-SUB', '"sub" (registered identifier of the relying party) is required', `${RC} GEN-5.2.4-02`);
  const missing = ['name', 'country', 'registry_uri', 'entitlements', 'privacy_policy', 'info_uri', 'policy_id', 'certificate_policy']
    .filter((k) => payload[k] === undefined);
  if (!payload.srv_description && !payload.service) missing.push('srv_description');
  if (!payload.supervisory_authority && !payload.dpa) missing.push('supervisory_authority');
  if (missing.length) W('RC-CLAIMS-MISSING', `claims required by ${RC} are missing: ${missing.join(', ')}`, `${RC} table 7`);
  const entitlements = Array.isArray(payload.entitlements) ? payload.entitlements : [];
  if (payload.entitlements !== undefined && !entitlements.some((e) => /^https:\/\/uri\.etsi\.org\/19475\/Entitlement\//.test(e) || /^0\.4\.0\.19475\.1\./.test(e))) {
    W('RC-ENTITLEMENT', 'no entitlement from ETSI TS 119 475 annex A.2', `${RC} GEN-5.2.4-03`);
  }
  if (entitlements.some((e) => /Service_Provider$/.test(e))) {
    if (!Array.isArray(payload.purpose) || !payload.purpose.length) W('RC-PURPOSE', 'service providers need "purpose"', `${RC} GEN-5.2.4-06`);
  }
  if (Array.isArray(payload.purpose) && !payload.purpose.every((p) => isObj(p) && text(p.lang) && (text(p.value) || text(p.content)))) {
    W('RC-PURPOSE', '"purpose" entries should be {lang, value}', `${RC} table 9`);
  }

  // ---- registered credentials
  if (!Array.isArray(payload.credentials) || !payload.credentials.length) {
    E('RC-CREDENTIALS', '"credentials" is missing or empty: nothing is registered that could be requested', `${RC} table 9`);
  } else {
    payload.credentials.forEach((c, i) => {
      const where = `credentials[${i}]`;
      if (!isObj(c) || !text(c.format) || !isObj(c.meta)) { E('RC-CREDENTIAL', `${where} needs "format" and "meta"`, `${RC} table 9`); return; }
      if (c.claim === undefined && c.claims !== undefined) W('RC-CLAIM-NAME', `${where} uses "claims"; ${RC} names the member "claim"`, `${RC} table 9`);
      const list = c.claim !== undefined ? c.claim : c.claims;
      if (list === undefined) r.info('ETSI', 'RC-ALL-CLAIMS', `${where} lists no claims, so all claims of this credential are registered`, { at, ref: `${RC} table 9` });
      else if (!Array.isArray(list) || !list.every((e) => isObj(e) && Array.isArray(e.path) && e.path.length)) E('RC-CLAIM', `${where}.claim must be an array of {path: [...]}`, `${RC} table 9`);
    });
  }

  checkIdentifierBinding(payload, accessCert, r, at);
  if (payload.status === undefined) W('RC-STATUS-MISSING', 'no "status" claim: revocation cannot be checked', `${RC} GEN-6.2.6.1-04`);
  else await checkStatusList(payload.status, ctx.regAnchors, r, ctx, at);

  r.facts.registrationCertificates = (r.facts.registrationCertificates || []).concat({
    name: payload.name || payload.sub_ln || null,
    sub: subject || null,
    expires: payload.exp ? x.isoSeconds(payload.exp) : null,
  });
  return payload;
}

// ------------------------------------------------------------ over-asking ------

/** How does a registered path cover a requested path? 'exact' | 'parent' | null */
function covers(registered, requested) {
  if (!Array.isArray(registered) || registered.length > requested.length) return null;
  const matches = registered.every((part, i) => part === requested[i] || (part === null && typeof requested[i] === 'number'));
  if (!matches) return null;
  return registered.length === requested.length ? 'exact' : 'parent';
}

function registeredTypes(entry) {
  const meta = entry.meta || {};
  if (entry.format === 'mso_mdoc') return [].concat(meta.doctype_value || meta.doctype_values || []);
  return [].concat(meta.vct_values || meta.vct || []);
}

/**
 * @param model      normalised DCQL query
 * @param regCerts   [{payload, credentialIds}]
 */
function checkOverAsking(model, regCerts, r) {
  const ref = `${RC} table 9; PID verifier guidelines V-08`;
  for (const cred of model.credentials) {
    const at = `dcql_query.credentials[${cred.id}]`;
    const entries = regCerts
      .filter((rc) => !rc.credentialIds || rc.credentialIds.includes(cred.id))
      .flatMap((rc) => (Array.isArray(rc.payload.credentials) ? rc.payload.credentials : []))
      .filter(isObj);
    let ok = true;
    for (const type of cred.types) {
      const registered = entries.filter((e) => e.format === cred.format && registeredTypes(e).includes(type));
      if (!registered.length) {
        r.error('DE', 'OVERASK-CREDENTIAL', `over-asking: ${cred.format} "${type}" is not in the registration certificate`, { at, ref });
        ok = false;
        continue;
      }
      if (registered.some((e) => e.claim === undefined && e.claims === undefined)) continue;
      const paths = registered.flatMap((e) => [].concat(e.claim || e.claims || [])).map((c) => c && c.path);
      for (const { path } of cred.claims) {
        const how = paths.map((p) => covers(p, path));
        if (how.includes('exact')) continue;
        if (how.includes('parent')) r.warn('DE', 'OVERASK-PARENT', `${pathText(path)} is only covered by a registered parent claim; wallets may treat this differently`, { at, ref });
        else {
          r.error('DE', 'OVERASK-CLAIM', `over-asking: ${pathText(path)} of "${type}" is not registered`, { at, ref });
          ok = false;
        }
      }
    }
    if (ok && cred.types.length) r.ok('DE', 'OVERASK', `"${cred.id}": requested data is covered by the registration`);
  }
}

module.exports = { checkAccessCert, checkChain, checkRevocation, checkRegCert, checkOverAsking, checkStatusList };

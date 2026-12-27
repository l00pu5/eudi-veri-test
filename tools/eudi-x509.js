'use strict';
/**
 * Small, dependency-free helpers for the presentation request validator:
 * DER/X.509/CRL parsing, JWS decoding and signature verification, chain building.
 */
const crypto = require('crypto');

// ---------------------------------------------------------------- DER ----------

function readTlv(buf, off = 0) {
  if (off + 2 > buf.length) throw new Error('truncated DER');
  const tag = buf[off];
  let len = buf[off + 1];
  let hdr = 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n === 0 || n > 4) throw new Error('unsupported DER length');
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + buf[off + 2 + i];
    hdr += n;
  }
  const end = off + hdr + len;
  if (end > buf.length) throw new Error('DER length exceeds buffer');
  return { tag, value: buf.subarray(off + hdr, end), raw: buf.subarray(off, end), end };
}

function children(node) {
  const out = [];
  for (let off = 0; off < node.value.length;) {
    const c = readTlv(node.value, off);
    out.push(c);
    off = c.end;
  }
  return out;
}

function decodeOid(v) {
  const out = [];
  let n = 0;
  for (const byte of v) {
    n = n * 128 + (byte & 0x7f);
    if (byte & 0x80) continue;
    if (out.length === 0) {
      const first = n < 80 ? Math.floor(n / 40) : 2;
      out.push(first, n - first * 40);
    } else out.push(n);
    n = 0;
  }
  return out.join('.');
}

function decodeString(node) {
  if (node.tag === 0x1e) return Buffer.from(node.value).swap16().toString('utf16le');
  if (node.tag === 0x14) return node.value.toString('latin1');
  return node.value.toString('utf8');
}

function decodeTime(node) {
  let s = node.value.toString('ascii');
  if (node.tag === 0x17) s = (Number(s.slice(0, 2)) < 50 ? '20' : '19') + s;
  const m = s.match(/^(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)?/);
  if (!m) throw new Error(`invalid time "${s}"`);
  return new Date(Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +(m[6] || 0)));
}

const hexSerial = (buf) => buf.toString('hex').replace(/^0+/, '').toUpperCase();

// ---------------------------------------------------------------- PEM ----------

function pemOrDerToDers(input) {
  const text = input.toString('latin1');
  if (!text.includes('-----BEGIN')) return [Buffer.from(input)];
  const out = [];
  const re = /-----BEGIN ([A-Z0-9 ]+)-----([\s\S]*?)-----END \1-----/g;
  let m;
  while ((m = re.exec(text))) {
    if (/PRIVATE KEY/.test(m[1])) continue;
    out.push(Buffer.from(m[2].replace(/\s+/g, ''), 'base64'));
  }
  return out;
}

// ---------------------------------------------------------------- X.509 --------

const NAME_OIDS = {
  '2.5.4.3': 'CN', '2.5.4.4': 'surname', '2.5.4.5': 'serialNumber', '2.5.4.6': 'C', '2.5.4.7': 'L',
  '2.5.4.8': 'ST', '2.5.4.10': 'O', '2.5.4.11': 'OU', '2.5.4.42': 'givenName', '2.5.4.97': 'organizationIdentifier',
};
const KEY_USAGE_BITS = ['digitalSignature', 'contentCommitment', 'keyEncipherment', 'dataEncipherment',
  'keyAgreement', 'keyCertSign', 'cRLSign', 'encipherOnly', 'decipherOnly'];

function parseName(node) {
  const attrs = {};
  for (const rdn of children(node)) {
    for (const atv of children(rdn)) {
      const [type, value] = children(atv);
      const oid = decodeOid(type.value);
      attrs[NAME_OIDS[oid] || oid] = decodeString(value);
    }
  }
  return attrs;
}

const nameText = (n) => Object.entries(n).map(([k, v]) => `${k}=${v}`).join(', ');

function collectUris(node, out = []) {
  if (node.tag === 0x86) out.push(node.value.toString('ascii'));
  else if (node.tag & 0x20) for (const c of children(node)) collectUris(c, out);
  return out;
}

function parseCertificate(der) {
  const x509 = new crypto.X509Certificate(der);
  const raw = x509.raw;
  const [tbs, sigAlg] = children(readTlv(raw));
  const t = children(tbs);
  let i = t[0].tag === 0xa0 ? 1 : 0;
  const serial = t[i++];
  i++; // signature algorithm
  const issuerNode = t[i++];
  const validity = children(t[i++]);
  const subjectNode = t[i++];

  const cert = {
    raw,
    x509,
    publicKey: x509.publicKey,
    serialHex: hexSerial(serial.value),
    sigAlgOid: decodeOid(children(sigAlg)[0].value),
    issuerDer: issuerNode.raw,
    subjectDer: subjectNode.raw,
    issuer: parseName(issuerNode),
    subject: parseName(subjectNode),
    notBefore: decodeTime(validity[0]),
    notAfter: decodeTime(validity[1]),
    isCA: false,
    keyUsage: null,
    eku: [],
    crlUrls: [],
    ocspUrls: [],
    policies: [],
    san: [],
    aki: null,
    ski: null,
    unknownCritical: [],
  };
  cert.subjectText = nameText(cert.subject);
  cert.issuerText = nameText(cert.issuer);

  const extWrapper = t.slice(i).find((n) => n.tag === 0xa3);
  const exts = extWrapper ? children(children(extWrapper)[0]) : [];
  for (const ext of exts) {
    const parts = children(ext);
    const oid = decodeOid(parts[0].value);
    const critical = parts.length === 3 && parts[1].value[0] !== 0;
    const body = readTlv(parts[parts.length - 1].value);
    switch (oid) {
      case '2.5.29.15': {
        cert.keyUsage = KEY_USAGE_BITS.filter((_, bit) => {
          const byte = body.value[1 + (bit >> 3)];
          return byte !== undefined && (byte & (0x80 >> (bit % 8)));
        });
        break;
      }
      case '2.5.29.19': {
        const c = children(body);
        cert.isCA = c.length > 0 && c[0].tag === 0x01 && c[0].value[0] !== 0;
        break;
      }
      case '2.5.29.37': cert.eku = children(body).map((n) => decodeOid(n.value)); break;
      case '2.5.29.31': cert.crlUrls = collectUris(body); break;
      case '2.5.29.35': {
        const k = children(body).find((n) => n.tag === 0x80);
        cert.aki = k ? k.value.toString('base64url') : null;
        break;
      }
      case '2.5.29.14': cert.ski = body.value.toString('base64url'); break;
      case '2.5.29.32': cert.policies = children(body).map((p) => decodeOid(children(p)[0].value)); break;
      case '2.5.29.17': {
        for (const gn of children(body)) {
          if (gn.tag === 0x81) cert.san.push({ type: 'email', value: gn.value.toString() });
          else if (gn.tag === 0x82) cert.san.push({ type: 'dns', value: gn.value.toString() });
          else if (gn.tag === 0x86) cert.san.push({ type: 'uri', value: gn.value.toString() });
          else if (gn.tag === 0xa0) cert.san.push({ type: 'otherName', value: decodeOid(children(gn)[0].value) });
          else cert.san.push({ type: 'other', value: gn.value.toString('hex') });
        }
        break;
      }
      case '1.3.6.1.5.5.7.1.1': {
        for (const ad of children(body)) {
          const [method, location] = children(ad);
          if (decodeOid(method.value) === '1.3.6.1.5.5.7.48.1') collectUris(location, cert.ocspUrls);
        }
        break;
      }
      default:
        if (critical) cert.unknownCritical.push(oid);
    }
  }
  cert.selfIssued = cert.issuerDer.equals(cert.subjectDer);
  cert.selfSigned = cert.selfIssued && safeVerify(cert, cert);
  return cert;
}

function safeVerify(child, parent) {
  try { return child.x509.verify(parent.publicKey); } catch { return false; }
}

const issuedBy = (child, parent) => child.issuerDer.equals(parent.subjectDer) && safeVerify(child, parent);

/** Builds a path leaf -> ... -> trust anchor. */
function buildChain(leaf, intermediates, anchors, now) {
  const path = [leaf];
  let current = leaf;
  const inValidity = (c) => now >= c.notBefore && now <= c.notAfter;
  for (let depth = 0; depth < 10; depth++) {
    if (anchors.some((a) => a.raw.equals(current.raw))) return { ok: true, path };
    const anchor = anchors.find((a) => issuedBy(current, a));
    if (anchor) {
      path.push(anchor);
      if (!inValidity(anchor)) return { ok: false, path, reason: `trust anchor "${anchor.subjectText}" is expired or not yet valid` };
      return { ok: true, path };
    }
    const next = intermediates.find((c) => !path.includes(c) && issuedBy(current, c));
    if (!next) return { ok: false, path, reason: `no issuer certificate found for "${current.subjectText}" (issuer: "${current.issuerText}")` };
    if (!next.isCA) return { ok: false, path, reason: `issuer "${next.subjectText}" is not a CA certificate` };
    if (next.keyUsage && !next.keyUsage.includes('keyCertSign')) return { ok: false, path, reason: `issuer "${next.subjectText}" lacks keyCertSign` };
    if (!inValidity(next)) return { ok: false, path, reason: `intermediate "${next.subjectText}" is expired or not yet valid` };
    path.push(next);
    current = next;
  }
  return { ok: false, path, reason: 'certificate chain too long' };
}

// ---------------------------------------------------------------- CRL ----------

const SIG_ALGS = {
  '1.2.840.10045.4.1': { hash: 'sha1' },
  '1.2.840.10045.4.3.2': { hash: 'sha256' },
  '1.2.840.10045.4.3.3': { hash: 'sha384' },
  '1.2.840.10045.4.3.4': { hash: 'sha512' },
  '1.2.840.113549.1.1.5': { hash: 'sha1' },
  '1.2.840.113549.1.1.11': { hash: 'sha256' },
  '1.2.840.113549.1.1.12': { hash: 'sha384' },
  '1.2.840.113549.1.1.13': { hash: 'sha512' },
  '1.2.840.113549.1.1.10': { hash: 'sha256', pss: true },
  '1.3.101.112': { hash: null },
};

function parseCrl(input) {
  const der = pemOrDerToDers(input)[0];
  const [tbs, sigAlg, sig] = children(readTlv(der));
  const t = children(tbs);
  let i = t[0].tag === 0x02 ? 1 : 0;
  i++; // signature algorithm
  const issuer = t[i++];
  const thisUpdate = decodeTime(t[i++]);
  let nextUpdate = null;
  if (t[i] && (t[i].tag === 0x17 || t[i].tag === 0x18)) nextUpdate = decodeTime(t[i++]);
  const revoked = new Map();
  if (t[i] && t[i].tag === 0x30) {
    for (const entry of children(t[i])) {
      const [serial, date] = children(entry);
      revoked.set(hexSerial(serial.value), decodeTime(date));
    }
  }
  const alg = SIG_ALGS[decodeOid(children(sigAlg)[0].value)];
  return {
    issuerDer: issuer.raw,
    thisUpdate,
    nextUpdate,
    revoked,
    verify(publicKey) {
      if (!alg) return false;
      const key = alg.pss ? { key: publicKey, padding: crypto.constants.RSA_PKCS1_PSS_PADDING } : publicKey;
      try { return crypto.verify(alg.hash, tbs.raw, key, sig.value.subarray(1)); } catch { return false; }
    },
  };
}

// ---------------------------------------------------------------- JWS ----------

/** Returns duplicated member names of any object in a (syntactically valid) JSON text. */
function duplicateKeys(text) {
  const dups = [];
  const stack = [];
  let expectKey = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c === '"') {
      let j = i + 1;
      while (text[j] !== '"') j += text[j] === '\\' ? 2 : 1;
      const set = stack[stack.length - 1];
      if (expectKey && set) {
        const key = JSON.parse(text.slice(i, j + 1));
        if (set.has(key)) dups.push(key);
        set.add(key);
        expectKey = false;
      }
      i = j;
    } else if (c === '{') { stack.push(new Set()); expectKey = true; }
    else if (c === '[') { stack.push(null); expectKey = false; }
    else if (c === '}' || c === ']') { stack.pop(); expectKey = false; }
    else if (c === ',') expectKey = !!stack[stack.length - 1];
  }
  return dups;
}

const isPlainObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);

/**
 * JSON.parse for untrusted input: a member called "toString" or "valueOf" must not
 * make the validator throw when the object shows up in a message.
 */
function parseJson(text) {
  return JSON.parse(text, (key, value) => {
    if (value !== null && typeof value === 'object' && (Object.hasOwn(value, 'toString') || Object.hasOwn(value, 'valueOf'))) {
      Object.defineProperty(value, Symbol.toPrimitive, { value: () => '[object]' });
    }
    return value;
  });
}

/** ISO date of a NumericDate claim; never throws on nonsense values. */
function isoSeconds(seconds) {
  const d = new Date(Number(seconds) * 1000);
  return Number.isNaN(d.getTime()) ? JSON.stringify(seconds) : d.toISOString().replace('.000Z', 'Z');
}

function decodeJws(token) {
  const parts = String(token).trim().split('.');
  if (parts.length !== 3) throw new Error(`expected 3 dot-separated parts (JWS compact), found ${parts.length}`);
  const names = ['header', 'payload', 'signature'];
  parts.forEach((p, i) => {
    if (!/^[A-Za-z0-9_-]*$/.test(p)) throw new Error(`${names[i]} is not unpadded base64url`);
  });
  const out = { duplicates: [] };
  for (const [i, name] of ['header', 'payload'].entries()) {
    const text = new TextDecoder('utf-8', { fatal: true }).decode(Buffer.from(parts[i], 'base64url'));
    out[name] = parseJson(text);
    if (!isPlainObject(out[name])) throw new Error(`${name} is not a JSON object`);
    out.duplicates.push(...duplicateKeys(text).map((k) => `${name}.${k}`));
  }
  out.signingInput = Buffer.from(`${parts[0]}.${parts[1]}`);
  out.signature = Buffer.from(parts[2], 'base64url');
  return out;
}

const EC_ALGS = { ES256: ['sha256', 'prime256v1', 64], ES384: ['sha384', 'secp384r1', 96], ES512: ['sha512', 'secp521r1', 132] };

/** Returns null if the signature verifies, otherwise the reason it does not. */
function verifyJws(jws, publicKey) {
  const { alg } = jws.header;
  const type = publicKey.asymmetricKeyType;
  if (Object.hasOwn(EC_ALGS, alg)) {
    const [hash, curve, length] = EC_ALGS[alg];
    if (type !== 'ec' || publicKey.asymmetricKeyDetails.namedCurve !== curve) return `alg ${alg} does not match the certificate key (${type} ${publicKey.asymmetricKeyDetails?.namedCurve || ''})`;
    if (jws.signature.length !== length) return `signature must be ${length} bytes (raw R||S) for ${alg}, got ${jws.signature.length}${jws.signature[0] === 0x30 ? ' - it looks DER encoded' : ''}`;
    return crypto.verify(hash, jws.signingInput, { key: publicKey, dsaEncoding: 'ieee-p1363' }, jws.signature) ? null : 'signature does not verify';
  }
  const rsa = /^(RS|PS)(256|384|512)$/.exec(alg);
  if (rsa) {
    if (type !== 'rsa' && type !== 'rsa-pss') return `alg ${alg} needs an RSA key, certificate has ${type}`;
    const key = rsa[1] === 'PS' ? { key: publicKey, padding: crypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: crypto.constants.RSA_PSS_SALTLEN_DIGEST } : publicKey;
    return crypto.verify(`sha${rsa[2]}`, jws.signingInput, key, jws.signature) ? null : 'signature does not verify';
  }
  if (alg === 'EdDSA' || alg === 'Ed25519') {
    if (type !== 'ed25519') return `alg ${alg} needs an Ed25519 key, certificate has ${type}`;
    return crypto.verify(null, jws.signingInput, publicKey, jws.signature) ? null : 'signature does not verify';
  }
  return `unsupported signature algorithm "${alg}"`;
}

/** Parses an x5c header. Returns { certs, problems }. */
function parseX5c(x5c) {
  const problems = [];
  const certs = [];
  if (!Array.isArray(x5c) || x5c.length === 0) return { certs, problems: ['x5c must be a non-empty array'] };
  x5c.forEach((entry, i) => {
    if (typeof entry !== 'string' || !entry) { problems.push(`x5c[${i}] is not a string`); return; }
    if (/-----BEGIN/.test(entry)) problems.push(`x5c[${i}] contains PEM armour; only the base64 DER is allowed`);
    else if (!/^[A-Za-z0-9+/]+={0,2}$/.test(entry)) problems.push(`x5c[${i}] is not standard base64 (base64url or whitespace is not allowed)`);
    try {
      const der = pemOrDerToDers(/-----BEGIN/.test(entry) ? Buffer.from(entry) : Buffer.from(entry, 'base64'))[0];
      certs.push(parseCertificate(der));
    } catch (e) {
      problems.push(`x5c[${i}] is not a parsable X.509 certificate (${e.message})`);
    }
  });
  return { certs, problems };
}

module.exports = {
  readTlv, children, decodeOid, pemOrDerToDers, parseCertificate, parseCrl, parseX5c,
  buildChain, issuedBy, decodeJws, verifyJws, duplicateKeys, isPlainObject, isoSeconds, parseJson,
};

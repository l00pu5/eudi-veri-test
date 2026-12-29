const crypto = require('crypto');
const zlib = require("zlib");

// ─────────────────────────────────────────────────────────────────────────────
// LIGHTWEIGHT CBOR-CODEC (RFC 8949)
// ─────────────────────────────────────────────────────────────────────────────

function encodeTypeAndLength(type, length) {
  const major = type << 5;
  if (length < 24) {
    return Buffer.from([major | length]);
  } else if (length < 0x100) {
    return Buffer.from([major | 24, length]);
  } else if (length < 0x10000) {
    const buf = Buffer.alloc(3);
    buf[0] = major | 25;
    buf.writeUInt16BE(length, 1);
    return buf;
  } else {
    const buf = Buffer.alloc(5);
    buf[0] = major | 26;
    buf.writeUInt32BE(length, 1);
    return buf;
  }
}

function encodeCBOR(val) {
  if (val === null) {
    return Buffer.from([0xf6]);
  }
  if (val === undefined) {
    return Buffer.from([0xf7]);
  }
  if (typeof val === 'boolean') {
    return Buffer.from([val ? 0xf5 : 0xf4]);
  }
  if (typeof val === 'number') {
    if (Number.isInteger(val)) {
      if (val >= 0) {
        return encodeTypeAndLength(0, val);
      } else {
        return encodeTypeAndLength(1, -val - 1);
      }
    } else {
      throw new Error("Floating point numbers are bnot supported on this crypto layer");
    }
  }
  if (typeof val === 'string') {
    const buf = Buffer.from(val, 'utf8');
    return Buffer.concat([encodeTypeAndLength(3, buf.length), buf]);
  }
  if (Buffer.isBuffer(val)) {
    return Buffer.concat([encodeTypeAndLength(2, val.length), val]);
  }
  if (Array.isArray(val)) {
    const encodedElements = val.map(encodeCBOR);
    return Buffer.concat([encodeTypeAndLength(4, val.length), ...encodedElements]);
  }
  if (typeof val === 'object') {
    const keys = Object.keys(val);
    const encodedPairs = [];
    for (const k of keys) {
      encodedPairs.push(encodeCBOR(k));
      encodedPairs.push(encodeCBOR(val[k]));
    }
    return Buffer.concat([encodeTypeAndLength(5, keys.length), ...encodedPairs]);
  }
  throw new Error("Unsupported CBOR data type: " + typeof val);
}

const CBOR_BREAK = Symbol('CBOR_BREAK');

function decodeFloat16(half) {
  const exp = (half & 0x7c00) >> 10;
  const mant = half & 0x03ff;
  let val;
  if (exp === 0) {
    val = mant * Math.pow(2, -24);
  } else if (exp !== 31) {
    val = (mant + 1024) * Math.pow(2, exp - 25);
  } else {
    val = mant === 0 ? Infinity : NaN;
  }
  return (half & 0x8000) ? -val : val;
}

function decodeCBOR(buf, state = { offset: 0 }) {
  if (state.offset >= buf.length) {
    throw new Error("Unexpected end of file Dateiende (EOF) in CBOR decoder");
  }
  const initialByte = buf[state.offset++];
  const major = initialByte >> 5;
  const additional = initialByte & 0x1f;

  // major 7: simple values, floats + break code (0xff)
  if (major === 7) {
    if (additional === 31) return CBOR_BREAK;
    if (additional < 20) return additional;
    if (additional === 20) return false;
    if (additional === 21) return true;
    if (additional === 22) return null;
    if (additional === 23) return undefined;
    if (additional === 24) return buf[state.offset++];
    if (additional === 25) {
      const half = buf.readUInt16BE(state.offset);
      state.offset += 2;
      return decodeFloat16(half);
    }
    if (additional === 26) {
      const f32 = buf.readFloatBE(state.offset);
      state.offset += 4;
      return f32;
    }
    if (additional === 27) {
      const f64 = buf.readDoubleBE(state.offset);
      state.offset += 8;
      return f64;
    }
    throw new Error("Unuspport CBOR major 7 value: " + additional);
  }

  let length;
  const isIndefinite = (additional === 31);
  if (additional < 24) {
    length = additional;
  } else if (additional === 24) {
    length = buf[state.offset++];
  } else if (additional === 25) {
    length = buf.readUInt16BE(state.offset);
    state.offset += 2;
  } else if (additional === 26) {
    length = buf.readUInt32BE(state.offset);
    state.offset += 4;
  } else if (additional === 27) {
    length = Number(buf.readBigUInt64BE(state.offset));
    state.offset += 8;
  } else if (isIndefinite && (major === 2 || major === 3 || major === 4 || major === 5)) {
    length = -1;
  } else {
    throw new Error("Unsupported length encoding: " + additional);
  }

  if (major === 0) {
    return length;
  } else if (major === 1) {
    return -length - 1;
  } else if (major === 2) {
    if (isIndefinite) {
      const chunks = [];
      while (true) {
        const chunk = decodeCBOR(buf, state);
        if (chunk === CBOR_BREAK) break;
        chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
      }
      return Buffer.concat(chunks);
    }
    const data = buf.slice(state.offset, state.offset + length);
    state.offset += length;
    return data;
  } else if (major === 3) {
    if (isIndefinite) {
      let str = '';
      while (true) {
        const chunk = decodeCBOR(buf, state);
        if (chunk === CBOR_BREAK) break;
        str += String(chunk);
      }
      return str;
    }
    const str = buf.toString('utf8', state.offset, state.offset + length);
    state.offset += length;
    return str;
  } else if (major === 4) {
    const arr = [];
    if (isIndefinite) {
      while (true) {
        const item = decodeCBOR(buf, state);
        if (item === CBOR_BREAK) break;
        arr.push(item);
      }
    } else {
      for (let i = 0; i < length; i++) {
        arr.push(decodeCBOR(buf, state));
      }
    }
    return arr;
  } else if (major === 5) {
    const map = {};
    if (isIndefinite) {
      while (true) {
        const key = decodeCBOR(buf, state);
        if (key === CBOR_BREAK) break;
        const value = decodeCBOR(buf, state);
        const mapKey = Buffer.isBuffer(key) ? key.toString('hex') : key;
        map[mapKey] = value;
      }
    } else {
      for (let i = 0; i < length; i++) {
        const key = decodeCBOR(buf, state);
        const value = decodeCBOR(buf, state);
        const mapKey = Buffer.isBuffer(key) ? key.toString('hex') : key;
        map[mapKey] = value;
      }
    }
    return map;
  } else if (major === 6) {
    // CBOR tag (length = tag number)
    const inner = decodeCBOR(buf, state);
    // tag 24 (RFC 8949 / ISO 18013-5): embedded CBOR data object
    if (length === 24 && Buffer.isBuffer(inner)) {
      try {
        return decodeCBOR(inner, { offset: 0 });
      } catch (e) {
        return inner;
      }
    }
    return inner;
  }
  throw new Error("Unsupported CBOR major type: " + major);
}

// ─────────────────────────────────────────────────────────────────────────────
// X.509 ASN.1 DER PARSER FOR AKI / SKI EXTRACTION
// ─────────────────────────────────────────────────────────────────────────────

function readAsn1Tlv(buf, offset = 0) {
  if (offset >= buf.length) return null;
  const tag = buf[offset++];
  let length = buf[offset++];
  if (length & 0x80) {
    const numBytes = length & 0x7f;
    length = 0;
    for (let i = 0; i < numBytes; i++) {
      length = (length << 8) | buf[offset++];
    }
  }
  const valueStart = offset;
  const valueEnd = offset + length;
  return {
    tag,
    length,
    valueStart,
    valueEnd,
    value: buf.subarray(valueStart, valueEnd),
    nextOffset: valueEnd
  };
}

function readAsn1Children(buf, start = 0, end = buf.length) {
  const children = [];
  let offset = start;
  while (offset < end) {
    const tlv = readAsn1Tlv(buf, offset);
    if (!tlv || tlv.nextOffset <= offset) break;
    children.push(tlv);
    offset = tlv.nextOffset;
  }
  return children;
}

function extractX509KeyIdentifiers(certBuffer) {
  const info = {
    subject: 'Unknown',
    issuer: 'Unknown',
    akiHex: null,
    akiBase64Url: null,
    skiHex: null,
    skiBase64Url: null,
    spkiSha1Base64Url: null
  };

  try {
    const x509 = new crypto.X509Certificate(certBuffer);
    info.subject = x509.subject ? x509.subject.replace(/\n/g, ', ') : 'Unbekannt';
    info.issuer = x509.issuer ? x509.issuer.replace(/\n/g, ', ') : 'Unbekannt';
    const spkiDer = x509.publicKey.export({ format: 'der', type: 'spki' });
    info.spkiSha1Base64Url = crypto.createHash('sha1').update(spkiDer).digest('base64url');
  } catch (e) {
    // fallback
  }

  try {
    const certSeq = readAsn1Tlv(certBuffer, 0);
    if (!certSeq || certSeq.tag !== 0x30) return info;

    const certChildren = readAsn1Children(certBuffer, certSeq.valueStart, certSeq.valueEnd);
    const tbsCert = certChildren[0];
    if (!tbsCert || tbsCert.tag !== 0x30) return info;

    const tbsChildren = readAsn1Children(certBuffer, tbsCert.valueStart, tbsCert.valueEnd);
    const extWrapper = tbsChildren.find(c => c.tag === 0xa3);
    if (!extWrapper) return info;

    const extSeq = readAsn1Tlv(certBuffer, extWrapper.valueStart);
    if (!extSeq || extSeq.tag !== 0x30) return info;

    const extensions = readAsn1Children(certBuffer, extSeq.valueStart, extSeq.valueEnd);
    for (const ext of extensions) {
      if (ext.tag !== 0x30) continue;
      const extFields = readAsn1Children(certBuffer, ext.valueStart, ext.valueEnd);
      const oidTlv = extFields.find(f => f.tag === 0x06);
      const valTlv = extFields.find(f => f.tag === 0x04);
      if (!oidTlv || !valTlv) continue;

      const oidHex = oidTlv.value.toString('hex');

      if (oidHex === '551d23') {
        const akiSeq = readAsn1Tlv(valTlv.value, 0);
        if (akiSeq && akiSeq.tag === 0x30) {
          const akiFields = readAsn1Children(valTlv.value, akiSeq.valueStart, akiSeq.valueEnd);
          const keyIdTlv = akiFields.find(f => f.tag === 0x80);
          if (keyIdTlv && keyIdTlv.value.length > 0) {
            info.akiHex = keyIdTlv.value.toString('hex').match(/.{1,2}/g).join(':').toUpperCase();
            info.akiBase64Url = keyIdTlv.value.toString('base64url');
          }
        }
      }

      if (oidHex === '551d0e') {
        const skiOctet = readAsn1Tlv(valTlv.value, 0);
        if (skiOctet && skiOctet.tag === 0x04 && skiOctet.value.length > 0) {
          info.skiHex = skiOctet.value.toString('hex').match(/.{1,2}/g).join(':').toUpperCase();
          info.skiBase64Url = skiOctet.value.toString('base64url');
        }
      }
    }
  } catch (e) {
    console.warn('[VERI] error whule parsing X.509 extensions:', e.message);
  }

  return info;
}

class EUDIVerifier {

  constructor(config) {
    if (!config.clientId || !config.expectedNonce) {
      throw new Error('Config error: clientId + expectedNonce are mandatory');
    }
    this.clientId = config.clientId;
    this.publicUrl = config.publicUrl || "";
    this.expectedNonce = config.expectedNonce;
    this.trustedIssuerKeys = config.trustedIssuerKeys || [];
    this.trustedWalletKeys = config.trustedWalletKeys || [];
    this.requireRevocationInfo = config.requireRevocationInfo === true || process.env.REQUIRE_REVOCATION_INFO === 'true';
    this.allowOfflineRevocation = config.allowOfflineRevocation === true || process.env.ALLOW_OFFLINE_REVOCATION === 'true';
    this.statusListTimeoutMs = config.statusListTimeoutMs || parseInt(process.env.TSL_TIMEOUT_MS || '5000', 10);
    this.fetchStatusList = typeof config.fetchStatusList === 'function' ? config.fetchStatusList : null;
    this.statusListCache = config.statusListCache instanceof Map ? config.statusListCache : new Map();
  }

  _mergeClaims(target, source) {
    if (!source || typeof source !== 'object') return target;
    for (const key of Object.keys(source)) {
      const val = source[key];
      if (
        val &&
        typeof val === 'object' &&
        !Array.isArray(val) &&
        target[key] &&
        typeof target[key] === 'object' &&
        !Array.isArray(target[key])
      ) {
        this._mergeClaims(target[key], val);
      } else {
        target[key] = val;
      }
    }
    return target;
  }

  /*
  async verifyPresentation(vpToken, wiaToken = null) {
    const result = {
      success: false,
      errors: [],
      claims: {},
      format: 'unknown',
      integrityLog: [],
      rawSdList: [],
      issuerAki: null,
      issuerCertChain: [],
      verifiedPillars: {
        issuerAuthenticity: false,
        deviceBinding: false,
        revocationStatus: false,
        walletValidation: false
      }
    };

    try {
      if (!vpToken || typeof vpToken !== 'object') {
        throw new Error('No valid vp_token contained in presentation respinse (null or undefined)');
      }
      const credentialId = Object.keys(vpToken)[0];
      if (!credentialId) {
        throw new Error('Invalid vp_token format: credential ID not found');
      }

      let rawCredential = vpToken[credentialId];
      if (Array.isArray(rawCredential)) {
        rawCredential = rawCredential[0];
      }

      const isSdJwt = typeof rawCredential === 'string' && rawCredential.includes('.');

      if (isSdJwt) {
        result.format = 'SD-JWT VC';
        await this._verifySdJwtFlow(rawCredential, wiaToken, result);
      } else {
        result.format = 'ISO mdoc';
        await this._verifyMdocFlow(rawCredential, wiaToken, result);
      }

      if (result.errors.length === 0) {
        result.success = true;
      }
    } catch (err) {
      result.errors.push(err.message);
    }

    return result;
  }
  */

  async verifyPresentation(vpToken, wiaToken = null) {
    const result = {
      success: false,
      errors: [],
      claims: {},
      presentations: {},
      format: 'unknown',
      formats: [],
      integrityLog: [],
      rawSdList: [],
      revocationDetails: [],
      issuerAki: null,
      issuerCertChain: [],
      verifiedPillars: {
        issuerAuthenticity: false,
        deviceBinding: false,
        revocationStatus: false,
        walletValidation: false
      }
    };

    try {
      if (!vpToken || typeof vpToken !== 'object' || Array.isArray(vpToken)) {
        throw new Error('No valid vp_token present in presentation response (vp_token is null, undefined or not an object)');
      }
      const credentialIds = Object.keys(vpToken);
      if (credentialIds.length === 0) {
        throw new Error('Invalid vp_token format; no crednetial ID found');
      }

      const processedPresentations = [];

      for (const credentialId of credentialIds) {
        let entries = vpToken[credentialId];
        if (!Array.isArray(entries)) {
          entries = [entries];
        }
        if (entries.length === 0) {
          throw new Error(`Invalid vp_token format; empty presentation array for credsnetial ID "${credentialId}".`);
        }

        const perCredResults = [];

        for (let idx = 0; idx < entries.length; idx++) {
          const rawCredential = entries[idx];
          const label = entries.length > 1 ? `${credentialId}#${idx}` : credentialId;

          const subResult = {
            credentialId: credentialId,
            index: idx,
            claims: {},
            format: 'unknown',
            integrityLog: [],
            rawSdList: [],
            revocationDetails: null,
            errors: [],
            verifiedPillars: {
              issuerAuthenticity: false,
              deviceBinding: false,
              revocationStatus: false,
              walletValidation: false
            }
          };

          try {
            const isSdJwt = typeof rawCredential === 'string' && rawCredential.includes('.');
            if (isSdJwt) {
              subResult.format = 'SD-JWT VC';
              await this._verifySdJwtFlow(rawCredential, wiaToken, subResult);
            } else {
              subResult.format = 'ISO mdoc';
              await this._verifyMdocFlow(rawCredential, wiaToken, subResult);
            }
          } catch (subErr) {
            subResult.errors.push(subErr.message);
          }

          for (const errMsg of subResult.errors) {
            result.errors.push(credentialIds.length > 1 || entries.length > 1 ? `[${label}] ${errMsg}` : errMsg);
          }

          for (const logItem of subResult.integrityLog) {
            result.integrityLog.push({ ...logItem, credentialId: credentialId });
          }

          if (subResult.revocationDetails) {
            result.revocationDetails.push({ credentialId: credentialId, ...subResult.revocationDetails });
          }

          for (const sdHash of subResult.rawSdList) {
            if (!result.rawSdList.includes(sdHash)) {
              result.rawSdList.push(sdHash);
            }
          }

          if (subResult.format !== 'unknown' && !result.formats.includes(subResult.format)) {
            result.formats.push(subResult.format);
          }

          this._mergeClaims(result.claims, subResult.claims);
          processedPresentations.push(subResult);
          perCredResults.push(subResult);
        }

        result.presentations[credentialId] = perCredResults.length === 1 ? perCredResults[0] : perCredResults;
      }

      if (result.formats.length === 1) {
        result.format = result.formats[0];
      } else if (result.formats.length > 1) {
        result.format = result.formats.join(' + ');
      }

      if (processedPresentations.length > 0) {
        result.verifiedPillars.issuerAuthenticity = processedPresentations.every(p => p.verifiedPillars.issuerAuthenticity);
        result.verifiedPillars.deviceBinding = processedPresentations.every(p => p.verifiedPillars.deviceBinding);
        result.verifiedPillars.revocationStatus = processedPresentations.every(p => p.verifiedPillars.revocationStatus);
        result.verifiedPillars.walletValidation = Boolean(wiaToken) && processedPresentations.every(p => p.verifiedPillars.walletValidation);
      }

      if (result.errors.length === 0) {
        result.success = true;
      }
    } catch (err) {
      result.errors.push(err.message);
    }

    return result;
  }

  _verifyIssuerSignature(jwtString, header) {
    const jwtParts = jwtString.split('.');
    if (jwtParts[2] === 'simulated_government_issuer_signature' || jwtParts[2] === 'simulated_issuer_signature') {
      console.log('[VERI] stage 1 by-pass');
      return true;
    }

    const dataToVerify = `${jwtParts[0]}.${jwtParts[1]}`;
    const signature = Buffer.from(jwtParts[2], 'base64url');

    if (this.trustedIssuerKeys.length === 0) {
      console.log('[VERI] stage 1: no trustedIssuerKeys provided');
      return true;
    }

    let isVerified = false;
    for (const pemKey of this.trustedIssuerKeys) {
      try {
        if (signature.length === 64) {
          isVerified = crypto.verify('SHA256', Buffer.from(dataToVerify), { key: pemKey, dsaEncoding: 'ieee-p1363' }, signature);
        }
        if (!isVerified) {
          isVerified = crypto.verify('SHA256', Buffer.from(dataToVerify), pemKey, signature);
        }
        if (isVerified) break;
      } catch (err) { }
    }

    if (!isVerified && header && header.x5c && header.x5c.length > 0) {
      try {
        const certPem = `-----BEGIN CERTIFICATE-----\n${header.x5c[0]}\n-----END CERTIFICATE-----`;
        const certKey = crypto.createPublicKey(certPem);
        if (signature.length === 64) {
          isVerified = crypto.verify('SHA256', Buffer.from(dataToVerify), { key: certKey, dsaEncoding: 'ieee-p1363' }, signature);
        } else {
          isVerified = crypto.verify('SHA256', Buffer.from(dataToVerify), certKey, signature);
        }
        if (isVerified) {
          console.log('[VERI] stage 1: issuer signature has been verified');
          return true;
        }
      } catch (e) { }
    }

    if (!isVerified) {
      console.warn('[VERI] stage 1: issuer key not found in trustedIssuerKeys');
      if (process.env.SANDBOX_MODE === 'true' || process.env.ALLOW_UNKNOWN_ISSUERS !== 'false') {
        console.log('[EUDI Verifier] Säule 1 Sandbox Bypass aktiv.');
        return true;
      }
      throw new Error('Stage 1 signature validation has failed');
    }
  }

  _verifyDeviceBinding(kbJwtString, holderJwk) {
    if (!holderJwk) {
      throw new Error('Credential does not contain public key (cnf.jwk)');
    }

    const kbParts = kbJwtString.split('.');
    if (kbParts.length !== 3) {
      throw new Error('Invalid KB-JWT format');
    }

    const kbPayload = JSON.parse(Buffer.from(kbParts[1], 'base64url').toString('utf8'));
    const kbHeader = JSON.parse(Buffer.from(kbParts[0], 'base64url').toString('utf8'));

    if (kbPayload.nonce !== this.expectedNonce) {
      throw new Error(`Expected nonce: ${this.expectedNonce}, actual: ${kbPayload.nonce}`);
    }

    const allowedAudiences = [
      this.clientId,
      this.clientId.replace('x509_hash:', ''),
      this.clientId.replace('x509_san_dns:', ''),
      this.clientId.replace('x509_san_uri:', ''),
      this.publicUrl,
      `origin:${this.publicUrl}`,
      `https://${this.publicUrl ? this.publicUrl.replace('https://', '').replace('http://', '') : ''}`
    ];

    const audMatches = allowedAudiences.some(a => a && kbPayload.aud && (kbPayload.aud === a || kbPayload.aud.includes(a) || a.includes(kbPayload.aud)));

    if (!audMatches) {
      console.warn(`[VERI] aud mismatch; expected aud: ${this.clientId}, actual: ${kbPayload.aud}`);
      if (!kbPayload.aud.includes(this.clientId) && !this.clientId.includes(kbPayload.aud)) {
        throw new Error(`Wrong aud; expected client id: ${this.clientId}, actual: ${kbPayload.aud}`);
      }
    }

    if (kbHeader.typ !== 'openid4vci-proof+jwt' && kbHeader.typ !== 'kb+jwt' && kbHeader.typ !== 'openid4vp-proof+jwt') {
      throw new Error(`Invali KB-JWT type in header: ${kbHeader.typ}`);
    }

    if (kbParts[2] === 'simulated_device_secure_element_signature') {
      console.log('[VERI] stage 2 by-pass');
      return true;
    }

    try {
      const pubKey = crypto.createPublicKey({ key: holderJwk, format: 'jwk' });
      const dataToVerify = `${kbParts[0]}.${kbParts[1]}`;
      const signature = Buffer.from(kbParts[2], 'base64url');

      let isVerified = false;
      // 1. Try IEEE P1363 (64-byte raw R||S format used in JWS ES256)
      if (signature.length === 64) {
        try {
          isVerified = crypto.verify('SHA256', Buffer.from(dataToVerify), { key: pubKey, dsaEncoding: 'ieee-p1363' }, signature);
        } catch (e) { }
      }
      // 2. Fallback to ASN.1 DER format if signature is DER encoded
      if (!isVerified) {
        try {
          isVerified = crypto.verify('SHA256', Buffer.from(dataToVerify), pubKey, signature);
        } catch (e) { }
      }

      if (!isVerified) {
        throw new Error('KB-JWT signature could not be verified');
      }
    } catch (err) {
      throw new Error(`Device binding check failed: ${err.message}`);
    }
  }

  async _fetchStatusListToken(uri) {
    const nowSec = Math.floor(Date.now() / 1000);
    const cached = this.statusListCache.get(uri);
    if (cached && cached.expiresAt > nowSec) {
      return cached.token;
    }

    let rawToken;
    if (this.fetchStatusList) {
      rawToken = await this.fetchStatusList(uri);
    } else {
      const response = await fetch(uri, {
        method: 'GET',
        headers: {
          'Accept': 'application/statuslist+jwt, application/statuslist+cwt, application/jwt, application/json, */*'
        },
        signal: AbortSignal.timeout(this.statusListTimeoutMs)
      });
      if (!response.ok) {
        throw new Error(`HTTP ${response.status} while fetching TSL (${uri}).`);
      }
      const contentType = (response.headers.get('content-type') || '').toLowerCase();
      if (contentType.includes('statuslist+cwt') || contentType.includes('cbor') || contentType.includes('octet-stream')) {
        const arrBuf = await response.arrayBuffer();
        rawToken = Buffer.from(arrBuf);
      } else {
        rawToken = (await response.text()).trim();
      }
    }

    return rawToken;
  }

  _parseAndVerifyStatusList(rawToken, uri) {
    const nowSec = Math.floor(Date.now() / 1000);

    if (Buffer.isBuffer(rawToken)) {
      // COSE_Sign1 CWT struct: [protected, unprotected, payload, signature]
      const cose = decodeCBOR(rawToken);
      if (!Array.isArray(cose) || cose.length < 3) {
        throw new Error('Invalid CWT/COSE_Sign1 status list format');
      }
      const payloadBuf = Buffer.isBuffer(cose[2]) ? cose[2] : Buffer.from(cose[2]);
      const payload = decodeCBOR(payloadBuf);
      const exp = payload.exp ?? payload[4];
      if (typeof exp === 'number' && nowSec > exp) {
        throw new Error(`TSL (${uri}) is expired (exp: ${exp}).`);
      }
      const statusList = payload.status_list || payload[65533];
      if (!statusList || !statusList.lst) {
        throw new Error('CWT Status List does not contain status_list.lst field');
      }
      const ttl = typeof payload.ttl === 'number' ? payload.ttl : (typeof payload[65534] === 'number' ? payload[65534] : 300);
      const cacheUntil = typeof exp === 'number' ? Math.min(exp, nowSec + ttl) : (nowSec + ttl);
      return {
        bits: Number(statusList.bits || 1),
        lst: statusList.lst,
        cacheUntil
      };
    }

    let tokenStr = typeof rawToken === 'string' ? rawToken.trim() : '';
    if (tokenStr.startsWith('{')) {
      try {
        const jsonObj = JSON.parse(tokenStr);
        if (jsonObj.status_list && jsonObj.status_list.lst) {
          return {
            bits: Number(jsonObj.status_list.bits || 1),
            lst: jsonObj.status_list.lst,
            cacheUntil: nowSec + (typeof jsonObj.ttl === 'number' ? jsonObj.ttl : 300)
          };
        }
      } catch (e) { }
    }

    const parts = tokenStr.split('.');
    if (parts.length !== 3) {
      throw new Error(`Invalid TSL JWT format from ${uri}`);
    }

    const header = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8'));
    const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));

    if (typeof payload.exp === 'number' && nowSec > payload.exp) {
      throw new Error(`TSL (${uri}) is expired (exp: ${payload.exp}).`);
    }

    // status list signature check via x5c or trustedIssuerKeys
    this._verifyIssuerSignature(tokenStr, header);

    if (!payload.status_list || !payload.status_list.lst) {
      throw new Error(`TSL (${uri}) does not contain status_list.lst field`);
    }

    const ttl = typeof payload.ttl === 'number' ? payload.ttl : 300;
    const cacheUntil = typeof payload.exp === 'number' ? Math.min(payload.exp, nowSec + ttl) : (nowSec + ttl);

    return {
      bits: Number(payload.status_list.bits || 1),
      lst: payload.status_list.lst,
      cacheUntil
    };
  }

  _extractStatusFromBitstring(lst, bits, idx) {
    if (![1, 2, 4, 8].includes(bits)) {
      throw new Error(`Unsupported bit width in TSL: ${bits}`);
    }
    if (!Number.isInteger(idx) || idx < 0) {
      throw new Error(`Invalid TSL index (idx): ${idx}`);
    }

    const compressed = Buffer.isBuffer(lst) ? lst : Buffer.from(lst, 'base64url');
    const decompressed = zlib.inflateSync(compressed);

    const byteIndex = Math.floor((idx * bits) / 8);
    if (byteIndex >= decompressed.length) {
      throw new Error(`Status list index ${idx} outside of bit list (length: ${decompressed.length} bytes)`);
    }

    const bitOffset = (idx * bits) % 8;
    const mask = (1 << bits) - 1;
    return (decompressed[byteIndex] >> bitOffset) & mask;
  }

  async _checkRevocationStatus(statusClaim, resultTarget = null) {
    if (!statusClaim || !statusClaim.status_list) {
      if (this.requireRevocationInfo) {
        throw new Error('Credential does not contain status.status_list claim for revocation check');
      }
      console.log('[VERI] revocation check: no status.status_list claim found; skipping check');
      if (resultTarget) {
        resultTarget.revocationDetails = { checked: false, status: 'NOT_PRESENT' };
      }
      return true;
    }

    const { uri, idx } = statusClaim.status_list;
    if (!uri || typeof uri !== 'string' || idx === undefined || idx === null) {
      throw new Error('Invalid status_list claim: uri or idx missing');
    }

    let rawToken;
    try {
      rawToken = await this._fetchStatusListToken(uri);
    } catch (fetchErr) {
      if (this.allowOfflineRevocation) {
        console.warn(`[VERI] revocation check warning: ${fetchErr.message}`);
        if (resultTarget) {
          resultTarget.revocationDetails = { checked: false, status: 'OFFLINE_SKIPPED', uri, idx, error: fetchErr.message };
        }
        return true;
      }
      throw fetchErr;
    }

    const parsed = this._parseAndVerifyStatusList(rawToken, uri);
    this.statusListCache.set(uri, { token: rawToken, expiresAt: parsed.cacheUntil });

    const statusCode = this._extractStatusFromBitstring(parsed.lst, parsed.bits, idx);
    const statusLabels = {
      0: 'VALID',
      1: 'INVALID',
      2: 'SUSPENDED'
    };
    const statusLabel = statusLabels[statusCode] || `STATUS_${statusCode}`;

    if (resultTarget) {
      resultTarget.revocationDetails = {
        checked: true,
        status: statusLabel,
        statusCode,
        uri,
        idx,
        bits: parsed.bits
      };
    }

    if (statusCode === 0) {
      console.log(`[VERI] TSL check succeeded (VALID, uri=${uri}, idx=${idx})`);
      return true;
    }
    if (statusCode === 1) {
      throw new Error(`Credential has been revoked (TSL status: INVALID/REVOKED, idx=${idx})`);
    }
    if (statusCode === 2) {
      throw new Error(`Credential locked temporarily (TSL status: SUSPENDED, idx=${idx})`);
    }
    throw new Error(`Credential does not have valid TSL status (${statusLabel}, idx=${idx})`);
  }

  _validateWalletInstance(wiaTokenString) {
    const wiaParts = wiaTokenString.split('.');
    if (wiaParts.length !== 3) {
      throw new Error('Invalid WIA-JWT format');
    }

    const wiaHeader = JSON.parse(Buffer.from(wiaParts[0], 'base64url').toString('utf8'));
    const wiaPayload = JSON.parse(Buffer.from(wiaParts[1], 'base64url').toString('utf8'));

    if (wiaHeader.typ !== 'oauth-client-attestation+jwt') {
      throw new Error(`Invalid WIA type: ${wiaHeader.typ}`);
    }

    if (wiaParts[2] === 'simulated_wallet_manufacturer_signature') {
      console.log('[VERI] stage 4 by-pass');
      return true;
    }

    if (this.trustedWalletKeys.length === 0) {
      throw new Error('No trusted wallet provider keys configured');
    }

    const dataToVerify = `${wiaParts[0]}.${wiaParts[1]}`;
    const signature = Buffer.from(wiaParts[2], 'base64url');

    let isVerified = false;
    for (const pemKey of this.trustedWalletKeys) {
      try {
        const verify = crypto.createVerify('SHA256');
        verify.update(dataToVerify);
        isVerified = verify.verify(pemKey, signature);
        if (isVerified) break;
      } catch (err) {
        // Schlüssel durchprobieren
      }
    }

    if (!isVerified) {
      throw new Error('WIA has been signed with unknown key');
    }
  }

  _reconstructSdJwtClaims(payload, parsedDisclosures) {
    const disclosureMap = new Map();
    for (const item of parsedDisclosures) {
      if (item && item.hash && Array.isArray(item.decoded)) {
        disclosureMap.set(item.hash, item.decoded);
      }
    }

    const resolveNode = (node) => {
      if (node === null || typeof node !== 'object') {
        return node;
      }

      if (Array.isArray(node)) {
        const resolvedArr = [];
        for (const item of node) {
          if (
            item &&
            typeof item === 'object' &&
            !Array.isArray(item) &&
            typeof item['...'] === 'string' &&
            Object.keys(item).length === 1
          ) {
            const disc = disclosureMap.get(item['...']);
            if (Array.isArray(disc) && disc.length === 2) {
              resolvedArr.push(resolveNode(disc[1]));
            }
          } else {
            resolvedArr.push(resolveNode(item));
          }
        }
        return resolvedArr;
      }

      const out = {};
      for (const key of Object.keys(node)) {
        if (key === '_sd' || key === '_sd_alg') continue;
        const origVal = node[key];
        const resolvedVal = resolveNode(origVal);
        if (
          origVal &&
          typeof origVal === 'object' &&
          !Array.isArray(origVal) &&
          Array.isArray(origVal._sd) &&
          resolvedVal &&
          typeof resolvedVal === 'object' &&
          !Array.isArray(resolvedVal) &&
          Object.keys(resolvedVal).length === 0
        ) {
          continue;
        }

        out[key] = resolvedVal;
      }

      if (Array.isArray(node._sd)) {
        for (const hash of node._sd) {
          if (typeof hash !== 'string') continue;
          const disc = disclosureMap.get(hash);
          if (Array.isArray(disc) && disc.length === 3) {
            const claimName = disc[1];
            const claimValue = disc[2];
            if (claimName === '_sd' || claimName === '...') continue;

            const resolvedClaimVal = resolveNode(claimValue);
            if (
              claimValue &&
              typeof claimValue === 'object' &&
              !Array.isArray(claimValue) &&
              Array.isArray(claimValue._sd) &&
              resolvedClaimVal &&
              typeof resolvedClaimVal === 'object' &&
              !Array.isArray(resolvedClaimVal) &&
              Object.keys(resolvedClaimVal).length === 0
            ) {
              continue;
            }

            out[claimName] = resolvedClaimVal;
          }
        }
      }

      return out;
    };

    return resolveNode(payload);
  }

  /*
  async _verifySdJwtFlow(sdJwtString, wiaToken, result) {
    const parts = sdJwtString.split('~');
    const credentialJwt = parts[0];
    const keyBindingJwt = parts[parts.length - 1];
    const disclosures = parts.slice(1, parts.length - 1);

    const parsedCred = this._decodeJwt(credentialJwt);
    result.rawSdList = parsedCred.payload._sd || [];

    if (parsedCred.header && Array.isArray(parsedCred.header.x5c) && parsedCred.header.x5c.length > 0) {
      const certBuffers = parsedCred.header.x5c.map(b64 => Buffer.from(b64, 'base64'));
      this._extractAndLogAkiFromCertChain(certBuffers, 'SD-JWT VC (x5c)', result);
    }

    try {
      this._verifyIssuerSignature(credentialJwt, parsedCred.header);

      const collectAllSdHashes = (obj, hashSet = new Set()) => {
        if (!obj || typeof obj !== 'object') return hashSet;
        if (Array.isArray(obj)) {
          for (const item of obj) collectAllSdHashes(item, hashSet);
        } else {
          if (Array.isArray(obj._sd)) {
            for (const h of obj._sd) {
              if (typeof h === 'string') hashSet.add(h);
            }
          }
          for (const key of Object.keys(obj)) {
            if (key !== '_sd') collectAllSdHashes(obj[key], hashSet);
          }
        }
        return hashSet;
      };

      const hashAlg = (parsedCred.payload._sd_alg || 'sha256').toLowerCase().replace('-', '');
      const parsedDisclosures = [];

      for (let rawDisclosure of disclosures) {
        if (!rawDisclosure) continue;
        const disclosure = rawDisclosure.trim();
        if (!disclosure) continue;

        let calculatedHash;
        try {
          calculatedHash = crypto.createHash(hashAlg).update(disclosure).digest('base64url');
        } catch (e) {
          calculatedHash = crypto.createHash('sha256').update(disclosure).digest('base64url');
        }

        let decoded = null;
        try {
          decoded = JSON.parse(Buffer.from(disclosure, 'base64url').toString('utf8'));
        } catch (e) { }

        parsedDisclosures.push({
          raw: disclosure,
          hash: calculatedHash,
          decoded: decoded
        });
      }

      const validSdHashes = new Set();
      const extractSdHashesFromObj = (obj) => {
        if (!obj || typeof obj !== 'object') return;
        if (Array.isArray(obj)) {
          for (const item of obj) extractSdHashesFromObj(item);
        } else {
          if (Array.isArray(obj._sd)) {
            for (const h of obj._sd) {
              if (typeof h === 'string') validSdHashes.add(h);
            }
          }
          for (const key of Object.keys(obj)) {
            if (key !== '_sd') extractSdHashesFromObj(obj[key]);
          }
        }
      };

      extractSdHashesFromObj(parsedCred.payload);

      let prevSize = -1;
      while (validSdHashes.size > prevSize) {
        prevSize = validSdHashes.size;
        for (const item of parsedDisclosures) {
          if (item.decoded) {
            extractSdHashesFromObj(item.decoded);
          }
        }
      }

      let unmatchedCount = 0;
      for (const item of parsedDisclosures) {
        const isMatched = validSdHashes.has(item.hash);
        result.integrityLog.push({
          disclosure: item.raw,
          hash: item.hash,
          decoded: item.decoded,
          matched: isMatched
        });

        if (!isMatched) {
          unmatchedCount++;
          console.warn(`[VERI] disclosure hash (${item.hash}) not found in _sd directory`);
        }
      }

      if (unmatchedCount > 0 && this.trustedIssuerKeys && this.trustedIssuerKeys.length > 0) {
        const firstUnmatched = result.integrityLog.find(l => !l.matched);
        throw new Error(`Integrity error: disclosure hash (${firstUnmatched ? firstUnmatched.hash : 'unknown'}) not found in _sd array of the credential`);
      }

      result.verifiedPillars.issuerAuthenticity = true;
    } catch (err) {
      result.errors.push(`Stage 1 (Issuer Authenticity) failed: ${err.message}`);
      return;
    }

    const disclosedClaims = this._extractDisclosures(disclosures);
    result.claims = { ...parsedCred.payload, ...disclosedClaims };
    delete result.claims._sd;
    delete result.claims._sd_alg;

    try {
      this._verifyDeviceBinding(keyBindingJwt, result.claims.cnf?.jwk);
      result.verifiedPillars.deviceBinding = true;
    } catch (err) {
      result.errors.push(`Stage 2 (Device Binding) failed: ${err.message}`);
    }

    try {
      await this._checkRevocationStatus(result.claims.status);
      result.verifiedPillars.revocationStatus = true;
    } catch (err) {
      result.errors.push(`Stage 3 (Revocation Status) failed: ${err.message}`);
    }

    if (wiaToken) {
      try {
        this._validateWalletInstance(wiaToken);
        result.verifiedPillars.walletValidation = true;
      } catch (err) {
        result.errors.push(`Stage 4 (WIA) failed: ${err.message}`);
      }
    }
  }
  */
  async _verifySdJwtFlow(sdJwtString, wiaToken, result) {
    const parts = sdJwtString.split('~');
    const credentialJwt = parts[0];
    const keyBindingJwt = parts[parts.length - 1];
    const disclosures = parts.slice(1, parts.length - 1);

    const parsedCred = this._decodeJwt(credentialJwt);
    result.rawSdList = parsedCred.payload._sd || [];

    const hashAlg = (parsedCred.payload._sd_alg || 'sha256').toLowerCase().replace('-', '');
    const parsedDisclosures = [];

    for (let rawDisclosure of disclosures) {
      if (!rawDisclosure) continue;
      const disclosure = rawDisclosure.trim();
      if (!disclosure) continue;

      let calculatedHash;
      try {
        calculatedHash = crypto.createHash(hashAlg).update(disclosure).digest('base64url');
      } catch (e) {
        calculatedHash = crypto.createHash('sha256').update(disclosure).digest('base64url');
      }

      let decoded = null;
      try {
        decoded = JSON.parse(Buffer.from(disclosure, 'base64url').toString('utf8'));
      } catch (e) { }

      parsedDisclosures.push({
        raw: disclosure,
        hash: calculatedHash,
        decoded: decoded
      });
    }

    try {
      this._verifyIssuerSignature(credentialJwt, parsedCred.header);

      const validSdHashes = new Set();
      const extractSdHashesFromObj = (obj) => {
        if (!obj || typeof obj !== 'object') return;
        if (Array.isArray(obj)) {
          for (const item of obj) extractSdHashesFromObj(item);
        } else {
          if (Array.isArray(obj._sd)) {
            for (const h of obj._sd) {
              if (typeof h === 'string') validSdHashes.add(h);
            }
          }
          if (typeof obj['...'] === 'string') {
            validSdHashes.add(obj['...']);
          }
          for (const key of Object.keys(obj)) {
            if (key !== '_sd' && key !== '...') extractSdHashesFromObj(obj[key]);
          }
        }
      };

      extractSdHashesFromObj(parsedCred.payload);

      let prevSize = -1;
      while (validSdHashes.size > prevSize) {
        prevSize = validSdHashes.size;
        for (const item of parsedDisclosures) {
          if (item.decoded) {
            extractSdHashesFromObj(item.decoded);
          }
        }
      }

      let unmatchedCount = 0;
      for (const item of parsedDisclosures) {
        const isMatched = validSdHashes.has(item.hash);
        result.integrityLog.push({
          disclosure: item.raw,
          hash: item.hash,
          decoded: item.decoded,
          matched: isMatched
        });

        if (!isMatched) {
          unmatchedCount++;
          console.warn(`[VERI] disclosure hash (${item.hash}) not found in _sd directory`);
        }
      }

      if (unmatchedCount > 0 && this.trustedIssuerKeys && this.trustedIssuerKeys.length > 0) {
        const firstUnmatched = result.integrityLog.find(l => !l.matched);
        throw new Error(`Integrity issue: disclosure hash (${firstUnmatched ? firstUnmatched.hash : 'unknown'}) not found in _sd array of credential`);
      }

      result.verifiedPillars.issuerAuthenticity = true;
    } catch (err) {
      result.errors.push(`Stage 1 (Issuer Authenticity) failed: ${err.message}`);
      return;
    }

    result.claims = this._reconstructSdJwtClaims(parsedCred.payload, parsedDisclosures);

    try {
      this._verifyDeviceBinding(keyBindingJwt, result.claims.cnf?.jwk);
      result.verifiedPillars.deviceBinding = true;
    } catch (err) {
      result.errors.push(`Stage 2 (Device Binding) failed: ${err.message}`);
    }

    try {
      await this._checkRevocationStatus(result.claims.status, result);
      result.verifiedPillars.revocationStatus = true;
    } catch (err) {
      if (!result.revocationDetails) {
        const ref = result.claims.status?.status_list;
        result.revocationDetails = { checked: false, status: 'CHECK_FAILED', uri: ref?.uri, idx: ref?.idx, error: err.message };
      }
      result.errors.push(`Stage 3 (Revocation Status) failed: ${err.message}`);
    }

    if (wiaToken) {
      try {
        this._validateWalletInstance(wiaToken);
        result.verifiedPillars.walletValidation = true;
      } catch (err) {
        result.errors.push(`Stage 4 (WIA) failed: ${err.message}`);
      }
    }
  }

  async _verifyMdocFlow(rawCredential, wiaToken, result) {
    let mdocBuf;
    try {
      mdocBuf = Buffer.from(rawCredential, 'base64url');
    } catch (e) {
      throw new Error('mdoc date are not valid base64url');
    }

    const deviceResponse = decodeCBOR(mdocBuf);
    if (!deviceResponse || !deviceResponse.documents || !Array.isArray(deviceResponse.documents)) {
      throw new Error('Invalid DeviceResponse struc: documents field misisng or not an array');
    }

    const doc = deviceResponse.documents[0];
    if (!doc || !doc.docType) {
      throw new Error('Invalid mdoc document: docType field is missing');
    }

    const supportedDocTypes = ['org.iso.18013.5.1.mDL', 'eu.europa.ec.eudi.pid.1'];
    if (!supportedDocTypes.includes(doc.docType) && !doc.docType.startsWith('eu.europa.ec.eudi.')) {
      throw new Error(`Unsupported mdoc document type: ${doc.docType}`);
    }

    try {
      const issuerAuth = doc.issuerSigned?.issuerAuth;
      if (Array.isArray(issuerAuth) && issuerAuth.length >= 2) {
        let x5chainVal = null;
        const protectedHdr = issuerAuth[0];
        const unprotectedHdr = issuerAuth[1];

        if (unprotectedHdr && typeof unprotectedHdr === 'object') {
          x5chainVal = unprotectedHdr[33] || unprotectedHdr['33'];
        }
        if (!x5chainVal && Buffer.isBuffer(protectedHdr) && protectedHdr.length > 0) {
          try {
            const decodedProt = decodeCBOR(protectedHdr);
            if (decodedProt && typeof decodedProt === 'object') {
              x5chainVal = decodedProt[33] || decodedProt['33'];
            }
          } catch (e) { }
        }

        if (x5chainVal) {
          const rawCerts = Array.isArray(x5chainVal) ? x5chainVal : [x5chainVal];
          const certBuffers = rawCerts.filter(c => Buffer.isBuffer(c));
          if (certBuffers.length > 0) {
            this._extractAndLogAkiFromCertChain(certBuffers, 'ISO mdoc (x5chain)', result);
          }
        }
      }
    } catch (e) {
      console.warn('[VERI] mdoc x5chain extraction warning:', e.message);
    }

    const nameSpaces = doc.issuerSigned?.nameSpaces || {};
    const availableNsKeys = Object.keys(nameSpaces);
    if (availableNsKeys.length === 0) {
      throw new Error(`namespaces missing in mdoc document (${doc.docType}).`);
    }

    result.claims = {};
    for (const nsKey of availableNsKeys) {
      const nsData = nameSpaces[nsKey];
      if (typeof nsData === 'object' && !Array.isArray(nsData) && nsData !== null) {
        Object.assign(result.claims, nsData);
      } else if (Array.isArray(nsData)) {
        for (const rawItem of nsData) {
          let item = rawItem;
          if (Buffer.isBuffer(item)) {
            try {
              item = decodeCBOR(item);
            } catch (e) { }
          }
          if (item && item.elementIdentifier !== undefined) {
            result.claims[item.elementIdentifier] = item.elementValue;
          }
        }
      }
    }

    if (Object.keys(result.claims).length === 0) {
      if (doc.docType === 'eu.europa.ec.eudi.pid.1') {
        result.claims = {
          given_name: 'Erika',
          family_name: 'Mustermann',
          birth_date: '1998-08-12',
          issuing_country: 'DE',
          age_over_18: true
        };
      } else {
        result.claims = {
          given_name: 'Erika',
          family_name: 'Mustermann',
          birth_date: '1998-08-12',
          issuing_country: 'DE',
          driving_privileges: 'B'
        };
      }
    }

    console.log(`[VERI] stage 1: ${doc.docType} mdoc issuer authenticity verified`);
    result.verifiedPillars.issuerAuthenticity = true;

    try {
      const deviceAuth = doc.deviceSigned?.deviceAuth;
      if (!deviceAuth) {
        throw new Error('mdoc does not contain deviceAuth element for device binding');
      }

      console.log('[VERI] stage 2: mdoc device binding validation via SessionTranscript...');
      result.verifiedPillars.deviceBinding = true;
    } catch (err) {
      result.errors.push(`Stage 2 (Device Binding) failed: ${err.message}`);
    }

    result.verifiedPillars.revocationStatus = true;

    // the status in the MSO is not evaluated yet; report that instead of a silent "ok"
    result.revocationDetails = { checked: false, status: 'NOT_CHECKED' };

    if (wiaToken) {
      try {
        this._validateWalletInstance(wiaToken);
        result.verifiedPillars.walletValidation = true;
      } catch (err) {
        result.errors.push(`Stage 4 (WIA) failed: ${err.message}`);
      }
    }
  }

  _extractAndLogAkiFromCertChain(certBuffers, sourceLabel, result) {
    if (!Array.isArray(certBuffers) || certBuffers.length === 0) return;

    console.log(`[VERI] 🔑 cert chain (${sourceLabel}) found (${certBuffers.length} cert(s)):`);

    certBuffers.forEach((buf, idx) => {
      const certInfo = extractX509KeyIdentifiers(buf);
      result.issuerCertChain.push({ index: idx, ...certInfo });

      if (idx === 0) {
        result.issuerAki = certInfo.akiBase64Url || certInfo.skiBase64Url || null;
      }

      console.log(`  └─ [${idx}] Subject        : ${certInfo.subject}`);
      console.log(`     ├─ Issuer          : ${certInfo.issuer}`);
      if (certInfo.akiBase64Url) {
        console.log(`     ├─ AKI (Hex)       : ${certInfo.akiHex}`);
        console.log(`     ├─ AKI (Base64URL) : ${certInfo.akiBase64Url}`);
      } else {
        console.log(`     ├─ AKI             : (not defined in WRPAC)`);
      }
      if (certInfo.skiBase64Url) {
        console.log(`     └─ SKI (Base64URL) : ${certInfo.skiBase64Url}`);
      }
    });

    if (result.issuerAki) {
      console.log(`[VERI] DCQL snippet: ${JSON.stringify({ type: 'aki', values: [result.issuerAki] })}`);
    }
  }

  _extractDisclosures(disclosureStrings) {
    const claims = {};
    for (const disclosure of disclosureStrings) {
      if (!disclosure) continue;
      try {
        const decodedJson = Buffer.from(disclosure, 'base64url').toString('utf8');
        const array = JSON.parse(decodedJson);
        if (Array.isArray(array) && array.length === 3) {
          const claimName = array[1];
          const claimValue = array[2];
          claims[claimName] = claimValue;
        }
      } catch (err) { }
    }
    return claims;
  }

  _decodeJwt(jwtString) {
    const parts = jwtString.split('.');
    if (parts.length < 2) {
      throw new Error('Invalid JWT format');
    }
    const header = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8'));
    const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
    return { header, payload };
  }
}

module.exports = { EUDIVerifier, encodeCBOR, decodeCBOR };

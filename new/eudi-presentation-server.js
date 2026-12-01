const dotenv = require("dotenv");
dotenv.config();

/**
 * EUDI Wallet - Standalone OpenID4VP Verifier / Relying Party (RP) Server
 * =============================================================================
 * Behandelt ausschließlich den Präsentations-Kanal (OpenID4VP / Verifier / RP):
 * - Szenarien-Verwaltung für OpenID4VP (scenarios.json)
 * - Bereitstellung der Web-UI (index.html, login-success.html, error.html, /support, /privacy)
 * - Signierung von JAR Request Objects (JWT-Secured Authorization Request - RFC 9101)
 * - Empfang & JWE-Entschlüsselung von Verifiable Presentations (direct_post.jwt)
 * - 4-Säulen-Validierung (Integrität, Device-Binding, Status-Check, WIA) via eudi-verifier-helper-v12.js
 * 
 * Standards:
 * - OpenID for Verifiable Presentations 1.0 (OID4VP)
 * - HAIP 1.0 (High Assurance Interoperability Profile)
 * - RFC 9101 (JAR) & RFC 7516 (JWE)
 */

const express = require('express');
const cors = require('cors');
const bodyParser = require('body-parser');
const session = require('express-session');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { execSync } = require('child_process');

const { EUDIVerifier } = require('./eudi-verifier-helper');

const app = express();
const PORT = process.env.PORT || process.env.VERIFIER_PORT || 3000;

app.use(cors());
app.use(bodyParser.json({ limit: '10mb' }));
app.use(bodyParser.urlencoded({ extended: true, limit: '10mb' }));

app.use(express.static(__dirname));

app.use(session({
  secret: crypto.randomBytes(32).toString('hex'),
  resave: false,
  saveUninitialized: true,
  cookie: { secure: false, httpOnly: true, maxAge: 300000 } // 5 Minuten Gültigkeit
}));

// publicUrl Konfiguration
function resolvePublicUrl() {
  if (process.env.PUBLIC_URL) return process.env.PUBLIC_URL.replace(/\/$/, '');
  if (process.env.NGROK_URL) return process.env.NGROK_URL.replace(/\/$/, '');
  return `http://localhost:${PORT}`;
}

const PUBLIC_URL = resolvePublicUrl();

const RP_CONFIG = {
  clientId: `${PUBLIC_URL}/api/presentation/callback`,
  publicUrl: PUBLIC_URL,
  redirectUri: `${PUBLIC_URL}/login-success.html`,
  responseMode: 'direct_post.jwt',
  trustedIssuerKeys: []
};

// Globaler In-Memory Store für Präsentationssitzungen & Nonces
const presentationStore = new Map();
const nonceStore = new Map();

// =============================================================================
// ZERTIFIKATS- & SCHLÜSSEL-LADUNG FÜR RELYING PARTY (RP / VERIFIER)
// =============================================================================

let accessCertDerBuffer;
let accessCertPrivateKeyPem;
let registrationCertDerBuffer;
let x5cHeaderArray = [];
let verifierInfoArray = [];
let rpSigningKeys;
let rpSigningCertBase64 = "";
let clientIdX509Hash = "";

function toPrivateKeyObject(keyInput) {
  if (!keyInput) return null;
  if (typeof keyInput === 'string') {
    return crypto.createPrivateKey(keyInput);
  }
  if (keyInput instanceof crypto.KeyObject) {
    return keyInput;
  }
  if (typeof keyInput === 'object' && keyInput.privateKey) {
    return toPrivateKeyObject(keyInput.privateKey);
  }
  return null;
}

try {
  rpSigningKeys = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
} catch (e) {
  console.error('[RP Cert Loader] Fehler bei der Schlüsselgenerierung:', e);
}

function loadCertificatesForScenario() {
  console.log('[RP Cert Loader] Lade Zertifikate für Verifier/RP...');
  const certsDir = path.join(__dirname, 'certs');
  const accessCertPath = path.join(certsDir, 'access_certificate.pem');
  const accessKeyPath = path.join(certsDir, 'access_certificate_key.pem');
  const regCertPath = path.join(certsDir, 'registration_certificate.jwt');

  accessCertPrivateKeyPem = null;
  accessCertDerBuffer = null;
  registrationCertDerBuffer = null;
  x5cHeaderArray = [];
  verifierInfoArray = [];

  if (fs.existsSync(accessKeyPath)) {
    try {
      accessCertPrivateKeyPem = fs.readFileSync(accessKeyPath, 'utf8');
    } catch (e) {
      console.warn('[RP Cert Loader] Fehler beim Lesen des Access Keys:', e.message);
    }
  }

  if (fs.existsSync(accessCertPath) && accessCertPrivateKeyPem) {
    try {
      const pemContent = fs.readFileSync(accessCertPath, 'utf8');
      const base64Content = pemContent
        .replace(/-----BEGIN CERTIFICATE-----/g, '')
        .replace(/-----END CERTIFICATE-----/g, '')
        .replace(/\s+/g, '');
      accessCertDerBuffer = Buffer.from(base64Content, 'base64');
      console.log('[RP Cert Loader] RP Access Certificate geladen aus:', path.basename(accessCertPath));
    } catch (e) {
      console.warn('[RP Cert Loader] Fehler beim Lesen des Access Certificates:', e.message);
    }
  }

  if (fs.existsSync(regCertPath)) {
    try {
      const content = fs.readFileSync(regCertPath, 'utf8').trim();
      if (content.split('.').length === 3) {
        registrationCertDerBuffer = Buffer.from(content, 'utf8');
      } else {
        registrationCertDerBuffer = fs.readFileSync(regCertPath);
      }
      console.log('[RP Cert Loader] RP Registration Certificate geladen aus:', path.basename(regCertPath));
    } catch (e) {
      console.warn('[RP Cert Loader] Fehler beim Laden des Registration Certificates:', e.message);
    }
  }

  if (!accessCertDerBuffer || !accessCertPrivateKeyPem) {
    console.log('[RP Cert Loader] Synthetisiere RP Access Certificate & Key (Demo/Fallback)...');
    const keyPair = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    accessCertPrivateKeyPem = keyPair.privateKey.export({ type: 'sec1', format: 'pem' });
    accessCertDerBuffer = Buffer.concat([Buffer.from([0x30, 0x82, 0x01, 0x20]), crypto.randomBytes(284)]);
  }

  const sha256Hash = crypto.createHash('sha256').update(accessCertDerBuffer).digest();
  clientIdX509Hash = 'x509_hash:' + sha256Hash.toString('base64url');
  console.log('[RP Cert Loader] HAIP client_id:', clientIdX509Hash);

  x5cHeaderArray = [accessCertDerBuffer.toString('base64')];
  rpSigningCertBase64 = accessCertDerBuffer.toString('base64');

  if (registrationCertDerBuffer) {
    verifierInfoArray = [
      {
        format: 'jwt',
        data: registrationCertDerBuffer.toString('utf8')
      }
    ];
  }
}

// =============================================================================
// SZENARIEN-VERWALTUNG (scenarios.json)
// =============================================================================

let scenariosConfig = null;
let activeScenarioKey = 'pid_single';
let activeScenario = null;
let activeDcqlQuery = null;

function loadScenariosConfig() {
  const scenariosPath = path.join(__dirname, 'scenarios.json');
  if (!fs.existsSync(scenariosPath)) {
    console.warn('[RP Scenario Loader] scenarios.json nicht gefunden.');
    return;
  }
  try {
    const fileContent = fs.readFileSync(scenariosPath, 'utf8');
    scenariosConfig = JSON.parse(fileContent);
    if (scenariosConfig.scenarios && scenariosConfig.scenarios[activeScenarioKey]) {
      activeScenario = scenariosConfig.scenarios[activeScenarioKey];
      activeDcqlQuery = activeScenario.dcqlQuery;
      console.log(`[RP Scenario Loader] Aktives Präsentations-Szenario geladen: "${activeScenario.name}" (${activeScenarioKey})`);
    }
  } catch (e) {
    console.error('[RP Scenario Loader] Fehler beim Laden von scenarios.json:', e.message);
  }
}

loadCertificatesForScenario();
loadScenariosConfig();

// =============================================================================
// KRYPTOGRAFISCHE HILFSFUNKTIONEN FÜR JWE-ENTSCHLÜSSELUNG (ECDH-ES + A128GCM/A256GCM)
// =============================================================================

function deriveConcatKDF(z, keyLenBytes, algorithmId, partyUInfo, partyVInfo) {
  const algBuf = Buffer.from(algorithmId, 'ascii');
  const uBuf = Buffer.from(partyUInfo, 'base64url');
  keyLenBits = keyLenBytes * 8;
  const lenBuf = Buffer.alloc(4);
  lenBuf.writeUInt32BE(keyLenBits, 0);

  const suppPubInfo = lenBuf;
  const round1Info = Buffer.concat([
    Buffer.from([0, 0, 0, 1]),
    z,
    Buffer.from([algBuf.length]), algBuf,
    Buffer.from([uBuf.length]), uBuf,
    Buffer.from([0, 0, 0, 0]),
    suppPubInfo
  ]);

  const hash1 = crypto.createHash('sha256').update(round1Info).digest();
  if (keyLenBytes <= 32) {
    return hash1.subarray(0, keyLenBytes);
  }

  const round2Info = Buffer.concat([
    Buffer.from([0, 0, 0, 2]),
    z,
    Buffer.from([algBuf.length]), algBuf,
    Buffer.from([uBuf.length]), uBuf,
    Buffer.from([0, 0, 0, 0]),
    suppPubInfo
  ]);
  const hash2 = crypto.createHash('sha256').update(round2Info).digest();
  return Buffer.concat([hash1, hash2]).subarray(0, keyLenBytes);
}

function decryptJweDirectPost(jweCompactString, recipientPrivateKeyPem) {
  const parts = jweCompactString.split('.');
  if (parts.length !== 5) {
    throw new Error('Ungültiges JWE Compact Serialization Format (5 Teile erwartet).');
  }

  const [headerB64, encryptedKeyB64, ivB64, ciphertextB64, tagB64] = parts;
  const header = JSON.parse(Buffer.from(headerB64, 'base64url').toString('utf8'));

  if (header.alg !== 'ECDH-ES') {
    throw new Error(`Nicht unterstützter JWE-Algorithmus: ${header.alg}. Erwartet: ECDH-ES`);
  }

  const epkJwk = header.epk;
  if (!epkJwk) {
    throw new Error('JWE Header enthält kein epk (Ephemeral Public Key) Element.');
  }

  const epkObject = crypto.createPublicKey({ key: epkJwk, format: 'jwk' });
  const recipientKeyObject = crypto.createPrivateKey({ key: recipientPrivateKeyPem, format: 'pem' });

  const sharedSecret = crypto.diffieHellman({
    privateKey: recipientKeyObject,
    publicKey: epkObject
  });

  const enc = header.enc || 'A128GCM';
  let keyLen = 16;
  if (enc === 'A256GCM') keyLen = 32;

  const partyUInfo = header.apu || '';
  const partyVInfo = header.apv || '';

  const derivedKey = deriveConcatKDF(sharedSecret, keyLen, enc, partyUInfo, partyVInfo);

  const iv = Buffer.from(ivB64, 'base64url');
  const ciphertext = Buffer.from(ciphertextB64, 'base64url');
  const authTag = Buffer.from(tagB64, 'base64url');
  const aad = Buffer.from(headerB64, 'ascii');

  const decipher = crypto.createDecipheriv(
    enc === 'A256GCM' ? 'aes-256-gcm' : 'aes-128-gcm',
    derivedKey,
    iv
  );
  decipher.setAuthTag(authTag);
  decipher.setAAD(aad);

  const decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  return decrypted.toString('utf8');
}

// =============================================================================
// WEB-UI & STATIC ENDPOINTS
// =============================================================================

app.get(['/', '/presentation', '/presentation.html'], (req, res) => {
  const presentationFile = path.join(__dirname, 'presentation.html');
  if (fs.existsSync(presentationFile)) {
    return res.sendFile(presentationFile);
  }
  return res.sendFile(path.join(__dirname, 'index.html'));
});

app.get('/error.html', (req, res) => {
  const errorFile = path.join(__dirname, 'error.html');
  if (fs.existsSync(errorFile)) {
    res.sendFile(errorFile);
  } else {
    res.sendFile(path.join(__dirname, 'index.html'));
  }
});

app.get(['/support', '/support.html'], (req, res) => {
  const supportFile = path.join(__dirname, 'support.html');
  if (fs.existsSync(supportFile)) {
    res.sendFile(supportFile);
  } else {
    res.sendFile(path.join(__dirname, 'index.html'));
  }
});

app.get(['/privacy', '/privacy.html'], (req, res) => {
  const privacyFile = path.join(__dirname, 'privacy.html');
  if (fs.existsSync(privacyFile)) {
    res.sendFile(privacyFile);
  } else {
    res.sendFile(path.join(__dirname, 'index.html'));
  }
});

app.get('/assets/company_logo.png', (req, res) => {
  const logoFile = path.join(__dirname, 'assets', 'company_logo.png');
  if (fs.existsSync(logoFile)) {
    res.sendFile(logoFile);
  } else {
    res.status(404).send('Logo nicht gefunden');
  }
});

// =============================================================================
// SZENARIEN-ENDPOINTS FÜR PRÄSENTATION (OPENID4VP)
// =============================================================================

app.get('/api/scenarios', (req, res) => {
  if (!scenariosConfig) loadScenariosConfig();
  res.json({
    activeScenario: activeScenarioKey,
    scenarios: scenariosConfig ? scenariosConfig.scenarios : {}
  });
});

app.get('/api/scenario', (req, res) => {
  res.json({
    key: activeScenarioKey,
    scenario: activeScenario,
    dcqlQuery: activeDcqlQuery
  });
});

app.post('/api/scenario/select', (req, res) => {
  const { scenarioKey } = req.body;
  if (!scenariosConfig) loadScenariosConfig();
  if (scenariosConfig && scenariosConfig.scenarios && scenariosConfig.scenarios[scenarioKey]) {
    activeScenarioKey = scenarioKey;
    activeScenario = scenariosConfig.scenarios[scenarioKey];
    activeDcqlQuery = activeScenario.dcqlQuery;
    console.log(`[RP Server] Präsentations-Szenario gewechselt zu: "${activeScenario.name}" (${scenarioKey})`);
    return res.json({ success: true, activeScenarioKey, scenario: activeScenario });
  }
  return res.status(400).json({ error: 'Unbekanntes Szenario', scenarioKey });
});

// =============================================================================
// OPENID4VP CORE PROTOCOL ENDPOINTS
// =============================================================================

app.all('/api/presentation/initiate', (req, res) => {
  const state = 'state_' + crypto.randomBytes(12).toString('hex');
  const nonce = 'nonce_' + crypto.randomBytes(12).toString('hex');

  const effectiveClientId = clientIdX509Hash || RP_CONFIG.clientId;

  presentationStore.set(state, {
    status: 'PENDING',
    nonce: nonce,
    createdAt: Date.now()
  });
  nonceStore.set(nonce, state);

  const requestUri = `${PUBLIC_URL}/api/presentation/request-jwt?state=${state}`;
  const openid4vpUrl = `openid4vp://?client_id=${encodeURIComponent(effectiveClientId)}&request_uri=${encodeURIComponent(requestUri)}`;

  res.json({
    state: state,
    nonce: nonce,
    requestUri: requestUri,
    openid4vpUrl: openid4vpUrl
  });
});

app.get('/api/presentation/request-jwt', (req, res) => {
  const { state } = req.query;
  if (!state || !presentationStore.has(state)) {
    return res.status(400).send('Ungültiger oder abgelaufener State.');
  }

  const sessionData = presentationStore.get(state);
  const dcqlQuery = activeDcqlQuery;

  const requestObjectPayload = {
    iss: clientIdX509Hash || RP_CONFIG.clientId,
    aud: 'https://self-issued.me/v2',
    response_type: 'vp_token',
    response_mode: 'direct_post.jwt',
    client_id: clientIdX509Hash || RP_CONFIG.clientId,
    client_id_scheme: 'x509_san_dns',
    response_uri: `${PUBLIC_URL}/api/presentation/callback`,
    state: state,
    nonce: sessionData.nonce,
    dcql_query: dcqlQuery,
    client_metadata: {
      client_name: 'EUDI Wallet Verifier RP Demo',
      logo_uri: `${PUBLIC_URL}/assets/company_logo.png`,
      vp_formats: {
        'dc+sd-jwt': {
          sd_jwt_algorithms: ['ES256']
        },
        mso_mdoc: {
          issuer_auth_algorithms: ['ES256', 'ES384']
        }
      }
    }
  };

  if (verifierInfoArray.length > 0) {
    requestObjectPayload.verifier_info = verifierInfoArray;
  }

  const jwtHeader = {
    alg: 'ES256',
    typ: 'oauth-authz-req+jwt'
  };

  if (x5cHeaderArray.length > 0) {
    jwtHeader.x5c = x5cHeaderArray;
  }

  const signingKey = accessCertPrivateKeyPem || rpSigningKeys.privateKey;
  const tokenInput = `${Buffer.from(JSON.stringify(jwtHeader)).toString('base64url')}.${Buffer.from(JSON.stringify(requestObjectPayload)).toString('base64url')}`;

  let signature = '';
  try {
    signature = crypto.sign('SHA256', Buffer.from(tokenInput), {
      key: signingKey,
      dsaEncoding: 'ieee-p1363'
    }).toString('base64url');
  } catch (e) {
    console.error('[RP Server] Fehler beim Signieren des Request Objects:', e.message);
  }

  const signedJwt = `${tokenInput}.${signature}`;

  res.setHeader('Content-Type', 'application/oauth-authz-req+jwt');
  res.send(signedJwt);
});

app.post('/api/presentation/callback', async (req, res) => {
  console.log('[RP Server] Präsentations-Callback erhalten.');
  try {
    let payloadString = '';
    if (req.body && req.body.response) {
      console.log('[RP Server] Entschlüssele JWE direct_post.jwt...');
      const recipientKey = accessCertPrivateKeyPem || rpSigningKeys.privateKey;
      payloadString = decryptJweDirectPost(req.body.response, recipientKey);
    } else if (typeof req.body === 'string') {
      payloadString = req.body;
    } else {
      payloadString = JSON.stringify(req.body);
    }

    const presentationData = JSON.parse(payloadString);
    const state = presentationData.state;

    if (!state || !presentationStore.has(state)) {
      return res.status(400).json({ error: 'invalid_state', error_description: 'Unbekannte oder abgelaufene Sitzung.' });
    }

    const sessionData = presentationStore.get(state);

    // 4-Säulen Verifikation ausführen
    const verifier = new EUDIVerifier({
      clientId: clientIdX509Hash || RP_CONFIG.clientId,
      expectedNonce: sessionData.nonce,
      publicUrl: PUBLIC_URL,
      trustedIssuerKeys: RP_CONFIG.trustedIssuerKeys
    });

    const rawCredential = presentationData.vp_token || presentationData.credential;
    const result = await verifier.verifyPresentation(rawCredential);

    sessionData.status = result.success ? 'SUCCESS' : 'FAILED';
    sessionData.verificationResult = result;
    sessionData.claims = result.claims || {};
    presentationStore.set(state, sessionData);

    console.log(`[RP Server] Präsentation verifiziert für Sitzung ${state}. Status: ${sessionData.status}`);

    res.json({
      redirect_uri: `${RP_CONFIG.redirectUri}?state=${encodeURIComponent(state)}`
    });
  } catch (e) {
    console.error('[RP Server] Fehler beim Verarbeiten des Präsentations-Callbacks:', e.message);
    res.status(500).json({ error: 'server_error', error_description: e.message });
  }
});

app.get('/api/presentation/status', (req, res) => {
  const { state } = req.query;
  if (!state || !presentationStore.has(state)) {
    return res.status(404).json({ status: 'NOT_FOUND' });
  }
  const sessionData = presentationStore.get(state);
  res.json(sessionData);
});

// Server starten
app.listen(PORT, () => {
  console.log(`
======================================================================`);
  console.log(`🚀 EUDI WALLET PRÄSENTATIONS-SERVER (OPENID4VP) BEREIT`);
  console.log(`======================================================================`);
  console.log(` Local URL   : http://localhost:${PORT}`);
  console.log(` Public URL  : ${PUBLIC_URL}`);
  console.log(` Port        : ${PORT}`);
  console.log(` client_id   : ${clientIdX509Hash || RP_CONFIG.clientId}`);
  console.log(` Szenario    : ${activeScenario ? activeScenario.name : 'Keines'}`);
  console.log(`======================================================================
`);
});

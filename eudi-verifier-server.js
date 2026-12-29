/**
 * EUDI Wallet REST API Server
 * 
 * This module is implementing API endpoints for:
 * 1. RP backend for facilitating credential presentation requests (OpenID4VP) with JWE encryption (direct_post.jwt)
 * 2. Issuer backend for credential issuance of a mock employee ID / digital employee badge card (OpenID4VCI)
 * 
 * It will generate demo keys on demand as fallback and will store them in ./demo-keys.json
 */

const express = require('express');
const session = require('express-session');
const bodyParser = require('body-parser');
const cors = require('cors');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
const dotenv = require('dotenv');
const { EUDIVerifier } = require('./eudi-verifier-helper');
const { EUDIPIDIssuerVerifier } = require('./eudi-issuer-verifier');
const { Logger, log_middleware } = require("./util/logger.js");
const testBehavior = require("./test-behavior.js");

// set up app instance
const app = express();
const PORT = process.env.PORT || 3000;

// read .env
dotenv.config();

// check whether strict RFC9101 mode is enabled
function isRfc9101StrictModeEnabled() {
  return process.env.ENFORCE_RFC9101_STRICT === 'true' ||
    process.env.ENFORCE_JAR_ONE_TIME_USE === 'true' ||
    process.env.ENFORCE_JAR_EXPIRATION === 'true';
}

// configure middleware
app.use(cors({ origin: true, credentials: true }));
app.use((req, res, next) => {
  res.setHeader('ngrok-skip-browser-warning', 'true');
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Headers', '*');
  next();
});
app.use(bodyParser.json({ type: "application/json" }));
app.use(bodyParser.urlencoded({ extended: true }));
app.use(bodyParser.text({ type: ["application/jwt", "text/plain"] }));

// logging middleware
app.use(log_middleware);

// never serve key material or certificates through the static file handler below
app.use((req, res, next) => {
  let file;
  try {
    file = decodeURIComponent(req.path).replace(/\\/g, '/').toLowerCase();
  } catch (e) {
    return res.status(400).end();
  }
  if (/(^|\/)certs(\/|$)|\.(pem|key)$|(^|\/)demo-keys\.json$/.test(file)) {
    return res.status(404).end();
  }
  next();
});

// serve static files from current directory
app.use(express.static(__dirname));

// route for serving main frontend
app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'index.html'));
});

// route for serving the test page
app.get(['/test', '/test.html'], (req, res) => {
  const testFile = path.join(__dirname, 'test.html');
  if (fs.existsSync(testFile)) {
    console.log("[SRV] desired page file found");
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.sendFile(testFile);
  } else {
    console.log("[SRV] desired page file not found; sending index instead");
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.sendFile(path.join(__dirname, 'index.html'));
  }
});

// route for serving the error page
app.get('/error.html', (req, res) => {
  const errorFile = path.join(__dirname, 'error.html');
  if (fs.existsSync(errorFile)) {
    console.log("[SRV] desired page file found");
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.sendFile(errorFile);
  } else {
    console.log("[SRV] desired page file not found; sending index instead");
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.sendFile(path.join(__dirname, 'index.html'));
  }
});

// route for serving support page
app.get(['/support', '/support.html'], (req, res) => {
  const supportFile = path.join(__dirname, 'support.html');
  if (fs.existsSync(supportFile)) {
    console.log("[SRV] desired page file found");
    res.setHeader("Content-Type", "text/html; charset=utf-8");
    res.sendFile(path.join(__dirname, 'support.html'));
  }
  else {
    console.log("[SRV] desired page file not found; sending index instead");
    res.setHeader("Content-Type", "text/html; charset=utf-8");
    res.sendFile(path.join(__dirname, 'index.html'));
  }
});

// route for serving privacy page
app.get(['/privacy', '/privacy.html'], (req, res) => {
  const privacyFile = path.join(__dirname, 'privacy.html');
  if (fs.existsSync(privacyFile)) {
    console.log("[SRV] desired page file found");
    res.setHeader("Content-Type", "text/html; charset=utf-8");
    res.sendFile(path.join(__dirname, 'privacy.html'));
  }
  else {
    console.log("[SRV] desired page file not found; sending index instead");
    res.setHeader("Content-Type", "text/html; charset=utf-8");
    res.sendFile(path.join(__dirname, 'index.html'));
  }
});

// session management for storing nonces + verification results
app.use(session({
  secret: crypto.randomBytes(32).toString('hex'),
  resave: false,
  saveUninitialized: true,
  cookie: { secure: false, httpOnly: true, maxAge: 300000 } // validity period = 5min
}));

// in-memory store for transient status sync (Redis "lite")
const transactionStore = new Map();
const accessTokenStore = new Map(); // token -> { dpopKey, claims }
const authorizationCodeStore = new Map(); // token -> { dpopKey, claims }

// =============================================================================
// DEBUG LOGGING
// =============================================================================

let debugLogging = false;
let logLevel = 0;

if (process.argv && process.argv.length > 2) {
  let args = process.argv.slice(2);
  if (args.find((item) => item.trim() == "-d")) {
    debugLogging = true;
  }
  if (args.find((item) => item.trim() == "--debug")) {
    debugLogging = true;
  }
  if (args.find((item) => item.trim().startsWith("--log-level="))) {
    let level = parseInt(
      args.find((item) => item.trim().startsWith("--log-level=")).trim().split("=")[1],
    );
    console.log("⚠️ log level: ", level);
    logLevel = level;
    if (level > 0) {
      debugLogging = true;
    }
  }
}

console.log("ℹ️ DEBUG LOGGING: ", debugLogging);
const logger = new Logger(debugLogging, logLevel);

// =============================================================================
// SCENARIO & CERTIFICATE MANAGEMENT (scenarios.json & CLI params)
// =============================================================================

let allScenariosMap = {};
let activeScenario = null;
let activeScenarioId = '';
let activeDcqlQuery = null;

let accessCertDerBuffer;
let accessCertPrivateKeyPem;
let registrationCertDerBuffer;
let clientIdX509Hash = '';
let x5cHeaderArray = [];
let verifierInfoArray = [];

function getRequestedScenarioId() {
  const args = process.argv.slice(2);
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg.startsWith('--scenario=')) {
      return arg.split('=')[1].trim();
    }
    if ((arg === '--scenario' || arg === '-s') && args[i + 1]) {
      return args[i + 1].trim();
    }
    if (!arg.startsWith('-')) {
      return arg.trim();
    }
  }
  return process.env.SCENARIO || null;
}

function loadScenarioAndCertificates() {
  console.log('[SCEN] loading scenarios from file: scenarios.json...');
  const scenariosPath = path.join(__dirname, 'scenarios.json');
  let scenariosData = null;

  if (fs.existsSync(scenariosPath)) {
    try {
      scenariosData = JSON.parse(fs.readFileSync(scenariosPath, 'utf8'));
      console.log('[SCEN] scenarios.json has been loaded sucessfully');
    } catch (err) {
      console.error('[SCEN] error while loading scenarios.json:', err.message);
    }
  } else {
    console.warn('[SCEN] scenarios.json not found; falling back to hard-coded default scenarios');
  }

  const scenarios = scenariosData?.scenarios || {
    "pid_age_18": {
      "name": "DE National PID - Altersnachweis (18+)",
      "description": "Fordert Vorname, Nachname und die Bestätigung 'age_equal_or_over 18' aus der deutschen PID an.",
      "certs": {
        "accessCertificate": "certs/access_certificate.pem",
        "accessPrivateKey": "certs/access_certificate_key.pem",
        "registrationCertificate": "certs/registration_certificate.jwt"
      },
      "dcqlQuery": {
        "credentials": [
          {
            "id": "pid_age_credential",
            "format": "dc+sd-jwt",
            "meta": { "vct_values": ["urn:eudi:pid:de:1"] },
            "claims": [
              { "path": ["given_name"] },
              { "path": ["family_name"] },
              { "path": ["age_equal_or_over", "18"] }
            ]
          }
        ],
        "credential_sets": {
          "options": [
            ["pid_age_credential"]
          ]
        }
      }
    }
  };

  // console.log("🔎 scenario definition:", scenarios); // <-- skipping due to very long output

  const requestedId = getRequestedScenarioId();
  const defaultId = scenariosData?.defaultScenario || Object.keys(scenarios)[0];

  if (requestedId && scenarios[requestedId]) {
    activeScenarioId = requestedId;
    console.log(`[SCEN] selected scenario via CLI/ENV: "${activeScenarioId}"`);
  } else {
    if (requestedId) {
      console.warn(`[SCEN] scenario ID "${requestedId}" not found in scenarios.json gefunden; falling back to default`);
    }
    activeScenarioId = defaultId;
    console.log(`[SCEN] selected default scneario: "${activeScenarioId}"`);
  }

  allScenariosMap = scenarios;
  activeScenario = scenarios[activeScenarioId];
  activeDcqlQuery = activeScenario.dcqlQuery;

  console.log(`================================================================`);
  console.log(`  ACTIVE SCENARIO: ${activeScenarioId}`);
  console.log(`  Name           : ${activeScenario.name || 'Unknown'}`);
  console.log(`  Description    : ${activeScenario.description || 'None'}`);
  console.log(`================================================================`);

  console.log('[SCEN] available scenarios in scenarios.json:');
  Object.keys(scenarios).forEach(id => {
    const mark = id === activeScenarioId ? ' -> [ACTIVE]' : '           ';
    console.log(`  ${mark} ${id.padEnd(22)} : ${scenarios[id].name || ''}`);
  });
  console.log('');

  console.log("[SCEN] loading certificates for selected scenario...");
  loadCertificatesForScenario(activeScenario.certs);
}

function loadCertificatesForScenario(certsConfig = {}) {
  const certsDir = path.join(__dirname, 'certs');

  const accessCertPath = certsConfig.accessCertificate
    ? path.resolve(__dirname, certsConfig.accessCertificate)
    : path.join(certsDir, 'access_certificate.cer');

  const accessKeyPath = certsConfig.accessPrivateKey
    ? path.resolve(__dirname, certsConfig.accessPrivateKey)
    : path.join(certsDir, 'access_certificate_key.pem');

  const regCertPath = certsConfig.registrationCertificate
    ? path.resolve(__dirname, certsConfig.registrationCertificate)
    : path.join(certsDir, 'registration_certificate.jwt');

  console.log("🔎 access cert path:", accessCertPath);
  console.log("🔎 access key path:", accessKeyPath);
  console.log("🔎 reg cert path:", regCertPath);

  let loadedAccess = false;

  try {
    if (fs.existsSync(accessKeyPath)) {
      accessCertPrivateKeyPem = fs.readFileSync(accessKeyPath, 'utf8');
      console.log('[CERT] private key loaded from file:', path.basename(accessKeyPath));
    }
    else {
      console.log("[CERT] unable to load private key from file:", path.basename(accessKeyPath));
    }

    if (fs.existsSync(accessCertPath) && accessCertPrivateKeyPem) {
      const rawContent = fs.readFileSync(accessCertPath);
      const x509 = new crypto.X509Certificate(rawContent);
      accessCertDerBuffer = x509.raw;
      loadedAccess = true;
      console.log('[CERT] access certificate loaded from file:', path.basename(accessCertPath));
    }
    else {
      console.log(`[CERT] unable to load access certificate from: ${accessCertPath}`);
    }
  } catch (e) {
    console.warn('[CERT] error while loading the access certificate:', e.message);
  }

  let registrationJwtString = null;
  try {
    if (fs.existsSync(regCertPath)) {
      console.log("🔎 attempting to parse reg cert data...");
      const content = fs.readFileSync(regCertPath, 'utf8').trim();
      if (content.startsWith('eyJ')) {
        registrationJwtString = content;
        console.log('[CERT] registration certificate (JWT) loaded from file:', path.basename(regCertPath));
      } else {
        registrationCertDerBuffer = fs.readFileSync(regCertPath);
        console.log('[CERT] registration certificate (DER) loaded from file:', path.basename(regCertPath));
      }
    }
  } catch (e) {
    console.warn('[CERT] error while loading the registration certificate:', e.message);
  }

  if (!loadedAccess) {
    console.log('[CERT] access cert could not be loaded; synthesizing access cert & key (fallback)...');
    const keyPair = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    accessCertPrivateKeyPem = keyPair.privateKey.export({ type: 'sec1', format: 'pem' });
    accessCertDerBuffer = Buffer.concat([Buffer.from([0x30, 0x82, 0x01, 0x20]), crypto.randomBytes(284)]);
  }

  const sha256Hash = crypto.createHash('sha256').update(accessCertDerBuffer).digest();
  clientIdX509Hash = 'x509_hash:' + sha256Hash.toString('base64url');
  console.log("[CERT] access cert SHA256 hash:", sha256Hash);
  console.log('[CERT] HAIP / x509 client_id:', clientIdX509Hash);

  x5cHeaderArray = [accessCertDerBuffer.toString('base64')];
  console.log("X5C:", x5cHeaderArray);

  if (registrationJwtString) {
    verifierInfoArray = [
      {
        format: 'registration_cert',
        data: registrationJwtString
      }
    ];
  } else {
    if (!registrationCertDerBuffer) {
      registrationCertDerBuffer = Buffer.concat([Buffer.from([0x30, 0x82, 0x01, 0x20]), crypto.randomBytes(284)]);
    }
    verifierInfoArray = [
      {
        format: 'registration_cert',
        data: registrationCertDerBuffer.toString('base64')
      }
    ];
  }
}

function switchScenario(scenarioId) {
  if (!scenarioId || !allScenariosMap[scenarioId]) {
    console.warn(`[SCEN] scenario ID "${scenarioId}" was not found`);
    return false;
  }
  activeScenarioId = scenarioId;
  activeScenario = allScenariosMap[scenarioId];
  activeDcqlQuery = activeScenario.dcqlQuery;
  console.log("🔎 active scenaario ID:", activeScenarioId);
  loadCertificatesForScenario(activeScenario.certs);
  if (typeof RP_CONFIG !== 'undefined') {
    RP_CONFIG.clientId = clientIdX509Hash || 'x509_hash:demo';
    console.log("🔎 set client ID:", RP_CONFIG.clientId);
  }
  console.log(`[SCEN] dynamic switch to scenario: "${activeScenarioId}" (${activeScenario.name || ''})`);
  return true;
}

loadScenarioAndCertificates();

// =============================================================================
// ISSUANCE SCENARIO & CERT MANAGEMENT (issuance_scenarios.json)
// =============================================================================

let allIssuanceScenariosMap = {};
let activeIssuanceScenario = null;
let activeIssuanceScenarioId = '';

let issuerAccessCertDerBuffer;
let issuerAccessCertPrivateKeyPem;
let issuerRegistrationCertDerBuffer;
let issuerRegistrationJwtString = null;
let issuerClientIdX509Hash = '';
let issuerX5cHeaderArray = [];
let issuerInfoArray = [];

function getRequestedIssuanceScenarioId() {
  const args = process.argv.slice(2);
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg.startsWith('--issuance-scenario=')) {
      return arg.split('=')[1].trim();
    }
  }
  return process.env.ISSUANCE_SCENARIO || null;
}

function loadIssuanceScenarioAndCertificates() {
  console.log('[ISS] loading issuance scenarios from: issuance_scenarios.json...');
  const scenariosPath = path.join(__dirname, 'issuance_scenarios.json');
  let scenariosData = null;

  if (fs.existsSync(scenariosPath)) {
    try {
      scenariosData = JSON.parse(fs.readFileSync(scenariosPath, 'utf8'));
      console.log('[ISS] issuance_scenarios.json parsed successfully');
    } catch (err) {
      console.error('[ISS] error while parsing issuance_scenarios.json:', err.message);
    }
  } else {
    console.warn('[ISS] issuance_scenarios.json not found; using fallback');
  }

  if (!scenariosData?.scenarios) {
    console.log("🔎 no scenario data defined; falling back to default scenarios (hard-coded)...");
  }

  const scenarios = scenariosData?.scenarios || {
    "eaa_employee_id": {
      "name": "Mitarbeiter-Ausweis (EAA / SD-JWT VC)",
      "description": "Stellt einen digitalen Mitarbeiter-Ausweis (EAA) im SD-JWT VC Format aus.",
      "certs": {
        "accessCertificate": "certs/issuer_access_certificate.pem",
        "accessPrivateKey": "certs/issuer_access_certificate_key.pem",
        "registrationCertificate": "certs/issuer_registration_certificate.jwt"
      },
      "credentialType": "employee_sd_jwt",
      "vct": "urn:company:employee_id:1",
      "defaultClaims": {
        "given_name": "Erika",
        "family_name": "Mustermann",
        "employee_id": "EMP-2026-9941",
        "department": "IT Infrastructure & Security",
        "role": "Senior System Architect"
      }
    }
  };

  const requestedId = getRequestedIssuanceScenarioId();
  const defaultId = scenariosData?.defaultScenario || Object.keys(scenarios)[0];

  if (requestedId && scenarios[requestedId]) {
    activeIssuanceScenarioId = requestedId;
    console.log(`[ISS] selected scenario via CLI/ENV: "${activeIssuanceScenarioId}"`);
  } else {
    if (requestedId) {
      console.warn(`[ISS] scenario ID "${requestedId}" not found issuance_scenarios.json; using default`);
    }
    activeIssuanceScenarioId = defaultId;
    console.log(`[ISS] selected default scenario: "${activeIssuanceScenarioId}"`);
  }

  allIssuanceScenariosMap = scenarios;
  activeIssuanceScenario = scenarios[activeIssuanceScenarioId];

  console.log(`================================================================`);
  console.log(`  ACTIVE ISSUANCE SCENARIO: [ ${activeIssuanceScenarioId} ]`);
  console.log(`  Name        : ${activeIssuanceScenario?.name || 'Unknown'}`);
  console.log(`  Description : ${activeIssuanceScenario?.description || 'None'}`);
  console.log(`================================================================\n`);

  loadCertificatesForIssuanceScenario(activeIssuanceScenario?.certs);
}

function loadCertificatesForIssuanceScenario(certsConfig = {}) {
  const certsDir = path.join(__dirname, 'certs');

  const accessCertPath = certsConfig.accessCertificate
    ? path.resolve(__dirname, certsConfig.accessCertificate)
    : path.join(certsDir, 'issuer_access_certificate.pem');

  console.log("🔎 [ISS] access cert path:", accessCertPath);

  const accessKeyPath = certsConfig.accessPrivateKey
    ? path.resolve(__dirname, certsConfig.accessPrivateKey)
    : path.join(certsDir, 'issuer_access_certificate_key.pem');

  console.log("🔎 [ISS] access cert key path:", accessKeyPath);

  const regCertPath = certsConfig.registrationCertificate
    ? path.resolve(__dirname, certsConfig.registrationCertificate)
    : path.join(certsDir, 'issuer_registration_certificate.jwt');

  console.log("🔎 [ISS] reg cert path:", regCertPath);

  let loadedAccess = false;

  try {
    if (fs.existsSync(accessKeyPath)) {
      issuerAccessCertPrivateKeyPem = fs.readFileSync(accessKeyPath, 'utf8');
      console.log('[ISS CERT] private key loaded from:', path.basename(accessKeyPath));
    }
    else {
      console.log("[ISS CERT] unable to load private key from:", accessKeyPath);
    }

    if (fs.existsSync(accessCertPath) && issuerAccessCertPrivateKeyPem) {
      const rawContent = fs.readFileSync(accessCertPath);
      const x509 = new crypto.X509Certificate(rawContent);
      issuerAccessCertDerBuffer = x509.raw;
      loadedAccess = true;
      console.log("🔎 isseer access cert:", issuerAccessCertDerBuffer);
      console.log('[ISS CERT] access certificate loaded from:', path.basename(accessCertPath));
    }
    else {
      console.log("[ISS CERT] unable to load access cert from:", accessCertPath);
    }
  } catch (e) {
    console.warn('[ISS CERT] error while loading access certificate:', e.message);
  }

  issuerRegistrationJwtString = null;
  try {
    if (fs.existsSync(regCertPath)) {
      const content = fs.readFileSync(regCertPath, 'utf8').trim();
      if (content.startsWith('eyJ')) {
        issuerRegistrationJwtString = content;
        console.log('[ISS CERT] isser reg cert (JWT) loaded from:', path.basename(regCertPath));
        console.log("🔎 [ISS] reg cert (JWT) content:", issuerRegistrationJwtString);
      } else {
        issuerRegistrationCertDerBuffer = fs.readFileSync(regCertPath);
        console.log('[ISS CERT] issuer reg cert (DER) loaded from:', path.basename(regCertPath));
        console.log("🔎 [ISS] reg cert (DER) content:", issuerRegistrationCertDerBuffer);
      }
    }
  } catch (e) {
    console.warn('[ISS CERT] error while loading reg cert:', e.message);
  }

  if (!loadedAccess) {
    console.log('[ISS CERT] synthesizing access cert & private key (demo fallback)...');
    const keyPair = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    issuerAccessCertPrivateKeyPem = keyPair.privateKey.export({ type: 'sec1', format: 'pem' });
    issuerAccessCertDerBuffer = Buffer.concat([Buffer.from([0x30, 0x82, 0x01, 0x20]), crypto.randomBytes(284)]);
  }

  const sha256Hash = crypto.createHash('sha256').update(issuerAccessCertDerBuffer).digest();
  issuerClientIdX509Hash = 'x509_hash:' + sha256Hash.toString('base64url');
  console.log('[ISS CERT] HAIP issuer_client_id:', issuerClientIdX509Hash);
  console.log("🔎 [ISS] WRPAC SHA256 hash:", sha256Hash);

  issuerX5cHeaderArray = [issuerAccessCertDerBuffer.toString('base64')];
  /*
  if (pidIssuer && typeof pidIssuer !== 'undefined') {
    if (issuerAccessCertPrivateKeyPem) pidIssuer.issuerPrivateKeyPem = issuerAccessCertPrivateKeyPem;
    if (issuerX5cHeaderArray) pidIssuer.issuerX5cHeaderArray = issuerX5cHeaderArray;
  }
  */
  console.log("🔎 [ISS] x5c:", issuerX5cHeaderArray);

  if (issuerRegistrationJwtString) {
    console.log("⚠️ [ISS] populating reg cert as JWT");
    issuerInfoArray = [
      {
        format: 'registration_cert',
        data: issuerRegistrationJwtString
      }
    ];
  } else {
    console.log("⚠️ [ISS] populating reg cert as DER");
    if (!issuerRegistrationCertDerBuffer) {
      issuerRegistrationCertDerBuffer = Buffer.concat([Buffer.from([0x30, 0x82, 0x01, 0x20]), crypto.randomBytes(284)]);
    }
    issuerInfoArray = [
      {
        format: 'registration_cert',
        data: issuerRegistrationCertDerBuffer.toString('base64')
      }
    ];
  }
}

function switchIssuanceScenario(scenarioId) {
  if (!scenarioId || !allIssuanceScenariosMap[scenarioId]) {
    console.warn(`[ISS SCEN] scenario ID "${scenarioId}" not found`);
    return false;
  }
  activeIssuanceScenarioId = scenarioId;
  activeIssuanceScenario = allIssuanceScenariosMap[scenarioId];
  loadCertificatesForIssuanceScenario(activeIssuanceScenario.certs);
  console.log(`[ISS SCEN] dynamic switch to scenario: "${activeIssuanceScenarioId}" (${activeIssuanceScenario.name || ''})`);
  return true;
}

loadIssuanceScenarioAndCertificates();

// RP configuration
const RP_CONFIG = {
  clientId: clientIdX509Hash || 'x509_hash:demo',
  publicUrl: process.env.PUBLIC_URL || `http://localhost:${PORT}`,
  trustedIssuerKeys: [],
  trustedWalletKeys: []
};

console.log("🔎 RP_CONFIG:", RP_CONFIG);

// issuer configuration
const ISSUER_CONFIG = {
  issuerId: process.env.ISSUER_ID || `http://localhost:${PORT}/api/issuance`, // dynamic IssuerId matching the server host
  publicUrl: process.env.PUBLIC_URL || `http://localhost:${PORT}`,
  trustedWalletKeys: []
};

console.log("🔎 ISSUER_CONFIG:", ISSUER_CONFIG);

// generate crypto keys for demo purposes (simulated trust store / PKI)
let demoIssuerKeys, demoWalletKeys, rpSigningKeys;
let rpSigningCertBase64 = "";

try {
  const { execSync } = require('child_process');
  if (!fs.existsSync('./rp-private-key.pem')) {
    const cnfContent = `[req]\ndistinguished_name = req_distinguished_name\nreq_extensions = v3_req\nx509_extensions = v3_req\nprompt = no\n\n[req_distinguished_name]\nCN = client.example.org\n\n[v3_req]\nkeyUsage = nonRepudiation, digitalSignature, keyEncipherment\nextendedKeyUsage = serverAuth, clientAuth\nsubjectAltName = DNS:client.example.org`;
    fs.writeFileSync('./openssl.cnf', cnfContent);
    execSync("openssl ecparam -name prime256v1 -genkey -noout -out ./rp-private-key.pem");
    execSync("openssl req -new -x509 -key ./rp-private-key.pem -out ./rp-cert.pem -days 365 -config ./openssl.cnf");
  }
  const privPem = fs.readFileSync('./rp-private-key.pem', 'utf8');
  const certPem = fs.readFileSync('./rp-cert.pem', 'utf8');
  rpSigningKeys = {
    privateKey: crypto.createPrivateKey(privPem),
    publicKey: crypto.createPublicKey(certPem)
  };
  rpSigningCertBase64 = certPem
    .replace(/-----\s*(BEGIN|END)\s+CERTIFICATE\s*-----/g, '')
    .replace(/[\r\n]/g, '');
  console.log('[SERV] RP signing certificate loaded + extracted x5c');
} catch (err) {
  console.error('Error while loading RP cert/key:', err);
  rpSigningKeys = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
}

try {
  // console.log("⚠️ creating demo keys");
  demoIssuerKeys = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  demoWalletKeys = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  // console.log("🔎", demoIssuerKeys);

  // populate trust store
  RP_CONFIG.trustedIssuerKeys.push(demoIssuerKeys.publicKey.export({ type: 'spki', format: 'pem' }));
  RP_CONFIG.trustedWalletKeys.push(demoWalletKeys.publicKey.export({ type: 'spki', format: 'pem' }));
  ISSUER_CONFIG.trustedWalletKeys.push(demoWalletKeys.publicKey.export({ type: 'spki', format: 'pem' }));

  fs.writeFileSync('./demo-keys.json', JSON.stringify({
    demoWalletKeys: {
      privateKey: demoWalletKeys.privateKey.export({ type: 'sec1', format: 'pem' }),
      publicKey: demoWalletKeys.publicKey.export({ type: 'spki', format: 'pem' })
    },
    demoIssuerKeys: {
      privateKey: demoIssuerKeys.privateKey.export({ type: 'sec1', format: 'pem' }),
      publicKey: demoIssuerKeys.publicKey.export({ type: 'spki', format: 'pem' })
    }
  }, null, 2));
  console.log('[SERV] demo keys have been successfully exported to ./demo-keys.json');
} catch (e) {
  console.error('Error while generating the keys:', e);
}

// instantiating the issuer verifier
const pidIssuer = new EUDIPIDIssuerVerifier({
  issuerId: ISSUER_CONFIG.issuerId,
  issuerPrivateKeyPem: demoIssuerKeys.privateKey.export({ type: 'sec1', format: 'pem' }),
  issuerPublicKeyPem: demoIssuerKeys.publicKey.export({ type: 'spki', format: 'pem' }),
  trustedWalletKeys: ISSUER_CONFIG.trustedWalletKeys
});

// =============================================================================
// CRYPTO AUX FUNCTIONS FOR JWE DECRYPTION (ECDH-ES + A128GCM/A256GCM)
// =============================================================================

function deriveConcatKDF(sharedSecret, keyLengBytes, encAlg, apuB64 = "", apvB64 = "") {
  const algBuf = Buffer.from(encAlg, 'ascii');
  const algLen = Buffer.alloc(4);
  algLen.writeUInt32BE(algBuf.length, 0);

  const apuBuf = apuB64 ? Buffer.from(apuB64, "base64url") : Buffer.alloc(0);
  const apuLen = Buffer.alloc(4);
  apuLen.writeUInt32BE(apuBuf.length, 0);

  const apvBuf = apvB64 ? Buffer.from(apvB64, "base64url") : Buffer.alloc(0);
  const apvLen = Buffer.alloc(4);
  apvLen.writeUInt32BE(apvBuf.length, 0);

  const keyDataLen = Buffer.alloc(4);
  keyDataLen.writeUInt32BE(keyLengBytes * 8, 0);

  const otherInfo = Buffer.concat([
    algLen, algBuf,
    apuLen, apuBuf,
    apvLen, apvBuf,
    keyDataLen
  ]);

  const counter = Buffer.alloc(4);
  counter.writeUInt32BE(1, 0);

  const hashInput = Buffer.concat([counter, sharedSecret, otherInfo]);
  return crypto.createHash("sha256").update(hashInput).digest().subarray(0, keyLengBytes);
}

/*
function encryptPayloadToJWE(payloadString, recipientJwk, encAlg = 'A128GCM') {
  const recipientPubKey = crypto.createPublicKey({ key: recipientJwk, format: 'jwk' });
  const ephemeralKeyPair = crypto.generateKeyPairSync('ec', { namedCurve: recipientJwk.crv || 'P-256' });
  const epkJwk = ephemeralKeyPair.publicKey.export({ format: 'jwk' });

  // ECDH key agreement
  const sharedSecret = crypto.diffieHellman({
    privateKey: ephemeralKeyPair.privateKey,
    publicKey: recipientPubKey
  });

  const keyLen = encAlg === 'A256GCM' ? 32 : 16;
  const cek = crypto.hkdfSync('sha256', sharedSecret, Buffer.alloc(0), Buffer.from(encAlg, 'utf8'), keyLen);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv(encAlg === 'A256GCM' ? 'aes-256-gcm' : 'aes-128-gcm', cek, iv);

  const jweHeader = {
    alg: 'ECDH-ES',
    enc: encAlg,
    epk: { kty: epkJwk.kty, crv: epkJwk.crv, x: epkJwk.x, y: epkJwk.y }
  };

  const headerB64 = Buffer.from(JSON.stringify(jweHeader)).toString('base64url');
  cipher.setAAD(Buffer.from(headerB64, 'ascii'));
  const ciphertext = Buffer.concat([cipher.update(payloadString, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();

  return `${headerB64}..${iv.toString('base64url')}.${ciphertext.toString('base64url')}.${tag.toString('base64url')}`;
}
*/

function encryptCredentialResponseJWE(responseDataObj, recipientJwkOrObj, options = {}) {
  console.log("!!!", options);
  let payloadString;
  if (typeof responseDataObj === "string") {
    payloadString = responseDataObj;
  }
  else if (Buffer.isBuffer(responseDataObj)) {
    payloadString = responseDataObj.toString("utf8");
  }
  else if (typeof responseDataObj === "object" && responseDataObj !== null) {
    payloadString = JSON.stringify(responseDataObj);
  }
  else {
    payloadString = String(responseDataObj);
  }

  let recipientJwk = recipientJwkOrObj;
  if (recipientJwkOrObj && recipientJwkOrObj.jwk) {
    recipientJwk = recipientJwkOrObj.jwk;
  }

  if (!recipientJwk || typeof recipientJwk !== "object") {
    throw new Error("Invalid or missing recipient JWK for JWE encryption");
  }

  const recipientPubKey = crypto.createPublicKey({ key: recipientJwk, format: 'jwk' });
  const curveName = (recipientJwk.crv === "P-256" || !recipientJwk.crv) ? "prime256v1" : recipientJwk.crv;
  const ephemeralKeyPair = crypto.generateKeyPairSync('ec', { namedCurve: curveName });
  const epkJwk = ephemeralKeyPair.publicKey.export({ format: 'jwk' });

  // ECDH key agreement
  const sharedSecret = crypto.diffieHellman({
    privateKey: ephemeralKeyPair.privateKey,
    publicKey: recipientPubKey
  });

  const alg = (typeof options === "object" && options.alg) ? options.alg : "ECDH-ES";
  const encAlg = (typeof options === "object" && options.enc) ? options.enc : (typeof options === "string" ? options : "A128GCM");
  const apuB64 = (typeof options === "object" && options.apu) ? options.apu : "";
  const apvB64 = (typeof options === "object" && options.apv) ? options.apv : "";
  const keyLen = encAlg === "A256GCM" ? 2 : 16;
  const kdfAlgId = alg === "ECDH-ES" ? encAlg : alg;
  const cek = deriveConcatKDF(sharedSecret, keyLen, kdfAlgId, apuB64, apvB64);

  const iv = crypto.randomBytes(12);
  const ciphername = encAlg === "A256GCM" ? "aes-256-gcm" : "aes-128-gcm";
  const cipher = crypto.createCipheriv(ciphername, cek, iv);

  const jweHeader = {
    alg: alg,
    enc: encAlg,
    epk: { kty: epkJwk.kty, crv: epkJwk.crv, x: epkJwk.x, y: epkJwk.y }
  };

  if (apuB64) {
    jweHeader.apu = apuB64;
  }

  if (apvB64) {
    jweHeader.apv = apvB64;
  }

  const headerB64 = Buffer.from(JSON.stringify(jweHeader)).toString("base64url");
  cipher.setAAD(Buffer.from(headerB64, "ascii"));

  const ciphertext = Buffer.concat([cipher.update(payloadString, "utf-8"), cipher.final()]);
  const tag = cipher.getAuthTag();

  return `${headerB64}..${iv.toString('base64url')}.${ciphertext.toString('base64url')}.${tag.toString('base64url')}`;
}

function getPrivateKeyObject(keyInput) {
  if (!keyInput) {
    return null;
  }

  if (keyInput instanceof crypto.KeyObject || (typeof keyInput === "object" && keyInput.type === "private")) {
    return keyInput;
  }

  if (typeof keyInput === "object" & keyInput.privateKey && keyInput.privateKey !== keyInput) {
    return getPrivateKeyObject(keyInput.privateKey);
  }

  if (typeof keyInput === "string" || Buffer.isBuffer(keyInput)) {
    try {
      return crypto.createPrivateKey(keyInput);
    } catch (error) {
      //
    }
  }

  if (typeof keyInput === "object" && keyInput.key) {
    try {
      return crypto.createPrivateKey(keyInput);
    } catch (error) {
      ///
    }
  }

  if (typeof keyInput === "string" && keyInput.trim().length > 0 && !keyInput.trim().startsWith("{")) {
    try {
      return crypto.createPrivateKey(keyInput);
    } catch (error) {
      //
    }
  }

  if (Buffer.isBuffer(keyInput)) {
    try {
      return crypto.createPrivateKey(keyInput);
    } catch (error) {
      //
    }
  }

  if (typeof keyInput === "object" && keyInput.privateKey && keyInput.privateKey !== keyInput) {
    const resolved = getPrivateKeyObject(keyInput.privateKey);
    if (resolved) {
      return resolved;
    }
  }

  if (typeof keyInput === "object" && keyInput.kty && keyInput.d) {
    try {
      return crypto.createPrivateKey({ key: keyInput, format: "jwk" });
    } catch (error) {
      //
    }
  }

  return null;
}

function getIssuerPrivateKey(passedKey) {
  console.log("🔎 passed key:", passedKey);
  let key = getPrivateKeyObject(passedKey);
  if (key) {
    return key;
  }

  if (typeof pidIssuer !== "undefined" && pidIssuer.issuerPrivateKeyPem) {
    key = getPrivateKeyObject(pidIssuer.issuerPrivateKeyPem);
    if (key) {
      return key;
    }
  }

  if (typeof demoIssuerKeys !== "undefined") {
    key = getPrivateKeyObject(demoIssuerKeys);
    if (key) {
      return key;
    }
  }

  return null;
}

function extractHolderJwk(credentialRequest, defaultKey = null) {
  if (!credentialRequest) {
    return defaultKey;
  }

  function findJwkDeep(obj) {
    if (!obj) {
      return null;
    }

    if (typeof obj === "object") {
      if (obj.jwk && typeof obj.jwk === "object" && obj.jwk.kty === "EC" && obj.jwk.x && obj.jwk.y) {
        return obj.jwk;
      }
      if (obj.jty === "EC" && obj.x && obj.y) {
        return obj;
      }

      for (const key of Object.keys(obj)) {
        if (key.includes("encryption")) {
          continue;
        }
        const res = findJwkDeep(obj[key]);
        if (res) {
          return res;
        }
      }
    }
    else if (typeof obj === "string" && obj.startsWith("ey") && obj.split(".").length === 3) {
      const parts = obj.split(".");
      for (let i = 0; i < 2; i++) {
        try {
          const decoded = JSON.parse(Buffer.from(parts[i], "base64url").toString("utf8"));
          const res = findJwkDeep(decoded);
          if (res) {
            return res;
          }
        } catch (error) {
          //
        }
      }
    }
    return null;
  }

  let holderKey = null;
  if (credentialRequest.proof || credentialRequest.proofs) {
    holderKey = findJwkDeep(credentialRequest.proof || credentialRequest.proofs);
  }
  if (!holderKey) {
    holderKey = findJwkDeep(credentialRequest);
  }

  return holderKey || defaultKey;
}

// ─────────────────────────────────────────────────────────────────────────────
// LIGHTWEIGHT CBOR CODEC (RFC 8949)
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
      throw new Error("Floating point numbers not supported on this crypto layer");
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

function base64url(strOrBuffer) {
  const buffer = Buffer.isBuffer(strOrBuffer) ? strOrBuffer : Buffer.from(strOrBuffer);
  return buffer.toString('base64url');
}


function decryptJweResponse(jweString, privateKeyInput) {
  console.log("🔎 Decrypting:", jweString);
  console.log("🔎 Key:", privateKeyInput);
  const parts = jweString.split('.');
  if (parts.length !== 5) {
    throw new Error('Invalid JWE format; 5 segments were expected');
  }

  const [protectedHeaderB64, encryptedKeyB64, ivB64, ciphertextB64, tagB64] = parts;

  const header = JSON.parse(Buffer.from(protectedHeaderB64, 'base64url').toString('utf8'));
  if (header.alg !== 'ECDH-ES') {
    throw new Error(`Unsupported JWE algorithm: ${header.alg}`);
  }
  if (header.enc !== 'A128GCM' && header.enc !== 'A256GCM') {
    throw new Error(`Unsupported symmetric encryption: ${header.enc}`);
  }
  if (!header.epk) {
    throw new Error('Ephemeral public key (epk) missing in JWE header');
  }

  const walletEphemeralPublicKey = crypto.createPublicKey({
    key: header.epk,
    format: 'jwk'
  });

  const rpPrivateKey = getPrivateKeyObject(privateKeyInput);

  const sharedSecret = crypto.diffieHellman({
    privateKey: rpPrivateKey,
    publicKey: walletEphemeralPublicKey
  });

  const keyLengthBytes = header.enc === 'A128GCM' ? 16 : 32;
  const cek = deriveConcatKDF(
    sharedSecret,
    keyLengthBytes,
    header.enc,
    header.apu,
    header.apv
  );

  const iv = Buffer.from(ivB64, 'base64url');
  const ciphertext = Buffer.from(ciphertextB64, 'base64url');
  const tag = Buffer.from(tagB64, 'base64url');
  const aad = Buffer.from(protectedHeaderB64, 'ascii');

  const decipher = crypto.createDecipheriv(
    header.enc === 'A128GCM' ? 'aes-128-gcm' : 'aes-256-gcm',
    cek,
    iv
  );

  decipher.setAAD(aad);
  decipher.setAuthTag(tag);

  const decrypted = Buffer.concat([
    decipher.update(ciphertext),
    decipher.final()
  ]);

  console.log(`[TEST] response encrypted by wallet with enc=${header.enc}, curve=${header.epk.crv}`);

  return JSON.parse(decrypted.toString('utf8'));
}

// =============================================================================
// SPREAD ENDPOINTS FOR PRESENTATION (OPENID4VP)
// =============================================================================

app.get('/api/scenarios', (req, res) => {
  res.json({
    success: true,
    activeScenarioId: activeScenarioId,
    scenarios: allScenariosMap,
    clientId: RP_CONFIG.clientId,
    publicUrl: RP_CONFIG.publicUrl
  });
});

app.get('/api/scenario', (req, res) => {
  res.json({
    success: true,
    scenarioId: activeScenarioId,
    scenario: activeScenario,
    scenarios: allScenariosMap,
    clientId: RP_CONFIG.clientId,
    publicUrl: RP_CONFIG.publicUrl
  });
});

app.post('/api/scenario/select', (req, res) => {
  const { scenarioId } = req.body || {};
  if (switchScenario(scenarioId)) {
    res.json({
      success: true,
      scenarioId: activeScenarioId,
      scenario: activeScenario,
      clientId: RP_CONFIG.clientId
    });
  } else {
    res.status(400).json({ success: false, error: `Unknown scenario: ${scenarioId}` });
  }
});

app.all('/api/presentation/initiate', (req, res) => {
  const reqScenario = req.query.scenario || (req.body && req.body.scenario);
  if (reqScenario && allScenariosMap[reqScenario]) {
    switchScenario(reqScenario);
  }
  const missingFiles = testBehavior.missingCertFiles(activeScenario, __dirname);
  if (missingFiles.length > 0) {
    const error = `Scenario "${activeScenarioId}": missing certificate file(s): ${missingFiles.join(', ')}`;
    console.error(`[RP] ${error}`);
    return res.status(409).json({ success: false, error });
  }
  const sessionId = 'session_' + crypto.randomBytes(12).toString('hex');
  const nonce = 'nonce_' + crypto.randomBytes(16).toString('hex');

  let privateKeyPem, publicKeyJwk;
  try {
    const encKeyPair = crypto.generateKeyPairSync('ec', { namedCurve: testBehavior.encryptionCurve(activeScenario) });
    privateKeyPem = encKeyPair.privateKey.export({ type: 'sec1', format: 'pem' });
    publicKeyJwk = encKeyPair.publicKey.export({ format: 'jwk' });
  } catch (e) {
    console.error('Error during key pair generation for JWE:', e);
  }

  req.session.sessionId = sessionId;
  req.session.expectedNonce = nonce;
  req.session.verificationStatus = 'PENDING';

  const nowSec = Math.floor(Date.now() / 1000);
  const ttlSeconds = parseInt(process.env.JAR_LIFETIME_SECONDS || '300', 10);

  transactionStore.set(sessionId, {
    type: 'PRESENTATION',
    nonce: nonce,
    status: 'PENDING',
    claims: null,
    errors: [],
    responseCode: null,
    privateKeyPem: privateKeyPem,
    publicKeyJwk: publicKeyJwk,
    dcqlQuery: activeDcqlQuery,
    createdAt: nowSec,
    expiresAt: nowSec + ttlSeconds,
    requestJwtFetched: false
  });

  const requestUri = `${RP_CONFIG.publicUrl}/api/presentation/request-jwt?sid=${sessionId}`;
  const qrCodeUrl = testBehavior.launchUrl(activeScenario, RP_CONFIG.clientId, requestUri);

  console.log(`[RP] session initiated; ID: ${sessionId}, expected nonce: ${nonce}`);

  res.json({
    success: true,
    sessionId: sessionId,
    qrCodeUrl: qrCodeUrl,
    pollEndpoint: `/api/presentation/status?sid=${sessionId}`
  });
});

app.get('/api/presentation/request-jwt', (req, res) => {
  console.log("[RP] request object is being fetched by wallet...");
  const sessionId = req.query.sid;

  if (!sessionId || !transactionStore.has(sessionId)) {
    return res.status(400).json({ error: 'invalid_request', error_description: 'Invalid or expired transaction ID' });
  }

  const tx = transactionStore.get(sessionId);
  const nowSec = Math.floor(Date.now() / 1000);

  if (testBehavior.replaceRequestUriReply(activeScenario, res)) {
    return;
  }

  // RFC 9101 strict mode guard rails
  if (isRfc9101StrictModeEnabled()) {
    // 1. Expiration Check
    if (tx.expiresAt && nowSec > tx.expiresAt) {
      console.error(`[RP] ❌ JAR request object for session ${sessionId} is expired (exp: ${tx.expiresAt}, current: ${nowSec}).`);
      return res.status(410).json({
        error: 'invalid_request',
        error_description: 'Request object (JAR) has expired'
      });
    }

    // 2. One-Time Retrieval Check
    if (tx.requestJwtFetched) {
      console.error(`[RP] ❌ JAR request object for session ${sessionId} already consumed`);
      /*return res.status(410).json({
        error: 'invalid_request',
        error_description: 'Request object (JAR) has been consumed already'
      });*/
      const error = "invalid_request";
      const error_description = "Request object (JAR) has been consumed already";
      const errRedirectUrl = `${RP_CONFIG.publicUrl}/error.html?sid=${encodeURIComponent(sessionId || '')}&error=${encodeURIComponent(error)}&error_description=${encodeURIComponent(error_description || 'Test')}`;
      return res.status(200).json({ redirect_uri: errRedirectUrl, error: error, error_description: error_description });
    }

    // mark as consumed
    tx.requestJwtFetched = true;
    transactionStore.set(sessionId, tx);
  }

  const dcqlQuery = tx.dcqlQuery || activeDcqlQuery;
  const iat = tx.createdAt || nowSec;
  const exp = tx.expiresAt || (nowSec + 300);

  const requestPayload = {
    iss: RP_CONFIG.clientId,
    aud: "https://self-issued.me/v2",
    iat: iat,
    exp: exp,
    // scope: "openid", // <-- will break presentation request if present
    response_type: "vp_token",
    response_mode: "direct_post.jwt",
    response_uri: `${RP_CONFIG.publicUrl}/api/presentation/callback`,
    client_id: RP_CONFIG.clientId,
    nonce: tx.nonce,
    state: sessionId,
    dcql_query: dcqlQuery,
    client_metadata: {
      jwks: {
        keys: [
          {
            ...tx.publicKeyJwk,
            kid: "enc-key-1",
            use: "enc",
            alg: "ECDH-ES"
          }
        ]
      },
      vp_formats_supported: {
        "dc+sd-jwt": {
          "sd-jwt_alg_values": ["ES256", "Ed25519"],
          "kb-jwt_alg_values": ["ES256", "Ed25519"]
        },
        "mso_mdoc": {
          // "alg": ["ES256", "Ed25519"]
          "issuerauth_alg_values": [-7, -9, -50],
          "deviceauth_alg_values": [-7, -9, -50]
        }
      },
      encrypted_response_enc_values_supported: ["A128GCM", "A256GCM"]
    },
    verifier_info: verifierInfoArray
  };

  const jwtHeader = {
    alg: 'ES256',
    typ: 'oauth-authz-req+jwt'
  };
  if (x5cHeaderArray.length > 0) {
    jwtHeader.x5c = x5cHeaderArray;
  } else if (rpSigningCertBase64) {
    jwtHeader.x5c = [rpSigningCertBase64];
  }

  // apply overrides from scenario definition
  if (activeScenario) {
    if (activeScenario.headerOverrides && typeof activeScenario.headerOverrides === 'object') {
      console.log(`[RP] applying headerOverrides from scenario "${activeScenarioId}"...`);
      for (const [k, v] of Object.entries(activeScenario.headerOverrides)) {
        if (v === null || v === '__DELETE__') {
          delete jwtHeader[k];
          console.log(`  - header field deleted: '${k}'`);
        } else {
          jwtHeader[k] = v;
          console.log(`  - header field overwritten: '${k}' = ${JSON.stringify(v)}`);
        }
      }
    }

    if (activeScenario.payloadOverrides && typeof activeScenario.payloadOverrides === 'object') {
      console.log(`[RP] applying payloadOverrides from scenario "${activeScenarioId}"...`);
      for (const [k, v] of Object.entries(activeScenario.payloadOverrides)) {
        if (v === null || v === '__DELETE__') {
          delete requestPayload[k];
          console.log(`  - payload field deleted: '${k}'`);
        } else {
          requestPayload[k] = v;
          console.log(`  - payload field overwritten: '${k}' = ${JSON.stringify(v)}`);
        }
      }
    }
  }

  try {
    testBehavior.mutateRequest(activeScenario, requestPayload, {
      rpPrivateKey: rpSigningKeys.privateKey,
      rpCertBase64: rpSigningCertBase64
    });

    const tokenInput = `${Buffer.from(JSON.stringify(jwtHeader)).toString('base64url')}.${Buffer.from(JSON.stringify(requestPayload)).toString('base64url')}`;

    // use the private key mathcing with the x5c cert (accessCertPrivateKeyPem)
    const signingKey = accessCertPrivateKeyPem || rpSigningKeys.privateKey;

    // ES256 / JWS requires IEEE P1363 encoding (64 byte r||s buffer)
    const signature = crypto.sign('SHA256', Buffer.from(tokenInput), {
      key: signingKey,
      dsaEncoding: 'ieee-p1363'
    });
    const signedJwt = testBehavior.finalizeRequest(activeScenario, `${tokenInput}.${signature.toString('base64url')}`);

    console.log(`[RP] JAR request for session ${sessionId} has been delivered to wallet`);
    console.log(signedJwt);

    res.setHeader('Content-Type', testBehavior.requestContentType(activeScenario));
    //res.setHeader('Content-Type', 'application/json');
    res.setHeader('Cache-Control', 'no-store');
    res.send(signedJwt);
  } catch (err) {
    console.error('JAR signing error:', err);
    res.status(500).json({ error: 'Cryptographic server error while generating the JAR' });
  }
});

function validateCredentialSetsFulfillment(dcqlQuery, parsedVpToken) {
  if (!dcqlQuery || typeof dcqlQuery !== 'object') {
    return { valid: true };
  }
  if (!parsedVpToken || typeof parsedVpToken !== 'object' || Array.isArray(parsedVpToken)) {
    return { valid: false, error: 'Invalid vp_token format (object expected)' };
  }

  const presentedIds = new Set(
    Object.keys(parsedVpToken).filter(id => {
      const val = parsedVpToken[id];
      return Array.isArray(val) ? val.length > 0 : Boolean(val);
    })
  );

  if (Array.isArray(dcqlQuery.credential_sets) && dcqlQuery.credential_sets.length > 0) {
    for (let i = 0; i < dcqlQuery.credential_sets.length; i++) {
      const set = dcqlQuery.credential_sets[i];
      const isRequired = set.required !== false; // default = true
      if (!isRequired) continue;

      const options = Array.isArray(set.options) ? set.options : [];
      const satisfied = options.some(
        opt => Array.isArray(opt) && opt.length > 0 && opt.every(id => presentedIds.has(id))
      );

      if (!satisfied) {
        return {
          valid: false,
          error: `Mandatory credential set #${i + 1} not satiesfied; expected one of these options: ${JSON.stringify(options)}; actual: [${Array.from(presentedIds).join(', ')}].`
        };
      }
    }
    return { valid: true };
  }

  if (Array.isArray(dcqlQuery.credentials) && dcqlQuery.credentials.length > 0) {
    const missingIds = dcqlQuery.credentials
      .map(c => c.id)
      .filter(id => id && !presentedIds.has(id));
    if (missingIds.length > 0) {
      return {
        valid: false,
        error: `Not all requested credentials presented; missing: ${missingIds.join(', ')}.`
      };
    }
  }

  return { valid: true };
}

app.post('/api/presentation/callback', testBehavior.replaceResponseUriReply(() => activeScenario), async (req, res) => {
  let { vp_token, state, wia_token, response, error, error_description } = req.body || {};

  console.log(`[RP] direct_post callback received`);

  if (error) {
    console.error(`[RP] ❌ received error from wallet: ${error} (${error_description || ''})`);
    const sessionState = state || req.query.sid;
    if (sessionState && transactionStore.has(sessionState)) {
      const tx = transactionStore.get(sessionState);
      tx.status = 'FAILED';
      tx.errors = [`Wallet protocol error (${error}): ${error_description || 'Request rejected by wallet'}`];
      transactionStore.set(sessionState, tx);
    }
    const errRedirectUrl = `${RP_CONFIG.publicUrl}/error.html?sid=${encodeURIComponent(sessionState || '')}&error=${encodeURIComponent(error)}&error_description=${encodeURIComponent(error_description || 'Request rejected by wallet')}`;
    return res.status(200).json({ redirect_uri: errRedirectUrl });
  }

  let isEncrypted = false;
  let decryptedPayload = null;
  let decryptionError = null;

  let tokenToDecrypt = response || (typeof req.body === 'string' ? req.body : null);

  if (!tokenToDecrypt && req.body && typeof req.body === 'object') {
    const keys = Object.keys(req.body);
    if (keys.length === 1 && typeof keys[0] === 'string' && keys[0].split('.').length === 5) {
      tokenToDecrypt = keys[0];
    }
  }

  if (tokenToDecrypt && typeof tokenToDecrypt === 'string' && tokenToDecrypt.split('.').length === 5) {
    isEncrypted = true;
    console.log('[RP] JWE envelope detected; decrypting (direct_post.jwt)...');

    let assumedState = state || req.query.sid || req.query.state;

    if (assumedState && transactionStore.has(assumedState)) {
      const tx = transactionStore.get(assumedState);
      if (tx.privateKeyPem) {
        try {
          decryptedPayload = decryptJweResponse(tokenToDecrypt, tx.privateKeyPem);
          state = assumedState;
          console.log(`[RP] JWE decrypted successfully with key belonging to session: ${state}`);
        } catch (err) {
          decryptionError = err;
          console.warn(`[RP] decryption attempt has failed:`, err.message);
        }
      }
    }

    if (!decryptedPayload) {
      console.log('[RP] searching all pending transactions for matching key...');
      for (const [txId, tx] of transactionStore.entries()) {
        if (tx.status === 'PENDING' && tx.privateKeyPem) {
          try {
            console.log("(2) attempting to decrypt JWE payload")
            decryptedPayload = decryptJweResponse(tokenToDecrypt, tx.privateKeyPem);
            state = txId;
            console.log(`[RP] JWE decrypted with key belonging to session: ${state}`);
            break;
          } catch (err) {
            console.log(`[RP] key from session ${txId} failed; attempting next key`);
          }
        }
      }
    }

    if (decryptedPayload) {
      if (decryptedPayload.error) {
        console.error(`[RP] ❌ wallet transmitted an error in JWE: ${decryptedPayload.error} (${decryptedPayload.error_description || ''})`);
        if (state && transactionStore.has(state)) {
          const tx = transactionStore.get(state);
          tx.status = 'FAILED';
          tx.errors = [`Wallet protocol error (${decryptedPayload.error}): ${decryptedPayload.error_description || 'wallet rejected the request'}`];
          transactionStore.set(state, tx);
        }
        const errRedirectUrl = `${RP_CONFIG.publicUrl}/error.html?sid=${encodeURIComponent(state || '')}&error=${encodeURIComponent(decryptedPayload.error)}&error_description=${encodeURIComponent(decryptedPayload.error_description || 'Wallet rejected the request')}`;
        return res.status(200).json({ redirect_uri: errRedirectUrl });
      }
      vp_token = decryptedPayload.vp_token;
      wia_token = decryptedPayload.wia_token || wia_token;
    } else {
      console.error('[RP] ❌ JWE decryption has failed; no matching session ID found');
      const errRedirectUrl = `${RP_CONFIG.publicUrl}/error.html?error=decryption_failed&error_description=${encodeURIComponent(decryptionError ? decryptionError.message : 'Payload could not be decoded with any active session key')}`;
      return res.status(200).json({ redirect_uri: errRedirectUrl });
    }
  }

  console.log(`[RP] callback session (state): ${state}`);

  if (!state || !transactionStore.has(state)) {
    const errRedirectUrl = `${RP_CONFIG.publicUrl}/error.html?error=invalid_session&error_description=${encodeURIComponent('Transaction context missing or expired')}`;
    return res.status(200).json({ redirect_uri: errRedirectUrl });
  }

  const tx = transactionStore.get(state);

  try {
    let parsedVpToken;
    if (typeof vp_token === 'string') {
      try {
        parsedVpToken = JSON.parse(vp_token);
      } catch (e) {
        parsedVpToken = JSON.parse(decodeURIComponent(vp_token));
      }
    } else {
      parsedVpToken = vp_token;
    }

    const setCheck = validateCredentialSetsFulfillment(tx.dcqlQuery || activeDcqlQuery, parsedVpToken);
    if (!setCheck.valid) {
      console.error(`[RP] ❌ DCQL credential_sets check failed:`, setCheck.error);
      tx.status = 'FAILED';
      tx.errors = [setCheck.error];
      transactionStore.set(state, tx);

      const errRedirectUrl = `${RP_CONFIG.publicUrl}/error.html?sid=${encodeURIComponent(state)}&error=invalid_presentation&error_description=${encodeURIComponent(setCheck.error)}`;
      return res.status(200).json({ redirect_uri: errRedirectUrl });
    }

    if (!global.__eudiStatusListCache) {
      global.__eudiStatusListCache = new Map();
    }

    const verifier = new EUDIVerifier({
      clientId: RP_CONFIG.clientId,
      publicUrl: RP_CONFIG.publicUrl,
      expectedNonce: tx.nonce,
      trustedIssuerKeys: RP_CONFIG.trustedIssuerKeys,
      trustedWalletKeys: RP_CONFIG.trustedWalletKeys,
      statusListCache: global.__eudiStatusListCache
    });

    console.log(`[RP] starting session validation for session ID: ${state}...`);
    const verificationResult = await verifier.verifyPresentation(parsedVpToken, wia_token);

    if (verificationResult.issuerAki) {
      console.log("[RP] 🔑 issuer AKI:", verificationResult.issuerAki);
    }

    (verificationResult.revocationDetails || []).forEach(rev => {
      if (rev.uri !== undefined) {
        console.log("[RP] 🔎 TSL:", state, rev.uri, rev.idx, rev.status);
      }
      else {
        console.log("[RP] no revocation info present on credential");
      }
    });

    if (verificationResult.success) {
      console.log(`[RP] ✅ verification successful; ${verificationResult.format} format processed for session ${state}.`);
      console.log("🔎 claims:", verificationResult.claims);

      const responseCode = crypto.randomBytes(16).toString('hex');
      tx.status = 'SUCCESS';
      tx.claims = verificationResult.claims;
      tx.responseCode = responseCode;
      tx.isEncrypted = isEncrypted;
      tx.presentations = verificationResult.presentations || {};
      tx.formats = verificationResult.formats || [];
      tx.format = verificationResult.format; // format (SD-JWT VC or ISO mdoc)
      tx.integrityLog = verificationResult.integrityLog || [];
      tx.rawSdList = verificationResult.rawSdList || [];
      tx.issuerAki = verificationResult.issuerAki || null;
      tx.issuerCertChain = verificationResult.issuerCertChain || [];
      tx.verifiedPillars = verificationResult.verifiedPillars || {};
      tx.revocationDetails = verificationResult.revocationDetails || [];
      transactionStore.set(state, tx);

      // check if presentation is linked to EAA issuance session
      if (tx.linkedIssuanceSessionId && transactionStore.has(tx.linkedIssuanceSessionId)) {
        const issTx = transactionStore.get(tx.linkedIssuanceSessionId);
        const extractedGiven = verificationResult.claims?.given_name || verificationResult.claims?.first_name || 'Erika';
        const extractedFamily = verificationResult.claims?.family_name || verificationResult.claims?.last_name || 'Mustermann';

        console.log(`[RP Server] 🎯 PID-Präsentation verifiziert! Extrahierte Namen für EAA-Ausstellung: ${extractedGiven} ${extractedFamily}`);

        const mergedClaims = {
          ...(issTx.claims || {}),
          given_name: extractedGiven,
          family_name: extractedFamily
        };

        issTx.claims = mergedClaims;
        issTx.status = 'READY_FOR_ISSUANCE';

        const issuerUrl = `${ISSUER_CONFIG.publicUrl}/api/issuance`;
        const configId = 'Employee_ID_SD_JWT_VC';
        const offerObj = {
          credential_issuer: issuerUrl,
          credential_configuration_ids: [configId],
          grants: {
            "urn:ietf:params:oauth:grant-type:pre-authorized_code": {
              "pre-authorized_code": tx.linkedIssuanceSessionId,
              "user_pin_required": false
            }
          }
        };

        issTx.credentialOfferUrl = `openid-credential-offer://?credential_offer=${encodeURIComponent(JSON.stringify(offerObj))}`;
        issTx.qrCodeUrl = `https://api.qrserver.com/v1/create-qr-code/?size=250x250&data=${encodeURIComponent(issTx.credentialOfferUrl)}`;

        transactionStore.set(tx.linkedIssuanceSessionId, issTx);
        console.log(`[RP] ✅ EAA credential offer for session "${tx.linkedIssuanceSessionId}" with name "${extractedGiven} ${extractedFamily}" has been prepared`);
      }

      res.status(200).json({
        redirect_uri: `${RP_CONFIG.publicUrl}/login-success.html?sid=${state}&code=${responseCode}`
      });
    } else {
      console.error(`[RP] ❌ verification has failed:`, verificationResult.errors);
      tx.status = 'FAILED';
      tx.errors = verificationResult.errors;
      tx.revocationDetails = verificationResult.revocationDetails || [];
      transactionStore.set(state, tx);

      const errDesc = verificationResult.errors ? verificationResult.errors.join('; ') : 'Cryptographic verification has failed';
      const errRedirectUrl = `${RP_CONFIG.publicUrl}/error.html?sid=${encodeURIComponent(state)}&error=verification_failed&error_description=${encodeURIComponent(errDesc)}`;
      return res.status(200).json({ redirect_uri: errRedirectUrl });
    }
  } catch (err) {
    console.error('Internal direct_post error:', err);
    if (state && transactionStore.has(state)) {
      const tx = transactionStore.get(state);
      tx.status = 'FAILED';
      tx.errors.push(err.message);
      transactionStore.set(state, tx);
    }
    const errRedirectUrl = `${RP_CONFIG.publicUrl}/error.html?sid=${encodeURIComponent(state || '')}&error=server_error&error_description=${encodeURIComponent(err.message)}`;
    return res.status(200).json({ redirect_uri: errRedirectUrl });
  }
});

app.get('/api/presentation/status', (req, res) => {
  const sessionId = req.query.sid;

  if (!sessionId || !transactionStore.has(sessionId)) {
    return res.status(404).json({ success: false, status: 'NOT_FOUND', error: 'Invalid session' });
  }

  const tx = transactionStore.get(sessionId);

  if (tx.status === 'SUCCESS') {
    return res.json({
      success: true,
      status: 'SUCCESS',
      claims: tx.claims,
      presentations: tx.presentations || {},
      formats: tx.formats || [],
      responseCode: tx.responseCode,
      isEncrypted: tx.isEncrypted,
      format: tx.format, // indicates format to frontend
      integrityLog: tx.integrityLog || [],
      rawSdList: tx.rawSdList || [],
      verifiedPillars: tx.verifiedPillars || {},
      revocationDetails: tx.revocationDetails || []
    });
  } else if (tx.status === 'FAILED') {
    return res.json({
      success: false,
      status: 'FAILED',
      errors: tx.errors,
      revocationDetails: tx.revocationDetails || []
    });
  }

  res.json({
    success: true,
    status: 'PENDING'
  });
});

// =============================================================================
// ISSUANCE SCENARIO ENDPOINTS
// =============================================================================

app.get('/api/issuance/scenarios', (req, res) => {
  res.json({
    success: true,
    activeScenarioId: activeIssuanceScenarioId,
    scenarios: allIssuanceScenariosMap
  });
});

app.get('/api/issuance/scenario', (req, res) => {
  res.json({
    success: true,
    scenarioId: activeIssuanceScenarioId,
    scenario: activeIssuanceScenario,
    scenarios: allIssuanceScenariosMap
  });
});

app.post('/api/issuance/scenario/select', (req, res) => {
  const { scenarioId } = req.body || {};
  if (switchIssuanceScenario(scenarioId)) {
    res.json({
      success: true,
      scenarioId: activeIssuanceScenarioId,
      scenario: activeIssuanceScenario
    });
  } else {
    res.status(400).json({ success: false, error: `Unknwon issuance scenario: ${scenarioId}` });
  }
});

// =============================================================================
// ENDPOINTS FOR ISSUANCE & ATTESTATION VALIDATION (OPENID4VCI)
// =============================================================================

app.get('/api/issuance/session-info', (req, res) => {
  const sessionId = req.query.sid;
  if (!sessionId || !transactionStore.has(sessionId)) {
    return res.status(404).json({ error: 'Sitzung nicht gefunden' });
  }
  const tx = transactionStore.get(sessionId);
  res.json({
    wiaChallenge: tx.wiaChallenge,
    claims: tx.claims,
    validityDays: tx.validityDays
  });
});

app.all('/api/issuance/initiate', (req, res) => {
  const sessionId = 'session_iss_' + crypto.randomBytes(12).toString('hex');
  const wiaChallenge = 'challenge_iss_' + crypto.randomBytes(16).toString('hex');

  let customClaims = null;
  let customValidityDays = 90;
  let format = 'dc+sd-jwt';

  if (req.method === 'POST') {
    const { claims, validityDays, format: reqFormat } = req.body;
    if (claims && typeof claims === "object" && Object.keys(claims).length > 0) {
      customClaims = claims;
    }
    if (validityDays) {
      customValidityDays = parseInt(validityDays, 10) || 90;
    }
    if (reqFormat) {
      format = reqFormat;
    }
  } else {
    const { format: reqFormat } = req.query;
    if (reqFormat) {
      format = reqFormat;
    }
  }

  // load claims from active scenario if no user-defined claims are present in the request
  const scenarioClaims = activeIssuanceScenario?.defaultClaims || activeIssuanceScenario?.claims || null;
  const effectiveClaims = customClaims || scenarioClaims;

  // chained flow (PID presentation -> EAA issuance)
  if (activeIssuanceScenario?.flow === 'presentation_required' && !req.body?.from_presentation_sid) {
    const pidSessionId = 'session_pid_req_' + crypto.randomBytes(12).toString('hex');
    const pidNonce = 'nonce_pid_' + crypto.randomBytes(16).toString('hex');

    transactionStore.set(pidSessionId, {
      type: 'PRESENTATION',
      nonce: pidNonce,
      status: 'PENDING',
      linkedIssuanceSessionId: sessionId
    });

    transactionStore.set(sessionId, {
      type: 'ISSUANCE',
      wiaChallenge: wiaChallenge,
      status: 'WAITING_FOR_PID_PRESENTATION',
      claims: effectiveClaims,
      validityDays: customValidityDays,
      format: format,
      pidSessionId: pidSessionId
    });

    const requestUri = `${RP_CONFIG.publicUrl}/api/presentation/request-jwt?sid=${pidSessionId}`;
    const presentationUrl = `openid4vp://?client_id=${encodeURIComponent(RP_CONFIG.clientId)}&request_uri=${encodeURIComponent(requestUri)}`;

    console.log(`[ISS] chained issuance (PID -> EAA); PID session: ${pidSessionId}, issuance session: ${sessionId}`);

    return res.json({
      success: true,
      flow: 'presentation_required',
      sessionId: sessionId,
      pidSessionId: pidSessionId,
      credentialOfferUrl: presentationUrl,
      qrCodeUrl: `https://api.qrserver.com/v1/create-qr-code/?size=250x250&data=${encodeURIComponent(presentationUrl)}`,
      pollEndpoint: `/api/issuance/status?sid=${sessionId}`,
      message: 'PID presentation required; please authenticate first using the PID'
    });
  }

  transactionStore.set(sessionId, {
    type: 'ISSUANCE',
    wiaChallenge: wiaChallenge,
    status: 'PENDING',
    claims: effectiveClaims,
    validityDays: customValidityDays,
    format: format
  });

  // dynamic link to configuration ID based on active scenario
  const configId = activeIssuanceScenario?.credentialType === 'mso_mdoc' ? 'mDL_ISO_18013_5' : (activeIssuanceScenario?.credentialType === 'pid_sd_jwt' ? 'DE_PID_SD_JWT_VC' : 'Employee_ID_SD_JWT_VC');

  const isAuthCodeFlow = (activeIssuanceScenario?.flow === "authorization_code") || (req.body && req.body.flow === "authorization_code") || (req.query && req.query.flow === "authorization_code");
  const issuerUrl = `${ISSUER_CONFIG.publicUrl}/api/issuance`;

  const grantsObj = isAuthCodeFlow ? { "authorization_code": { "issuer_state": sessionId } } : { "urn:ietf:params:oauth:grant-type:pre-authorized_code": { "pre-authorized_code": sessionId, "user_pin_required": false } };

  const offerObj = {
    credential_issuer: issuerUrl,
    credential_configuration_ids: [configId],
    grants: grantsObj
  };

  const offerUrl = `openid-credential-offer://?credential_offer=${encodeURIComponent(JSON.stringify(offerObj))}`;
  const qrCodeUrl = `https://api.qrserver.com/v1/create-qr-code/?size=250x250&data=${encodeURIComponent(offerUrl)}`;

  console.log(`[ISS] issuance session initiated; ID: ${sessionId}, challenge: ${wiaChallenge}, validity: ${customValidityDays} days`);

  res.json({
    success: true,
    sessionId: sessionId,
    wiaChallenge: wiaChallenge,
    credentialOfferUrl: offerUrl,
    qrCodeUrl: qrCodeUrl
  });
});

// route for provisioning logo & visuals for Credential Display Metadata
app.get('/assets/company_logo.png', (req, res) => {
  const candidatePaths = [
    path.join(__dirname, 'company_logo.png'),
    path.join(__dirname, 'assets', 'company_logo.png')
  ];
  for (const p of candidatePaths) {
    if (fs.existsSync(p)) {
      return res.sendFile(p);
    }
  }
  res.status(404).send('Logo image not found');
});

app.get([
  '/.well-known/openid-credential-issuer',
  '/.well-known/openid-credential-issuer/api/issuance',
  '/api/issuance/.well-known/openid-credential-issuer',
  '/.well-known/jwt-vc-issuer',
  '/.well-known/jwt-vc-issuer/api/issuance',
  '/api/issuance/.well-known/jwt-vc-issuer'
], (req, res) => {
  const issuerUrl = `${ISSUER_CONFIG.publicUrl}/api/issuance`;
  const metadata = {
    credential_issuer: issuerUrl,
    issuer: issuerUrl,
    jwks: {
      keys: [
        {
          ...demoIssuerKeys.publicKey.export({ format: 'jwk' }),
          kid: 'issuer-key-1',
          use: 'sig',
          alg: 'ES256'
        },
        {
          ...demoIssuerKeys.publicKey.export({ format: 'jwk' }),
          kid: 'issuer-enc-key-1',
          use: 'enc',
          alg: 'ECDH-ES'
        }
      ]
    },
    authorization_servers: [issuerUrl],
    credential_endpoint: `${issuerUrl}/credential`,
    nonce_endpoint: `${issuerUrl}/nonce`,
    credential_response_encryption: {
      alg_values_supported: ["ECDH-ES", "ECDH-ES+A128KW", "ECDH-ES+A256KW"],
      enc_values_supported: ["A128GCM", "A256GCM"],
      encryption_required: false
    },
    credential_request_encryption: {
      alg_values_supported: ["ECDH-ES", "ECDH-ES+A128KW", "ECDH-ES+A256KW"],
      enc_values_supported: ["A128GCM", "A256GCM"],
      encryption_required: false,
      jwks: {
        keys: [
          {
            ...demoIssuerKeys.publicKey.export({ format: 'jwk' }),
            kid: 'issuer-enc-key-1',
            alg: 'ECDH-ES',
            use: 'enc'
          }
        ]
      }
    },
    credential_configurations_supported: {
      "Employee_ID_SD_JWT_VC": {
        format: "dc+sd-jwt",
        scope: "Employee_ID_SD_JWT_VC",
        credential_signing_alg_values_supported: ["ES256"],
        cryptographic_binding_methods_supported: ["jwk"],
        credential_response_encryption: {
          alg_values_supported: ["ECDH-ES", "ECDH-ES+A128KW", "ECDH-ES+A256KW"],
          enc_values_supported: ["A128GCM", "A256GCM"],
          encryption_required: false
        },
        credential_request_encryption: {
          alg_values_supported: ["ECDH-ES", "ECDH-ES+A128KW", "ECDH-ES+A256KW"],
          enc_values_supported: ["A128GCM", "A256GCM"],
          encryption_required: false,
          jwks: {
            keys: [
              {
                ...demoIssuerKeys.publicKey.export({ format: 'jwk' }),
                kid: 'issuer-enc-key-1',
                alg: 'ECDH-ES',
                use: 'enc'
              }
            ]
          }
        },
        proof_types_supported: {
          "jwt": {
            "proof_signing_alg_values_supported": ["ES256"]
          }
        },
        vct: "urn:company:employee_id:1",
        credential_metadata: {
          display: [
            {
              name: "Muster GmbH - Digital Employee Badge Card",
              locale: "de-DE",
              description: "Digital Access Badge (Muster GmbH)",
              background_color: "#0f172a",
              text_color: "#ffffff",
              logo: {
                uri: `${ISSUER_CONFIG.publicUrl}/assets/company_logo.png`,
                alt_text: "Muster GmbH Secure Access Logo"
              }
            }
          ],
          claims: [
            {
              path: ["given_name"],
              display: [{ name: "Vorname", locale: "de-DE" }]
            },
            {
              path: ["family_name"],
              display: [{ name: "Nachname", locale: "de-DE" }]
            },
            {
              path: ["employee_id"],
              display: [{ name: "Personalnummer / ID", locale: "de-DE" }]
            },
            {
              path: ["department"],
              display: [{ name: "Abteilung", locale: "de-DE" }]
            },
            {
              path: ["role"],
              display: [{ name: "Berechtigungsrolle", locale: "de-DE" }]
            }
          ]
        }
      }
    }
  };
  res.setHeader('Content-Type', 'application/json');
  res.setHeader('Cache-Control', 'no-store');

  try {
    const issuerPublicKeyJwk = demoIssuerKeys.publicKey.export({ format: 'jwk' });
    const certsForHeader = (typeof issuerX5cHeaderArray !== 'undefined' && issuerX5cHeaderArray.length > 0)
      ? issuerX5cHeaderArray
      : [rpSigningCertBase64];

    const signingKey = issuerAccessCertPrivateKeyPem || accessCertPrivateKeyPem || demoIssuerKeys.privateKey;

    const jwtHeader = {
      alg: 'ES256',
      typ: 'openidvci-issuer-metadata+jwt'
      // typ: 'openid-credential-issuer-signed-metadata+jwt'
    };

    if (accessCertPrivateKeyPem && certsForHeader && certsForHeader.length > 0) {
      jwtHeader.x5c = certsForHeader;
    } else {
      jwtHeader.jwk = demoIssuerKeys.publicKey.export({ format: 'jwk' });
    }

    const basePayload = {
      ...metadata,
      iss: issuerUrl,
      sub: issuerUrl,
      iat: Math.floor(Date.now() / 1000),
      exp: Math.floor(Date.now() / 1000) + 86400,
      issuer_info: (typeof issuerInfoArray !== 'undefined' && issuerInfoArray.length > 0) ? issuerInfoArray : []
    };

    const tokenInput1 = `${Buffer.from(JSON.stringify(jwtHeader)).toString('base64url')}.${Buffer.from(JSON.stringify(basePayload)).toString('base64url')}`;
    const signature1 = crypto.sign('SHA256', Buffer.from(tokenInput1), {
      key: signingKey,
      dsaEncoding: 'ieee-p1363'
    });
    const initialJwt = `${tokenInput1}.${signature1.toString('base64url')}`;

    const jwtPayloadFinal = {
      ...basePayload,
      signed_metadata: initialJwt
    };

    const tokenInput2 = `${Buffer.from(JSON.stringify(jwtHeader)).toString('base64url')}.${Buffer.from(JSON.stringify(jwtPayloadFinal)).toString('base64url')}`;
    const signature2 = crypto.sign('SHA256', Buffer.from(tokenInput2), {
      key: signingKey,
      dsaEncoding: 'ieee-p1363'
    });
    const finalSignedMetadataJwt = `${tokenInput2}.${signature2.toString('base64url')}`;

    console.log('[ISS] generated signed_metadata (HAIP)');

    const acceptHeader = req.headers['accept'] || '';
    if (acceptHeader.includes('application/jwt')) {
      res.setHeader('Content-Type', 'application/jwt');
      res.setHeader('Cache-Control', 'no-store');
      return res.send(finalSignedMetadataJwt);
    }

    res.json({
      ...metadata,
      signed_metadata: finalSignedMetadataJwt
    });
  } catch (e) {
    console.error('[ISS] error while signing signed_metadata:', e);
    res.json(metadata);
  }
});

app.get([
  '/.well-known/openid-configuration',
  '/.well-known/oauth-authorization-server',
  '/.well-known/oauth-authorization-server/api/issuance',
  '/.well-known/openid-configuration/api/issuance',
  '/api/issuance/.well-known/openid-configuration',
  '/api/issuance/.well-known/oauth-authorization-server'
], (req, res) => {
  const issuerUrl = `${ISSUER_CONFIG.publicUrl}/api/issuance`;
  res.setHeader('Content-Type', 'application/json');
  res.setHeader('Cache-Control', 'no-store');
  res.json({
    issuer: issuerUrl,
    authorization_endpoint: `${issuerUrl}/authorize`,
    token_endpoint: `${issuerUrl}/token`,
    nonce_endpoint: `${issuerUrl}/nonce`,
    credential_endpoint: `${issuerUrl}/credential`,
    deferredCredentialEndpoint: `${issuerUrl}/deferred_credential`,
    grant_types_supported: ["authorization_code", "urn:ietf:params:oauth:grant-type:pre-authorized_code"],
    response_types_supported: ["code"],
    token_endpoint_auth_methods_supported: ["none", "client_secret_post", "attest_jwt_client_auth", "client_attestation", "urn:ietf:params:oauth:client-assertion-type:jwt-client-attestation"],
    token_endpoint_auth_signing_alg_values_supported: ["ES256", "RS256"],
    client_attestation_signing_alg_values_supported: ["ES256"],
    client_attestation_pop_signing_alg_values_supported: ["ES256"],
    client_attestation_types_supported: ["urn:ietf:params:oauth:client-assertion-type:jwt-client-attestation"],
    dpop_signing_alg_values_supported: ["ES256", "RS256"],
    credential_response_encryption: {
      alg_values_supported: ["ECDH-ES", "ECDH-ES+A128KW", "ECDH-ES+A256KW"],
      enc_values_supported: ["A128GCM", "A256GCM"],
      encryption_required: false
    },
    credential_request_encryption: {
      alg_values_supported: ["ECDH-ES", "ECDH-ES+A128KW", "ECDH-ES+A256KW"],
      enc_values_supported: ["A128GCM", "A256GCM"],
      encryption_required: false,
      jwks: {
        keys: [
          {
            ...demoIssuerKeys.publicKey.export({ format: 'jwk' }),
            kid: 'issuer-enc-key-1',
            alg: 'ECDH-ES',
            use: 'enc'
          }
        ]
      }
    },
  });
});

app.get("/api/issuance/authorize", (req, res) => {
  console.log('[ISS] authorization code flow with OTP');
  const { response_type, client_id, redirect_uri, state, issuer_state, code_challenge, code_challenge_method } = req.query;
  const sid = issuer_state || state || "session_demo";

  if (req.query.direct_approve === "true") {
    const authCode = "code_auth_" + crypto.randomBytes(12).toString("hex");
    if (transactionStore.has(sid)) {
      const tx = transactionStore.get(sid);
      tx.authCode = authCode;
      transactionStore.set(sid, tx);
    }
    authorizationCodeStore.set(authCode, sid);

    const redirectUrl = redirect_uri ? `${redirect_uri}?code=${encodeURIComponent(authCode)}&state=${encodeURIComponent(state || '')}` : `${ISSUER_CONFIG.publicUrl}/login-success.html?sid=${encodeURIComponent(sid)}&code=${encodeURIComponent(authCode)}`;
    return res.redirect(redirectUrl);
  }

  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.send(`
    <!DOCTYPE html>
    <html lang="de">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>OTP-Legitimierung — EUDI Wallet Issuer</title>
        <style>
            body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; background-color: #f8fafc; color: #0f172a; display: flex; align-items: center; justify-content: center; min-height: 100vh; margin: 0; padding: 1rem; }
            .card { background: white; border-radius: 12px; box-shadow: 0 4px 12px rgba(0,0,0,0.08); width: 100%; max-width: 420px; padding: 2rem; box-sizing: border-box; border: 1px solid #e2e8f0; }
            .logo { display: flex; align-items: center; gap: 0.75rem; margin-bottom: 1.5rem; }
            .logo-icon { width: 36px; height: 36px; background: #2563eb; color: white; border-radius: 8px; display: flex; align-items: center; justify-content: center; font-weight: bold; font-size: 1.2rem; }
            h2 { margin: 0 0 0.5rem 0; font-size: 1.25rem; font-weight: 700; color: #0f172a; }
            p { margin: 0 0 1.5rem 0; font-size: 0.875rem; color: #64748b; line-height: 1.5; }
            .form-group { margin-bottom: 1.25rem; }
            label { display: block; font-size: 0.8125rem; font-weight: 600; color: #334155; margin-bottom: 0.5rem; }
            input[type="text"] { width: 100%; padding: 0.75rem; border: 1px solid #cbd5e1; border-radius: 8px; font-size: 1.125rem; text-align: center; letter-spacing: 0.25rem; font-family: monospace; font-weight: bold; box-sizing: border-box; }
            input[type="text"]:focus { outline: none; border-color: #2563eb; box-shadow: 0 0 0 3px rgba(37,99,235,0.15); }
            .btn-submit { width: 100%; padding: 0.875rem; background-color: #2563eb; color: white; border: none; border-radius: 8px; font-weight: 600; font-size: 0.9375rem; cursor: pointer; transition: background 0.2s; }
            .btn-submit:hover { background-color: #1d4ed8; }
            .hint { font-size: 0.75rem; color: #94a3b8; text-align: center; margin-top: 1rem; }
        </style>
    </head>
    <body>
        <div class="card">
            <div class="logo">
                <div class="logo-icon">🔐</div>
                <div>
                    <strong style="font-size: 0.95rem;">VeriFire 🔥</strong><br>
                    <span style="font-size: 0.75rem; color: #64748b;">Authorization Code Flow Test</span>
                </div>
            </div>
            <h2>OTP Prompt</h2>
            <p>Please enter your 6-digit OTP code</p>
            <form action="/api/issuance/authorize/verify" method="POST">
                <input type="hidden" name="redirect_uri" value="${encodeURIComponent(redirect_uri || '')}">
                <input type="hidden" name="state" value="${encodeURIComponent(state || '')}">
                <input type="hidden" name="sid" value="${encodeURIComponent(sid)}">
                <input type="hidden" name="code_challenge" value="${encodeURIComponent(code_challenge || '')}">
                <input type="hidden" name="code_challenge_method" value="${encodeURIComponent(code_challenge_method || '')}">
                <div class="form-group">
                    <label for="otp">Test OTP (Default: 123456)</label>
                    <input type="text" id="otp" name="otp" value="123456" maxlength="6" required placeholder="123456">
                </div>
                <button type="submit" class="btn-submit">Authenticate</button>
            </form>
            <div class="hint">OpenID4VCI Authorization Code Grant</div>
        </div>
    </body>
    </html>
    `);
});

app.post('/api/issuance/authorize/verify', (req, res) => {
  const { otp, redirect_uri, state, sid, code_challenge, code_challenge_method } = req.body || {};
  const decodedRedirectUri = decodeURIComponent(redirect_uri || '');
  const decodedState = decodeURIComponent(state || '');
  const decodedSid = decodeURIComponent(sid || '');

  console.log(`[Issuer Server] OTP-Prüfung für Session "${decodedSid}". OTP: ${otp}`);

  if (!otp || (otp.trim() !== '123456' && otp.trim().length !== 6)) {
    return res.status(400).send('Ungültiger OTP-Code. Bitte verwenden Sie 123456.');
  }

  const authCode = 'code_auth_' + crypto.randomBytes(12).toString('hex');

  if (transactionStore.has(decodedSid)) {
    const tx = transactionStore.get(decodedSid);
    tx.authCode = authCode;
    tx.codeChallenge = decodeURIComponent(code_challenge || '');
    tx.codeChallengeMethod = decodeURIComponent(code_challenge_method || '');
    tx.status = 'AUTHENTICATED';
    transactionStore.set(decodedSid, tx);
  }

  authorizationCodeStore.set(authCode, decodedSid);

  const redirectUrl = decodedRedirectUri
    ? `${decodedRedirectUri}?code=${encodeURIComponent(authCode)}&state=${encodeURIComponent(decodedState)}`
    : `${ISSUER_CONFIG.publicUrl}/login-success.html?sid=${encodeURIComponent(decodedSid)}&code=${encodeURIComponent(authCode)}`;

  console.log(`[Issuer Server] ✅ OTP verifiziert. Authorization Code: ${authCode}. Leite weiter an: ${redirectUrl}`);
  res.redirect(redirectUrl);
});

app.post('/api/issuance/nonce', (req, res) => {
  console.log('[ISS] received nonce request');
  const nonces = pidIssuer.generateNonceResponse();
  res.setHeader('Content-Type', 'application/json');
  res.setHeader('Cache-Control', 'no-store');
  res.json(nonces);
});

/*
app.post('/api/issuance/token', (req, res) => {
  console.log('[ISS] received token request');

  const reqBody = (typeof req.body === "object" && req.body !== null) ? req.body : {};

  // read WIA + WIA PoP from HTTP headers (transmitted by wallet)
  const wia_token = req.headers['oauth-client-attestation'] || req.headers['client-attestation'] || req.body.client_assertion;
  const wiaPop = req.headers['oauth-client-attestation-pop'] || req.headers['client-attestation-pop'] || req.body.client_assertion_pop;
  const dpopHeader = req.headers['dpop'];
  // const { code, code_verifier, pre_authorized_code } = req.body;
  const pre_authorized_code = reqBody['pre-authorized_code'] || reqBody['pre_authorized_code'] || reqBody['pre-authorized-code'];
  const code = reqBody.code || reqBody['authorization_code'];
  const code_verifier = reqBody.code_verifier || reqBody['code_verifier'];
  const wia_challenge_sid = reqBody.wia_challenge_sid || reqBody['wia_challenge_sid'] || reqBody.issuer_state || reqBody.state;
  const effective_code = pre_authorized_code || code || wia_challenge_sid;

  // dynamic HTU URL
  const protocol = req.headers['x-forwarded-proto'] || 'https';
  const host = req.headers['host'];
  const expectedHtu = `${protocol}://${host}/api/issuance/token`;

  // get transaction context
  let storedTx = null;
  if (effective_code && transactionStore.has(effective_code)) {
    storedTx = transactionStore.get(effective_code);
  }

  let expectedWiaChallenge = null;
  let storedClaims = null;
  let storedValidityDays = 90;
  let storedSid = null;
  let storedFormat = 'dc+sd-jwt';

  const sidToLookup = effective_code || wia_challenge_sid;
  if (sidToLookup && transactionStore.has(sidToLookup)) {
    const tx = transactionStore.get(sidToLookup);
    expectedWiaChallenge = tx.wiaChallenge;
    storedClaims = (tx.claims && Object.keys(tx.claims).length > 0)
      ? tx.claims
      : (activeIssuanceScenario?.defaultClaims || activeIssuanceScenario?.claims || null);
    storedValidityDays = tx.validityDays || 90;
    storedSid = sidToLookup;
    storedFormat = tx.format || 'dc+sd-jwt';
    console.log(Object.keys(storedClaims || {}).join(', '));
  } else {
    console.warn();
    for (const [txId, tx] of Array.from(transactionStore.entries()).reverse()) {
      if (tx && (tx.type === 'ISSUANCE' || tx.wiaChallenge)) {
        expectedWiaChallenge = tx.wiaChallenge;
        storedClaims = (tx.claims && Object.keys(tx.claims).length > 0)
          ? tx.claims
          : (activeIssuanceScenario?.defaultClaims || activeIssuanceScenario?.claims || null);
        storedValidityDays = tx.validityDays || 90;
        storedSid = txId;
        storedFormat = tx.format || 'dc+sd-jwt';
        console.log(Object.keys(storedClaims || {}).join(', '));
        break;
      }
    }
  }

  if (!storedClaims || Object.keys(storedClaims).length === 0) {
    storedClaims = activeIssuanceScenario?.defaultClaims || activeIssuanceScenario?.claims || null;
  }

  // verify token
  const tokenResult = pidIssuer.verifyTokenRequest({
    code: effective_code,
    codeVerifier: code_verifier,
    dpopProof: dpopHeader,
    expectedHtu: expectedHtu,
    dsaEncoding: 'ieee-p1363',
    wiaToken: wia_token || null,
    wiaPop: wiaPop || null,
    expectedWiaChallenge: expectedWiaChallenge || null,
    allowMissingWia: true,
    ignoreWiaTrustErrors: true
  });

  if (tokenResult.success || (tokenResult.dpopKey && !tokenResult.errors.some(e => e.includes('DPoP')))) {
    console.log("[ISS] ✅ token request verified successfully; generating access token & nonce...");
    const accessToken = 'access_token_' + crypto.randomBytes(16).toString('hex');
    const nonceResponse = pidIssuer.generateNonceResponse();

    accessTokenStore.set(accessToken, {
      dpopKey: tokenResult.dpopKey,
      scope: 'Employee_ID_SD_JWT_VC',
      claims: storedTx?.claims || {},
      validityDays: storedTx?.validityDays || 90,
      sid: effective_code,
      format: storedTx?.format || 'dc+sd-jwt'
    });

    res.setHeader("Content-Type", "application/json");
    res.setHeader("Cache-Control", "no-store");
    return res.json({
      access_token: accessToken,
      token_type: 'DPoP',
      expires_in: 3600,
      c_nonce: nonceResponse.c_nonce,
      c_nonce_expires_in: nonceResponse.c_nonce_expires_in
    });
  }

  // error handling
  console.error("[ISS] ❌ token verification has failed:", tokenResult.errors);
  res.status(400).json({
    error: 'invalid_request',
    error_description: tokenResult.errors.join(", ")
  });
});
*/

app.post('/api/issuance/token', (req, res) => {
  console.log('[Issuer Server] Token Request erhalten.');

  // support for 'pre-authorized_code' and 'pre_authorized_code'
  const reqBody = (typeof req.body === 'object' && req.body !== null) ? req.body : {};
  const preAuthCode = reqBody['pre-authorized_code'] || reqBody['pre_authorized_code'] || reqBody['pre-authorized-code'];
  const code = reqBody.code || reqBody['authorization_code'];
  const code_verifier = reqBody.code_verifier || reqBody['code_verifier'];
  const client_assertion = reqBody.client_assertion || reqBody['client_assertion'];
  const client_assertion_pop = reqBody.client_assertion_pop || reqBody['client_assertion_pop'];
  const wia_challenge_sid = reqBody.wia_challenge_sid || reqBody['wia_challenge_sid'] || reqBody.issuer_state || reqBody.state;
  const wiaHeaderToken = req.headers["oauth-client-attestation"] || req.headers["client-attestation"] || req.headers["oauth_client_attestation"];
  const wiaHeaderPop = req.headers["oauth-client-attestation-pop"] || req.headers["client-attestation-pop"] || req.headers["oauth_client_attestation_pop"];
  const effectiveWiaToken = client_assertion || wiaHeaderToken;
  const effectiveWiaPop = client_assertion_pop || wiaHeaderPop;

  const dpopProof = req.headers['dpop'];
  const effectiveCode = preAuthCode || code || wia_challenge_sid;

  let expectedWiaChallenge = null;
  let storedClaims = null;
  let storedValidityDays = 90;
  let storedSid = null;
  let storedFormat = 'dc+sd-jwt';

  const sidToLookup = effectiveCode || wia_challenge_sid;
  if (sidToLookup && transactionStore.has(sidToLookup)) {
    const tx = transactionStore.get(sidToLookup);
    expectedWiaChallenge = tx.wiaChallenge;
    storedClaims = (tx.claims && Object.keys(tx.claims).length > 0)
      ? tx.claims
      : (activeIssuanceScenario?.defaultClaims || activeIssuanceScenario?.claims || null);
    storedValidityDays = tx.validityDays || 90;
    storedSid = sidToLookup;
    storedFormat = tx.format || 'dc+sd-jwt';
    console.log('[ISS] claims loaded:', Object.keys(storedClaims || {}).join(', '));
  } else {
    console.warn('[ISS] searching for fallback session...');
    for (const [txId, tx] of Array.from(transactionStore.entries()).reverse()) {
      if (tx && (tx.type === 'ISSUANCE' || tx.wiaChallenge)) {
        expectedWiaChallenge = tx.wiaChallenge;
        storedClaims = (tx.claims && Object.keys(tx.claims).length > 0)
          ? tx.claims
          : (activeIssuanceScenario?.defaultClaims || activeIssuanceScenario?.claims || null);
        storedValidityDays = tx.validityDays || 90;
        storedSid = txId;
        storedFormat = tx.format || 'dc+sd-jwt';
        console.log('[ISS] claims loaded:', Object.keys(storedClaims || {}).join(', '));
        break;
      }
    }
  }

  if (!storedClaims || Object.keys(storedClaims).length === 0) {
    storedClaims = activeIssuanceScenario?.defaultClaims || activeIssuanceScenario?.claims || null;
  }

  const tokenResult = pidIssuer.verifyTokenRequest({
    code: code || effectiveCode,
    codeVerifier: code_verifier,
    dpopProof: dpopProof,
    wiaToken: effectiveWiaToken,
    wiaPop: effectiveWiaPop,
    expectedWiaChallenge: expectedWiaChallenge,
    headers: req.headers, // <-- added
    allowMissingWia: true // <-- added
  });

  if (tokenResult.success) {
    console.log('[ISS] ✅ token request validated successfully; generating access token...');

    const accessToken = 'access_token_' + crypto.randomBytes(16).toString('hex');
    const nonceResponse = pidIssuer.generateNonceResponse();

    accessTokenStore.set(accessToken, {
      dpopKey: tokenResult.dpopKey,
      scope: 'Employee_ID_SD_JWT_VC',
      claims: storedClaims,
      validityDays: storedValidityDays,
      sid: storedSid,
      format: storedFormat
    });

    res.setHeader('Content-Type', 'application/json');
    res.setHeader('Cache-Control', 'no-store');
    res.json({
      access_token: accessToken,
      token_type: 'DPoP',
      expires_in: 3600,
      c_nonce: nonceResponse.c_nonce,
      c_nonce_expires_in: nonceResponse.c_nonce_expires_in
    });
  } else {
    console.error('[ISS] ❌ token verification has failed:', tokenResult.errors);
    res.status(400).json({
      error: 'invalid_request',
      error_description: tokenResult.errors.join(', ')
    });
  }
});

// helper function to decode request body
function parseCredentialRequestPayload(reqBody, passedPrivateKey) {
  // console.log("🔎 private key:", passedPrivateKey);
  console.log("Parsing:", reqBody);
  if (!reqBody) {
    console.log("=> return empty object");
    return {};
  }
  if (typeof reqBody === "object" && !Buffer.isBuffer(reqBody)) {
    console.log("=> returning request body");
    return reqBody;
  }

  const str = Buffer.isBuffer(reqBody) ? reqBody.toString("utf8") : String(reqBody).trim();
  if (str.startsWith("{")) {
    try {
      console.log("=> parsing as JSON");
      return JSON.parse(str);
    } catch (error) {
      //
    }
  }

  if (str.startsWith("ey")) {
    const parts = str.split(".");
    if (parts.length === 3) {
      try {
        console.log("=> attempting to parse as JSON");
        const payloadJSON = Buffer.from(parts[1], "base64url").toString("utf8");
        return JSON.parse(payloadJSON);
      } catch (error) {
        ///
      }
    }
    if (parts.length === 5) {
      const keyToUse = getIssuerPrivateKey(passedPrivateKey);
      if (keyToUse) {
        try {
          console.log("=> attempting to decrypt JWE");
          const decryptedPayload = decryptJweResponse(str, keyToUse);
          console.log("[ISS] ✅ JWE credential request decrypted successfully");
          return decryptedPayload;
        } catch (error) {
          console.error("[ISS] error while decrypting JWE credential request");
        }
      }
      else {
        console.error("[ISS] no decryption key");
      }
    }
  }

  return {};
}

app.post('/api/issuance/credential', (req, res) => {
  console.log('[ISS] received credential request');

  const authHeader = req.headers["authorization"];
  if (!authHeader || !authHeader.toLocaleLowerCase().startsWith("dpop ")) {
    return res.status(401).json({
      error: "invalid_token",
      error_description: "DPoP access token is mandatory"
    });
  }

  const accessToken = authHeader.substring(5).trim();
  const tokenData = accessTokenStore.get(accessToken);
  console.log("🔎 token data:", tokenData);

  if (!tokenData) {
    return res.status(401).json({
      error: "invalid_token",
      error_description: "Invalid or expired access token"
    });
  }

  const dpopProof = req.headers["dpop"];
  const credentialRequest = parseCredentialRequestPayload(req.body, demoIssuerKeys.privateKey);
  console.log("🔎 credential request:", credentialRequest);
  const protocol = req.headers["x-forwarded-proto"] || req.protocol() || "https";
  const host = req.headers["x-forwarded-host"] || req.headers["host"] || req.get("host");
  const baseUrl = (ISSUER_CONFIG.publicUrl && !ISSUER_CONFIG.publicUrl.includes('localhost')) ? ISSUER_CONFIG.publicUrl.replace(/\/$/, '') : `${protocol}://${host}`;
  const expectedHtu = `${base64url}/api/issuance/credential`;

  const credResult = pidIssuer.verifyCredentialRequest({
    authHeader: authHeader,
    headers: req.headers,
    credentialRequest: credentialRequest,
    dpopProof: dpopProof,
    expectedHtu: expectedHtu,
    expectedCNonce: tokenData.cNone,
    accessTokenPayload: {
      cnf: {
        jwk: tokenData.dpopKey
      }
    }
  });

  console.log("🔎 credential result:", credResult);

  if (credResult.success) {
    const rawFormat = tokenData.format || activeIssuanceScenario?.credentialType || "dc+sd-jwt";
    const format = (rawFormat === "mso_mdoc" || rawFormat === "mDL_ISO_18013_5" || rawFormat === "MSO") ? "mso_mdoc" : "dc+sd-jwt";
    const holderJwk = extractHolderJwk(credentialRequest, credResult.devicePublicKeyJwk || tokenData.dpopKey);
    console.log("[ISS] attestation PoP verified; generating credential...");
    console.log("[ISS] format:", format);

    const defaultClaims = {
      given_name: "Erika",
      family_name: "Mustermann",
      employee_id: "EMP-2026-8942",
      department: "IT-Infrastruktur & Sicherheit",
      role: "Senior Security Architect",
      vct: "urn:company:employee_id:1"
    };

    const hasClaims = tokenData.claims && typeof tokenData.claims === "object" && Object.keys(tokenData.claims).length > 0;
    const finalClaims = hasClaims ? { ...tokenData.claims } : { ...defaultClaims };
    if (!finalClaims.vct) {
      finalClaims.vct = "urn:company:employee_id:1";
    }

    console.log("🔎 claims:", finalClaims);

    const signingKey = (typeof issuerAccessCertPrivateKeyPem !== "undefined" && issuerAccessCertPrivateKeyPem) ? issuerAccessCertPrivateKeyPem : demoIssuerKeys.privateKey;
    const x5cToUse = (typeof issuerX5cHeaderArray !== 'undefined' && issuerX5cHeaderArray.length > 0) ? issuerX5cHeaderArray : ((typeof x5cHeaderArray !== 'undefined' && x5cHeaderArray.length > 0) ? x5cHeaderArray : null);

    if (!finalClaims.status && format === 'dc+sd-jwt') {
      const tslEntry = allocateStatusListEntry(DEFAULT_STATUS_LIST_ID, {
        format,
        vct: finalClaims.vct,
        given_name: finalClaims.given_name,
        family_name: finalClaims.family_name
      });
      finalClaims.status = {
        status_list: {
          idx: tslEntry.idx,
          uri: tslEntry.uri
        }
      };
      console.log(`[ISS] TSL index: idx=${tslEntry.idx}, uri=${tslEntry.uri}`);
    }

    const issuedCredential = pidIssuer.issuePID({
      claims: finalClaims,
      holderJwk: holderJwk,
      validityDays: tokenData.validityDays || 90,
      format: format,
      issuerPrivateKeyPem: signingKey,
      x5c: x5cToUse
    });

    if (tokenData.sid && transactionStore.has(tokenData.sid)) {
      const tx = transactionStore.get(tokenData.sid);
      tx.status = 'SUCCESS';
      transactionStore.set(tokenData.sid, tx);
      console.log(`[ISS] ✅ Session ${tokenData.sid} status = SUCCESS`);
    }

    const nonceResponse = pidIssuer.generateNonceResponse();
    const responseData = {
      credential: issuedCredential,
      credentials: [{ credential: issuedCredential }],
      c_nonce: nonceResponse.c_nonce,
      c_nonce_expires_in: 86400
    };

    // determine encryption JWK
    const respEnc = credentialRequest?.credential_response_encryption || credentialRequest?.response_encryption || credentialRequest?.credentialResponseEncryption;
    const targetJwk = respEnc?.jwk || credResult?.devicePublicKeyJwk || tokenData?.dpopKey;
    console.log("!", credentialRequest);
    console.log("!!", respEnc);
    console.log("!!", targetJwk);

    if (targetJwk) {
      console.log("[ISS] providing encrypted credential response via JWE a application/jwt...");
      try {
        const jweCompact = encryptCredentialResponseJWE(responseData, targetJwk, {
          alg: respEnc?.alg,
          enc: respEnc?.enc,
          apu: respEnc?.apu,
          apv: respEnc?.apv
        });

        res.setHeader("Content-Type", "application/jwt");
        res.setHeader("Cache-Control", "no-store");
        return res.send(jweCompact);
      } catch (error) {
        console.error("[ISS] error during JWE encryption:", error.message);
      }
    }

    // unencrypted fallback
    console.log("[ISS] provining unencrypted response (fallback)...");
    res.setHeader("Content-Type", "application/json");
    res.setHeader("Cache-Control", "no-store");
    return res.json(responseData);
  }

  res.status(400).json({
    error: "invalid_proof",
    error_description: credResult.errors.join(", ")
  });
});

// =============================================================================
// ENDPOINTS FOR PID → EAA COUPLING (PID verification + EAA issuance)
// =============================================================================

app.get('/api/issuance/status', (req, res) => {
  const sessionId = req.query.sid;
  if (!sessionId || !transactionStore.has(sessionId)) {
    return res.status(404).json({ error: 'Session not found' });
  }
  const tx = transactionStore.get(sessionId);
  res.json({
    status: tx.status,
    sessionId: sessionId,
    claims: tx.claims,
    credentialOfferUrl: tx.credentialOfferUrl || null,
    qrCodeUrl: tx.qrCodeUrl || null,
    pidSessionId: tx.pidSessionId || null,
    message: tx.status === 'READY_FOR_ISSUANCE'
      ? `PID verification successful; first name: "${tx.claims?.given_name}", last name: "${tx.claims?.family_name}"; employee badge is ready for retrieval`
      : (tx.status === 'WAITING_FOR_PID_PRESENTATION' ? 'Awaiting PID presentation...' : 'Session active')
  });
});

app.post('/api/issuance/link-pid-presentation', (req, res) => {
  const { presentationSid, scenarioId } = req.body || {};
  if (!presentationSid || !transactionStore.has(presentationSid)) {
    return res.status(400).json({ success: false, error: 'Presentation session not found' });
  }
  const pTx = transactionStore.get(presentationSid);
  if (pTx.status !== 'SUCCESS' || !pTx.claims) {
    return res.status(400).json({ success: false, error: 'Presentation session has not been successfully completed yet' });
  }

  const given_name = pTx.claims.given_name || pTx.claims.first_name || 'Erika';
  const family_name = pTx.claims.family_name || pTx.claims.last_name || 'Mustermann';

  const sessionId = 'session_iss_' + crypto.randomBytes(12).toString('hex');
  const wiaChallenge = 'challenge_iss_' + crypto.randomBytes(16).toString('hex');

  const defaultClaims = activeIssuanceScenario?.defaultClaims || {
    employee_id: 'EMP-2026-7788',
    department: 'Identity & Access Management',
    role: 'Lead Security Architect',
    country: 'DE',
    vct: 'urn:company:employee_id:1'
  };

  const finalClaims = {
    ...defaultClaims,
    given_name: given_name,
    family_name: family_name
  };

  transactionStore.set(sessionId, {
    type: 'ISSUANCE',
    wiaChallenge: wiaChallenge,
    status: 'PENDING',
    claims: finalClaims,
    validityDays: 90,
    format: 'dc+sd-jwt'
  });

  const issuerUrl = `${ISSUER_CONFIG.publicUrl}/api/issuance`;
  const offerObj = {
    credential_issuer: issuerUrl,
    credential_configuration_ids: ['Employee_ID_SD_JWT_VC'],
    grants: {
      "urn:ietf:params:oauth:grant-type:pre-authorized_code": {
        "pre-authorized_code": sessionId,
        "user_pin_required": false
      }
    }
  };

  const offerUrl = `openid-credential-offer://?credential_offer=${encodeURIComponent(JSON.stringify(offerObj))}`;
  const qrCodeUrl = `https://api.qrserver.com/v1/create-qr-code/?size=250x250&data=${encodeURIComponent(offerUrl)}`;

  console.log(`[ISS] ✅ EAA issuance session generated from PID presentation; name: ${given_name} ${family_name}, session: ${sessionId}`);

  res.json({
    success: true,
    sessionId: sessionId,
    extractedClaims: { given_name, family_name },
    credentialOfferUrl: offerUrl,
    qrCodeUrl: qrCodeUrl
  });
});

// =============================================================================
// LOCAL TSL
// =============================================================================

const DEFAULT_STATUS_LIST_ID = '1';
const STATUS_CODE_MAP = {
  VALID: 0,
  INVALID: 1,
  REVOKED: 1,
  SUSPENDED: 2
};
const STATUS_LABEL_MAP = {
  0: 'VALID',
  1: 'INVALID',
  2: 'SUSPENDED'
};

const localStatusListRegistry = new Map();

function getOrCreateStatusList(listId = DEFAULT_STATUS_LIST_ID) {
  if (!localStatusListRegistry.has(listId)) {
    localStatusListRegistry.set(listId, {
      id: String(listId),
      bits: 2,
      capacity: 1024,
      statuses: new Uint8Array(1024),
      nextIndex: 0,
      entries: new Map()
    });
  }
  return localStatusListRegistry.get(listId);
}

function getStatusListUri(listId = DEFAULT_STATUS_LIST_ID, req = null) {
  let baseUrl = (ISSUER_CONFIG && ISSUER_CONFIG.publicUrl) ? ISSUER_CONFIG.publicUrl.replace(/\/$/, '') : '';
  if ((!baseUrl || baseUrl.includes('localhost')) && req) {
    const proto = req.headers['x-forwarded-proto'] || req.protocol || 'https';
    const host = req.headers['x-forwarded-host'] || req.headers['host'] || req.get('host');
    if (host) {
      baseUrl = `${proto}://${host}`;
    }
  }
  return `${baseUrl}/api/issuance/statuslist/${encodeURIComponent(listId)}`;
}

function allocateStatusListEntry(listId = DEFAULT_STATUS_LIST_ID, meta = {}) {
  const listObj = getOrCreateStatusList(listId);
  const idx = listObj.nextIndex++;
  if (idx >= listObj.capacity) {
    const newCapacity = listObj.capacity * 2;
    const nextBuf = new Uint8Array(newCapacity);
    nextBuf.set(listObj.statuses);
    listObj.statuses = nextBuf;
    listObj.capacity = newCapacity;
  }
  listObj.statuses[idx] = 0; // VALID
  const uri = getStatusListUri(listId);
  const entry = {
    idx,
    uri,
    status: 0,
    statusLabel: 'VALID',
    ...meta,
    issuedAt: new Date().toISOString(),
    updatedAt: new Date().toISOString()
  };
  listObj.entries.set(idx, entry);
  return entry;
}

function setStatusListEntryStatus(listId = DEFAULT_STATUS_LIST_ID, idx, newStatus) {
  const listObj = getOrCreateStatusList(listId);
  const parsedIdx = Number(idx);
  if (!Number.isInteger(parsedIdx) || parsedIdx < 0 || parsedIdx >= listObj.nextIndex) {
    throw new Error(`Unknown status list index: ${idx}`);
  }

  let code = newStatus;
  if (typeof newStatus === 'string') {
    const upper = newStatus.trim().toUpperCase();
    if (upper in STATUS_CODE_MAP) {
      code = STATUS_CODE_MAP[upper];
    } else {
      code = Number(newStatus);
    }
  }
  if (![0, 1, 2].includes(code)) {
    throw new Error(`Invalid stazus code: ${newStatus} (expected: 0/VALID, 1/INVALID, 2/SUSPENDED)`);
  }

  listObj.statuses[parsedIdx] = code;
  const entry = listObj.entries.get(parsedIdx) || { idx: parsedIdx, uri: getStatusListUri(listId) };
  entry.status = code;
  entry.statusLabel = STATUS_LABEL_MAP[code] || `STATUS_${code}`;
  entry.updatedAt = new Date().toISOString();
  listObj.entries.set(parsedIdx, entry);

  if (global.__eudiStatusListCache) {
    global.__eudiStatusListCache.delete(entry.uri);
    for (const cachedUri of Array.from(global.__eudiStatusListCache.keys())) {
      if (cachedUri.endsWith(`/api/issuance/statuslist/${listId}`)) {
        global.__eudiStatusListCache.delete(cachedUri);
      }
    }
  }

  return entry;
}

function buildCompressedStatusList(listObj) {
  const bits = listObj.bits || 2;
  const totalEntries = Math.max(listObj.nextIndex, 4);
  const byteCount = Math.ceil((totalEntries * bits) / 8);
  const rawBytes = Buffer.alloc(byteCount, 0);

  for (let i = 0; i < totalEntries; i++) {
    const code = listObj.statuses[i] || 0;
    const byteIndex = Math.floor((i * bits) / 8);
    const bitOffset = (i * bits) % 8;
    rawBytes[byteIndex] |= (code & ((1 << bits) - 1)) << bitOffset;
  }

  const compressed = zlib.deflateSync(rawBytes);
  return {
    bits,
    lst: compressed.toString('base64url')
  };
}

function createSignedStatusListJwt(listId = DEFAULT_STATUS_LIST_ID, req = null) {
  const listObj = getOrCreateStatusList(listId);
  const statusList = buildCompressedStatusList(listObj);
  const nowSec = Math.floor(Date.now() / 1000);
  const uri = getStatusListUri(listId, req);

  const signingKey = (typeof issuerAccessCertPrivateKeyPem !== 'undefined' && issuerAccessCertPrivateKeyPem)
    ? issuerAccessCertPrivateKeyPem
    : ((typeof accessCertPrivateKeyPem !== 'undefined' && accessCertPrivateKeyPem) ? accessCertPrivateKeyPem : demoIssuerKeys.privateKey);

  const x5cToUse = (typeof issuerX5cHeaderArray !== 'undefined' && issuerX5cHeaderArray.length > 0)
    ? issuerX5cHeaderArray
    : ((typeof x5cHeaderArray !== 'undefined' && x5cHeaderArray.length > 0) ? x5cHeaderArray : null);

  const header = {
    alg: 'ES256',
    typ: 'statuslist+jwt'
  };
  if (x5cToUse && x5cToUse.length > 0) {
    header.x5c = x5cToUse;
  }

  const payload = {
    iss: (ISSUER_CONFIG && ISSUER_CONFIG.publicUrl) ? ISSUER_CONFIG.publicUrl : uri,
    sub: uri,
    iat: nowSec,
    exp: nowSec + 300,
    ttl: 60,
    status_list: statusList
  };

  const signingInput = `${Buffer.from(JSON.stringify(header)).toString('base64url')}.${Buffer.from(JSON.stringify(payload)).toString('base64url')}`;
  const signature = crypto.sign('SHA256', Buffer.from(signingInput), {
    key: signingKey,
    dsaEncoding: 'ieee-p1363'
  }).toString('base64url');

  return `${signingInput}.${signature}`;
}

app.get('/api/issuance/statuslist/:id', (req, res) => {
  const listId = req.params.id || DEFAULT_STATUS_LIST_ID;
  try {
    const jwt = createSignedStatusListJwt(listId, req);
    res.setHeader('Content-Type', 'application/statuslist+jwt');
    res.setHeader('Cache-Control', 'no-cache, no-store, must-revalidate');
    return res.status(200).send(jwt);
  } catch (err) {
    console.error('[ISS] error while generating TSL:', err);
    return res.status(500).json({ error: 'server_error', error_description: err.message });
  }
});

app.get('/api/issuance/statuslist/:id/entries', (req, res) => {
  const listId = req.params.id || DEFAULT_STATUS_LIST_ID;
  const listObj = getOrCreateStatusList(listId);
  return res.json({
    success: true,
    listId,
    uri: getStatusListUri(listId, req),
    bits: listObj.bits,
    totalAllocated: listObj.nextIndex,
    entries: Array.from(listObj.entries.values())
  });
});

app.post('/api/issuance/statuslist/:id/status', (req, res) => {
  const listId = req.params.id || DEFAULT_STATUS_LIST_ID;
  const { idx, status } = req.body || {};
  if (idx === undefined || idx === null || status === undefined || status === null) {
    return res.status(400).json({ success: false, error: 'Parameter "idx" and "status" are mandatory' });
  }
  try {
    const entry = setStatusListEntryStatus(listId, idx, status);
    console.log(`[ISS] 🔄 TSL status updated: list=${listId}, idx=${entry.idx} -> ${entry.statusLabel} (${entry.status})`);
    return res.json({ success: true, entry });
  } catch (err) {
    return res.status(400).json({ success: false, error: err.message });
  }
});

app.post('/api/issuance/statuslist/:id/revoke', (req, res) => {
  const listId = req.params.id || DEFAULT_STATUS_LIST_ID;
  const { idx } = req.body || {};
  if (idx === undefined || idx === null) {
    return res.status(400).json({ success: false, error: 'Parameter "idx" is mandatory' });
  }
  try {
    const entry = setStatusListEntryStatus(listId, idx, 1);
    console.log(`[ISS] 🚫 Credential revoked in TSL: list=${listId}, idx=${entry.idx}`);
    return res.json({ success: true, entry });
  } catch (err) {
    return res.status(400).json({ success: false, error: err.message });
  }
});

// launching the API REST server
app.listen(PORT, () => {
  console.log(`=== EUDI WALLET REST API SERVER ===`);
  console.log(`🔗 Server is running at: http://localhost:${PORT}`);
  if (isRfc9101StrictModeEnabled()) {
    console.log(`[RP] 🔒 RFC 9101 Strict Mode ACTIVE`);
  } else {
    console.log(`[RP] ℹ️ RFC 9101 Strict Mode INACTIVE`);
  }
  console.log(`Public RP identity (client_id): ${RP_CONFIG.clientId}`);
  console.log(`Public issuer identity (issuer_id): ${ISSUER_CONFIG.issuerId}`);
  console.log(`Awaiting incoming wallet requests...`);
});

module.exports = app;
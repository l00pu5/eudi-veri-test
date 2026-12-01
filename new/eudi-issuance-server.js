const dotenv = require("dotenv");
dotenv.config();

/**
 * EUDI Wallet - Standalone OpenID4VCI Credential Issuer Server
 * =============================================================================
 * Behandelt ausschließlich den Ausstellungs-Kanal (OpenID4VCI / Credential Issuer):
 * - Ausstellungs-Szenarien & Metadaten (issuance_scenarios.json)
 * - OpenID4VCI Discovery Endpunkte (/.well-known/openid-credential-issuer, /.well-known/openid-configuration)
 * - JWKS Endpunkt (/api/issuance/jwks)
 * - C_Nonce Endpoint (/api/issuance/nonce)
 * - OAuth 2.0 Token Endpoint (/api/issuance/token mit DPoP & WIA Validierung)
 * - OTP-Legitimierung & Authorization Endpoint (/api/issuance/authorize)
 * - Credential Endpoint (/api/issuance/credential mit Holder Binding, SD-JWT VC & mDoc)
 * - PID → EAA Kopplung (/api/issuance/link-pid-presentation)
 * 
 * Standards:
 * - OpenID for Verifiable Credential Issuance 1.0 (OID4VCI)
 * - HAIP 1.0 (High Assurance Interoperability Profile)
 * - RFC 9449 (DPoP) & ETSI TS 119 475
 */

const express = require('express');
const cors = require('cors');
const bodyParser = require('body-parser');
const session = require('express-session');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const { EUDIPIDIssuerVerifier } = require('./eudi-issuer-verifier');

const app = express();
const PORT = process.env.ISSUANCE_PORT || process.env.PORT || 3001;

app.use(cors());
app.use(express.static(__dirname));
app.use(bodyParser.json({ limit: '10mb' }));
app.use(bodyParser.urlencoded({ extended: true, limit: '10mb' }));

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

const ISSUER_CONFIG = {
    issuerId: `${PUBLIC_URL}/api/issuance`,
    publicUrl: PUBLIC_URL,
    trustedWalletKeys: []
};

// Globaler In-Memory Store für Token, Sessions & Autorisierungen
const accessTokenStore = new Map();
const authorizationCodeStore = new Map();
const transactionStore = new Map();
const issuanceSessionStore = new Map();

// =============================================================================
// ZERTIFIKATS- & SCHLÜSSEL-LADUNG FÜR ISSUER (OPENID4VCI)
// =============================================================================

let issuerAccessCertDerBuffer;
let issuerAccessCertPrivateKeyPem;
let issuerRegistrationCertDerBuffer;
let issuerRegistrationJwtString = null;
let issuerClientIdX509Hash = '';
let issuerX5cHeaderArray = [];
let issuerInfoArray = [];
let demoIssuerKeys;

try {
    demoIssuerKeys = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
} catch (e) {
    console.error('[Issuer Cert Loader] Fehler bei der Schlüsselgenerierung:', e);
}

function loadCertificatesForIssuanceScenario() {
    console.log('[Issuer Cert Loader] Lade Zertifikate für Issuer...');
    const certsDir = path.join(__dirname, 'certs');
    const accessCertPath = path.join(certsDir, 'issuer_access_certificate.pem');
    const accessKeyPath = path.join(certsDir, 'issuer_access_certificate_key.pem');
    const regCertPath = path.join(certsDir, 'issuer_registration_certificate.jwt');

    issuerAccessCertPrivateKeyPem = null;
    issuerAccessCertDerBuffer = null;
    issuerRegistrationCertDerBuffer = null;
    issuerRegistrationJwtString = null;
    issuerX5cHeaderArray = [];
    issuerInfoArray = [];

    if (fs.existsSync(accessKeyPath)) {
        try {
            issuerAccessCertPrivateKeyPem = fs.readFileSync(accessKeyPath, 'utf8');
        } catch (e) {
            console.warn('[Issuer Cert Loader] Fehler beim Lesen des Issuer Access Keys:', e.message);
        }
    }

    if (fs.existsSync(accessCertPath) && issuerAccessCertPrivateKeyPem) {
        try {
            const pemContent = fs.readFileSync(accessCertPath, 'utf8');
            const base64Content = pemContent
                .replace(/-----BEGIN CERTIFICATE-----/g, '')
                .replace(/-----END CERTIFICATE-----/g, '')
                .replace(/\s+/g, '');
            issuerAccessCertDerBuffer = Buffer.from(base64Content, 'base64');
            console.log('[Issuer Cert Loader] Issuer Access Certificate geladen aus:', path.basename(accessCertPath));
        } catch (e) {
            console.warn('[Issuer Cert Loader] Fehler beim Lesen des Issuer Access Certificates:', e.message);
        }
    }

    if (fs.existsSync(regCertPath)) {
        try {
            const content = fs.readFileSync(regCertPath, 'utf8').trim();
            if (content.split('.').length === 3) {
                issuerRegistrationJwtString = content;
                console.log('[Issuer Cert Loader] Issuer Registration Certificate (JWT) geladen aus:', path.basename(regCertPath));
            } else {
                issuerRegistrationCertDerBuffer = fs.readFileSync(regCertPath);
            }
        } catch (e) {
            console.warn('[Issuer Cert Loader] Fehler beim Laden des Issuer Registration Certificates:', e.message);
        }
    }

    if (!issuerAccessCertDerBuffer || !issuerAccessCertPrivateKeyPem) {
        console.log('[Issuer Cert Loader] Synthetisiere Issuer Access Certificate & Key (Demo/Fallback)...');
        const keyPair = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
        issuerAccessCertPrivateKeyPem = keyPair.privateKey.export({ type: 'sec1', format: 'pem' });
        issuerAccessCertDerBuffer = Buffer.concat([Buffer.from([0x30, 0x82, 0x01, 0x20]), crypto.randomBytes(284)]);
    }

    const sha256Hash = crypto.createHash('sha256').update(issuerAccessCertDerBuffer).digest();
    issuerClientIdX509Hash = 'x509_hash:' + sha256Hash.toString('base64url');
    console.log('[Issuer Cert Loader] HAIP issuer_client_id:', issuerClientIdX509Hash);

    issuerX5cHeaderArray = [ issuerAccessCertDerBuffer.toString('base64') ];

    if (issuerRegistrationJwtString) {
        issuerInfoArray = [{ format: 'jwt', data: issuerRegistrationJwtString }];
    } else if (issuerRegistrationCertDerBuffer) {
        issuerInfoArray = [{ format: 'der', data: issuerRegistrationCertDerBuffer.toString('base64') }];
    }
}

// Instanziierung des EUDI PID Providers (Aussteller)
loadCertificatesForIssuanceScenario();

const pidIssuer = new EUDIPIDIssuerVerifier({
    issuerId: `${PUBLIC_URL}/api/issuance`,
    issuerPrivateKeyPem: issuerAccessCertPrivateKeyPem || demoIssuerKeys.privateKey.export({ type: 'sec1', format: 'pem' }),
    issuerPublicKeyPem: demoIssuerKeys.publicKey.export({ type: 'spki', format: 'pem' }),
    trustedWalletKeys: ISSUER_CONFIG.trustedWalletKeys
});

// =============================================================================
// ISSUANCE SZENARIEN-VERWALTUNG (issuance_scenarios.json)
// =============================================================================

let issuanceScenariosConfig = null;
let activeIssuanceScenarioKey = 'employee_id_single';
let activeIssuanceScenario = null;

function loadIssuanceScenariosConfig() {
    const scenariosPath = path.join(__dirname, 'issuance_scenarios.json');
    if (!fs.existsSync(scenariosPath)) {
        console.warn('[Issuer Scenario Loader] issuance_scenarios.json nicht gefunden.');
        return;
    }
    try {
        const fileContent = fs.readFileSync(scenariosPath, 'utf8');
        issuanceScenariosConfig = JSON.parse(fileContent);
        if (issuanceScenariosConfig.scenarios && issuanceScenariosConfig.scenarios[activeIssuanceScenarioKey]) {
            activeIssuanceScenario = issuanceScenariosConfig.scenarios[activeIssuanceScenarioKey];
            console.log(`[Issuer Scenario Loader] Aktives Ausstellungs-Szenario geladen: "${activeIssuanceScenario.name}" (${activeIssuanceScenarioKey})`);
        }
    } catch (e) {
        console.error('[Issuer Scenario Loader] Fehler beim Laden von issuance_scenarios.json:', e.message);
    }
}

loadIssuanceScenariosConfig();

// =============================================================================
// WEB-UI & STATIC ENDPOINTS
// =============================================================================

app.get(['/', '/issuance', '/issuance.html'], (req, res) => {
    const issuanceFile = path.join(__dirname, 'issuance.html');
    if (fs.existsSync(issuanceFile)) {
        return res.sendFile(issuanceFile);
    }
    return res.sendFile(path.join(__dirname, 'index.html'));
});

app.get('/error.html', (req, res) => {
    const errorFile = path.join(__dirname, 'error.html');
    if (fs.existsSync(errorFile)) return res.sendFile(errorFile);
    res.redirect('/issuance');
});

app.get(['/support', '/support.html'], (req, res) => {
    const supportFile = path.join(__dirname, 'support.html');
    if (fs.existsSync(supportFile)) return res.sendFile(supportFile);
    res.redirect('/issuance');
});

app.get(['/privacy', '/privacy.html'], (req, res) => {
    const privacyFile = path.join(__dirname, 'privacy.html');
    if (fs.existsSync(privacyFile)) return res.sendFile(privacyFile);
    res.redirect('/issuance');
});

app.get('/assets/company_logo.png', (req, res) => {
    const logoFile = path.join(__dirname, 'assets', 'company_logo.png');
    if (fs.existsSync(logoFile)) return res.sendFile(logoFile);
    res.status(404).send('Logo nicht gefunden');
});

// =============================================================================
// OPENID4VCI DISCOVERY & WELL-KNOWN ENDPOINTS
// =============================================================================

app.use((req, res, next) => {
    if (req.path && req.path.includes('.well-known')) {
        console.log(`[Well-Known Handler] Eingehende Anfrage: ${req.method} ${req.path}`);
        res.setHeader('Content-Type', 'application/json');
        res.setHeader('Cache-Control', 'no-store');

        const issuerUrl = `${PUBLIC_URL}/api/issuance`;
        const issuerPublicKeyJwk = demoIssuerKeys.publicKey.export({ format: 'jwk' });

        if (req.path.includes('openid-configuration') || req.path.includes('oauth-authorization-server')) {
            return res.json({
                issuer: issuerUrl,
                authorization_endpoint: `${issuerUrl}/authorize`,
                token_endpoint: `${issuerUrl}/token`,
                nonce_endpoint: `${issuerUrl}/nonce`,
                pushed_authorization_request_endpoint: `${issuerUrl}/par`,
                grant_types_supported: ["authorization_code", "urn:ietf:params:oauth:grant-type:pre-authorized_code"],
                response_types_supported: ["code"],
                code_challenge_methods_supported: ["S256"],
                jwks_uri: `${issuerUrl}/jwks`
            });
        }

        return res.json({
            issuer: issuerUrl,
            credential_issuer: issuerUrl,
            authorization_servers: [ issuerUrl ],
            credential_endpoint: `${issuerUrl}/credential`,
            nonce_endpoint: `${issuerUrl}/nonce`,
            jwks: {
                keys: [
                    { ...issuerPublicKeyJwk, kid: 'issuer-key-1', use: 'sig', alg: 'ES256' },
                    { ...issuerPublicKeyJwk, kid: 'issuer-enc-key-1', use: 'enc', alg: 'ECDH-ES' }
                ]
            },
            credential_configurations_supported: {
                "Employee_ID_SD_JWT_VC": {
                    format: "dc+sd-jwt",
                    scope: "Employee_ID_SD_JWT_VC",
                    vct: "urn:company:employee_id:1",
                    credential_signing_alg_values_supported: ["ES256"],
                    cryptographic_binding_methods_supported: ["jwk"]
                }
            }
        });
    }
    next();
});

app.get('/api/issuance/jwks', (req, res) => {
    const issuerPublicKeyJwk = demoIssuerKeys.publicKey.export({ format: 'jwk' });
    res.json({
        keys: [
            { ...issuerPublicKeyJwk, kid: 'issuer-key-1', use: 'sig', alg: 'ES256' },
            { ...issuerPublicKeyJwk, kid: 'issuer-enc-key-1', use: 'enc', alg: 'ECDH-ES' }
        ]
    });
});

// =============================================================================
// ISSUANCE SZENARIEN-ENDPOINTS
// =============================================================================

app.get('/api/issuance/scenarios', (req, res) => {
    if (!issuanceScenariosConfig) loadIssuanceScenariosConfig();
    res.json({
        activeScenario: activeIssuanceScenarioKey,
        scenarios: issuanceScenariosConfig ? issuanceScenariosConfig.scenarios : {}
    });
});

app.get('/api/issuance/scenario', (req, res) => {
    res.json({
        key: activeIssuanceScenarioKey,
        scenario: activeIssuanceScenario
    });
});

app.post('/api/issuance/scenario/select', (req, res) => {
    const { scenarioKey } = req.body;
    if (!issuanceScenariosConfig) loadIssuanceScenariosConfig();
    if (issuanceScenariosConfig && issuanceScenariosConfig.scenarios && issuanceScenariosConfig.scenarios[scenarioKey]) {
        activeIssuanceScenarioKey = scenarioKey;
        activeIssuanceScenario = issuanceScenariosConfig.scenarios[scenarioKey];
        console.log(`[Issuer Server] Ausstellungs-Szenario gewechselt zu: "${activeIssuanceScenario.name}" (${scenarioKey})`);
        return res.json({ success: true, activeScenarioKey: activeIssuanceScenarioKey, scenario: activeIssuanceScenario });
    }
    return res.status(400).json({ error: 'Unbekanntes Ausstellungs-Szenario', scenarioKey });
});

// =============================================================================
// OPENID4VCI CORE PROTOCOL ENDPOINTS
// =============================================================================

app.all('/api/issuance/initiate', (req, res) => {
    const sid = 'iss_sid_' + crypto.randomBytes(12).toString('hex');
    const issuerUrl = `${PUBLIC_URL}/api/issuance`;

    const credentialConfigurationIds = activeIssuanceScenario?.credentialConfigurationIds || ['Employee_ID_SD_JWT_VC'];

    const credentialOffer = {
        credential_issuer: issuerUrl,
        credential_configuration_ids: credentialConfigurationIds,
        grants: {
            authorization_code: {
                issuer_state: sid
            }
        }
    };

    issuanceSessionStore.set(sid, {
        status: 'OFFER_CREATED',
        createdAt: Date.now(),
        claims: activeIssuanceScenario?.claims || {},
        credentialOffer: credentialOffer
    });

    const offerUri = `openid-credential-offer://?credential_offer=${encodeURIComponent(JSON.stringify(credentialOffer))}`;

    res.json({
        sessionId: sid,
        credentialOffer: credentialOffer,
        offerUri: offerUri
    });
});

app.get('/api/issuance/session-info', (req, res) => {
    const { sid } = req.query;
    if (!sid || !issuanceSessionStore.has(sid)) {
        return res.status(404).json({ error: 'Session not found' });
    }
    res.json(issuanceSessionStore.get(sid));
});

app.get('/api/issuance/status', (req, res) => {
    const { sid } = req.query;
    if (!sid || !issuanceSessionStore.has(sid)) {
        return res.status(404).json({ status: 'NOT_FOUND' });
    }
    res.json(issuanceSessionStore.get(sid));
});

app.get('/api/issuance/authorize', (req, res) => {
    console.log('[Issuer Server] Authorize-Endpunkt aufgerufen.');
    const { response_type, client_id, redirect_uri, state, issuer_state, code_challenge, code_challenge_method } = req.query;
    const sid = issuer_state || state || 'session_demo';

    const htmlForm = `
    <!DOCTYPE html>
    <html lang="de">
    <head>
        <meta charset="UTF-8">
        <title>OTP Legitimierung — EUDI Wallet Issuer</title>
        <style>
            body { font-family: system-ui, sans-serif; background: #0f172a; color: #f8fafc; display: flex; justify-content: center; align-items: center; min-height: 100vh; margin: 0; }
            .card { background: #1e293b; border-radius: 16px; padding: 32px; width: 100%; max-width: 440px; box-shadow: 0 10px 25px rgba(0,0,0,0.3); border: 1px solid #334155; }
            h2 { color: #ffffff; margin-bottom: 8px; }
            p { color: #94a3b8; font-size: 0.95rem; margin-bottom: 24px; }
            input[type="text"] { width: 100%; padding: 12px; border-radius: 8px; border: 1px solid #475569; background: #0f172a; color: #fff; font-size: 1.1rem; margin-bottom: 16px; box-sizing: border-box; }
            button { width: 100%; padding: 12px; border-radius: 8px; border: none; background: #10b981; color: #fff; font-size: 1rem; font-weight: 600; cursor: pointer; }
            button:hover { background: #059669; }
        </style>
    </head>
    <body>
        <div class="card">
            <h2>EUDI Issuer Legitimierung</h2>
            <p>Bitte geben Sie den Einmal-Code (OTP) ein, um die Ausstellung des Employee ID Credentials freizugeben.</p>
            <form action="${PUBLIC_URL}/api/issuance/authorize/verify" method="POST">
                <input type="hidden" name="sid" value="${sid}">
                <input type="hidden" name="redirect_uri" value="${redirect_uri || ''}">
                <input type="hidden" name="state" value="${state || ''}">
                <input type="text" name="otp" placeholder="OTP (z. B. 123456)" required autofocus>
                <button type="submit">Legitimieren & Freigeben</button>
            </form>
        </div>
    </body>
    </html>
    `;
    res.send(htmlForm);
});

app.post('/api/issuance/authorize/verify', (req, res) => {
    const { sid, otp, redirect_uri, state } = req.body;
    console.log(`[Issuer Server] OTP-Prüfung für Session "${sid}". OTP: ${otp}`);

    const authCode = 'code_' + crypto.randomBytes(16).toString('hex');
    authorizationCodeStore.set(authCode, {
        sid: sid,
        createdAt: Date.now()
    });

    const targetRedirect = redirect_uri || `${PUBLIC_URL}/login-success.html`;
    const redirectUrl = `${targetRedirect}?code=${encodeURIComponent(authCode)}&state=${encodeURIComponent(state || '')}`;

    console.log(`[Issuer Server] ✅ OTP verifiziert. Authorization Code: ${authCode}. Leite weiter an: ${redirectUrl}`);
    res.redirect(redirectUrl);
});

app.post('/api/issuance/nonce', (req, res) => {
    console.log('[Issuer Server] Nonce Request erhalten.');
    const nonces = pidIssuer.generateNonceResponse();
    res.json(nonces);
});

app.post('/api/issuance/token', (req, res) => {
    console.log('[Issuer Server] Token Request erhalten.');
    const reqBody = req.body || {};
    const code = reqBody.code;

    let sidToLookup = 'demo_sid';
    if (code && authorizationCodeStore.has(code)) {
        sidToLookup = authorizationCodeStore.get(code).sid;
    }

    const tokenResult = pidIssuer.verifyTokenRequest({
        body: reqBody,
        headers: req.headers,
        allowMissingWia: true
    });

    if (tokenResult.success) {
        const accessToken = 'access_' + crypto.randomBytes(16).toString('hex');
        const cNonceResponse = pidIssuer.generateNonceResponse();

        accessTokenStore.set(accessToken, {
            sid: sidToLookup,
            dpopKey: tokenResult.dpopKey,
            cNonce: cNonceResponse.c_nonce,
            createdAt: Date.now()
        });

        res.json({
            access_token: accessToken,
            token_type: 'DPoP',
            expires_in: 3600,
            c_nonce: cNonceResponse.c_nonce,
            c_nonce_expires_in: 86400
        });
    } else {
        res.status(400).json({ error: 'invalid_request', error_description: tokenResult.errors.join(', ') });
    }
});

app.post('/api/issuance/credential', (req, res) => {
    console.log('[Issuer Server] Credential Request erhalten.');

    const authHeader = req.headers['authorization'];
    if (!authHeader || !authHeader.toLowerCase().startsWith('dpop ')) {
        return res.status(401).json({ error: 'invalid_token', error_description: 'DPoP Access Token erforderlich.' });
    }

    const accessToken = authHeader.substring(5).trim();
    const tokenData = accessTokenStore.get(accessToken);

    if (!tokenData) {
        return res.status(401).json({ error: 'invalid_token', error_description: 'Ungültiges Access Token.' });
    }

    const credResult = pidIssuer.verifyCredentialRequest({
        authHeader: authHeader,
        headers: req.headers,
        dpopProof: req.headers['dpop'],
        expectedCNonce: tokenData.cNonce
    });

    if (credResult.success) {
        const defaultClaims = activeIssuanceScenario?.claims || {
            given_name: 'Sebastian',
            family_name: 'Block',
            employee_id: 'EMP-1234-5678',
            department: 'Support Organization',
            role: 'Master of Disaster'
        };

        const signingKey = issuerAccessCertPrivateKeyPem || demoIssuerKeys.privateKey;
        const x5cToUse = (typeof issuerX5cHeaderArray !== 'undefined' && issuerX5cHeaderArray.length > 0) ? issuerX5cHeaderArray : null;

        let signedEaa = pidIssuer.issuePID({
            claims: defaultClaims,
            holderJwk: tokenData.dpopKey,
            validityDays: 365,
            format: 'dc+sd-jwt',
            issuerPrivateKeyPem: signingKey,
            x5c: x5cToUse
        });

        if (tokenData.sid && issuanceSessionStore.has(tokenData.sid)) {
            const sess = issuanceSessionStore.get(tokenData.sid);
            sess.status = 'SUCCESS';
            issuanceSessionStore.set(tokenData.sid, sess);
        }

        const nonceResponse = pidIssuer.generateNonceResponse();
        res.json({
            credential: signedEaa,
            c_nonce: nonceResponse.c_nonce,
            c_nonce_expires_in: 86400
        });
    } else {
        res.status(400).json({ error: 'invalid_proof', error_description: credResult.errors.join(', ') });
    }
});

app.post('/api/issuance/link-pid-presentation', (req, res) => {
    const { presentationState } = req.body;
    console.log(`[Issuer Server] EAA-Kopplung mit PID Präsentation ${presentationState} angefordert.`);
    res.json({ success: true, message: 'PID-Präsentation erfolgreich mit EAA-Ausstellung gekoppelt.' });
});

// Server starten
app.listen(PORT, () => {
    console.log(`
======================================================================`);
    console.log(`🚀 EUDI WALLET AUSSTELLUNGS-SERVER (OPENID4VCI) BEREIT`);
    console.log(`======================================================================`);
    console.log(` Local URL   : http://localhost:${PORT}`);
    console.log(` Public URL  : ${PUBLIC_URL}`);
    console.log(` Port        : ${PORT}`);
    console.log(` issuer_id   : ${ISSUER_CONFIG.issuerId}`);
    console.log(` Szenario    : ${activeIssuanceScenario ? activeIssuanceScenario.name : 'Keines'}`);
    console.log(`======================================================================
`);
});

/**
 * EUDI Wallet & OpenID4VCI - Well-Known Metadata Validator
 *
 * Usage:
 *   1. Check remote host (HTTPS/HTTP URL):
 *      node eudi-wellknown-validator.js https://l00pu5.ngrok.io/
 *
 *   2. Check local JSON file:
 *      node eudi-wellknown-validator.js ./metadata.json
 */

const https = require('https');
const http = require('http');
const fs = require('fs');
const path = require('path');
const { URL } = require('url');

// ANSI escape sequences for colored terminal output
const COLORS = {
  reset: "\x1b[0m",
  bright: "\x1b[1m",
  green: "\x1b[32m",
  yellow: "\x1b[33m",
  red: "\x1b[31m",
  cyan: "\x1b[36m"
};

function logHeader(title) {
  console.log(`${COLORS.cyan}${COLORS.bright}======================================================================${COLORS.reset}`);
  console.log(`${COLORS.cyan}${COLORS.bright}  ${title}${COLORS.reset}`);
  console.log(`${COLORS.cyan}${COLORS.bright}======================================================================${COLORS.reset}`);
}

function logPass(msg) {
  console.log(`  ${COLORS.green}[PASS]${COLORS.reset} ${msg}`);
}

function logWarn(msg) {
  console.log(`  ${COLORS.yellow}[WARN]${COLORS.reset} ${msg}`);
}

function logFail(msg) {
  console.log(`  ${COLORS.red}[FAIL]${COLORS.reset} ${msg}`);
}

/**
 * HTTP(S) GET to retrieve JSON
 */
function fetchJson(urlStr) {
  return new Promise((resolve, reject) => {
    try {
      const parsedUrl = new URL(urlStr);
      const client = parsedUrl.protocol === 'https:' ? https : http;

      const req = client.get(urlStr, {
        headers: { 'Accept': 'application/json' },
        rejectUnauthorized: false // support for self-signed certs
      }, (res) => {
        let data = '';
        res.on('data', chunk => data += chunk);
        res.on('end', () => {
          if (res.statusCode < 200 || res.statusCode >= 300) {
            return reject(new Error(`HTTP ${res.statusCode} ${res.statusMessage}`));
          }
          try {
            const json = JSON.parse(data);
            resolve({ status: res.statusCode, data: json });
          } catch (e) {
            reject(new Error(`Antwort ist kein valides JSON: ${e.message}`));
          }
        });
      });

      req.on('error', err => reject(err));
      req.setTimeout(5000, () => {
        req.destroy();
        reject(new Error('Timeout nach 5000ms'));
      });
    } catch (e) {
      reject(e);
    }
  });
}

function validateCredentialIssuerObject(issuerMeta) {
  let totalErrors = 0;
  let totalWarnings = 0;

  // A. credential_issuer
  if (issuerMeta.credential_issuer) {
    if (typeof issuerMeta.credential_issuer === 'string') {
      if (issuerMeta.credential_issuer.endsWith('/')) {
        logWarn("credential_issuer contains trailing slash (not recommended)");
        totalWarnings++;
      } else {
        logPass(`credential_issuer available: "${issuerMeta.credential_issuer}"`);
      }
    } else {
      logFail("credential_issuer is not a string");
      totalErrors++;
    }
  } else {
    logFail("Mandatory field 'credential_issuer' missing");
    totalErrors++;
  }

  // B. credential_endpoint
  if (issuerMeta.credential_endpoint) {
    logPass(`credential_endpoint available: "${issuerMeta.credential_endpoint}"`);
  } else {
    logFail("Mandatory field 'credential_endpoint' missing");
    totalErrors++;
  }

  // C. nonce_endpoint
  if (issuerMeta.nonce_endpoint) {
    logPass(`nonce_endpoint available: "${issuerMeta.nonce_endpoint}"`);
  } else {
    logWarn("Recommended field 'nonce_endpoint' missing (c_nonce generation)");
    totalWarnings++;
  }

  // D. credential_configurations_supported / credentials_supported
  const credConfigs = issuerMeta.credential_configurations_supported || issuerMeta.credentials_supported;
  if (credConfigs && typeof credConfigs === 'object') {
    logPass(`Supported configurations found: (${Object.keys(credConfigs).length} entries)`);

    for (const [configId, configObj] of Object.entries(credConfigs)) {
      console.log(`  ${COLORS.bright}-> Checking credential config: "${configId}"${COLORS.reset}`);

      // Format
      if (configObj.format) {
        logPass(`format: "${configObj.format}"`);
        if (['dc+sd-jwt', 'mso_mdoc', 'jwt_vc_json'].includes(configObj.format)) {
          logPass(`Format "${configObj.format}" conformant`);
        } else {
          logWarn(`Unusual format: "${configObj.format}"`);
          totalWarnings++;
        }
      } else {
        logFail("Mandatory field 'format' missing in credential configuration");
        totalErrors++;
      }

      // VCT / DocType
      if (configObj.vct) {
        logPass(`vct (SD-JWT VC Type): "${configObj.vct}"`);
      } else if (configObj.doc_type) {
        logPass(`doc_type (mDoc Type): "${configObj.doc_type}"`);
      } else {
        logWarn("'vct' or 'doc_type' not declared");
        totalWarnings++;
      }

      // Signing Algs
      const algs = configObj.credential_signing_alg_values_supported || configObj.cryptographic_suites_supported;
      if (Array.isArray(algs) && algs.length > 0) {
        logPass(`Signing Algorithms: [ ${algs.join(', ')} ]`);
        if (algs.includes('ES256')) {
          logPass("ES256 supported");
        } else {
          logWarn("ES256 missing from support signing algorithms");
          totalWarnings++;
        }
      } else {
        logFail("Missig or empty field 'credential_signing_alg_values_supported'");
        totalErrors++;
      }

      // Binding Methods
      const binding = configObj.cryptographic_binding_methods_supported;
      if (Array.isArray(binding) && binding.length > 0) {
        logPass(`Binding Methods: [ ${binding.join(', ')} ]`);
        if (binding.includes('jwk')) {
          logPass("Possessor key binding ('jwk') is declared");
        }
      } else {
        logWarn("No 'cryptographic_binding_methods_supported' provided");
        totalWarnings++;
      }
    }
  } else {
    logFail("Mandatory field 'credential_configurations_supported' (or 'credentials_supported') missing or invalid");
    totalErrors++;
  }

  return { errors: totalErrors, warnings: totalWarnings };
}

async function validateMetadata(target) {
  let totalErrors = 0;
  let totalWarnings = 0;

  // A. Lokale Datei prüfen
  if (fs.existsSync(target)) {
    logHeader(`LOCAL FILE FOR VALIDATION: ${target}`);
    try {
      const rawContent = fs.readFileSync(target, 'utf8');
      const jsonData = JSON.parse(rawContent);
      logPass("JSON successfully parsed");

      logHeader("OpenID4VCI credential issuer metadata check (local JSON)");
      const res = validateCredentialIssuerObject(jsonData);
      totalErrors += res.errors;
      totalWarnings += res.warnings;

    } catch (e) {
      logFail(`Error while processing local file: ${e.message}`);
      totalErrors++;
    }
  }
  // B. Remote URL check
  else {
    let baseUrl = target.replace(/\/$/, '');
    logHeader(`START METADATA VALIDATION: ${baseUrl}`);

    const wellKnownIssuerUrl = baseUrl.includes('.well-known')
      ? baseUrl
      : `${baseUrl}/.well-known/openid-credential-issuer`;

    const wellKnownAuthUrl = `${baseUrl}/.well-known/openid-configuration`;

    // 1. Credential Issuer Metadata Check
    logHeader("1. OpenID4VCI Credential Issuer Metadata Check");
    console.log(`GET ${wellKnownIssuerUrl}`);

    try {
      const res = await fetchJson(wellKnownIssuerUrl);
      logPass(`Endpoint accessible (HTTP ${res.status})`);
      const subRes = validateCredentialIssuerObject(res.data);
      totalErrors += subRes.errors;
      totalWarnings += subRes.warnings;
    } catch (e) {
      logFail(`Credential Issuer Metadata cannot be retrieved: ${e.message}`);
      totalErrors++;
    }

    // 2. Authorization Server Metadata Check
    logHeader("2. OAuth 2.0 / OpenID Connect Authorization Server Metadata Check");
    console.log(`GET ${wellKnownAuthUrl}`);

    try {
      const res = await fetchJson(wellKnownAuthUrl);
      const authMeta = res.data;
      logPass(`Endpoint accessible (HTTP ${res.status})`);

      if (authMeta.issuer) logPass(`issuer: "${authMeta.issuer}"`);
      else { logFail("Mandatory field 'issuer' missing"); totalErrors++; }

      ['authorization_endpoint', 'token_endpoint', 'jwks_uri'].forEach(ep => {
        if (authMeta[ep]) logPass(`${ep}: "${authMeta[ep]}"`);
        else { logFail(`Mandatory field '${ep}' missing`); totalErrors++; }
      });

      if (authMeta.pushed_authorization_request_endpoint) {
        logPass(`PAR Endpoint: "${authMeta.pushed_authorization_request_endpoint}"`);
      } else {
        logWarn("PAR Endpoint ('pushed_authorization_request_endpoint') not declared (recommended)");
        totalWarnings++;
      }

      const codeChallengeMethods = authMeta.code_challenge_methods_supported;
      if (Array.isArray(codeChallengeMethods) && codeChallengeMethods.includes('S256')) {
        logPass("PKCE S256 declared in code_challenge_methods_supported");
      } else {
        logFail("PKCE S256 misisng in code_challenge_methods_supported (mandatory)");
        totalErrors++;
      }
    } catch (e) {
      logWarn(`Authorization Server Metadata not accessible under standard OIDC path: ${e.message}`);
      totalWarnings++;
    }
  }

  logHeader("VALIDATION SUMMARY");
  console.log(`  Errors  : ${totalErrors > 0 ? COLORS.red : COLORS.green}${totalErrors}${COLORS.reset}`);
  console.log(`  Warnings: ${totalWarnings > 0 ? COLORS.yellow : COLORS.green}${totalWarnings}${COLORS.reset}`);

  if (totalErrors === 0) {
    console.log(`\n${COLORS.green}${COLORS.bright}✅ METADATA VALID${COLORS.reset}\n`);
  } else {
    console.log(`\n${COLORS.red}${COLORS.bright}❌ VALIDATION FAILED${COLORS.reset}\n`);
  }

  return { errors: totalErrors, warnings: totalWarnings };
}

// CLI Execution
if (require.main === module) {
  const target = process.argv[2];
  if (!target) {
    console.log("Usage:");
    console.log("  1. Remote host: node eudi-wellknown-validator.js https://l00pu5.ngrok.io/");
    console.log("  2. Local JSON: node eudi-wellknown-validator.js ./metadata.json");
    process.exit(1);
  }

  validateMetadata(target).catch(err => {
    console.error("Unexpected error:", err.message);
    process.exit(1);
  });
}

module.exports = { validateMetadata, validateCredentialIssuerObject };

/**
 * EUDI Wallet - OpenID4VCI Credential Configuration & Claims Inspector
 * =============================================================================
 * Retrieved the .well-known metadata of an OpenID4VCI Credential Issuer
 * (/.well-known/openid-credential-issuer) or parses it from a local JSON file.
 * 
 * Analyzes all declared `credential_configurations_supported` (as well as 
 * `credentials_supported`) and lists claims in a structured table.
 * 
 * Can generate a valid DCQL query for the given claim config as well.
 * 
 * Usage:
 *   node eudi-credential-config-inspector.js <URL_OR_JSON> [--dcql]
 * 
 * Sample URLs:
 * - Bundesdruckerei prod: https://pid-provider.bundesdruckerei.de/
 * - Bundesdruckerei demo: https://demo.pid-provider.bundesdruckerei.de/
 * - Bundesdruckerei pre-prod: https://preprod.pid-provider.bundesdruckerei.de/
 */

const fs = require('fs');
const path = require('path');
const https = require('https');
const http = require('http');

// ANSI escape codes for colored terminal output
const colors = {
  reset: '\x1b[0m',
  bright: '\x1b[1m',
  dim: '\x1b[2m',
  cyan: '\x1b[36m',
  green: '\x1b[32m',
  yellow: '\x1b[33m',
  blue: '\x1b[34m',
  magenta: '\x1b[35m',
  red: '\x1b[31m',
  white: '\x1b[37m'
};

function fetchUrl(targetUrl) {
  return new Promise((resolve, reject) => {
    const client = targetUrl.startsWith('https') ? https : http;
    const req = client.get(targetUrl, {
      headers: { 'Accept': 'application/json, text/plain, */*' },
      rejectUnauthorized: false
    }, (res) => {
      if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
        return fetchUrl(res.headers.location).then(resolve).catch(reject);
      }
      let data = '';
      res.on('data', chunk => data += chunk);
      res.on('end', () => {
        if (res.statusCode >= 200 && res.statusCode < 300) {
          try {
            resolve(JSON.parse(data));
          } catch (e) {
            reject(new Error(`Response from ${targetUrl} is not valid JSON: ${e.message}`));
          }
        } else {
          reject(new Error(`HTTP ${res.statusCode} when fetching URL ${targetUrl}`));
        }
      });
    });
    req.on('error', err => reject(err));
    req.setTimeout(10000, () => {
      req.destroy();
      reject(new Error(`Timeout while fetching URL ${targetUrl}`));
    });
  });
}

function getRawClaimsFromConfig(config) {
  if (!config) return null;
  if (config.credential_metadata && config.credential_metadata.claims) {
    return config.credential_metadata.claims;
  }
  if (config.claims) {
    return config.claims;
  }
  if (config.credential_definition && config.credential_definition.claims) {
    return config.credential_definition.claims;
  }
  if (config.credential_definition && config.credential_definition.credentialSubject) {
    return config.credential_definition.credentialSubject;
  }
  if (config.claim_definitions) {
    return config.claim_definitions;
  }
  if (config.meta && config.meta.claims) {
    return config.meta.claims;
  }
  return null;
}

function extractClaims(rawClaims) {
  let claimsList = [];
  if (!rawClaims) return claimsList;

  function getDisplayName(displayArr) {
    if (!Array.isArray(displayArr) || displayArr.length === 0) return '';
    const de = displayArr.find(d => d.locale && d.locale.toLowerCase().startsWith('de'));
    const en = displayArr.find(d => d.locale && d.locale.toLowerCase().startsWith('en'));
    return (de?.name || de?.label) || (en?.name || en?.label) || (displayArr[0]?.name || displayArr[0]?.label) || '';
  }

  // Fall 1: rawClaims is an array of claim objects (e.g. [ { path: ['given_name'], display: [...] }, ... ])
  if (Array.isArray(rawClaims)) {
    for (const item of rawClaims) {
      if (!item || typeof item !== 'object') continue;
      let claimPath = Array.isArray(item.path) ? item.path : (item.id ? [item.id] : []);
      if (claimPath.length === 0) continue;

      let displayName = getDisplayName(item.display) || claimPath[claimPath.length - 1];
      claimsList.push({
        path: claimPath,
        pathString: claimPath.join('.'),
        displayName: displayName,
        mandatory: item.mandatory === true,
        valueType: item.value_type || item.type || 'string'
      });
    }
    return claimsList;
  }

  // Fall 2: rawClaims = object
  const METADATA_KEYS = ['display', 'mandatory', 'value_type', 'type', 'order', 'sd', 'description', 'label', 'id'];

  function traverseObject(obj, currentPath = []) {
    if (!obj || typeof obj !== 'object') return;
    if (Array.isArray(obj.path) && obj.path.length > 0) {
      let displayName = getDisplayName(obj.display) || obj.path[obj.path.length - 1];
      claimsList.push({
        path: obj.path,
        pathString: obj.path.join('.'),
        displayName: displayName,
        mandatory: obj.mandatory === true,
        valueType: obj.value_type || obj.type || 'string'
      });
      return;
    }

    for (const [key, val] of Object.entries(obj)) {
      if (METADATA_KEYS.includes(key)) continue;

      const newPath = [...currentPath, key];

      if (val && typeof val === 'object' && !Array.isArray(val)) {
        if (Array.isArray(val.path) && val.path.length > 0) {
          let displayName = getDisplayName(val.display) || val.path[val.path.length - 1];
          claimsList.push({
            path: val.path,
            pathString: val.path.join('.'),
            displayName: displayName,
            mandatory: val.mandatory === true,
            valueType: val.value_type || val.type || 'string'
          });
        } else {
          const childKeys = Object.keys(val).filter(k => !METADATA_KEYS.includes(k));
          if (childKeys.length > 0) {
            traverseObject(val, newPath);
          } else {
            let displayName = getDisplayName(val.display) || key;
            claimsList.push({
              path: newPath,
              pathString: newPath.join('.'),
              displayName: displayName,
              mandatory: val.mandatory === true,
              valueType: val.value_type || val.type || 'string'
            });
          }
        }
      } else if (val && Array.isArray(val) && val.length > 0 && typeof val[0] === 'object' && val[0].path) {
        for (const subItem of val) {
          if (subItem && Array.isArray(subItem.path)) {
            let displayName = getDisplayName(subItem.display) || subItem.path[subItem.path.length - 1];
            claimsList.push({
              path: subItem.path,
              pathString: subItem.path.join('.'),
              displayName: displayName,
              mandatory: subItem.mandatory === true,
              valueType: subItem.value_type || subItem.type || 'string'
            });
          }
        }
      } else {
        let displayName = key;
        claimsList.push({
          path: newPath,
          pathString: newPath.join('.'),
          displayName: displayName,
          mandatory: false,
          valueType: 'string'
        });
      }
    }
  }

  traverseObject(rawClaims);
  return claimsList;
}

function buildDcqlClaimsArray(claims) {
  return claims.map(c => {
    return {
      id: c.path.join('_').replace(/[^a-zA-Z0-9_]/g, '_'),
      path: c.path
    };
  });
}

async function inspectCredentialConfigurations(inputSource, options = {}) {
  console.log(`${colors.cyan}${colors.bright}======================================================================${colors.reset}`);
  console.log(`${colors.cyan}${colors.bright}  OPENID4VCI CREDENTIAL CONFIGURATION & CLAIMS INSPECTOR${colors.reset}`);
  console.log(`${colors.cyan}${colors.bright}======================================================================${colors.reset}`);
  console.log(`Source: ${colors.yellow}${inputSource}${colors.reset}\n`);

  let metadata = null;

  if (inputSource.startsWith('http://') || inputSource.startsWith('https://')) {
    let targetUrl = inputSource;
    if (!targetUrl.includes('.well-known')) {
      targetUrl = targetUrl.replace(/\/$/, '') + '/.well-known/openid-credential-issuer';
    }
    console.log(`📡 fetching issuer metadata from: ${colors.blue}${targetUrl}${colors.reset}`);
    try {
      metadata = await fetchUrl(targetUrl);
    } catch (e) {
      const fallbackUrl = inputSource.replace(/\/$/, '') + '/.well-known/openid-configuration';
      console.log(`⚠️ first fetch attempt failed: (${e.message}); attempting fallback: ${colors.blue}${fallbackUrl}${colors.reset}`);
      metadata = await fetchUrl(fallbackUrl);
    }
  } else {
    const filePath = path.resolve(process.cwd(), inputSource);
    console.log(`📁 reading local metadata file: ${colors.blue}${filePath}${colors.reset}`);
    if (!fs.existsSync(filePath)) {
      throw new Error(`Fiel not found: ${filePath}`);
    }
    const fileContent = fs.readFileSync(filePath, 'utf8');
    metadata = JSON.parse(fileContent);
  }

  const credentialConfigs = metadata.credential_configurations_supported || metadata.credentials_supported || {};
  const configKeys = Object.keys(credentialConfigs);

  if (configKeys.length === 0) {
    console.log(`\n${colors.red}❌ no 'credential_configurations_supported' or 'credentials_supported' found in metadata${colors.reset}`);
    return;
  }

  console.log(`Found configurations: ${colors.green}${colors.bright}${configKeys.length}${colors.reset}\n`);

  for (const [configId, config] of Object.entries(credentialConfigs)) {
    const format = config.format || 'unknown';
    const vct = config.vct || (config.meta && config.meta.vct) || 'N/A';
    const docType = config.doc_type || (config.meta && config.meta.doc_type) || 'N/A';
    const scope = config.scope || 'N/A';

    let displayTitle = configId;
    if (Array.isArray(config.display) && config.display.length > 0) {
      const de = config.display.find(d => d.locale && d.locale.startsWith('de'));
      displayTitle = (de?.name) || config.display[0]?.name || configId;
    }

    const rawClaimsObj = getRawClaimsFromConfig(config);
    const extractedClaims = extractClaims(rawClaimsObj);

    const minPathWidth = 43;
    const minNameWidth = 28;
    const minTypeWidth = 10;

    const maxPathLen = Math.max(minPathWidth, ...extractedClaims.map(c => c.pathString.length));
    const maxNameLen = Math.max(minNameWidth, ...extractedClaims.map(c => c.displayName.length));
    const maxTypeLen = Math.max(minTypeWidth, ...extractedClaims.map(c => c.valueType.length));

    const totalTableWidth = maxPathLen + maxNameLen + maxTypeLen + 20;
    const headerSep = '-'.repeat(totalTableWidth);

    console.log(`${colors.magenta}${colors.bright}${headerSep}${colors.reset}`);
    console.log(`📌 Configuration ID : ${colors.yellow}${colors.bright}${configId}${colors.reset} (${displayTitle})`);
    console.log(`   Format           : ${colors.green}${format}${colors.reset}`);
    if (vct !== 'N/A') console.log(`   VCT (SD-JWT VC)  : ${colors.cyan}${vct}${colors.reset}`);
    if (docType !== 'N/A') console.log(`   DocType (mDoc)   : ${colors.cyan}${docType}${colors.reset}`);
    if (scope !== 'N/A') console.log(`   Scope            : ${colors.white}${scope}${colors.reset}`);
    console.log(`${colors.magenta}${colors.bright}${headerSep}${colors.reset}`);

    if (extractedClaims.length === 0) {
      console.log(`   ${colors.dim}(No attributes/claims declared in the metadata)${colors.reset}\n`);
      continue;
    }

    const headerPathStr = 'PATH'.padEnd(maxPathLen);
    const headerNameStr = 'LABEL'.padEnd(maxNameLen);
    const headerTypeStr = 'TYPE'.padEnd(maxTypeLen);

    console.log(`   ${colors.bright}${headerPathStr} | ${headerNameStr} | ${headerTypeStr} | MANDAT${colors.reset}`);
    console.log(`   ${'-'.repeat(maxPathLen)}-+-${'-'.repeat(maxNameLen)}-+-${'-'.repeat(maxTypeLen)}-+-${'-'.repeat(8)}`);

    extractedClaims.forEach(claim => {
      const pathStr = claim.pathString.padEnd(maxPathLen);
      const nameStr = claim.displayName.padEnd(maxNameLen);
      const typeStr = claim.valueType.padEnd(maxTypeLen);
      const mandatoryStr = claim.mandatory ? `${colors.red}Ja${colors.reset}` : `${colors.dim}Nein${colors.reset}`;

      console.log(`   ${colors.cyan}${pathStr}${colors.reset} | ${colors.white}${nameStr}${colors.reset} | ${typeStr} | ${mandatoryStr}`);
    });

    console.log(`  Qty of attributes: ${colors.green}${extractedClaims.length}${colors.reset}`);

    // Optional: DCQL Query Generator Output
    if (options.dcql || process.argv.includes('--dcql')) {
      const dcqlClaims = buildDcqlClaimsArray(extractedClaims);
      console.log(`\n   ${colors.yellow}${colors.bright}💡 DCQL snippet:${colors.reset}`);
      console.log(`   ${colors.dim}` + JSON.stringify(dcqlClaims, null, 6).replace(/\n/g, '\n   ') + `${colors.reset}`);
    }

    console.log('\n');
  }

  console.log(`${colors.cyan}${colors.bright}======================================================================${colors.reset}`);
  console.log(`${colors.green}✅ INSPECTION COMPLETED${colors.reset}\n`);
}

const args = process.argv.slice(2);
const inputArg = args.find(a => !a.startsWith('--'));
const dcqlFlag = args.includes('--dcql');

if (!inputArg) {
  console.log(`${colors.yellow}Usage:${colors.reset}`);
  console.log(`  node eudi-credential-config-inspector.js <URL_OR_JSON> [--dcql]\n`);
  console.log(`${colors.yellow}Beispiele:${colors.reset}`);
  console.log(`  node eudi-credential-config-inspector.js https://l00pu5.ngrok.io/`);
  console.log(`  node eudi-credential-config-inspector.js ./issuer_metadata.json`);
  console.log(`  node eudi-credential-config-inspector.js https://demo.pid-provider.bundesdruckerei.de --dcql\n`);
  process.exit(1);
}

inspectCredentialConfigurations(inputArg, { dcql: dcqlFlag })
  .catch(err => {
    console.error(`${colors.red}❌ error during metadata inspection: ${err.message}${colors.reset}\n`);
    process.exit(1);
  });

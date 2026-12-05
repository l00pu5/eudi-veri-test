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
          reject(new Error(`HTTP ${res.statusCode} when fetching from ${targetUrl}`));
        }
      });
    });
    req.on('error', err => reject(err));
    req.setTimeout(10000, () => {
      req.destroy();
      reject(new Error(`Timeout while fethcing from ${targetUrl}`));
    });
  });
}

function getRawClaimsFromConfig(config) {
  if (config.credential_metadata && config.credential_metadata.claims) {
    return config.credential_metadata.claims;
  }
  if (config.credential_definition && config.credential_definition.claims) {
    return config.credential_definition.claims;
  }
  if (config.credential_definition && config.credential_definition.credentialSubject) {
    return config.credential_definition.credentialSubject;
  }
  if (config.claims) {
    return config.claims;
  }
  if (config.claim_definitions) {
    return config.claim_definitions;
  }
  if (config.meta && config.meta.claims) {
    return config.meta.claims;
  }
  return null;
}

function parseClaimsStructure(claimsData, currentPath = []) {
  let claimsList = [];

  if (!claimsData) return claimsList;

  const DESCRIPTOR_KEYS = [
    'display', 'mandatory', 'value_type', 'order', 'sd',
    'description', 'label', 'id', 'type', 'svg_id', 'value'
  ];

  if (Array.isArray(claimsData)) {
    claimsData.forEach((item, index) => {
      if (typeof item === 'string') {
        claimsList.push({
          path: [item],
          pathString: item,
          displayName: item,
          mandatory: false,
          valueType: 'string'
        });
      } else if (item && typeof item === 'object') {
        let targetPath = item.path || (item.id ? [item.id] : [`claim_${index}`]);
        if (typeof targetPath === 'string') targetPath = [targetPath];

        let displayName = targetPath.join('.');
        if (Array.isArray(item.display) && item.display.length > 0) {
          const deDisplay = item.display.find(d => d.locale && d.locale.toLowerCase().startsWith('de'));
          const enDisplay = item.display.find(d => d.locale && d.locale.toLowerCase().startsWith('en'));
          const defaultDisplay = item.display[0];
          displayName = (deDisplay?.name) || (enDisplay?.name) || (defaultDisplay?.name) || displayName;
        } else if (item.label) {
          displayName = item.label;
        }

        claimsList.push({
          path: targetPath,
          pathString: targetPath.join('.'),
          displayName: displayName,
          mandatory: item.mandatory === true,
          valueType: item.value_type || item.type || 'string'
        });
      }
    });
    return claimsList;
  }

  if (typeof claimsData === 'object') {
    for (const [key, val] of Object.entries(claimsData)) {
      const newPath = [...currentPath, key];

      if (val && typeof val === 'object') {
        const subKeys = Object.keys(val).filter(k => !DESCRIPTOR_KEYS.includes(k));

        let displayName = key;
        if (Array.isArray(val.display) && val.display.length > 0) {
          const deDisplay = val.display.find(d => d.locale && d.locale.toLowerCase().startsWith('de'));
          const enDisplay = val.display.find(d => d.locale && d.locale.toLowerCase().startsWith('en'));
          const defaultDisplay = val.display[0];
          displayName = (deDisplay?.name) || (enDisplay?.name) || (defaultDisplay?.name) || displayName;
        } else if (val.label) {
          displayName = val.label;
        }

        const mandatory = val.mandatory === true;
        const valueType = val.value_type || val.type || 'string';

        if (subKeys.length === 0) {
          claimsList.push({
            path: newPath,
            pathString: newPath.join('.'),
            displayName: displayName,
            mandatory: mandatory,
            valueType: valueType
          });
        } else {
          const subClaims = parseClaimsStructure(val, newPath);
          if (subClaims.length > 0) {
            claimsList.push(...subClaims);
          } else {
            claimsList.push({
              path: newPath,
              pathString: newPath.join('.'),
              displayName: displayName,
              mandatory: mandatory,
              valueType: 'object'
            });
          }
        }
      } else {
        claimsList.push({
          path: newPath,
          pathString: newPath.join('.'),
          displayName: key,
          mandatory: false,
          valueType: 'string'
        });
      }
    }
  }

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

function extractDisplayInfo(config) {
  const displayArray = (config.credential_metadata && config.credential_metadata.display)
    || config.display
    || [];

  if (!Array.isArray(displayArray) || displayArray.length === 0) {
    return null;
  }

  const deDisplay = displayArray.find(d => d.locale && d.locale.toLowerCase().startsWith('de'));
  const enDisplay = displayArray.find(d => d.locale && d.locale.toLowerCase().startsWith('en'));
  const primaryDisplay = deDisplay || enDisplay || displayArray[0] || {};

  return {
    name: primaryDisplay.name || null,
    locale: primaryDisplay.locale || 'N/A',
    description: primaryDisplay.description || null,
    backgroundColor: primaryDisplay.background_color || null,
    textColor: primaryDisplay.text_color || null,
    logoUri: primaryDisplay.logo?.uri || null,
    logoAltText: primaryDisplay.logo?.alt_text || null,
    bgImageUri: primaryDisplay.background_image?.uri || null,
    allLocales: displayArray.map(d => d.locale).filter(Boolean)
  };
}

function extractIssuerDisplayInfo(metadata) {
  if (!Array.isArray(metadata.display) || metadata.display.length === 0) {
    return null;
  }
  const de = metadata.display.find(d => d.locale && d.locale.toLowerCase().startsWith('de'));
  const en = metadata.display.find(d => d.locale && d.locale.toLowerCase().startsWith('en'));
  const primary = de || en || metadata.display[0] || {};

  return {
    name: primary.name || null,
    locale: primary.locale || 'N/A',
    logoUri: primary.logo?.uri || null,
    logoAltText: primary.logo?.alt_text || null,
    description: primary.description || null
  };
}

async function inspectCredentialConfigurations(inputSource, options = {}) {
  console.log(`${colors.cyan}${colors.bright}======================================================================${colors.reset}`);
  console.log(`${colors.cyan}${colors.bright}  OPENID4VCI CREDENTIAL CONFIGURATION INSPECTOR${colors.reset}`);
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
      console.log(`⚠️ fetch failed (${e.message}); attempting fallback: ${colors.blue}${fallbackUrl}${colors.reset}`);
      metadata = await fetchUrl(fallbackUrl);
    }
  } else {
    const filePath = path.resolve(process.cwd(), inputSource);
    console.log(`📁 parsin metadata from local file: ${colors.blue}${filePath}${colors.reset}`);
    if (!fs.existsSync(filePath)) {
      throw new Error(`File not found: ${filePath}`);
    }
    const fileContent = fs.readFileSync(filePath, 'utf8');
    metadata = JSON.parse(fileContent);
  }

  const issuerDisplay = extractIssuerDisplayInfo(metadata);
  if (issuerDisplay) {
    console.log(`🏢 ${colors.bright}ISSUER METADATA (ISSUER BRANDING):${colors.reset}`);
    if (issuerDisplay.name) console.log(`   Name               : ${colors.green}${issuerDisplay.name}${colors.reset} (${issuerDisplay.locale})`);
    if (issuerDisplay.description) console.log(`   Description       : ${colors.white}${issuerDisplay.description}${colors.reset}`);
    if (issuerDisplay.logoUri) console.log(`   Issuer Logo URI    : ${colors.cyan}${issuerDisplay.logoUri}${colors.reset}`);
    if (issuerDisplay.logoAltText) console.log(`   Logo Alt Text      : ${colors.dim}${issuerDisplay.logoAltText}${colors.reset}`);
  }

  const credentialConfigs = metadata.credential_configurations_supported || metadata.credentials_supported || {};
  const configKeys = Object.keys(credentialConfigs);

  if (configKeys.length === 0) {
    console.log(`\n${colors.red}❌ no 'credential_configurations_supported' or 'credentials_supported' found in metadata${colors.reset}`);
    return;
  }

  console.log(`Detected configurations: ${colors.green}${colors.bright}${configKeys.length}${colors.reset}\n`);

  for (const [configId, config] of Object.entries(credentialConfigs)) {
    const format = config.format || 'unknown';
    const vct = config.vct || (config.meta && config.meta.vct) || 'N/A';
    const docType = config.doc_type || (config.meta && config.meta.doc_type) || 'N/A';
    const scope = config.scope || 'N/A';

    const displayInfo = extractDisplayInfo(config);
    const displayTitle = displayInfo?.name || configId;

    console.log(`${colors.magenta}${colors.bright}------------------------------------------------------------------------------------------------------------------------${colors.reset}`);
    console.log(`📌 Configuration ID : ${colors.yellow}${colors.bright}${configId}${colors.reset} (${displayTitle})`);
    console.log(`   Format           : ${colors.green}${format}${colors.reset}`);
    if (vct !== 'N/A') console.log(`   VCT (SD-JWT VC)  : ${colors.cyan}${vct}${colors.reset}`);
    if (docType !== 'N/A') console.log(`   DocType (mDoc)   : ${colors.cyan}${docType}${colors.reset}`);
    if (scope !== 'N/A') console.log(`   Scope            : ${colors.white}${scope}${colors.reset}`);

    if (displayInfo) {
      console.log(`   🎨 ${colors.bright}CREDENTIAL STYLING:${colors.reset}`);
      console.log(`      Name    : ${colors.green}${displayInfo.name || configId}${colors.reset} [Lang: ${displayInfo.locale}]`);
      if (displayInfo.description) {
        console.log(`      Description   : ${colors.white}${displayInfo.description}${colors.reset}`);
      }
      if (displayInfo.backgroundColor) {
        console.log(`      Background    : ${colors.yellow}${displayInfo.backgroundColor}${colors.reset}`);
      }
      if (displayInfo.textColor) {
        console.log(`      Text Color      : ${colors.yellow}${displayInfo.textColor}${colors.reset}`);
      }
      if (displayInfo.logoUri) {
        console.log(`      Credential Logo: ${colors.cyan}${displayInfo.logoUri}${colors.reset}`);
        if (displayInfo.logoAltText) {
          console.log(`      Logo Alt Text  : ${colors.dim}${displayInfo.logoAltText}${colors.reset}`);
        }
      }
      if (displayInfo.bgImageUri) {
        console.log(`      BG Image: ${colors.cyan}${displayInfo.bgImageUri}${colors.reset}`);
      }
      if (displayInfo.allLocales && displayInfo.allLocales.length > 1) {
        console.log(`      Localizations: ${colors.dim}${displayInfo.allLocales.join(', ')}${colors.reset}`);
      }
    } else {
      console.log(`   🎨 ${colors.dim}no explicit styling or display metadata declared${colors.reset}`);
    }

    console.log(`${colors.magenta}${colors.bright}------------------------------------------------------------------------------------------------------------------------${colors.reset}`);

    const rawClaimsData = getRawClaimsFromConfig(config);
    const extractedClaims = parseClaimsStructure(rawClaimsData);

    if (extractedClaims.length === 0) {
      console.log(`   ${colors.dim}(No attributes/claims declared in the metadata)${colors.reset}\n`);
      continue;
    }

    const minPathWidth = 43;
    const minNameWidth = 30;
    const minTypeWidth = 10;

    const maxPathLen = Math.max(minPathWidth, ...extractedClaims.map(c => c.pathString.length));
    const maxNameLen = Math.max(minNameWidth, ...extractedClaims.map(c => c.displayName.length));
    const maxTypeLen = Math.max(minTypeWidth, ...extractedClaims.map(c => c.valueType.length));

    const headerPathStr = 'ATTRIBUTE PATH'.padEnd(maxPathLen);
    const headerNameStr = 'DISPLAY NAME / LABEL'.padEnd(maxNameLen);
    const headerTypeStr = 'TYPE'.padEnd(maxTypeLen);

    console.log(`   ${colors.bright}${headerPathStr} | ${headerNameStr} | ${headerTypeStr} | ${'MANDAT'.padEnd(8)}${colors.reset}`);
    console.log(`   ${'-'.repeat(maxPathLen)}-+-${'-'.repeat(maxNameLen)}-+-${'-'.repeat(maxTypeLen)}-+-${'-'.repeat(8)}`);

    extractedClaims.forEach(claim => {
      const pathStr = claim.pathString.padEnd(maxPathLen);
      const nameStr = claim.displayName.padEnd(maxNameLen);
      const typeStr = claim.valueType.padEnd(maxTypeLen);
      const mandatoryStr = claim.mandatory ? `${colors.red}Ja${colors.reset}` : `${colors.dim}Nein${colors.reset}`;

      console.log(`   ${colors.cyan}${pathStr}${colors.reset} | ${colors.white}${nameStr}${colors.reset} | ${typeStr} | ${mandatoryStr}`);
    });

    console.log(`   Count of declared attributes: ${colors.green}${extractedClaims.length}${colors.reset}`);

    if (options.dcql || process.argv.includes('--dcql')) {
      const dcqlClaims = buildDcqlClaimsArray(extractedClaims);
      console.log(`\n   ${colors.yellow}${colors.bright}💡 DCQL Snippet:${colors.reset}`);
      console.log(`   ${colors.dim}` + JSON.stringify(dcqlClaims, null, 6).replace(/\n/g, '\n   ') + `${colors.reset}`);
    }

    console.log('\n');
  }

  console.log(`${colors.cyan}${colors.bright}======================================================================${colors.reset}`);
  console.log(`${colors.green}✅ INSPEKTION COMPLETED${colors.reset}\n`);
}

const args = process.argv.slice(2);
const inputArg = args.find(a => !a.startsWith('--'));
const dcqlFlag = args.includes('--dcql');

if (!inputArg) {
  console.log(`${colors.yellow}Usage:${colors.reset}`);
  console.log(`  node eudi-credential-config-inspector.js <URL_OR_JSON> [--dcql]`);
  console.log(`${colors.yellow}Examples:${colors.reset}`);
  console.log(`  node eudi-credential-config-inspector.js https://l00pu5.ngrok.io`);
  console.log(`  node eudi-credential-config-inspector.js ./issuer_metadata.json`);
  console.log(`  node eudi-credential-config-inspector.js https://demo.pid-provider.bundesdruckerei.de --dcql`);
  process.exit(1);
}

inspectCredentialConfigurations(inputArg, { dcql: dcqlFlag })
  .catch(err => {
    console.error(`\n${colors.red}❌ error during metadata inspection: ${err.message}${colors.reset}\n`);
    process.exit(1);
  });

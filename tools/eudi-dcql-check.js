'use strict';
/**
 * Static checks of a DCQL query (OpenID4VP 1.0 section 6 and 7, appendix B),
 * plus format restrictions of HAIP 1.0 and claim names of the German PID.
 */
const { isPlainObject } = require('./eudi-x509');

const ID_RE = /^[A-Za-z0-9_-]+$/;
const VP = 'OpenID4VP 1.0';

const PID_VCT = 'urn:eudi:pid:de:1';
const PID_DOCTYPE = 'eu.europa.ec.eudi.pid.1';
const NS_EU = 'eu.europa.ec.eudi.pid.1';
const NS_DE = 'eu.europa.ec.eudi.pid.de.1';

// German PID as listed in the developer guide ("PID reference").
// null = leaf value, 'array' = array of values, object = nested members.
const SDJWT_PID = {
  family_name: null, given_name: null, birthdate: null, birth_name: null, raw_eid_birth_date: null,
  place_of_birth: { locality: null, no_place_info: null },
  nationalities: 'array',
  address: { country: null, region: null, locality: null, postal_code: null, street_address: null },
  age_equal_or_over: { 12: null, 14: null, 16: null, 18: null, 21: null, 65: null },
  issuing_authority: null, issuing_country: null, source_document_type: null,
  academic_title: null, also_known_as: null,
};
const SDJWT_TECHNICAL = ['iss', 'vct', 'vct#integrity', 'iat', 'nbf', 'exp', 'status', 'cnf'];
const MDOC_PID = {
  [NS_EU]: ['family_name', 'given_name', 'birth_date', 'place_of_birth', 'nationality', 'resident_country', 'resident_state',
    'resident_city', 'resident_postal_code', 'resident_street', 'issuing_authority', 'issuing_country'],
  [NS_DE]: ['source_document_type', 'birth_name', 'raw_eid_birth_date', 'age_over_12', 'age_over_14', 'age_over_16',
    'age_over_18', 'age_over_21', 'age_over_65', 'status', 'academic_title', 'also_known_as'],
};
const CONFLICT = 'PID sources disagree here: PID rulebook 1.0.1 lists it, the developer guide PID reference does not';
const SDJWT_HINTS = {
  birth_date: 'birthdate', nationality: 'nationalities', resident_country: 'address.country', resident_city: 'address.locality',
  resident_postal_code: 'address.postal_code', resident_street: 'address.street_address', resident_state: 'address.region',
  family_name_birth: 'birth_name', age_birth_year: 'birthdate',
};
const MDOC_HINTS = { birthdate: 'birth_date', nationalities: 'nationality', family_name_birth: 'birth_name' };

function editDistance(a, b) {
  const row = Array.from({ length: b.length + 1 }, (_, j) => j);
  for (let i = 1; i <= a.length; i++) {
    let prev = row[0];
    row[0] = i;
    for (let j = 1; j <= b.length; j++) {
      const tmp = row[j];
      row[j] = Math.min(row[j] + 1, row[j - 1] + 1, prev + (a[i - 1] === b[j - 1] ? 0 : 1));
      prev = tmp;
    }
  }
  return row[b.length];
}

function unknownMembers(r, obj, allowed, at) {
  for (const key of Object.keys(obj)) {
    if (allowed.includes(key)) continue;
    const close = allowed.find((a) => editDistance(a, key) <= 2);
    r.warn('OID4VP', 'DCQL-UNKNOWN', `unknown member "${key}" is ignored by wallets${close ? ` - did you mean "${close}"?` : ''}`, { at, ref: `${VP} §6` });
  }
}

const nonEmptyArray = (v) => Array.isArray(v) && v.length > 0;
const nonEmptyStrings = (v) => nonEmptyArray(v) && v.every((s) => typeof s === 'string' && s.length > 0);
const pathText = (path) => path.map((p) => (p === null ? '[*]' : typeof p === 'number' ? `[${p}]` : p)).join('.').replace(/\.\[/g, '[');

/**
 * @returns {{credentials: Array, ids: Set<string>}} normalised view used by other checks
 */
function checkDcql(query, r) {
  const model = { credentials: [], ids: new Set() };
  const err = (code, msg, at, ref = `${VP} §6`, layer = 'OID4VP') => r.error(layer, code, msg, { at, ref });
  const warn = (code, msg, at, ref = `${VP} §6`, layer = 'OID4VP') => r.warn(layer, code, msg, { at, ref });

  if (!isPlainObject(query)) {
    err('DCQL-TYPE', 'dcql_query must be a JSON object (inside a Request Object it must not be a JSON string)', 'dcql_query');
    return model;
  }
  unknownMembers(r, query, ['credentials', 'credential_sets'], 'dcql_query');
  if (!nonEmptyArray(query.credentials)) {
    err('DCQL-CREDENTIALS', '"credentials" is required and must be a non-empty array', 'dcql_query.credentials');
    return model;
  }

  query.credentials.forEach((c, i) => {
    let at = `dcql_query.credentials[${i}]`;
    if (!isPlainObject(c)) { err('DCQL-CRED-TYPE', 'credential query must be an object', at); return; }
    if (typeof c.id !== 'string' || !ID_RE.test(c.id)) err('DCQL-ID', `"id" is required and may only contain A-Z a-z 0-9 _ - (got ${JSON.stringify(c.id)})`, at, `${VP} §6.1`);
    else {
      at = `dcql_query.credentials[${c.id}]`;
      if (model.ids.has(c.id)) err('DCQL-ID-DUP', `credential id "${c.id}" is used more than once`, at, `${VP} §6.1`);
      model.ids.add(c.id);
    }
    unknownMembers(r, c, ['id', 'format', 'multiple', 'meta', 'trusted_authorities', 'require_cryptographic_holder_binding', 'claims', 'claim_sets'], at);

    const format = c.format;
    if (typeof format !== 'string' || !format) err('DCQL-FORMAT', '"format" is required', at, `${VP} §6.1`);
    else if (!['dc+sd-jwt', 'mso_mdoc'].includes(format)) {
      if (format === 'vc+sd-jwt') err('DCQL-FORMAT-LEGACY', '"vc+sd-jwt" is the outdated format identifier; use "dc+sd-jwt"', at, `${VP} appendix B.3`);
      else {
        if (!['jwt_vc_json', 'ldp_vc'].includes(format)) err('DCQL-FORMAT-UNKNOWN', `unknown credential format "${format}"`, at, `${VP} appendix B`);
        err('DCQL-FORMAT-HAIP', `HAIP only defines dc+sd-jwt and mso_mdoc, not "${format}"`, at, 'HAIP 1.0 §5', 'HAIP');
        err('DCQL-FORMAT-DE', `the German PID is only available as dc+sd-jwt or mso_mdoc, not "${format}"`, at, 'PID verifier guidelines V-05', 'DE');
      }
    }

    // ---- meta
    const meta = c.meta;
    let types = [];
    if (!isPlainObject(meta)) err('DCQL-META', '"meta" is required and must be an object', at, `${VP} §6.1`);
    else if (format === 'dc+sd-jwt') {
      if (!nonEmptyStrings(meta.vct_values)) err('DCQL-VCT', 'dc+sd-jwt requires meta.vct_values as a non-empty string array', `${at}.meta`, `${VP} appendix B.3.5`);
      else types = meta.vct_values;
      unknownMembers(r, meta, ['vct_values'], `${at}.meta`);
    } else if (format === 'mso_mdoc') {
      if (typeof meta.doctype_value !== 'string' || !meta.doctype_value) err('DCQL-DOCTYPE', 'mso_mdoc requires meta.doctype_value (a single string)', `${at}.meta`, `${VP} appendix B.2.3`);
      else types = [meta.doctype_value];
      unknownMembers(r, meta, ['doctype_value'], `${at}.meta`);
    }
    for (const t of types) {
      if (/pid/i.test(t) && !(format === 'dc+sd-jwt' ? t === PID_VCT : t === PID_DOCTYPE)) {
        warn('PID-TYPE', `"${t}" is not the German PID type (${format === 'dc+sd-jwt' ? PID_VCT : PID_DOCTYPE})`, `${at}.meta`, 'PID verifier guidelines V-05', 'DE');
      }
    }

    // ---- flags
    for (const flag of ['multiple', 'require_cryptographic_holder_binding']) {
      if (c[flag] !== undefined && typeof c[flag] !== 'boolean') err('DCQL-BOOL', `"${flag}" must be a boolean`, at, `${VP} §6.1`);
    }
    if (c.require_cryptographic_holder_binding === false && types.some((t) => t === PID_VCT || t === PID_DOCTYPE)) {
      warn('PID-NO-HOLDER-BINDING', 'the German PID is holder bound; asking for it without holder binding gives up replay protection', at, `${VP} §5.3`, 'DE');
    }

    // ---- trusted_authorities
    if (c.trusted_authorities !== undefined) {
      if (!nonEmptyArray(c.trusted_authorities)) err('DCQL-TA', '"trusted_authorities" must be a non-empty array', at, `${VP} §6.1.1`);
      else c.trusted_authorities.forEach((ta, j) => {
        const where = `${at}.trusted_authorities[${j}]`;
        if (!isPlainObject(ta) || typeof ta.type !== 'string' || !nonEmptyStrings(ta.values)) {
          err('DCQL-TA', 'needs "type" (string) and "values" (non-empty string array)', where, `${VP} §6.1.1`);
          return;
        }
        if (!['aki', 'etsi_tl', 'openid_federation'].includes(ta.type)) warn('DCQL-TA-TYPE', `unknown trusted authority type "${ta.type}"`, where, `${VP} §6.1.1`);
        if (ta.type === 'aki' && !ta.values.every((v) => /^[A-Za-z0-9_-]{16,}$/.test(v))) warn('DCQL-TA-AKI', 'aki values must be the base64url encoded KeyIdentifier (not hex with colons, no padding)', where, `${VP} §6.1.1.1`);
        if (ta.type !== 'aki' && !ta.values.every((v) => /^https:\/\//.test(v))) warn('DCQL-TA-URL', `${ta.type} values are expected to be https URLs`, where, `${VP} §6.1.1`);
      });
    }

    // ---- claims
    const claims = [];
    const claimIds = new Set();
    const hasSets = c.claim_sets !== undefined;
    if (c.claims !== undefined) {
      if (!nonEmptyArray(c.claims)) err('DCQL-CLAIMS', '"claims" must be a non-empty array if present (omit it instead of sending [])', `${at}.claims`, `${VP} §6.1`);
      else {
        const seen = new Set();
        c.claims.forEach((cl, j) => {
          const where = `${at}.claims[${j}]`;
          if (!isPlainObject(cl)) { err('DCQL-CLAIM', 'claims query must be an object', where); return; }
          unknownMembers(r, cl, format === 'mso_mdoc' ? ['id', 'path', 'values', 'intent_to_retain'] : ['id', 'path', 'values'], where);
          if (cl.id !== undefined) {
            if (typeof cl.id !== 'string' || !ID_RE.test(cl.id)) err('DCQL-CLAIM-ID', `invalid claim id ${JSON.stringify(cl.id)}`, where, `${VP} §6.3`);
            else if (claimIds.has(cl.id)) err('DCQL-CLAIM-ID-DUP', `claim id "${cl.id}" is used more than once`, where, `${VP} §6.3`);
            claimIds.add(cl.id);
          } else if (hasSets) err('DCQL-CLAIM-ID-REQUIRED', '"id" is required for every claim when claim_sets is used', where, `${VP} §6.3`);
          if (cl.values !== undefined && !(nonEmptyArray(cl.values) && cl.values.every((v) => typeof v === 'string' || typeof v === 'boolean' || Number.isInteger(v)))) {
            err('DCQL-VALUES', '"values" must be a non-empty array of strings, integers or booleans', where, `${VP} §6.3`);
          }
          if (cl.intent_to_retain !== undefined && format === 'mso_mdoc' && typeof cl.intent_to_retain !== 'boolean') err('DCQL-RETAIN', '"intent_to_retain" must be a boolean', where, `${VP} appendix B.2.4`);
          const path = cl.path;
          if (!nonEmptyArray(path) || !path.every((p) => p === null || typeof p === 'string' || (Number.isInteger(p) && p >= 0))) {
            err('DCQL-PATH', '"path" must be a non-empty array of strings, nulls and non-negative integers', where, `${VP} §7`);
            return;
          }
          if (format === 'mso_mdoc' && !(path.length === 2 && path.every((p) => typeof p === 'string'))) {
            err('DCQL-PATH-MDOC', `mdoc paths must be exactly [namespace, element identifier], got ${JSON.stringify(path)}`, where, `${VP} §7.2`);
            return;
          }
          if (format === 'dc+sd-jwt' && typeof path[0] !== 'string') {
            err('DCQL-PATH-ROOT', 'the first path component of a JSON credential must be a claim name', where, `${VP} §7.1`);
            return;
          }
          const key = JSON.stringify(path);
          if (seen.has(key)) warn('DCQL-PATH-DUP', `claim ${pathText(path)} is requested twice`, where, `${VP} §6.3`);
          seen.add(key);
          claims.push({ id: cl.id, path, values: cl.values });
          if (cl.values !== undefined) r.info('OID4VP', 'DCQL-VALUES-HINT', `value matching on ${pathText(path)} is best effort only; verify the value yourself`, { at: where, ref: `${VP} §6.4.1` });
        });
      }
    }

    // ---- claim_sets
    if (hasSets) {
      if (c.claims === undefined) err('DCQL-CLAIMSETS-NO-CLAIMS', '"claim_sets" must not be present without "claims"', `${at}.claim_sets`, `${VP} §6.4.1`);
      if (!nonEmptyArray(c.claim_sets) || !c.claim_sets.every(nonEmptyStrings)) {
        err('DCQL-CLAIMSETS', '"claim_sets" must be a non-empty array of non-empty arrays of claim ids', `${at}.claim_sets`, `${VP} §6.1`);
      } else {
        const used = new Set();
        c.claim_sets.forEach((set, j) => set.forEach((id) => {
          used.add(id);
          if (!claimIds.has(id)) err('DCQL-CLAIMSETS-REF', `claim_sets[${j}] references unknown claim id "${id}"`, `${at}.claim_sets`, `${VP} §6.4.1`);
        }));
        for (const id of claimIds) if (!used.has(id)) warn('DCQL-CLAIM-UNUSED', `claim "${id}" is in no claim_sets option and therefore never requested`, `${at}.claim_sets`, `${VP} §6.4.1`);
      }
    }

    if (types.includes(PID_VCT) && format === 'dc+sd-jwt') checkSdJwtPid(r, claims, at);
    if (types.includes(PID_DOCTYPE) && format === 'mso_mdoc') checkMdocPid(r, claims, at);
    model.credentials.push({ id: c.id, format, types, claims, multiple: c.multiple === true });
  });

  // ---- credential_sets
  if (query.credential_sets !== undefined) {
    const sets = query.credential_sets;
    if (!nonEmptyArray(sets)) err('DCQL-SETS', '"credential_sets" must be a non-empty array', 'dcql_query.credential_sets', `${VP} §6.2`);
    else {
      const referenced = new Set();
      let wellFormed = true; // otherwise "not referenced" would only repeat the syntax error
      sets.forEach((s, i) => {
        const at = `dcql_query.credential_sets[${i}]`;
        if (!isPlainObject(s)) { wellFormed = false; err('DCQL-SETS', 'credential set must be an object with "options" (a bare array of ids is not valid)', at, `${VP} §6.2`); return; }
        unknownMembers(r, s, ['options', 'required'], at);
        if (s.required !== undefined && typeof s.required !== 'boolean') err('DCQL-SETS-REQUIRED', '"required" must be a boolean', at, `${VP} §6.2`);
        if (!nonEmptyArray(s.options) || !s.options.every(nonEmptyStrings)) {
          wellFormed = false;
          err('DCQL-SETS-OPTIONS', '"options" must be a non-empty array of non-empty arrays of credential ids, e.g. [["a"],["b"]]', `${at}.options`, `${VP} §6.2`);
          return;
        }
        s.options.forEach((option) => {
          if (new Set(option).size !== option.length) warn('DCQL-SETS-DUP', `option ${JSON.stringify(option)} lists an id twice`, `${at}.options`, `${VP} §6.2`);
          option.forEach((id) => {
            referenced.add(id);
            if (!model.ids.has(id)) err('DCQL-SETS-REF', `references unknown credential id "${id}"`, `${at}.options`, `${VP} §6.2`);
          });
        });
      });
      for (const id of model.ids) if (wellFormed && !referenced.has(id)) warn('DCQL-CRED-UNUSED', `credential "${id}" is not referenced by any credential set and is never requested`, 'dcql_query.credential_sets', `${VP} §6.4.2`);
    }
  }
  return model;
}

function checkSdJwtPid(r, claims, at) {
  const ref = 'Developer guide, PID reference';
  for (const { path } of claims) {
    const text = pathText(path);
    const where = `${at}.claims(${text})`;
    const warn = (msg) => r.warn('DE', 'PID-CLAIM', msg, { at: where, ref });
    const [top, ...rest] = path;
    if (SDJWT_TECHNICAL.includes(top)) { r.info('DE', 'PID-TECHNICAL', `"${text}" is a technical claim; it usually does not need to be requested`, { at: where, ref }); continue; }
    if (top === 'title' && !rest.length) { warn(`"title": ${CONFLICT} (it uses "academic_title")`); continue; }
    if (!Object.hasOwn(SDJWT_PID, top)) {
      const hint = /^age_over_(\d+)$/.exec(top) ? `use age_equal_or_over.${top.split('_')[2]}` : Object.hasOwn(SDJWT_HINTS, top) ? `use ${SDJWT_HINTS[top]}` : null;
      warn(`"${top}" is not a claim of the German SD-JWT PID${hint ? ` - ${hint}` : ''}; the wallet cannot satisfy this credential query`);
      continue;
    }
    const shape = SDJWT_PID[top];
    if (!rest.length) continue;
    if (shape === null) warn(`"${top}" is a single value, so the path ${text} selects nothing`);
    else if (shape === 'array') {
      if (rest.length > 1 || (rest[0] !== null && typeof rest[0] !== 'number')) warn(`"${top}" is an array; only [null] or an index may follow`);
    } else if (typeof rest[0] !== 'string') warn(`"${top}" is an object; ${text} treats it as an array`);
    else if (top === 'age_equal_or_over' && rest[0] === '13') warn(`age_equal_or_over.13: ${CONFLICT}`);
    else if (!Object.hasOwn(shape, rest[0]) || rest.length > 1) warn(`"${text}" does not exist in the German PID`);
  }
}

function checkMdocPid(r, claims, at) {
  const ref = 'Developer guide, PID reference';
  for (const { path: [ns, element] } of claims) {
    const where = `${at}.claims(${ns}/${element})`;
    const warn = (msg) => r.warn('DE', 'PID-CLAIM', msg, { at: where, ref });
    if (!Object.hasOwn(MDOC_PID, ns)) { warn(`namespace "${ns}" does not exist in the German mdoc PID (${NS_EU} or ${NS_DE})`); continue; }
    if (MDOC_PID[ns].includes(element)) continue;
    const other = ns === NS_EU ? NS_DE : NS_EU;
    if (MDOC_PID[other].includes(element)) warn(`"${element}" lives in namespace ${other}, not ${ns}`);
    else if (element === 'age_over_13') warn(`age_over_13: ${CONFLICT}`);
    else if (element === 'age_equal_or_over') warn(`use age_over_NN in namespace ${NS_DE}`);
    else warn(`"${element}" is not a data element of the German mdoc PID${Object.hasOwn(MDOC_HINTS, element) ? ` - use ${MDOC_HINTS[element]}` : ''}`);
  }
}

module.exports = { checkDcql, pathText, PID_VCT, PID_DOCTYPE };

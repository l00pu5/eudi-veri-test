# EUDI Wallet - VeriFire 🔥

## Purpose
This project shall serve as a test environment for testing various scenarios (presentation & issuance) against the national German EUDI Wallet (d-you).

It's aiming at implementing the following set of features:
- RP / credentials presentation
- credential issuance
- dynamic scenario switching
- extensible scenario definitions for issuance & presentation via JSON files

Besides implementing the aforementioned core functionality to interact with the d-you wallet, it's also providing a few auxiliary tools and scripts.

## Installation & Invocation

In order to run the server, the following pre-requisites need to be met:
1. all `npm` packages must be installed
2. an HTTPS tunnel must be available
3. the server needs to be running

Installing `npm` packages:
```bash
npm install
```

Running the HTTPS tunnel via `ngrok`:
```bash
ngrok http 3000
```

**ATTENTION**: ngrok's public URL needs to be added to `.env` and the following fields need to be updated:
- PUBLIC_URL
- ISSUER_URL

Run the server:
```bash
node eudi-verifier-server.js
```

### Running via Docker / Podman

Ensure that the Docker daemon is up and running.

Build and run the Docker image via the following command:
```bash
docker compose up -d --build
```

Or alternatively via Podman:
```bash
podman compuse up -d --build
```

**ATTENTION**: it's still required to provide an HTTPS tunnel to the localhost container to allow the app to follow URIs, e.g. via ngrok:

If a user-defined URL shall be provided:
```bash
ngrok http 3000 --url https://abc.de --host-header=rewrite
```

**ATTENTION**: using `--host-header=rewrite` may break issuance due to HTU mismatch, so use with caution

If no user-defined URL can be provided (e.g. free ngrok plan):
```bash
ngrok http 3000 --host-header=rewrite
```

## Aux Tools
WIP

## APPENDIX A - RP Scenarios
| ID | Description | Credentials | Attributes | Remarks | Expected Outcome |
| --- | --- | --- | --- | --- | --- |
| pid_sdjwt_name_age18 | Requests name and age from the PID (SD-JWT) | PID (SD) | given_name, family_name, age_equal_or_over.18 | N/A |
| pid_mdoc_name_age18 | Requests name and age from the PID (mdoc) | PID (mdoc) | given_name, family_name, age_over_18 | N/A |
| pid_sdjwt_empty_claims | Requests an empty claims set from the PID (SD-JWT) | PID (SD-JWT) | N/A | N/A |
| pid_mdoc_empty_claims | Requests an empty claims set from the PID (mdoc) | PID (mdoc) | N/A | N/A |
| pid_sdjwt_no_claims | Requests an undefined claims set from the PID (SD-JWT) | PID (SD-JWT) | N/A | N/A |
| pid_mdoc_no_claims | Requests an undefined claims set from the PID (mdoc) | PID (mdoc) | N/A | N/A |
| pid_sdjwt_full | Requests all claims from the PID (SD-JWT) | PID (SD-JWT) | tbd | N/A |
| pid_sdjwt_full_opt | Requests all claims from the PID (SD-JWT) in groups via claim_sets | PID (SD-JWT) | tbd | Error test case; incorrect nesting of options in credential_sets |
| pid_sdjwt_full_opt2 | Requests all claims from the PID (SD-JWT) in groups via claim_sets | PID (SD-JWT) | tbd | N/A |
| pid_sdjwt_full2 | Requests all claims from the PID (SD-JWT) w/ invalid claim | PID (SD-JWT) | tbd | N/A |
| pid_sdjwt_full3 | Requests all claims from the PID (SD-JWT) w/ age_13 | PID (SD-JWT) | tbd | N/A |
| pid_sdjwt_given_name | Requests a single claim (given_name) from the PID (SD-JWT) | PID (SD-JWT) | given_name | N/A |
| pid_sdjwt_family_name | Requests a single claim (family_name) from the PID (SD-JWT) | PID (SD-JWT) | family_name | N/A |
| pid_sdjwt_title | Requests a single claim (title) from the PID (SD-JWT) | PID (SD-JWT) | title | N/A |
| pid_sdjwt_pob_l | Requests a single claim (place_of_birth.locality) from the PID (SD-JWT) | PID (SD-JWT) | place_of_birth.locality | N/A |
| pid_sdjwt_nationalities | Requests a single claim (nationalities) from the PID (SD-JWT) | PID (SD-JWT) | nationalities | N/A |
| pid_sdjwt_a_country | Requests a single claim (address.country) from the PID (SD-JWT) | PID (SD-JWT) | address.country | N/A |
| pid_sdjwt_a_region | Requests a single claim (address.region) from the PID (SD-JWT) | PID (SD-JWT) | address.region | N/A |
| pid_sdjwt_a_locality | Requests a single claim (address.locality) from the PID (SD-JWT) | PID (SD-JWT) | address.locality | N/A |
| pid_sdjwt_a_zip | Requests a single claim (address.postal_code) from the PID (SD-JWT) | PID (SD-JWT) | address.postal_code | N/A |
| pid_sdjwt_a_street | Requests a single claim (address.street_address) from the PID (SD-JWT) | PID (SD-JWT) | address.street_address | N/A |
| pid_sdjwt_sdt | Requests a single claim (source_document_type) from the PID (SD-JWT) | PID (SD-JWT) | source_document_type | N/A |
| pid_sdjwt_birth_name | Requests a single claim (birth_name) from the PID (SD-JWT) | PID (SD-JWT) | birth_name | N/A |
| pid_sdjwt_rbd | Requests a single claim (raw_eid_birth_date) from the PID (SD-JWT) | PID (SD-JWT) | raw_eid_birth_date | N/A |
| pid_sdjwt_ia | Requests a single claim (issuing_authority) from the PID (SD-JWT) | PID (SD-JWT) | issuing_authority | N/A |
| pid_sdjwt_ic | Requests a single claim (issuing_country) from the PID (SD-JWT) | PID (SD-JWT) | issuing_country | N/A |
| pid_sdjwt_a12 | Requests a single claim (age_equal_or_over.12) from the PID (SD-JWT) | PID (SD-JWT) | age_equal_or_over.12 | N/A |
| pid_sdjwt_a13 | Requests a single claim (age_equal_or_over.13) from the PID (SD-JWT) | PID (SD-JWT) | age_equal_or_over.13 | N/A |
| pid_sdjwt_a14 | Requests a single claim (age_equal_or_over.14) from the PID (SD-JWT) | PID (SD-JWT) | age_equal_or_over.14 | N/A |
| pid_sdjwt_a16 | Requests a single claim (age_equal_or_over.16) from the PID (SD-JWT) | PID (SD-JWT) | age_equal_or_over.16 | N/A |
| pid_sdjwt_a18 | Requests a single claim (age_equal_or_over.18) from the PID (SD-JWT) | PID (SD-JWT) | age_equal_or_over.18 | N/A |
| pid_sdjwt_a21 | Requests a single claim (age_equal_or_over.21) from the PID (SD-JWT) | PID (SD-JWT) | age_equal_or_over.21 | N/A |
| pid_sdjwt_a65 | Requests a single claim (age_equal_or_over.65) from the PID (SD-JWT) | PID (SD-JWT) | age_equal_or_over.65 | N/A |
| pid_mdoc_name | Requests the full name from the PID (mdoc) | PID (mdoc) | family_name, given_name | N/A |
| pid_mdoc_name2 | Requests the full name & birth name from the PID (mdoc) | family_name, given_name, birth_name | N/A |
| pid_mdoc_check | Request multiple claims from the PID (mdoc) | PID (mdoc) | tbd | Outdated WRPAC + WRPRC combination; will trigger error once certs have expired |
| pid_sdjwt_age_expired_cert | Requests name & age from the PID (SD-JWT) | PID (SD-JWT) | given_name, family_name, age_equal_or_over.18 | Expired certs, will trigger error |
| pid_sdjwt_invalid_claim | Requests valid & invalid claims from the PID (SD-JWT) | PID (SD-JWT) | family_name, age_equal_or_over.18, bla_bla_bla | Claim name is invalid, but is defined on WRPRC |
| pid_sdjwt_invalid_claim_no_cs | Requests valid & invalid claims from the PID (SD-JWT) | PID (SD-JWT) | family_name, age_equal_or_over.18, bla_bla_bla | Claim name is invalid, but is defined on WRPRC; credential_sets is not present |
| pid_sdjwt_age_a8_a | Requests name + age from the PID (SD-JWT), contains a incorrect options value in credential_sets | PID (SD-JWT) | given_name, family_name, age_equal_or_over.18 | Oudated certs, will need to be renewed |
| pid_sdjwt_age_18_b | Requests name + age from the PID (SD-JWT), untrusted cert chain | PID (SD-JWT) | given_name, family_name, age_equal_or_over.18 | Certs without CRL DPs -> untrusted x5c |
| pid_sdjwt_age_18_oa | Requests name + from the PID (SD-JWT) - overasking | PID (SD-JWT) | family_name, given_name, age_equal_or_over.18 | Overasking; ooutdated certs -> will need to be renewed |
| pid_sdjwt_given_name_only_b | Requests name PID (SD-JWT), untrusted cert chain | PID (SD-JWT) | given_name | Certs without CRL DPs -> untrusted x5c |
| pid_sdjwt_nbf | Requests nbf from the PID (SD-JWT) | PID (SD-JWT) | nbf | Should not work; certs needs to be renewed |
| pid_sdjwt_claim_sets_aki | Requests multiple claims from the PID (SD-JWT) with claim_sets + aki | PID (SD-JWT) | tbd | Tests claim_sets + aki |
| pid_sdjwt_aki | Requests multiple claims from the PID (SD-JWT) with aki | PID (SD-JWT) | tbd | Tests aki |
| pid_sdjwt_claim_sets | Requests multiple claims from the PID (SD-JWT) with claim_sets | PID (SD-JWT) | tbd | Tests claim_sets; renewed certs are needed |
| pid_sdjwt_multiple | Requests muötiple claims from the PID (SD-JWT) | PID (SD-JWT) | tbd | N/A |
| pid_sdjwt_multiple2 | Requests muötiple claims from the PID (SD-JWT); redundant IDs in claims | PID (SD-JWT) | tbd | N/A |
| pid_sdjwt_age18_values | Requests age_over_18 from the PID (SD-JWT); tests values | PID (SD-JWT) | age_equal_or_over.18 | Tests 'values' filtering |
| pid_sdjwt_age18_values_negative | Requests age_over_18 from the PID (SD-JWT); tests values w/ invalid value | PID (SD-JWT) | age_equal_or_over.18 | Tests 'values' filtering; error test case |
| pid_sdjwt_fname_values | Requests given_name from the PID (SD-JWT); tests values | PID (SD-JWT) | given_name | Tests 'values' filtering |
| pid_sdjwt_fname_values_negative | Requests given_name from the PID (SD-JWT); tests values with a negative case | PID (SD-JWT) | given_name | Tests 'values' with negative filtering criteria |
| pid_sdjwt_invalid | Requests invalid claims from the PID (SD-JWT) | PID (SD-JWT) | middle_name | Overasking test case; improper declaration on WPRRC |
| pid_sdjwt_invalid2 | Requests invalid claims from the PID (SD-JWT) | PID (SD-JWT) | middle_name | Error test case (invalid claim name) w/ credential_sets |
| pid_sdjwt_invalid2_no_cs | Requests invalid claims from the PID (SD-JWT) | PID (SD-JWT) | middle_name | Error test case (invaid claim name) w/o credential_sets |
| pid_sdjwt_invalid2_cls | Requests invalid claims from the PID (SD-JWT) | PID (SD-JWT) | middle_name | Grouping via claim_sets |
| pid_sdjwt_address | Requests address array from the PID (SD-JWT) | PID (SD-JWT) | address | N/A |
| pid_sdjwt_address2 | Requests individual claims from the address array from the PID (SD-JWT) | PID (SD-JWT) | address.country, address.locality | N/A |
| pid_sdjwt_address | Requests address array from the PID (SD-JWT), alternative method | PID (SD-JWT) | address | N/A |
| pid_sdjwt_address_null | Requests address array from the PID (SD-JWT), alternative method using null | PID (SD-JWT) | address | N/A |
| pid_sdjwt_address_null2 | Requests address array from the PID (SD-JWT), alternative method using 0 | PID (SD-JWT) | address | N/A |
| pid_sdjwt_vct_multiple | Requests a single attribute (given_name) from the PID (SD-JWT); vct_values cotains multiple entries with 1 invalid and 1 matching value | PID (SD-JWT) | given_name | N/A |
| pid_sdjwt_meta_empty | Requests a single attribute (given_name) from the PID (SD-JWT); meta is an empty object | PID (SD-JWT) | given_name | N/A |
| pid_sdjwt_meta_missing | Requests a single attribute (given_name) from the PID (SD-JWT); meta is missing | PID (SD-JWT) | given_name | N/A |
| pid_sdjwt_vct_empty | Requests a single attribute (given_name) from the PID (SD-JWT); vct declaration is missing | PID (SD-JWT) | given_name | Error test case; missing vct declaration |
| pid_sdjwt_legacy_format | Requests a single attribute (given_name) from the PID (SD-JWT); vct declaration contains a legacy value | PID (SD-JWT) | given_name | Error test case |
| pid_sdjwt_dcql_credential_id_duplicate | Requests a single attribute (family_name) from the PID (SD-JWT); duplicate id in credentials | PID (SD-JWT) | family_name | Error test case |
| pid_sdjwt_dcql_credential_id_invalid | Requests a single attribute (given_name) from the PID (SD-JWT); invalid id name in credentials | PID (SD-JWT); invalid id value in credentials | given_name | Error test case |
| pid_sdjwt_dcql_credential_id_missing | Requests a single attribute (given_name) from the PID (SD-JWT); credential id is missing | PID (SD-JWT) | given_name | Error test case |
| pid_sdjwt_dcql_credentials_empty | Requests an empty credentials array from the PID (SD-JWT) | PID (SD-JWT) | - | Error test case |
| pid_sdjwt_dcql_unknown_properties | Requests a single attribute from the PID (SD-JWT); contains invalid fields in request | PID (SD-JWT) | given_name | Error test case |
| pid_sdjwt_claim_sets_without_claims | Requests no claims from the PID (SD-JWT); non-e mptx claim_sets | PID (SD-JWT) | - | Error test case |
| pid_sdjwt_claim_sets_empty | Requests a single atribute (given_name) from the PID (SD-JWT); claim_sets is an empty array | PID (SD-JWT) | given_name | Error test case |
| pid_sdjwt_claim_sets_missing_id | Requests a single attribute (family_name) from the PID (SD-JWT); not all claims have an id | PID (SD-JWT) | family_name | Error test case |
| pid_sdjwt_claim_id_duplicate | Requests attributes from the PID (SD-JWT); ids of claims are duplicated | PID (SD-JWT) | given_name; family_name | Error test case |
| pid_sdjwt_claim_path_duplicate | Requests a single attribute (family_name) twice; claims contains the same entry twice | PID (SD-JWT) | family_name | N/A |
| pid_sdjwt_claim_sets_preference | Requests multiple attributes from the PID (SD-JWT); tests preference order via claim_sets | PID (SD-JWT) | tbd | N/A | ✅ |
| pid_sdjwt_claim_sets_unreferenced | Requests attributes from the PID (SD-JWT); not all claims are referenced in claim_sets | PID (SD-JWT) | tbd | N/A | ✅ |
| pid_sdjwt_claim_sets_unsatisfiable | Requests attributes from the PID (SD-JWT); all options in claim_sets contain option that can't be satisfied | PID (SD-JWT) | tbd | Error test case | ❌ |
| pid_sdjwt_path_empty | Requests attributes from the PID (SD-JWT); claim path is empty | PID (SD-JWT) | - | Error test case | ❌ |
| pid_sdjwt_nationalities_all | Requests the entire nationalities array (via null) from the PID (SD-JWT) | PID (SD-JWT) | nationalities[] | N/A | ✅ |
| pid_sdjwt_nationalities_index | Requests the 1st item of the nationalitires array (via index) from the PID (SD-JWT) | PID (SD-JWT) | nationalities[] | N/A | ✅ |
| pid_sdjwt_nationalities_index_oob | Requests an item of the nationalities array (via OOB index) from the PID (SD-JWT) | PID (SD-JWT) | nationalities[n] | Error test case | ❌ |
| pid_sdjwt_path_negative_index | Requests an item of the nationalities array (via negative index) from the PID (SD-JWT) | PID (SD-JWT) | nationalities[n] | Error test case | ❌ |
| pid_sdjwt_place_of_birth_object | Requests place_of_birth (parent object) from the PID (SD-JWT) | PID (SD-JWT) | place_of_birth | N/A | ✅ |
| pid_sdjwt_age_object | Requests all age claims via the parent object (age_equal_or_over) fromt he PID (SD-JWT) | PID (SD-JWT) | age_equal_or_over | N/A | ⚠️ |
| pid_sdjwt_path_type_mismatch | Requests attributes of the PID (SD-JWT); index on a string claim | PID (SD-JWT) | - | Error test case | ❌ |
| pid_sdjwt_values_empty | Requests attributes of the PID (SD-JWT); values array is empty | PID (SD-JWT) | tbd | Error test case | ❌ |
| pid_sdjwt_nationalities_values | Requests nationalities from the PID (SD-JWT); used values to match for DE PIDs | PID (SD-JWT) | nationalities | N/A | ✅ |
| pid_sdjwt_cs_fallback | Requests attributes from credentials; unknown credential listed in credential_sets | PID (SD-JWT) | tbd | N/A | ✅ |
| pid_sdjwt_cs_all_optional | Requests credentials; all entries of credential_sets are optional | PID (SD-JWT) | tbd | N/A | ✅ |
| pid_sdjwt_cs_optional_unavailable | Requests credentials; optional set in credential_sets is unavailable | PID (SD-JWT) | tbd | N/A | ✅ |
| pid_sdjwt_cs_required_unavailable | Requests credentials; required entry of credential_sets is unavailable | PID (SD-JWT) | tbd | N/A | ✅ |
| pid_sdjwt_cs_unreferenced | Requests attributes from the PID (SD-JWT); not all credentials are referenced by credential_sets | PID (SD_JWT) | tbd | N/A | ✅ |
| pid_sdjwt_dcql_credential_sets_empty | Requests attributes from the PID (SD-JWT); credential_sets is an empty array | PID (SD-JWT) | N/A | ❌ |
| pid_sdjwt_dcql_credential_sets_options_empty | Requests attributes from the PID (SD-JWT); credential_sets options is an empty array | PID (SD-JWT) | tbd | N/A | ❌ |
| pid_sdjwt_dcql_credential_sets_option_empty | Requests attributes from the PID (SD-JWT); credential_sets options is empty | PID (SD-JWT) | tbd | N/A | ❌ |
| pid_sdjwt_multiple_true | Requests a single attribute (given_name) from the PID (SD-JWT); multiple | PID (SD-JWT) | given_name | N/A | ✅ |
| pid_sdjwt_no_holder_binding | Requests attributes from the PID (SD-JWT); no holder binding requested | PID (SD-JWT) | tbd | N/A | ⚠️ |
| pid_sdjwt_aki_no_match | Requests attributes from the PID (SD-JWT); invalid aki value | PID (SD-JWT) | tbd | Error test case | ❌ |
| pid_sdjwt_trusted_authorities_unknown_type | Requests attributed from the PID (SD-JWT); unknown type in trusted_authorities | PID (SD-JWT) | tbd | Error test case | ❌ |
| pid_sdjwt_trusted_authorities_empty | Requests attributes from the PID (SD-JWT); trusted_authorities is empty | PID (SD-JWT) | tbd | Error test case | ❌ |
| pid_unknown_format | Requests a single attribute (given_name) from the PID; invalid format value | PID (N/A) | given_name | Error test case |
| pid_missing_format | Requests a single attribute (given_name) from the PID; missing format field | PID (N/A) | given_name | Error test case |
| pid_format_meta_mismatch | Requests a single attribute (given_name) from the PID; mismatch between format declaration and claim paths | PID (N/A) | given_name | Error test case |
| pid_mdoc_invalid | Requests invalid claims from the PID (mdoc) | PID (mdoc) | middle_name | Overasking test case; improper declaration on WPRRC |
| pid_mdoc_invalid2 | Requests invalid claims from the PID (mdoc) | PID (mdoc) | middle_name | Error test case (invalid claim name) w/ credential_sets |
| pid_mdoc_invalid2_no_cs | Requests invalid claims from the PID (mdoc) | PID (mdoc) | middle_name | Error test case (invaid claim name) w/o credential_sets |
| pid_mdoc_invalid2_cls | Requests invalid claims from the PID (mdoc) | PID (mdoc) | middle_name | Grouping via claim_sets |
| pid_mdoc_wrong_doctype | Requests given_name from the PID (mdoc); declares incorrect doc_type | PID (mdoc) | given_name | Error test case; incorrect doc_type declaration |
| pid_mdoc_claim_sets_preference | Requests multiple attributes from the PID (mdoc); tests preference order via claim_sets | PID (mdoc) | N/A | ✅ |
| pid_mdoc_path_one_element | Requests attributes from the PID (mdoc); mising namespace from claim path | PID (mdoc) | - | Error test case | ❌ |
| pid_mdoc_path_three_elements | Requests atributes from the PID (mdoc); too many elements in claim path | PID (mdoc) | - | Error test case | ❌ |
| pid_mdoc_wrong_namespace | Requests attributes from the PID (mdoc); incorrect namespace for the desired claim | PID (mdoc) | - | Error test case | ❌ |
| pid_mdoc_intent_to_retain | Requests attributes from the PID (mdoc) with the intent to retain | PID (mdoc) | tbd | N/A | ✅ |
| pid_mdoc_multiple_true | Requests a single attribute (given_name) from the PID (mdoc); multiple | PID (mdoc) | given_name | N/A | ✅ |
| pid_mdoc_aki_no_match | Requests attributes from the PID (mdoc); invalid aki value | PID (mdoc) | tbd | Error test case | ❌ |
| pid_mdoc_all | Requets all attributes from the PID (mdoc); both namespaces | PID (mdoc) | tbd | N/A |
| pid_mdoc_all_nd | Requests all attributes from the PID (mdoc); EU namespace | PID (mdoc) | tbd | N/A |
| pid_mdoc_all_d | Requests all attributes from the PID (mdoc); domestic namespace | PID (mdoc) | tbd | N/A |
| pid_mdoc_age_18_u | Requests name + age from the PID (mdoc), untrusted x5c chain | PID (mdoc) | family_name, given_name, age_over_18 | Untrusted x5c chain |
| pid_mdoc_family_name | Requests family_name from the PID (mdoc) | PID (mdoc) | family_name | N/A |
| pid_mdoc_given_name | Requests given_name from the PID (mdoc) | PID (mdoc) | given_name | N/A |
| pid_mdoc_birth_date | Requests birth_date from the PID (mdoc) | PID (mdoc) | birth_date | N/A |
| pid_mdoc_birth_place | Requests birth_place from the PID (mdoc) | PID (mdoc) | birth_place | N/A |
| pid_mdoc_nationality | Requests nationality from the PID (mdoc) | PID (mdoc) | nationality | N/A |
| pid_mdoc_person_identifier | Requests person_identifier from the PID (mdoc) | PID (mdoc) | person_identifier | N/A |
| pid_mdoc_resident_address | Requests resident_address from the PID (mdoc) | PID (mdoc) | resident_address | N/A |
| pid_mdoc_resident_country | Requests resident_country from the PID (mdoc) | PID (mdoc) | resident_country | N/A |
| pid_mdoc_resident_postal_code | Requests resident_postal_code from the PID (mdoc) | PID (mdoc) | resident_postal_code | N/A |
| pid_mdoc_resident_city | Requests resident_city from the PID (mdoc) | PID (mdoc) | resident_city | N/A |
| pid_mdoc_resident_street | Requests resident_street from the PID (mdoc) | PID (mdoc) | resident_street | N/A |
| pid_mdoc_resident_house_number | Requests resident_house_number from the PID (mdoc) | PID (mdoc) | resident_house_number | N/A |
| pid_mdoc_family_name_birth | Requests family_name_birth from the PID (mdoc) | PID (mdoc) | family_name_birth | N/A |
| pid_mdoc_given_name_birth | Requests given_name_birth from the PID (mdoc) | PID (mdoc) | given_name_birth | N/A |
| pid_mdoc_issuance_date | Requests issuance_date from the PID (mdoc) | PID (mdoc) | issuance_date | N/A |
| pid_mdoc_expiry_date | Requests expiry_date from the PID (mdoc) | PID (mdoc) | expiry_date | N/A |
| pid_mdoc_issuing_authority | Requests issuing_authority from the PID (mdoc) | PID (mdoc) | issuing_authority | N/A |
| pid_mdoc_issuing_country | Requests issuing_country from the PID (mdoc) | PID (mdoc) | issuing_country | N/A |
| pid_mdoc_academic_title | Requests academic_title from the PID (mdoc) | PID (mdoc) | academic_title | N/A |
| pid_mdoc_also_known_as | Requests also_known_as from the PID (mdoc) | PID (mdoc) | also_known_as | N/A |
| pid_mdoc_birth_name | Requests birth_name from the PID (mdoc) | PID (mdoc) | birth_name | N/A |
| pid_mdoc_birth_date2 | Requests birth_date from the PID (mdoc) | PID (mdoc) | birth_date | N/A |
| pid_mdoc_place_of_birth | Requests place_of_birth from the PID (mdoc) | PID (mdoc) | place_of_birth | Error test case (incorrect credential_sets declaration) |
| pid_mdoc_place_of_birth2 | Requests place_of_birth from the PID (mdoc) | PID (mdoc) | place_of_birth | Error test case (incorrect claim path) |
| pid_mdoc_place_of_birth3 | Requests place_of_birth from the PID (mdoc) | PID (mdoc) | place_of_birth | Error test case (incorrect claim path w/o credential sets) |
| pid_mdoc_place_of_birth3b | Requests place_of_birth from the PID (mdoc) | PID (mdoc) | place_of_birth | Error test case (incorrect claim path w/o credential sets & incorrect id in claim_sets) |
| pid_mdoc_place_of_birth4 | Requests place_of_birth from the PID | PID (mdoc) | place_of_birth | N/A |
| pid_mdoc_age12 | Requests age_over_12 from the PID (mdoc) | PID (mdoc) | age_over_12 | N/A |
| pid_mdoc_age13 | Requests age_over_13 from the PID (mdoc) | PID (mdoc) | age_over_13 | N/A |
| pid_mdoc_age14 | Requests age_over_14 from the PID (mdoc) | PID (mdoc) | age_over_14 | N/A |
| pid_mdoc_age16 | Requests age_over_16 from the PID (mdoc) | PID (mdoc) | age_over_16 | N/A |
| pid_mdoc_age18 | Requests age_over_18 from the PID (mdoc) | PID (mdoc) | age_over_18 | N/A |
| pid_mdoc_age21 | Requests age_over_21 from the PID (mdoc) | PID (mdoc) | age_over_21 | N/A |
| pid_mdoc_age65 | Requests age_over_65 from the PID (mdoc) | PID (mdoc) | age_over_65 | N/A |
| pid_mdoc_age18_v | Requests age_over_18 via values from the PID (mdoc) | PID (mdoc) | age_over_18 | Claim matching via values |
| pid_mdoc_age18_v_incorrect | Requests age_over_18 from the PID (mdoc) and matches via values | PID (mdoc) | age_over_18 | Matching via incorrect value; error test case |
| pid_mdoc_given_name_v | Requests given_name from the PID (mdoc); matching via values, all capitals | PID (mdoc) | given_name | Matching via values, all capitals |
| pid_mdoc_given_name_v2 | Requests given_name from the PID (mdoc); matching via values, mixed capitals | PID (mdoc) | given_name | Matching via values; mixed capitals |
| pid_mdoc_given_name_v3 | Requests given_name from the PID (mdoc); mathcing via values, invalid value | PID (mdoc) given_name | Matching via values; invalid value provided |
| pid_sdjwt_id_sig | Requests multiple claoms from the PID (SD-JWT); invalid signature | PID (SD-JWT) | tbd | Error case (invalid signature) |
| mdl_mdoc_dp_nd | Requests non-domestic driving privileges from mDL (mdoc) | mDL (mdoc) | family_name, given_name, driving_privileges | N/A |
| mdl_mdoc_dp_d | Requests domestic driving privileges from mDL (mdoc) | mDL (mdoc) | family_name, given_name, driving_privileges | N/A |
| mdl_mdoc_dp | Requests domestic and non-domestic driving privileges from the mDL (mdoc) | mDL (mdoc) | family_name, given_name, driving_privileges | N/A |
| mdl_mdoc_incorrect_meta | Requests attributes from the mDL (mdoc), but with incorrect meta declaration | mDL (mdoc) | tbd | Contains an invalid meta declaration in the request object -> error |
| mdl_mdoc_full_nondomestic | Requests all official claims from the non-domeestic namespace from the mDL (mdoc) | mDL (mdoc) | tbd | N/A |
| mdl_mdoc_full_domestic | Requests all official claims from the domestic namespace from the mDL (mdoc) | mDL (mdoc) | tbd | N/A |
| mdl_mdoc_full | Requests all claims from the mDL (mdoc) | mDL (mdoc) | tbd | Error test case; identical id in claims |
| mdl_mdoc_full2 | Requests all claims from the mDL (mdoc) | mDL (mdoc) | tbd | N/A |
| mdl_mdoc_overasking_d | Requests a claim that is fictional but declared in WRPRC | mDL (mdoc) | tbd | Error test case (overasking) |
| mdl_mdoc_overasking_u | Requests a claim that is undeclared in WRPRC | mDL (mdoc) | tbd | Error test case (overasking) |
| mdl_mdoc_overasking_u2 | Requests a fictional claim that is undeclared in WRPRC | mDL (mdoc) | tbd | Error test case (overasking) |
| mdl_mdoc_family_name | Requests family_name from the mDL (mdoc) | mDL (mdoc) | family_name | N/A |
| mdl_mdoc_family_name_w_claim_sets | Requests family_name from the mDL (mdoc) w/ claim_sets | mDL (mdoc) | family_name | N/A |
| mdl_mdoc_family_name_w_claim_sets_e | Requests family_name from the mDL (mdoc) w/ incorrect claim_sets | mDL (mdoc) | faily_name | Error test case |
| mdl_mdoc_family_name_w_credential_sets | Requests family_name from the mDL (mdoc) w/ credential_sets | mDL (mdoc) | family_name | N/A |
| mdl_mdoc_family_name_w_credential_sets_e | Requests family_name from the mDL (mdoc) w/ invalid credential_sets | mLD (mdoc) | family_name | Error test case |
| mdl_mdoc_family_name_w_credential_sets_claim_sets | Requests family_name from the mDL (mdoc) w/ credential_sets & claim_sets | mLD (mdoc) | family_name | N/A |
| mdl_mdoc_name_w_credential_sets_claim_sets | Requests name from the mDL (mdoc) w/ crednetial_sets & claim_sets | mLD (mdoc) | family_name, given_name | N/A |
| mdl_mdoc_given_name | Requests given_name from the mDL (mdoc) - non-domestic namespace | mDL (mdoc) | given_name | N/A |
| mdl_mdoc_birth_date | Requests birth_date from the mDL (mdoc) - non-domestic namespace | mDL (mdoc) | birth_date | N/A |
| mdl_mdoc_birth_place | Requests birth_place from the mDL (mdoc) - non-domestic namespace | mDL (mdoc) | birth_place | N/A |
| mdl_mdoc_issue_date | Requests issue_date from the mDL (mdoc) - non-domestic namespace | mDL (mdoc) | issue_date | N/A |
| mdl_mdoc_expiry_date | Requests expiry_date from the mDL (mdoc) - non-domestic namespace | mDL (mdoc) | expiry_date | N/A |
| mdl_mdoc_issuing_country | Requests issuing_country from the mDL (mdoc) - non-domestic namespace | mDL (mdoc) | issuing_country | N/A |
| mdl_mdoc_issuing_authority | Requests issuing_authority from the mDL (mdoc) - non-domestic namespace | mDL (mdoc) | issuing_authority | N/A |
| mdl_mdoc_document_number | Requests document_number from the mDL (mdoc) - non-domestic namespace | mDL (mdoc) | document_number | N/A |
| mdl_mdoc_portrait | Requests portrait from the mDL (mdoc) - non-domestic namespace | mDL (mdoc) | portrait | N/A |
| mdl_mdoc_driving_privileges | Requests driving_privileges from the mDL (mdoc) - non-domestic namespace | mDL (mdoc) | driving_privileges | N/A |
| mdl_mdoc_un_distinguishing_sign | Requests un_distinguishing_sign from the mDL (mdoc) - non-domestic namespace | mDL (mdoc) | un_distinguishing_sign | N/A |
| mdl_mdoc_age14 | Requests age_over_14 from the mDL (mdoc) - non-domestic namespace | mDL (mdoc) | age_over_14 | N/A |
| mdl_mdoc_age16 | Requests age_over_16 from the mDL (mdoc) - non-domestic namespace | mDL (mdoc) | age_over_16 | N/A |
| mdl_mdoc_age18 | Requests age_over_18 from the mDL (mdoc) - non-domestic namespace | mDL (mdoc) | age_over_18 | N/A |
| mdl_mdoc_age21 | Requests age_over_21 from the mDL (mdoc) - non-domestic namespace | mDL (mdoc) | age_over_21 | N/A |
| mdl_mdoc_digital_issuer | Requests digital_issuer from the mDL (mdoc) - domestic namespace | mDL (mdoc) | digital_issuer | N/A |
| mdl_mdoc_digital_issuedate | Requests digital_issuedate from the mDL (mdoc) - domestic namespace | mDL (mdoc) | digital_issuedate | N/A |
| mdl_mdoc_portrait_present | Requests portrait_present from the mDL (mdoc) - domestic namepsace | mDL (mdoc) | portrait_present | N/A |
| mdl_mdoc_driving_privileges_domestic | Requests driving_privileges from the mDL (mdoc) - doemstic namespace | mDL (mdoc) | driving_privileges | N/A |
| custom_invalid_vct | Requests random attributes from a non-existing VCT | - | tbd | Error test case |
| custom_invalid_vct2 | Requests random attributes from a non-existing VCT | - | tbd | Error test case |
| empid_sdjwt_full | Requests all claims from the digital employee badge card | Employee Badge (SD-JWT) | tbd | N/A |
| empid_sdjwt_single | Requests a single claim from the digital employee badge card | Employee Badge (SD-JWT) | given_name | N/A |
| empid_sdjwt_name | Requests name from the digital employee badge card | Employee Badge (SD-JWT) | given_name, family_name | N/A |
| mdl_mdoc_full_nd | Requests all non-domestic claims from the mDL (mdoc) | mDL (mdoc) | all | Oudated certs |
| pid_sdjwt_malformed | Requests claims from the PID (SD-JWT), missing nonce field in request object | PID (SD-JWT) | given_name | Error test case |
| pid_sdjwt_malformed2 | Requests claims from the PID (SD-JWT), declares scope and dcql_query | PID (SD-JWT) | given_name | Error test case |
| pid_sdjwt_malformed3 | Requests claims from the PID (SD-JWT), declared an invalid 'typ' header field value | PID (SD-JWT) | given_name | Error test case |
| pid_sdjwt_malformed4 | Requests claims from the PID (SD-JWT), declared in invalid 'response_mode' | PID (SD-JWT) | given_name | Error test case |
| pid_sdjwt_crs_test | Requests attributes from the PID (SD-JWT) via option + non-optional credential_sets entries | PID (SD-JWT) | tbd | N/A |
| pid_sdjwt_crs_test2 | Requests attributes from the PID (SD-JWT), both entries in credential_sets are mandatory (explicit) | PID (SD-JWT) | tbd | N/A |
| pid_sdjwt_crs_test3 | Requests attributes from the PID (SD-JWT), both entries in credential_sets are mandatory (implicit) | PID (SD-JWT) | tbd | N/A |
| pid_sdjwt_crs_test4 | Requests attributes from the PID (SD-JWT) via option + non-optional credential_sets entries | PID (SD-JWT) | tbd | N/A |
| multi_name | Requests name from multiple credentials | PID (SD-JWT), mDL (mdoc), Employee ID (SD-JWT) | given_name, family_name | N/A |
| multi_name2 | Requests name from multiple credentials | PID (SD-JWT), PID (mdoc), mDL (mdoc), Employee ID (SD-JWT) | given_name, family_name | N/A |
| multi_name3 | Requests name from multiple credentials (all credentials are mandatory) | PID (SD-JWT), mDL (mdoc), Employee ID (SD-JWT) | given_name, fanily_name | N/A |
| multi_name4 | Requests name from multiple credentials (all credentials are mandatory) | PID (SD-JWT), PID (mdoc), mDL (mdoc), Employee ID (SD-JWT) | given_name, family_name | N/A |
| multi_name5 | Requests name from mulitple credentials (PID types are options, all other credentials are mandatory) | PID (SD-JWT), PID (mdoc), mDL (mdoc), Employee ID (SD-JWT) | given_name, family_name | N/A |
| multi_name_no_cs | Requests attributes from multiple credentials; no credential_sets | tbd | tbd | N/A | ✅ |
| multi_name_no_cs_unavailable | Requests attributes from multiple credentials; multiple credentials are defined, no credential_sets | tbd | tbd | N/A | ❌ |
| regcert_mismatch_credential_type | Mismatch between WRPRC and credential type (overasking) | - | - | Error test case (overasking scenario) | ❌ |
| regcert_mismatch_format | Format mismatch between WRPRC and query (overasking) | - | - | Error test case (overasking scenario) | ❌ |
| req_transaction_data_unknown_type | Unknown transaction_data type on request | - | - | Error test case | ❌ |
| req_transaction_data_malformed | Invalid transaction_data value | - | - | Error test case | ❌ |
| req_response_type_invalid | Invalid response_type value | - | - | Error test case | ❌ |
| req_response_type_missing | Response_type missing on request | - | - | Error test case | ❌ |
| req_response_mode_unencrypted | Unencrypted response_type on request | - | - | Error test case | ❌ |
| req_client_id_mismatch | Mismatching client_id against certificate | - | - | Error test case | ❌ |
| req_response_uri_missing | Response_uri missing from request | - | - | Error test case | ❌ |
| req_redirect_uri_with_direct_post | redirect_uri in conjunction with direct_post | - | - | Error test case | ❌ |
| req_client_metadata_missing | Missing client_metadata on request | - | - | Error test case | ❌ |
| req_expired | Expired reqest object | - | - | Error test case | ❌ |
| req_dcql_query_missing | DCQL query missing from request | - | - | Error test case | ❌ |
| req_x5c_missing | x5c missing on request | - | - | Error test case | ❌ |
| pid_scope | Scope test | N/A | N/A | N/A |

## APPENDIX B - Issuance Scenarios
WIP

## APPENDIX C - Open Todos
- review scenarios & add relevant test cases
  - pid_sdjwt_name_age18 -> add scenario that includes both SD-JWT & mdoc PID as options
  - pid_sdjwt_name_age18 -> add scenario that includes both SD-JWT & mdoc PID as non-options
  - pid_sdjwt_full -> create new reg cert & add age_equal_or_over.13 claim
  - pid_sdjwt_full -> add scenario that includes both SD-JWT & mdoc PID as options
  - pid_sdjwt_full -> add scenario that includes both SD-JWT & mdoc PID as non-options
  - pid_sdjwt_full -> add variant of this scenario for mdoc PID
  - pid_sdjwt_full_opt -> add variant for mdoc PID w/ claim_sets
  - pid_sdjwt_full_opt -> add variant that includes both SD-JWT & mdoc PID as options w/ claim_sets
  - pid_sdjwt_full_opt -> add variant that includes both SD-JWT & mdoc PID as non-options w/ claim_sets
  - pid_sdjwt_full2 -> add variant for mdoc PID with invalid claim in query
  - pid_sdjwt_full2 -> add variant for SD-JWT PID with claim_set to group out invalid claim in query
  - pid_sdjwt_full2 -> add variant for mdoc PID with claim_set to group out invalid claim in query
  - pid_sdjwt_full2 -> add variant that includes both SD-JWT & mdoc PID as options + invalid claim in query
  - pid_sdjwt_full2 -> add variant that included both SD-JWT & mdoc PID as options + invalid claim grouped out via claim_sets
  - pid_sdjwt_full2 -> add variant that included both SD-JWT & mdoc PID as non-options + invalid claim grouped out via claim_sets
  - pid_sdjwt_full2 -> add variant that includes both SD-JWT & mdoc PID as non-options + invalid claim in query
  - pid_sdjwt_given_name -> add variant for mdoc PID
  - pid_sdjwt_given_name -> add variant that includes both SD-JWT & mdoc PID as options
  - pid_sdjwt_givem_name -> add variant that includes both SD-JWT & mdoc PID as non-options
  - pid_sdjwt_family_name -> add variant for mdoc PID
  - pid_sdjwt_family_name -> add variant that includes both SD-JWT & mdoc PID as options
  - pid_sdjwt_family_name -> add variant that includes both SD-JWT & mdoc PID as non-options
  - pid_sdjwt_title -> add variant for mdoc PID
  - pid_sdjwt_title -> add variant that includes both SD-JWT & mdoc PID as options
  - pid_sdjwt_title -> add variant that includes both SD-JWT & mdoc PID as non-options
  - pid_sdjwt_birthdate -> add variant for mdoc PID
  - pid_sdjwt_birthdate -> add variant that includes both SD-JWT & mdoc PID as options
  - pid_sdjwt_birthdate -> add variant that includes both SD-JWT & mdoc PID as non-options
  - pid_sdjwt_pob_l -> add variant for mdoc PID
  - pid_sdjwt_pob_l -> add variant that includes both SD-JWT & mdoc PID as options
  - pid_sdjwt_pob_l -> add variant that includes both SD-JWT & mdoc PID as non-options
  - pid_sdjwt_nationalities -> add variant for mdoc PID
  - pid_sdjwt_nationalities -> add variant that includes both SD-JWT & mdoc PID as options
  - pid_sdjwt_nationalities -> add variant that includes both SD-JWT & mdoc PID as non-options
  - pid_sdjwt_a_country -> add variant for mdoc PID
  - pid_sdjwt_a_country -> add variant that includes both SD-JWT & mdoc PID as options
  - pid_sdjwt_a_country -> add variant that includes both SD-JWT & mdoc PID as non-options
  - pid_sdjwt_a_region -> add variant for mdoc PID
  - pid_sdjwt_a_region -> add variant that includes both SD-JWT & mdoc PID as options
  - pid_sdjwt_a_region -> add variant that includes both SD-JWT & mdoc PID as non-options
  - pid_sdjwt_a_locality -> add variant for mdoc PID
  - pid_sdjwt_a_locality -> add variant that includes both SD-JWT & mdoc PID as options
  - pid_sdjwt_a_locality -> add variant that includes both SD-JWT & mdoc PID as non-options
  - pid_sdjwt_a_zip -> add variant for mdoc PID
  - pid_sdjwt_a_zip -> add variant that includes both SD-JWT & mdoc PID as options
  - pid_sdjwt_a_zip -> add variant that includes both SD-JWT & mdoc PID as non-options
  - pid_sdjwt_a_street -> add variant for mdoc PID
  - pid_sdjwt_a_street -> add variant that includes both SD-JWT & mdoc PID as options
  - pid_sdjwt_a_street -> add variant that includes both SD-JWT & mdoc PID as non-options
  - pid_sdjwt_sdt -> add variant for mdoc PID
  - pid_sdjwt_sdt -> add variant that includes both SD-JWT & mdoc PID as options
  - pid_sdjwt_sdt -> add variant that includes both SD-JWT & mdoc PID as non-options
  - pid_sdjwt_birth_name -> add variant for mdoc PID
  - pid_sdjwt_birth_name -> add variant that includes both SD-JWT & mdoc PID as options
  - pid_sdjwt_birth_name -> add variant that includes both SD-JWT & mdoc PID as non-options
  - pid_sdjwt_rbd -> add variant for mdoc PID
  - pid_sdjwt_rbd -> add variant that includes both SD-JWT & mdoc PID as options
  - pid_sdjwt_rbd -> add variant that includes both SD-JWT & mdoc PID as non-options
  - pid_sdjwt_ia -> add variant for mdoc PID
  - pid_sdjwt_ia -> add variant that includes both SD-JWT & mdoc PID as options
  - pid_sdjwt_ia -> add variant that includes both SD-JWT & mdoc PID as non-options
  - pid_sdjwt_ic -> add variant for mdoc PID
  - pid_sdjwt_ic -> add variant that includes both SD-JWT & mdoc PID as options
  - pid_sdjwt_ic -> add variant that includes both SD-JWT & mdoc PID as non-options
  - pid_sdjwt_a12 -> add variant for mdoc PID
  - pid_sdjwt_a12 -> add variant that includes both SD-JWT & mdoc PID as options
  - pid_sdjwt_a13 -> add variant that includes both SD-JWT & mdoc PID as non-options
  - pid_sdjwt_a13 -> add variant for SD-JWT
  - pid_sdjwt_a13 -> add variant for mdoc PID
  - pid_sdjwt_a13 -> add variant that includes both SD-JWT & mdoc PID as options
  - pid_sdjwt_a13 -> add variant that includes both SD-JWT & mdoc PID as non-options
  - pid_sdjwt_a14 -> add variant for mdoc PID
  - pid_sdjwt_a14 -> add variant that includes both SD-JWT & mdoc PID as options
  - pid_sdjwt_a14 -> add variant that includes both SD-JWT & mdoc PID as non-options
  - pid_sdjwt_a16 -> add variant for mdoc PID
  - pid_sdjwt_a16 -> add variant that includes both SD-JWT & mdoc PID as options
  - pid_sdjwt_a16 -> add variant that includes both SD-JWT & mdoc PID as non-options
  - pid_sdjwt_a18 -> add variant for mdoc PID
  - pid_sdjwt_a18 -> add variant that includes both SD-JWT & mdoc PID as options
  - pid_sdjwt_a18 -> add variant that includes both SD-JWT & mdoc PID as non-options
  - pid_sdjwt_a21 -> add variant for mdoc PID
  - pid_sdjwt_a21 -> add variant that includes both SD-JWT & mdoc PID as options
  - pid_sdjwt_a21 -> add variant that includes both SD-JWT & mdoc PID as non-options
  - pid_sdjwt_a65 -> add variant for mdoc PID
  - pid_sdjwt_a65 -> add variant that includes both SD-JWT & mdoc PID as options
  - pid_sdjwt_a65 -> add variant that includes both SD-JWT & mdoc PID as non-options
  - pid_mdoc_name -> add variant that includes the claims in claim_sets
  - pid_mdoc_name -> add variant that includes both SD-JWT & mdoc PID as options
  - pid_mdoc_name -> add variant that includes both SD-JWT & mdoc PID as non-options
  - pid_mdoc_name2 -> add variant that includes both SD-JWT & mdoc PID as options
  - pid_mdoc_name2 -> add variant that includes both SD-JWT & mdoc PID as non-options
  - pid_mdoc_name2 -> add variant that includes the claims in claim_sets
  - pid_mdoc_check -> add variant with current set of certificates
  - pid_mdoc_check -> add variant that declares the claims in claim_set
  - pid_sdjwt_invalid_claim -> add variant with current set of certificates
  - pid_sdjwt_invalid_claim -> add variant with claim_sets, grouping out the invalid claim name
  - pid_sdjwt_invalid_claim_no_cs -> add variant with current set of certificates
  - pid_sdjwt_invalid_claim_no_cs -> add variant with claim_sets, grouping out the invalid claim name
  - pid_sdjwt_age_18_a -> add variant with current set of certificates
  - pid_sdjwt_age_18_oa -> add variant with current set of certificates
  - pid_sdjwt_nbf -> add variant with current set of certificates
  - pid_sdjwt_claim_sets_aki -> add variant with current set of certificates
  - pid_sdjwt_claim_sets_aki -> add variant with both SD-JWT & mdoc PID as options
  - pid_sdjwt_claim_sets_aki -> add variant with both SD-JWT & mdoc PID as non-options
  - pid_sdjwt_aki -> add variant with current set of certificates
  - pid_sdjwt_aki -> add variant with both SD-JWT & mdoc PID as options
  - pid_sdjwt_aki -> add variant with both SD-JWT & mdoc PID as non-options
  - pid_sdjwt_claim_sets -> add variant with current set of certificates
  - pid_sdjwt_claim_sets -> add variant with both SD-JWT & mdoc PID as options
  - pid_sdjwt_claim_sets -> add variant with both SD-JWT & mdoc PID as non-options
  - empid-sdjwt_full -> add variant with claim_sets
  - mdl_mdoc_full_nd -> add variant with current set of certificates
  - mdl_mdoc_full_nd -> add variant with claim_sets grouping
  - mdl_mdoc_full_nd -> add variant with domestic claims only
  - mdl_mdoc_full_nd -> add variant with domestic claims only + claim_sets grouping
  - mdl_mdoc_full_nd -> add variant with both domestic + non-domestic claims
  - mdl_mdoc_full_nd -> add variant with both domestic + non-domestic claims + claim_sets grouping
  - pid_sdjwt_malformed -> add variant with current set of certificates
  - pid_sdjwt_malformed2 -> add variant with current set of certificates
  - pid_sdjwt_malformed3 -> add variant with current set of certificates
  - pid_sdjwt_malformed4 -> add variant with current set of certificates
  - multi_name -> add variant with claim_sets
  - multi_name2 -> add variant with claim_sets
  - multi_name3 -> add variant with claim_sets
  - multi_name4 -> add variant with claim_sets
  - multi_name5 -> add variant with claim_sets
- new scenario: PID / SD-JWT / all age claims, claim_sets with age_13 grouped out
- new scenario: PID / mdoc / all age claims, claim_sets with age_13 grouped out
- new scenario: PID / both / all age claims, claim_sets with age_13 grouped out, credential_sets OR
- new scenario: PID / both / all age claims, claim_sets with age_13 grouped out, credential_sets AND
- new scenario: PID / SD-JWT / overasking, with overasked claims grouped out via claim_sets
- new scenario: PID / mdoc / overasking, with overasked claims grouped out via claim_sets
- new scenario: PID / SD-JWT / querying non-existing claims, grouped out via claim_sets (but declared on WRPRC)

-> TODO: check valid mdoc PID claims and mark error cases
-> TODO: add variant of single PID claims (SD-JWT + mdoc) w/o credential_sets option

-> TODO: add variants with credential_sets and implicitly mandatory entries
-> TODO: add variants with credential_sets and explicitly mandatory entires
-> TODO: add variants with credential_sets and single optional entry

-> TODO: request single invalid claim from PID
  - add variant for SD-JWT PID
  - add variant for mdoc PID
  - add variant w/ claim_sets & credential_sets
  - add variant w/ claim_sets
  - add variant w/ credential_sets

-> TODO: pid_sdjwt_multiple2
  - add variant with claim_sets that doesn't touch the redundant ID
  - add variant with claim_sets that inludes the redundant ID

pid_mdoc_age18_v
pid_mdoc_age18_v_incorrect
pid_mdoc_given_name_v
pid_mdoc_given_name_v2
pid_mdoc_given_name_v3
  - add variant with claim_sets
  - add variant with credential_sets
  - add variant with credential_sets & claim_sets
  - add variant with multiple possible values (multiple array entries? claim_sets?)
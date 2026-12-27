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
| ID | Description | Credentials | Attributes | Remarks |
| --- | --- | --- | --- | --- |
| pid_sdjwt_name_age18 | Requests name and age from the PID (SD-JWT) | PID (SD-JWT) | given_name, family_name, age_equal_or_over.18 | N/A |
| pid_mdoc_name_age18 | Requests name and age from the PID (mdoc) | PID (mdoc) | given_name, family_name, eu.europa.ec.eudi.pid.de.1/age_over_18 | N/A |
| pid_sdjwt_empty_claims | Requests an empty claims set from the PID (SD-JWT) | PID (SD-JWT) | N/A | N/A |
| pid_mdoc_empty_claims | Requests an empty claims set from the PID (mdoc) | PID (mdoc) | N/A | N/A |
| pid_sdjwt_no_claims | Requests an undefined claims set from the PID (SD-JWT) | PID (SD-JWT) | N/A | N/A |
| pid_mdoc_no_claims | Requests an undefined claims set from the PID (mdoc) | PID (mdoc) | N/A | N/A |
| pid_sdjwt_full | Requests all claims from the PID (SD-JWT) | PID (SD-JWT) | given_name, family_name, birthdate, place_of_birth.locality, nationalities, address.country, address.region, address.locality, address.postal_code, address.street_address, source_document_type, age_equal_or_over.12, age_equal_or_over.14, age_equal_or_over.16, age_equal_or_over.18, age_equal_or_over.21, age_equal_or_over.65, title, birth_name, raw_eid_birth_date, issuing_authority, issuing_country | N/A |
| pid_sdjwt_full3 | Requests all claims from the PID (SD-JWT) w/ age_13 | PID (SD-JWT) | given_name, family_name, birthdate, place_of_birth.locality, nationalities, address.country, address.region, address.locality, address.postal_code, address.street_address, source_document_type, age_equal_or_over.12, age_equal_or_over.13, age_equal_or_over.14, age_equal_or_over.16, age_equal_or_over.18, age_equal_or_over.21, age_equal_or_over.65, title, birth_name, raw_eid_birth_date, issuing_authority, issuing_country | N/A |
| pid_sdjwt_full_opt | Requests all attributes from the PID (SD-JWT) (several options via claim_sets) | PID (SD-JWT) | given_name, family_name, birthdate, place_of_birth.locality, nationalities, address.country, address.locality, address.postal_code, address.street_address, issuing_country, issuing_authority, age_equal_or_over.18, age_equal_or_over.12, age_equal_or_over.14, age_equal_or_over.16, age_equal_or_over.21, age_equal_or_over.65, address.region, source_document_type, title, birth_name, raw_eid_birth_date | Expected: success |
| pid_sdjwt_full2 | Requests all claims from the PID (SD-JWT) w/ invalid claim | PID (SD-JWT) | given_name, family_name, birthdate, place_of_birth.locality, nationalities, address.country, address.region, address.locality, address.postal_code, address.street_address, source_document_type, age_equal_or_over.12, age_equal_or_over.14, age_equal_or_over.16, age_equal_or_over.18, age_equal_or_over.21, age_equal_or_over.65, title, birth_name, raw_eid_birth_date, status, issuing_authority, issuing_country | N/A |
| pid_sdjwt_address | Requests address array from the PID (SD-JWT), alternative method | PID (SD-JWT) | address | N/A |
| pid_sdjwt_address_null | Requests address array from the PID (SD-JWT), alternative method using null | PID (SD-JWT) | address.[*] | N/A |
| pid_sdjwt_address_null2 | Requests address array from the PID (SD-JWT), alternative method using 0 | PID (SD-JWT) | address.0 | N/A |
| pid_sdjwt_address2 | Requests individual claims from the address array from the PID (SD-JWT) | PID (SD-JWT) | address.country, address.locality, address.street_address | N/A |
| pid_sdjwt_given_name | Requests a single claim (given_name) from the PID (SD-JWT) | PID (SD-JWT) | given_name | N/A |
| pid_sdjwt_family_name | Requests a single claim (family_name) from the PID (SD-JWT) | PID (SD-JWT) | family_name | N/A |
| pid_sdjwt_title | Requests a single claim (title) from the PID (SD-JWT) | PID (SD-JWT) | title | N/A |
| pid_sdjwt_birthdate | Requests birthdate from the PID (SD-JWT) | PID (SD-JWT) | birthdate | Expected: success |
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
| pid_sdjwt_invalid | Requests invalid claims from the PID (SD-JWT) | PID (SD-JWT) | given_name, family_name, middle_name | Overasking test case; improper declaration on WPRRC |
| pid_sdjwt_invalid2 | Requests invalid claims from the PID (SD-JWT) | PID (SD-JWT) | given_name, family_name, middle_name | Error test case (invalid claim name) w/ credential_sets |
| pid_sdjwt_invalid2_no_cs | Requests invalid claims from the PID (SD-JWT) | PID (SD-JWT) | given_name, family_name, middle_name | Error test case (invaid claim name) w/o credential_sets |
| pid_sdjwt_invalid2_cls | Requests invalid claims from the PID (SD-JWT) | PID (SD-JWT) | given_name, family_name, middle_name | Grouping via claim_sets |
| pid_mdoc_invalid | Requests invalid claims from the PID (mdoc) | PID (mdoc) | family_name, given_name, middle_name | Overasking test case; improper declaration on WPRRC |
| pid_mdoc_invalid2 | Requests invalid claims from the PID (mdoc) | PID (mdoc) | family_name, given_name, middle_name | Error test case (invalid claim name) w/ credential_sets |
| pid_mdoc_invalid2_no_cs | Requests invalid claims from the PID (mdoc) | PID (mdoc) | family_name, given_name, middle_name | Error test case (invaid claim name) w/o credential_sets |
| pid_mdoc_invalid2_cls | Requests invalid claims from the PID (mdoc) | PID (mdoc) | family_name, given_name, middle_name | Grouping via claim_sets |
| pid_mdoc_name | Requests the full name from the PID (mdoc) | PID (mdoc) | family_name, given_name | N/A |
| pid_mdoc_name2 | Requests name + birth_name from the PID (mdoc) | PID (mdoc) | family_name, given_name, eu.europa.ec.eudi.pid.de.1/birth_name | Expected: success |
| pid_mdoc_check | Request multiple claims from the PID (mdoc) | PID (mdoc) | family_name, given_name, place_of_birth, nationality, resident_country, resident_state, resident_city, resident_postal_code, resident_street, issuing_authority, issuing_country, eu.europa.ec.eudi.pid.de.1/birth_name, eu.europa.ec.eudi.pid.de.1/source_document_type, eu.europa.ec.eudi.pid.de.1/age_over_18, eu.europa.ec.eudi.pid.de.1/academic_title, eu.europa.ec.eudi.pid.de.1/raw_eid_birth_date | Outdated WRPAC + WRPRC combination; will trigger error once certs have expired |
| pid_sdjwt_age_expired_cert | Requests name & age from the PID (SD-JWT) | PID (SD-JWT) | given_name, family_name, age_equal_or_over.18 | Expired certs, will trigger error |
| pid_sdjwt_invalid_claim | Requests valid & invalid claims from the PID (SD-JWT) | PID (SD-JWT) | bla_bla_bla, family_name, age_equal_or_over.18 | Claim name is invalid, but is defined on WRPRC |
| pid_sdjwt_invalid_claim_no_cs | Requests valid & invalid claims from the PID (SD-JWT) | PID (SD-JWT) | bla_bla_bla, family_name, age_equal_or_over.18 | Claim name is invalid, but is defined on WRPRC; credential_sets is not present |
| pid_sdjwt_age_18_a | Requests name + age from the PID (SD-JWT); invalid id in credential_sets; oudated certificates | PID (SD-JWT) | given_name, family_name, age_equal_or_over.18 | Expected: error |
| pid_sdjwt_age_18_b | Requests name + age from the PID (SD-JWT), untrusted cert chain | PID (SD-JWT) | given_name, family_name, age_equal_or_over.18 | Certs without CRL DPs -> untrusted x5c |
| pid_sdjwt_age_18_oa | Requests name + from the PID (SD-JWT) - overasking | PID (SD-JWT) | given_name, family_name, age_equal_or_over.18 | Overasking; ooutdated certs -> will need to be renewed |
| pid_sdjwt_given_name_only_b | Requests name PID (SD-JWT), untrusted cert chain | PID (SD-JWT) | given_name | Certs without CRL DPs -> untrusted x5c |
| pid_sdjwt_nbf | Requests nbf from the PID (SD-JWT) | PID (SD-JWT) | nbf | Should not work; certs needs to be renewed |
| pid_sdjwt_claim_sets_aki | Requests multiple claims from the PID (SD-JWT) with claim_sets + aki | PID (SD-JWT) | given_name, family_name, birthdate, birth_name, title, place_of_birth.locality, address.street_address, address.locality, address.postal_code, address.country | Tests claim_sets + aki |
| pid_sdjwt_aki | Requests multiple claims from the PID (SD-JWT) with aki | PID (SD-JWT) | given_name, family_name, birthdate, birth_name, title, place_of_birth.locality, address.street_address, address.locality, address.postal_code, address.country | Tests aki |
| pid_sdjwt_multiple | Requests muötiple claims from the PID (SD-JWT) | PID (SD-JWT) | given_name, family_name, birthdate, birth_name, title, place_of_birth.locality, address.street_address, address.locality, address.postal_code, address.country | N/A |
| pid_sdjwt_multiple2 | Requests muötiple claims from the PID (SD-JWT); redundant IDs in claims | PID (SD-JWT) | given_name, family_name, birthdate, birth_name, title, place_of_birth.locality, address.street_address, address.locality, address.postal_code, address.country | N/A |
| pid_sdjwt_claim_sets | Requests multiple claims from the PID (SD-JWT) with claim_sets | PID (SD-JWT) | given_name, family_name, birthdate, birth_name, title, place_of_birth.locality, address.street_address, address.locality, address.postal_code, address.country | Tests claim_sets; renewed certs are needed |
| pid_sdjwt_age18_values | Requests age_over_18 from the PID (SD-JWT); tests values | PID (SD-JWT) | age_equal_or_over.18 | Tests 'values' filtering |
| pid_sdjwt_age18_values_negative | Requests age_over_18 from the PID (SD-JWT); tests values w/ invalid value | PID (SD-JWT) | age_equal_or_over.18 | Tests 'values' filtering; error test case |
| pid_sdjwt_fname_values | Requests given_name from the PID (SD-JWT); tests values | PID (SD-JWT) | given_name | Tests 'values' filtering |
| pid_sdjwt_fname_values_negative | Requests given_name from the PID (SD-JWT); tests values with a negative case | PID (SD-JWT) | given_name | Tests 'values' with negative filtering criteria |
| pid_mdoc_age_18_u | Requests name + age from the PID (mdoc), untrusted x5c chain | PID (mdoc) | family_name, given_name, eu.europa.ec.eudi.pid.de.1/age_over_18 | Untrusted x5c chain |
| pid_sdjwt_id_sig | Requests multiple claoms from the PID (SD-JWT); invalid signature | PID (SD-JWT) | given_name, family_name, birthdate, place_of_birth.locality, address.street_address, address.locality | Error case (invalid signature) |
| pid_mdoc_all | Requets all attributes from the PID (mdoc); both namespaces | PID (mdoc) | family_name, given_name, birth_date, place_of_birth, nationality, resident_country, resident_state, resident_city, resident_postal_code, resident_street, issuing_authority, issuing_country, eu.europa.ec.eudi.pid.de.1/birth_name, eu.europa.ec.eudi.pid.de.1/source_document_type, eu.europa.ec.eudi.pid.de.1/age_over_12, eu.europa.ec.eudi.pid.de.1/age_over_13, eu.europa.ec.eudi.pid.de.1/age_over_14, eu.europa.ec.eudi.pid.de.1/age_over_16, eu.europa.ec.eudi.pid.de.1/age_over_18, eu.europa.ec.eudi.pid.de.1/age_over_21, eu.europa.ec.eudi.pid.de.1/age_over_65, eu.europa.ec.eudi.pid.de.1/academic_title, eu.europa.ec.eudi.pid.de.1/raw_eid_birth_date | N/A |
| pid_mdoc_all_nd | Requests all attributes from the PID (mdoc); EU namespace | PID (mdoc) | family_name, given_name, birth_date, place_of_birth, nationality, resident_country, resident_state, resident_city, resident_postal_code, resident_street, issuing_authority, issuing_country | N/A |
| pid_mdoc_all_d | Requests all attributes from the PID (mdoc); domestic namespace | PID (mdoc) | eu.europa.ec.eudi.pid.de.1/source_document_type, eu.europa.ec.eudi.pid.de.1/age_over_12, eu.europa.ec.eudi.pid.de.1/age_over_13, eu.europa.ec.eudi.pid.de.1/age_over_14, eu.europa.ec.eudi.pid.de.1/age_over_16, eu.europa.ec.eudi.pid.de.1/age_over_18, eu.europa.ec.eudi.pid.de.1/age_over_21, eu.europa.ec.eudi.pid.de.1/age_over_65, eu.europa.ec.eudi.pid.de.1/academic_title, eu.europa.ec.eudi.pid.de.1/raw_eid_birth_date | N/A |
| pid_mdoc_family_name | Requests family_name from the PID (mdoc) | PID (mdoc) | family_name | N/A |
| pid_mdoc_given_name | Requests given_name from the PID (mdoc) | PID (mdoc) | given_name | N/A |
| pid_mdoc_birth_date | Requests birth_date from the PID (mdoc) | PID (mdoc) | birth_date | N/A |
| pid_mdoc_birth_place | Requests birth_place from the PID (mdoc) | PID (mdoc) | birth_place | N/A |
| pid_mdoc_nationality | Requests nationality from the PID (mdoc) | PID (mdoc) | nationality | N/A |
| pid_mdoc_person_identifier | Requests person_identifier from the PID (mdoc) | PID (mdoc) | person_identifier | N/A |
| pid_mdoc_resident_address | Requests resident_address from the PID (mdoc) | PID (mdoc) | resident_address | N/A |
| pid_mdoc_resident_country | Requests resident_country from the PID (mdoc) | PID (mdoc) | resident_country | N/A |
| pid_mdoc_resident_postal_code | Requests resident_postal_code from the PID (mdoc) | PID (mdoc) | resident_postal_code | N/A |
| pid_mdoc_resident_city | Requests resident_city from the PID (mdoc) | PID (mdoc) | resident_city | N/A |
| pid_mdoc_resident_street | Requests resident_street from the PID (mdoc) | PID (mdoc) | resident_street | N/A |
| pid_mdoc_resident_house_number | Requests resident_house_number from the PID (mdoc) | PID (mdoc) | resident_house_number | N/A |
| pid_mdoc_gender | Requests a single attribute (gender) from the PID (mdoc) | PID (mdoc) | gender | Expected: success |
| pid_mdoc_family_name_birth | Requests family_name_birth from the PID (mdoc) | PID (mdoc) | family_name_birth | N/A |
| pid_mdoc_given_name_birth | Requests given_name_birth from the PID (mdoc) | PID (mdoc) | given_name_birth | N/A |
| pid_mdoc_issuance_date | Requests issuance_date from the PID (mdoc) | PID (mdoc) | eu.europa.ec.eudi.pid.metadata.1/issuance_date | N/A |
| pid_mdoc_expiry_date | Requests expiry_date from the PID (mdoc) | PID (mdoc) | eu.europa.ec.eudi.pid.metadata.1/expiry_date | N/A |
| pid_mdoc_issuing_authority | Requests issuing_authority from the PID (mdoc) | PID (mdoc) | eu.europa.ec.eudi.pid.metadata.1/issuing_authority | N/A |
| pid_mdoc_issuing_country | Requests issuing_country from the PID (mdoc) | PID (mdoc) | eu.europa.ec.eudi.pid.metadata.1/issuing_country | N/A |
| pid_mdoc_document_number | Requests a single attribute (document_number) from the PID (mdoc) | PID (mdoc) | eu.europa.ec.eudi.pid.metadata.1/document_number | Expected: success |
| pid_mdoc_academic_title | Requests academic_title from the PID (mdoc) | PID (mdoc) | eu.europa.ec.eudi.pid.de.1/academic_title | N/A |
| pid_mdoc_also_known_as | Requests also_known_as from the PID (mdoc) | PID (mdoc) | eu.europa.ec.eudi.pid.de.1/also_known_as | N/A |
| pid_mdoc_birth_name | Requests birth_name from the PID (mdoc) | PID (mdoc) | eu.europa.ec.eudi.pid.de.1/birth_name | N/A |
| pid_mdoc_birth_date2 | Requests birth_date from the PID (mdoc) | PID (mdoc) | eu.europa.ec.eudi.pid.de.1/birth_date | N/A |
| pid_mdoc_place_of_birth | Requests place_of_birth from the PID (mdoc) | PID (mdoc) | eu.europa.ec.eudi.pid.de.1/place_of_birth | Error test case (incorrect credential_sets declaration) |
| pid_mdoc_place_of_birth2 | Requests place_of_birth from the PID (mdoc) | PID (mdoc) | eu.europa.ec.eudi.pid.de.1/place_of_birth | Error test case (incorrect claim path) |
| pid_mdoc_place_of_birth3 | Requests place_of_birth from the PID (mdoc) | PID (mdoc) | eu.europa.ec.eudi.pid.de.1/place_of_birth | Error test case (incorrect claim path w/o credential sets) |
| pid_mdoc_place_of_birth3b | Requests place_of_birth from the PID (mdoc) | PID (mdoc) | eu.europa.ec.eudi.pid.de.1/place_of_birth | Error test case (incorrect claim path w/o credential sets & incorrect id in claim_sets) |
| pid_mdoc_place_of_birth4 | Requests place_of_birth from the PID | PID (mdoc) | place_of_birth | N/A |
| pid_mdoc_age12 | Requests age_over_12 from the PID (mdoc) | PID (mdoc) | eu.europa.ec.eudi.pid.de.1/age_over_12 | N/A |
| pid_mdoc_age13 | Requests age_over_13 from the PID (mdoc) | PID (mdoc) | eu.europa.ec.eudi.pid.de.1/age_over_13 | N/A |
| pid_mdoc_age14 | Requests age_over_14 from the PID (mdoc) | PID (mdoc) | eu.europa.ec.eudi.pid.de.1/age_over_14 | N/A |
| pid_mdoc_age16 | Requests age_over_16 from the PID (mdoc) | PID (mdoc) | eu.europa.ec.eudi.pid.de.1/age_over_16 | N/A |
| pid_mdoc_age18 | Requests age_over_18 from the PID (mdoc) | PID (mdoc) | eu.europa.ec.eudi.pid.de.1/age_over_18 | N/A |
| pid_mdoc_age21 | Requests age_over_21 from the PID (mdoc) | PID (mdoc) | eu.europa.ec.eudi.pid.de.1/age_over_21 | N/A |
| pid_mdoc_age65 | Requests age_over_65 from the PID (mdoc) | PID (mdoc) | eu.europa.ec.eudi.pid.de.1/age_over_65 | N/A |
| pid_mdoc_source_document_type | Requests a single attribute (source_document_type) from the PID (mdoc) | PID (mdoc) | eu.europa.ec.eudi.pid.de.1/source_document_type | Expected: success |
| pid_mdoc_age18_v | Requests age_over_18 via values from the PID (mdoc) | PID (mdoc) | eu.europa.ec.eudi.pid.de.1/age_over_18 | Claim matching via values |
| pid_mdoc_age18_v_incorrect | Requests age_over_18 from the PID (mdoc) and matches via values | PID (mdoc) | eu.europa.ec.eudi.pid.de.1/age_over_18 | Matching via incorrect value; error test case |
| pid_mdoc_given_name_v | Requests given_name from the PID (mdoc); matching via values, all capitals | PID (mdoc) | given_name | Matching via values, all capitals |
| pid_mdoc_given_name_v2 | Requests given_name from the PID (mdoc); matching via values, mixed capitals | PID (mdoc) | given_name | Matching via values; mixed capitals |
| pid_mdoc_given_name_v3 | Requests given_name from the PID (mdoc); matching via values | PID (mdoc) | given_name | Expected: error |
| mdl_mdoc_dp_nd | Requests non-domestic driving privileges from mDL (mdoc) | mDL (mdoc) | org.iso.18013.5.1/family_name, org.iso.18013.5.1/given_name, org.iso.18013.5.1/driving_privileges | N/A |
| mdl_mdoc_dp_d | Requests domestic driving privileges from mDL (mdoc) | mDL (mdoc) | org.iso.18013.5.1/family_name, org.iso.18013.5.1/given_name, org.iso.18013.5.1.DE/driving_privileges | N/A |
| mdl_mdoc_dp | Requests domestic and non-domestic driving privileges from the mDL (mdoc) | mDL (mdoc) | org.iso.18013.5.1/family_name, org.iso.18013.5.1/given_name, org.iso.18013.5.1/driving_privileges, org.iso.18013.5.1.DE/driving_privileges | N/A |
| mdl_mdoc_incorrect_meta | Requests attributes from the mDL (mdoc), but with incorrect meta declaration |  (mdoc) | org.iso.18013.5.1/family_name, org.iso.18013.5.1/given_name, org.iso.18013.5.1/driving_privileges | Contains an invalid meta declaration in the request object -> error |
| custom_invalid_vct | Requests random attributes from a non-existing VCT | https://credentials.example.com/identity_credential (SD-JWT) | given_name, family_name, birthdate, is_over_18 | Error test case |
| custom_invalid_vct2 | Requests random attributes from a non-existing VCT | https://credentials.example.com/identity_credential (SD-JWT) | given_name, family_name, age_equal_or_over.18 | Error test case |
| empid_sdjwt_full | Requests all claims from the digital employee badge card | urn:company:employee_id:1 (SD-JWT) | given_name, family_name, employee_id, department, role | N/A |
| empid_sdjwt_single | Requests a single claim from the digital employee badge card | urn:company:employee_id:1 (SD-JWT) | given_name | N/A |
| empid_sdjwt_name | Requests name from the digital employee badge card | urn:company:employee_id:1 (SD-JWT) | given_name, family_name | N/A |
| mdl_mdoc_full_nd | Requests all non-domestic claims from the mDL (mdoc) | mDL (mdoc) | org.iso.18013.5.1/family_name, org.iso.18013.5.1/given_name, org.iso.18013.5.1/birth_date, org.iso.18013.5.1/issue_date, org.iso.18013.5.1/expiry_date, org.iso.18013.5.1/issuing_country, org.iso.18013.5.1/issuing_authority, org.iso.18013.5.1/document_number, org.iso.18013.5.1/driving_privileges, org.iso.18013.5.1/portrait, org.iso.18013.5.1/administrative_number, org.iso.18013.5.1/sex, org.iso.18013.5.1/height, org.iso.18013.5.1/weight, org.iso.18013.5.1/eye_colour, org.iso.18013.5.1/hair_colour, org.iso.18013.5.1/place_of_birth, org.iso.18013.5.1/resident_address, org.iso.18013.5.1/resident_city, org.iso.18013.5.1/resident_postal_code, org.iso.18013.5.1/resident_country, org.iso.18013.5.1/nationality, org.iso.18013.5.1/issuing_jurisdiction, org.iso.18013.5.1/signature_usual_mark, org.iso.18013.5.1/age_in_years, org.iso.18013.5.1/age_over_18, org.iso.18013.5.1/age_over_21 | Oudated certs |
| mdl_mdoc_full_nondomestic | Requests all official claims from the non-domeestic namespace from the mDL (mdoc) | mDL (mdoc) | org.iso.18013.5.1/family_name, org.iso.18013.5.1/given_name, org.iso.18013.5.1/birth_date, org.iso.18013.5.1/birth_place, org.iso.18013.5.1/issue_date, org.iso.18013.5.1/expiry_date, org.iso.18013.5.1/issuing_country, org.iso.18013.5.1/issuing_authority, org.iso.18013.5.1/document_number, org.iso.18013.5.1/portrait, org.iso.18013.5.1/driving_privileges, org.iso.18013.5.1/un_distinguishing_sign, org.iso.18013.5.1/age_over_14, org.iso.18013.5.1/age_over_16, org.iso.18013.5.1/age_over_18, org.iso.18013.5.1/age_over_21 | N/A |
| mdl_mdoc_full_domestic | Requests attributes from the mDL (mdoc); domestic namespace | mDL (mdoc) | org.iso.18013.5.1.DE/digital_issuer, org.iso.18013.5.1.DE/digital_issuedate, org.iso.18013.5.1.DE/portrait_present, org.iso.18013.5.1.DE/driving_privileges | Expected: success |
| mdl_mdoc_full | Requests attributes of the mDL (mdoc); both namespaces | mDL (mdoc) | org.iso.18013.5.1/family_name, org.iso.18013.5.1/given_name, org.iso.18013.5.1/birth_date, org.iso.18013.5.1/birth_place, org.iso.18013.5.1/issue_date, org.iso.18013.5.1/expiry_date, org.iso.18013.5.1/issuing_country, org.iso.18013.5.1/issuing_authority, org.iso.18013.5.1/document_number, org.iso.18013.5.1/portrait, org.iso.18013.5.1/driving_privileges, org.iso.18013.5.1/un_distinguishing_sign, org.iso.18013.5.1/age_over_14, org.iso.18013.5.1/age_over_16, org.iso.18013.5.1/age_over_18, org.iso.18013.5.1/age_over_21, org.iso.18013.5.1.DE/digital_issuer, org.iso.18013.5.1.DE/digital_issuedate, org.iso.18013.5.1.DE/portrait_present, org.iso.18013.5.1.DE/driving_privileges | Expected: success |
| mdl_mdoc_overasking_d | Requests a claim that is fictional but declared in WRPRC | mDL (mdoc) | org.iso.18013.5.1/family_name, org.iso.18013.5.1/given_name, org.iso.18013.5.1/bla_bla_bla | Error test case (overasking) |
| mdl_mdoc_overasking_u | Requests a claim that is undeclared in WRPRC | mDL (mdoc) | org.iso.18013.5.1/family_name, org.iso.18013.5.1/given_name, org.iso.18013.5.1/portrait | Error test case (overasking) |
| mdl_mdoc_overasking_u2 | Requests a fictional claim that is undeclared in WRPRC | mDL (mdoc) | org.iso.18013.5.1/family_name, org.iso.18013.5.1/given_name, org.iso.18013.5.1/bla | Error test case (overasking) |
| mdl_mdoc_family_name | Requests family_name from the mDL (mdoc) | mDL (mdoc) | org.iso.18013.5.1/family_name | N/A |
| mdl_mdoc_family_name_w_claim_sets | Requests family_name from the mDL (mdoc) w/ claim_sets | mDL (mdoc) | org.iso.18013.5.1/family_name | N/A |
| mdl_mdoc_family_name_w_claim_sets_e | Requests family_name from the mDL (mdoc) w/ incorrect claim_sets | mDL (mdoc) | org.iso.18013.5.1/family_name | Error test case |
| mdl_mdoc_family_name_w_credential_sets | Requests family_name from the mDL (mdoc) w/ credential_sets | mDL (mdoc) | org.iso.18013.5.1/family_name | N/A |
| mdl_mdoc_family_name_w_credential_sets_e | Requests family_name from the mDL (mdoc) w/ invalid credential_sets | mDL (mdoc) | org.iso.18013.5.1/family_name | Error test case |
| mdl_mdoc_family_name_w_credential_sets_claim_sets | Requests family_name from the mDL (mdoc) w/ credential_sets & claim_sets | mDL (mdoc) | org.iso.18013.5.1/family_name | N/A |
| mdl_mdoc_name_w_credential_sets_claim_sets | Requests name from the mDL (mdoc) w/ crednetial_sets & claim_sets | mDL (mdoc) | org.iso.18013.5.1/family_name, org.iso.18013.5.1/given_name | N/A |
| mdl_mdoc_given_name | Requests given_name from the mDL (mdoc) - non-domestic namespace | mDL (mdoc) | org.iso.18013.5.1/given_name | N/A |
| mdl_mdoc_birth_date | Requests birth_date from the mDL (mdoc) - non-domestic namespace | mDL (mdoc) | org.iso.18013.5.1/birth_date | N/A |
| mdl_mdoc_birth_place | Requests birth_place from the mDL (mdoc) - non-domestic namespace | mDL (mdoc) | org.iso.18013.5.1/birth_place | N/A |
| mdl_mdoc_issue_date | Requests issue_date from the mDL (mdoc) - non-domestic namespace | mDL (mdoc) | org.iso.18013.5.1/issue_date | N/A |
| mdl_mdoc_expiry_date | Requests expiry_date from the mDL (mdoc) - non-domestic namespace | mDL (mdoc) | org.iso.18013.5.1/expiry_date | N/A |
| mdl_mdoc_issuing_country | Requests issuing_country from the mDL (mdoc) - non-domestic namespace | mDL (mdoc) | org.iso.18013.5.1/issuing_country | N/A |
| mdl_mdoc_issuing_authority | Requests issuing_authority from the mDL (mdoc) - non-domestic namespace | mDL (mdoc) | org.iso.18013.5.1/issuing_authority | N/A |
| mdl_mdoc_document_number | Requests document_number from the mDL (mdoc) - non-domestic namespace | mDL (mdoc) | org.iso.18013.5.1/document_number | N/A |
| mdl_mdoc_portrait | Requests portrait from the mDL (mdoc) - non-domestic namespace | mDL (mdoc) | org.iso.18013.5.1/portrait | N/A |
| mdl_mdoc_driving_privileges | Requests driving_privileges from the mDL (mdoc) - non-domestic namespace | mDL (mdoc) | org.iso.18013.5.1/driving_privileges | N/A |
| mdl_mdoc_un_distinguishing_sign | Requests un_distinguishing_sign from the mDL (mdoc) - non-domestic namespace | mDL (mdoc) | org.iso.18013.5.1/un_distinguishing_sign | N/A |
| mdl_mdoc_age14 | Requests a single attribute (age_over_14) from the mDL | mDL (mdoc) | org.iso.18013.5.1/age_over_14 | Expected: success |
| mdl_mdoc_age16 | Requests a single attribute (age_over_16) from the mDL (mdoc) | mDL (mdoc) | org.iso.18013.5.1/age_over_16 | Expected: success |
| mdl_mdoc_age18 | Requests age_over_18 from the mDL (mdoc) - non-domestic namespace | mDL (mdoc) | org.iso.18013.5.1/age_over_18 | N/A |
| mdl_mdoc_age21 | Requests age_over_21 from the mDL (mdoc) - non-domestic namespace | mDL (mdoc) | org.iso.18013.5.1/age_over_21 | N/A |
| mdl_mdoc_digital_issuer | Requests digital_issuer from the mDL (mdoc) - domestic namespace | mDL (mdoc) | org.iso.18013.5.1.DE/digital_issuer | N/A |
| mdl_mdoc_digital_issuedate | Requests digital_issuedate from the mDL (mdoc) - domestic namespace | mDL (mdoc) | org.iso.18013.5.1.DE/digital_issuedate | N/A |
| mdl_mdoc_portrait_present | Requests portrait_present from the mDL (mdoc) - domestic namepsace | mDL (mdoc) | org.iso.18013.5.1.DE/portrait_present | N/A |
| mdl_mdoc_driving_privileges_domestic | Requests driving_privileges from the mDL (mdoc) - doemstic namespace | mDL (mdoc) | org.iso.18013.5.1.DE/driving_privileges | N/A |
| pid_sdjwt_malformed | Requests claims from the PID (SD-JWT), missing nonce field in request object | PID (SD-JWT) | given_name | Error test case |
| pid_sdjwt_malformed2 | Requests claims from the PID (SD-JWT), declares scope and dcql_query | PID (SD-JWT) | given_name | Error test case |
| pid_sdjwt_malformed3 | Requests claims from the PID (SD-JWT), declared an invalid 'typ' header field value | PID (SD-JWT) | given_name | Error test case |
| pid_sdjwt_malformed4 | Requests claims from the PID (SD-JWT), declared in invalid 'response_mode' | PID (SD-JWT) | given_name | Error test case |
| pid_sdjwt_crs_test | Requests attributes from the PID (SD-JWT) via option + non-optional credential_sets entries | PID (SD-JWT) | given_name, family_name, age_equal_or_over.18 | N/A |
| pid_sdjwt_crs_test2 | Requests attributes from the PID (SD-JWT), both entries in credential_sets are mandatory (explicit) | PID (SD-JWT) | given_name, family_name, age_equal_or_over.18 | N/A |
| pid_sdjwt_crs_test3 | Requests attributes from the PID (SD-JWT), both entries in credential_sets are mandatory (implicit) | PID (SD-JWT) | given_name, family_name, age_equal_or_over.18 | N/A |
| pid_sdjwt_crs_test4 | Requests attributes from the PID (SD-JWT) via option + non-optional credential_sets entries | N/A | N/A | N/A |
| multi_name | Requests name from multiple credentials | PID (SD-JWT) + urn:company:employee_id:1 (SD-JWT) + mDL (mdoc) | given_name, family_name, org.iso.18013.5.1/given_name, org.iso.18013.5.1/family_name | N/A |
| multi_name2 | Requests name from multiple credentials | PID (SD-JWT) + PID (mdoc) + urn:company:employee_id:1 (SD-JWT) + mDL (mdoc) | given_name, family_name, org.iso.18013.5.1/given_name, org.iso.18013.5.1/family_name | N/A |
| multi_name3 | Requests name from multiple credentials (all credentials are mandatory) | PID (SD-JWT) + urn:company:employee_id:1 (SD-JWT) + mDL (mdoc) | given_name, family_name, org.iso.18013.5.1/given_name, org.iso.18013.5.1/family_name | N/A |
| multi_name4 | Requests name from multiple credentials (all credentials are mandatory) | PID (SD-JWT) + PID (mdoc) + urn:company:employee_id:1 (SD-JWT) + mDL (mdoc) | given_name, family_name, org.iso.18013.5.1/given_name, org.iso.18013.5.1/family_name | N/A |
| multi_name5 | Requests name from mulitple credentials (PID types are options, all other credentials are mandatory) | PID (SD-JWT) + PID (mdoc) + urn:company:employee_id:1 (SD-JWT) + mDL (mdoc) | given_name, family_name, org.iso.18013.5.1/given_name, org.iso.18013.5.1/family_name | N/A |
| pid_scope | Scope test | N/A | N/A | N/A |
| pid_sdjwt_vct_multiple | vct_values lists an unknown type before the PID type; the PID must still match | urn:example:unknown:1 (SD-JWT) | given_name | Positive test case |
| pid_sdjwt_meta_empty | meta is an empty object (no type constraint per spec); observe wallet behaviour |  (SD-JWT) | given_name | Observe behaviour |
| pid_sdjwt_meta_missing | Required property meta is missing |  (SD-JWT) | given_name | Error test case |
| pid_sdjwt_vct_empty | vct_values is an empty array |  (SD-JWT) | given_name | Error test case |
| pid_mdoc_wrong_doctype | doctype_value is set to the domestic namespace instead of the PID doctype | eu.europa.ec.eudi.pid.de.1 (mdoc) | given_name | Error test case |
| pid_sdjwt_legacy_format | format is vc+sd-jwt instead of dc+sd-jwt | urn:eudi:pid:de:1 (vc+sd-jwt) | given_name | Error test case |
| pid_unknown_format | format is jwt_vc_json | urn:eudi:pid:de:1 (jwt_vc_json) | given_name | Error test case |
| pid_missing_format | Required property format is missing | urn:eudi:pid:de:1 (?) | given_name | Error test case |
| pid_format_meta_mismatch | format is mso_mdoc but meta and claim path are SD-JWT style | urn:eudi:pid:de:1 (mdoc) | given_name/undefined | Error test case |
| dcql_credential_id_duplicate | Two credential queries share the same id | PID (SD-JWT) | given_name, family_name | Error test case |
| dcql_credential_id_invalid | id contains a dot; only alphanumerics, '_' and '-' are allowed | PID (SD-JWT) | given_name | Error test case |
| dcql_credential_id_missing | Required property id is missing | PID (SD-JWT) | given_name | Error test case |
| dcql_credentials_empty | credentials is an empty array | N/A | N/A | Error test case |
| dcql_unknown_properties | Unknown properties on query, credential and claim level must be ignored | PID (SD-JWT) | given_name | Positive test case |
| pid_sdjwt_claim_sets_without_claims | claim_sets is present but claims is missing | PID (SD-JWT) | N/A | Error test case |
| pid_sdjwt_claim_sets_empty | claim_sets is an empty array | PID (SD-JWT) | given_name | Error test case |
| pid_sdjwt_claim_sets_missing_id | claim_sets is present but one claim has no id | PID (SD-JWT) | given_name, family_name | Error test case |
| pid_sdjwt_claim_id_duplicate | Two claims share one id which is referenced in claim_sets | PID (SD-JWT) | given_name, family_name | Error test case |
| pid_sdjwt_claim_path_duplicate | The same claim is queried twice; wallet should ignore the duplicate | PID (SD-JWT) | given_name | Positive test case |
| pid_sdjwt_claim_sets_preference | Both options are satisfiable; only given_name (first option) should be disclosed | PID (SD-JWT) | given_name, family_name, birthdate | Positive test case |
| pid_mdoc_claim_sets_preference | Both options are satisfiable; only given_name (first option) should be disclosed | PID (mdoc) | given_name, family_name, birth_date | Positive test case |
| pid_sdjwt_claim_sets_unreferenced | birthdate is in claims but in no claim_set and must not be disclosed | PID (SD-JWT) | given_name, birthdate | Positive test case |
| pid_sdjwt_claim_sets_unsatisfiable | Every option contains the non-existent middle_name | PID (SD-JWT) | given_name, family_name, middle_name | Error test case |
| pid_sdjwt_path_empty | path is an empty array | PID (SD-JWT) |  | Error test case |
| pid_sdjwt_nationalities_all | Path with null selects all array elements | PID (SD-JWT) | nationalities.[*] | Positive test case |
| pid_sdjwt_nationalities_index | Path with integer index 0 | PID (SD-JWT) | nationalities.0 | Positive test case |
| pid_sdjwt_nationalities_index_oob | Path with index 99 selects nothing | PID (SD-JWT) | nationalities.99 | Error test case |
| pid_sdjwt_path_negative_index | Negative integers are not allowed in a claims path | PID (SD-JWT) | nationalities.-1 | Error test case |
| pid_sdjwt_path_type_mismatch | Integer index applied to the string claim given_name | PID (SD-JWT) | given_name.0 | Error test case |
| pid_sdjwt_place_of_birth_object | Requests the parent object instead of place_of_birth.locality | PID (SD-JWT) | place_of_birth | Positive test case |
| pid_sdjwt_age_object | Requests all age flags via the parent object (data minimisation; may count as overasking); observe wallet behaviour | PID (SD-JWT) | age_equal_or_over | Observe behaviour |
| pid_mdoc_path_one_element | mdoc paths need namespace and element identifier | PID (mdoc) | given_name/undefined | Error test case |
| pid_mdoc_path_three_elements | mdoc paths must have exactly two elements | PID (mdoc) | place_of_birth | Error test case |
| pid_mdoc_wrong_namespace | given_name is requested from the domestic namespace | PID (mdoc) | eu.europa.ec.eudi.pid.de.1/given_name | Error test case |
| pid_mdoc_intent_to_retain | Claim query with intent_to_retain=true; check how the consent screen shows it | PID (mdoc) | given_name | Positive test case |
| pid_sdjwt_values_empty | values must be a non-empty array | PID (SD-JWT) | given_name | Error test case |
| pid_sdjwt_nationalities_values | nationalities/null restricted to DE (test PID must be German) | PID (SD-JWT) | nationalities.[*] | Positive test case |
| pid_sdjwt_cs_fallback | First option cannot be satisfied (unknown vct), second option is the PID | urn:example:unknown:1 (SD-JWT) + PID (SD-JWT) | given_name | Positive test case |
| pid_sdjwt_cs_all_optional | The single set has required=false; the user should be able to decline | PID (SD-JWT) | given_name | Positive test case |
| pid_sdjwt_cs_optional_unavailable | Required PID is available, optional credential is not | PID (SD-JWT) + urn:example:unknown:1 (SD-JWT) | given_name | Positive test case |
| pid_sdjwt_cs_required_unavailable | Required credential is missing, optional PID is available; nothing may be returned | PID (SD-JWT) + urn:example:unknown:1 (SD-JWT) | given_name | Error test case |
| pid_sdjwt_cs_unreferenced | The second query (family_name) is in no set and must not be disclosed | PID (SD-JWT) | given_name, family_name | Positive test case |
| dcql_credential_sets_empty | credential_sets is an empty array | PID (SD-JWT) | given_name | Error test case |
| dcql_credential_sets_options_empty | options is an empty array | PID (SD-JWT) | given_name | Error test case |
| dcql_credential_sets_option_empty | options contains an empty array | PID (SD-JWT) | given_name | Error test case |
| multi_name_no_cs | All three credential queries are implicitly required | PID (SD-JWT) + urn:company:employee_id:1 (SD-JWT) + mDL (mdoc) | given_name, family_name, org.iso.18013.5.1/given_name, org.iso.18013.5.1/family_name | Positive test case |
| multi_name_no_cs_unavailable | One implicitly required credential does not exist; nothing may be returned | PID (SD-JWT) + urn:example:unknown:1 (SD-JWT) | given_name, family_name | Error test case |
| pid_sdjwt_multiple_true | Allows several matching PIDs in the response; check that the server handles an array with one or more entries | PID (SD-JWT) | given_name | Positive test case |
| pid_mdoc_multiple_true | Allows several matching PIDs in the response | PID (mdoc) | given_name | Positive test case |
| pid_sdjwt_no_holder_binding | require_cryptographic_holder_binding=false; check whether a KB-JWT is still sent | PID (SD-JWT) | given_name | Observe behaviour |
| pid_sdjwt_aki_no_match | trusted_authorities contains only an unrelated key identifier | PID (SD-JWT) | given_name | Error test case |
| pid_mdoc_aki_no_match | trusted_authorities contains only an unrelated key identifier | PID (mdoc) | given_name | Error test case |
| pid_sdjwt_trusted_authorities_unknown_type | No credential can match an unknown authority type | PID (SD-JWT) | given_name | Error test case |
| pid_sdjwt_trusted_authorities_empty | trusted_authorities is an empty array | PID (SD-JWT) | given_name | Error test case |
| regcert_mismatch_credential_type | mDL is requested with a PID SD-JWT registration certificate (wallet may warn instead of abort) | mDL (mdoc) | org.iso.18013.5.1/given_name, org.iso.18013.5.1/family_name | Error test case |
| regcert_mismatch_format | PID mdoc is requested with a PID SD-JWT registration certificate (wallet may warn instead of abort) | PID (mdoc) | given_name | Error test case |
| req_transaction_data_unknown_type | Wallet must reject an unrecognised transaction_data type | PID (SD-JWT) | given_name | Error test case |
| req_transaction_data_malformed | Entry is not a base64url encoded JSON object | PID (SD-JWT) | given_name | Error test case |
| req_response_type_invalid | response_type is code instead of vp_token | PID (SD-JWT) | given_name | Error test case |
| req_response_type_missing | response_type is removed | PID (SD-JWT) | given_name | Error test case |
| req_response_mode_unencrypted | direct_post instead of direct_post.jwt (HAIP requires encryption) | PID (SD-JWT) | given_name | Error test case |
| req_client_id_mismatch | x509_hash does not match the leaf certificate | PID (SD-JWT) | given_name | Error test case |
| req_response_uri_missing | response_uri is removed | PID (SD-JWT) | given_name | Error test case |
| req_redirect_uri_with_direct_post | redirect_uri must not be combined with direct_post response modes | PID (SD-JWT) | given_name | Error test case |
| req_client_metadata_missing | No encryption key is provided for the response | PID (SD-JWT) | given_name | Error test case |
| req_expired | exp lies in the past | PID (SD-JWT) | given_name | Error test case |
| req_dcql_query_missing | Neither dcql_query nor scope is present | PID (SD-JWT) | given_name | Error test case |
| req_x5c_missing | The request object header has no x5c chain | PID (SD-JWT) | given_name | Error test case |
| pid_mdoc_resident_state | Requests resident_state from the PID (mdoc) | PID (mdoc) | resident_state | Positive test case |
| pid_mdoc_raw_eid_birth_date | Requests raw_eid_birth_date from the PID (mdoc) | PID (mdoc) | eu.europa.ec.eudi.pid.de.1/raw_eid_birth_date | Positive test case |
| pid_both_given_name_or | SD-JWT and mdoc PID as alternatives | PID (SD-JWT) + PID (mdoc) | given_name | Positive test case |
| pid_both_given_name_and | SD-JWT and mdoc PID are both required | PID (SD-JWT) + PID (mdoc) | given_name | Positive test case |
| pid_both_family_name_or | SD-JWT and mdoc PID as alternatives | PID (SD-JWT) + PID (mdoc) | family_name | Positive test case |
| pid_both_family_name_and | SD-JWT and mdoc PID are both required | PID (SD-JWT) + PID (mdoc) | family_name | Positive test case |
| pid_both_title_or | SD-JWT and mdoc PID as alternatives | PID (SD-JWT) + PID (mdoc) | title, eu.europa.ec.eudi.pid.de.1/academic_title | Positive test case; needs new reg cert |
| pid_both_title_and | SD-JWT and mdoc PID are both required | PID (SD-JWT) + PID (mdoc) | title, eu.europa.ec.eudi.pid.de.1/academic_title | Positive test case; needs new reg cert |
| pid_both_birthdate_or | SD-JWT and mdoc PID as alternatives | PID (SD-JWT) + PID (mdoc) | birthdate, birth_date | Positive test case; needs new reg cert |
| pid_both_birthdate_and | SD-JWT and mdoc PID are both required | PID (SD-JWT) + PID (mdoc) | birthdate, birth_date | Positive test case; needs new reg cert |
| pid_both_pob_l_or | SD-JWT and mdoc PID as alternatives | PID (SD-JWT) + PID (mdoc) | place_of_birth.locality, place_of_birth | Positive test case; needs new reg cert |
| pid_both_pob_l_and | SD-JWT and mdoc PID are both required | PID (SD-JWT) + PID (mdoc) | place_of_birth.locality, place_of_birth | Positive test case; needs new reg cert |
| pid_both_nationalities_or | SD-JWT and mdoc PID as alternatives | PID (SD-JWT) + PID (mdoc) | nationalities, nationality | Positive test case; needs new reg cert |
| pid_both_nationalities_and | SD-JWT and mdoc PID are both required | PID (SD-JWT) + PID (mdoc) | nationalities, nationality | Positive test case; needs new reg cert |
| pid_both_a_country_or | SD-JWT and mdoc PID as alternatives | PID (SD-JWT) + PID (mdoc) | address.country, resident_country | Positive test case; needs new reg cert |
| pid_both_a_country_and | SD-JWT and mdoc PID are both required | PID (SD-JWT) + PID (mdoc) | address.country, resident_country | Positive test case; needs new reg cert |
| pid_both_a_region_or | SD-JWT and mdoc PID as alternatives | PID (SD-JWT) + PID (mdoc) | address.region, resident_state | Positive test case; needs new reg cert |
| pid_both_a_region_and | SD-JWT and mdoc PID are both required | PID (SD-JWT) + PID (mdoc) | address.region, resident_state | Positive test case; needs new reg cert |
| pid_both_a_locality_or | SD-JWT and mdoc PID as alternatives | PID (SD-JWT) + PID (mdoc) | address.locality, resident_city | Positive test case; needs new reg cert |
| pid_both_a_locality_and | SD-JWT and mdoc PID are both required | PID (SD-JWT) + PID (mdoc) | address.locality, resident_city | Positive test case; needs new reg cert |
| pid_both_a_zip_or | SD-JWT and mdoc PID as alternatives | PID (SD-JWT) + PID (mdoc) | address.postal_code, resident_postal_code | Positive test case; needs new reg cert |
| pid_both_a_zip_and | SD-JWT and mdoc PID are both required | PID (SD-JWT) + PID (mdoc) | address.postal_code, resident_postal_code | Positive test case; needs new reg cert |
| pid_both_a_street_or | SD-JWT and mdoc PID as alternatives | PID (SD-JWT) + PID (mdoc) | address.street_address, resident_street | Positive test case; needs new reg cert |
| pid_both_a_street_and | SD-JWT and mdoc PID are both required | PID (SD-JWT) + PID (mdoc) | address.street_address, resident_street | Positive test case; needs new reg cert |
| pid_both_sdt_or | SD-JWT and mdoc PID as alternatives | PID (SD-JWT) + PID (mdoc) | source_document_type, eu.europa.ec.eudi.pid.de.1/source_document_type | Positive test case; needs new reg cert |
| pid_both_sdt_and | SD-JWT and mdoc PID are both required | PID (SD-JWT) + PID (mdoc) | source_document_type, eu.europa.ec.eudi.pid.de.1/source_document_type | Positive test case; needs new reg cert |
| pid_both_birth_name_or | SD-JWT and mdoc PID as alternatives | PID (SD-JWT) + PID (mdoc) | birth_name, eu.europa.ec.eudi.pid.de.1/birth_name | Positive test case; needs new reg cert |
| pid_both_birth_name_and | SD-JWT and mdoc PID are both required | PID (SD-JWT) + PID (mdoc) | birth_name, eu.europa.ec.eudi.pid.de.1/birth_name | Positive test case; needs new reg cert |
| pid_both_rbd_or | SD-JWT and mdoc PID as alternatives | PID (SD-JWT) + PID (mdoc) | raw_eid_birth_date, eu.europa.ec.eudi.pid.de.1/raw_eid_birth_date | Positive test case; needs new reg cert |
| pid_both_rbd_and | SD-JWT and mdoc PID are both required | PID (SD-JWT) + PID (mdoc) | raw_eid_birth_date, eu.europa.ec.eudi.pid.de.1/raw_eid_birth_date | Positive test case; needs new reg cert |
| pid_both_ia_or | SD-JWT and mdoc PID as alternatives | PID (SD-JWT) + PID (mdoc) | issuing_authority | Positive test case; needs new reg cert |
| pid_both_ia_and | SD-JWT and mdoc PID are both required | PID (SD-JWT) + PID (mdoc) | issuing_authority | Positive test case; needs new reg cert |
| pid_both_ic_or | SD-JWT and mdoc PID as alternatives | PID (SD-JWT) + PID (mdoc) | issuing_country | Positive test case; needs new reg cert |
| pid_both_ic_and | SD-JWT and mdoc PID are both required | PID (SD-JWT) + PID (mdoc) | issuing_country | Positive test case; needs new reg cert |
| pid_both_a12_or | SD-JWT and mdoc PID as alternatives | PID (SD-JWT) + PID (mdoc) | age_equal_or_over.12, eu.europa.ec.eudi.pid.de.1/age_over_12 | Positive test case; needs new reg cert |
| pid_both_a12_and | SD-JWT and mdoc PID are both required | PID (SD-JWT) + PID (mdoc) | age_equal_or_over.12, eu.europa.ec.eudi.pid.de.1/age_over_12 | Positive test case; needs new reg cert |
| pid_both_a13_or | SD-JWT and mdoc PID as alternatives | PID (SD-JWT) + PID (mdoc) | age_equal_or_over.13, eu.europa.ec.eudi.pid.de.1/age_over_13 | Positive test case; needs new reg cert |
| pid_both_a13_and | SD-JWT and mdoc PID are both required | PID (SD-JWT) + PID (mdoc) | age_equal_or_over.13, eu.europa.ec.eudi.pid.de.1/age_over_13 | Positive test case; needs new reg cert |
| pid_both_a14_or | SD-JWT and mdoc PID as alternatives | PID (SD-JWT) + PID (mdoc) | age_equal_or_over.14, eu.europa.ec.eudi.pid.de.1/age_over_14 | Positive test case; needs new reg cert |
| pid_both_a14_and | SD-JWT and mdoc PID are both required | PID (SD-JWT) + PID (mdoc) | age_equal_or_over.14, eu.europa.ec.eudi.pid.de.1/age_over_14 | Positive test case; needs new reg cert |
| pid_both_a16_or | SD-JWT and mdoc PID as alternatives | PID (SD-JWT) + PID (mdoc) | age_equal_or_over.16, eu.europa.ec.eudi.pid.de.1/age_over_16 | Positive test case; needs new reg cert |
| pid_both_a16_and | SD-JWT and mdoc PID are both required | PID (SD-JWT) + PID (mdoc) | age_equal_or_over.16, eu.europa.ec.eudi.pid.de.1/age_over_16 | Positive test case; needs new reg cert |
| pid_both_a18_or | SD-JWT and mdoc PID as alternatives | PID (SD-JWT) + PID (mdoc) | age_equal_or_over.18, eu.europa.ec.eudi.pid.de.1/age_over_18 | Positive test case; needs new reg cert |
| pid_both_a18_and | SD-JWT and mdoc PID are both required | PID (SD-JWT) + PID (mdoc) | age_equal_or_over.18, eu.europa.ec.eudi.pid.de.1/age_over_18 | Positive test case; needs new reg cert |
| pid_both_a21_or | SD-JWT and mdoc PID as alternatives | PID (SD-JWT) + PID (mdoc) | age_equal_or_over.21, eu.europa.ec.eudi.pid.de.1/age_over_21 | Positive test case; needs new reg cert |
| pid_both_a21_and | SD-JWT and mdoc PID are both required | PID (SD-JWT) + PID (mdoc) | age_equal_or_over.21, eu.europa.ec.eudi.pid.de.1/age_over_21 | Positive test case; needs new reg cert |
| pid_both_a65_or | SD-JWT and mdoc PID as alternatives | PID (SD-JWT) + PID (mdoc) | age_equal_or_over.65, eu.europa.ec.eudi.pid.de.1/age_over_65 | Positive test case; needs new reg cert |
| pid_both_a65_and | SD-JWT and mdoc PID are both required | PID (SD-JWT) + PID (mdoc) | age_equal_or_over.65, eu.europa.ec.eudi.pid.de.1/age_over_65 | Positive test case; needs new reg cert |
| pid_sdjwt_given_name_no_cs | Requests given_name from the PID (SD-JWT) without credential_sets | PID (SD-JWT) | given_name | Positive test case |
| pid_mdoc_given_name_no_cs | Requests given_name from the PID (mdoc) without credential_sets | PID (mdoc) | given_name | Positive test case |
| pid_sdjwt_family_name_no_cs | Requests family_name from the PID (SD-JWT) without credential_sets | PID (SD-JWT) | family_name | Positive test case |
| pid_mdoc_family_name_no_cs | Requests family_name from the PID (mdoc) without credential_sets | PID (mdoc) | family_name | Positive test case |
| pid_sdjwt_title_no_cs | Requests title from the PID (SD-JWT) without credential_sets | PID (SD-JWT) | title | Positive test case |
| pid_mdoc_academic_title_no_cs | Requests academic_title from the PID (mdoc) without credential_sets | PID (mdoc) | eu.europa.ec.eudi.pid.de.1/academic_title | Positive test case |
| pid_sdjwt_birthdate_no_cs | Requests birthdate from the PID (SD-JWT) without credential_sets | PID (SD-JWT) | birthdate | Positive test case |
| pid_mdoc_birth_date_no_cs | Requests birth_date from the PID (mdoc) without credential_sets | PID (mdoc) | birth_date | Positive test case |
| pid_sdjwt_pob_l_no_cs | Requests place_of_birth.locality from the PID (SD-JWT) without credential_sets | PID (SD-JWT) | place_of_birth.locality | Positive test case |
| pid_mdoc_place_of_birth_no_cs | Requests place_of_birth from the PID (mdoc) without credential_sets | PID (mdoc) | place_of_birth | Positive test case |
| pid_sdjwt_nationalities_no_cs | Requests nationalities from the PID (SD-JWT) without credential_sets | PID (SD-JWT) | nationalities | Positive test case |
| pid_mdoc_nationality_no_cs | Requests nationality from the PID (mdoc) without credential_sets | PID (mdoc) | nationality | Positive test case |
| pid_sdjwt_a_country_no_cs | Requests address.country from the PID (SD-JWT) without credential_sets | PID (SD-JWT) | address.country | Positive test case |
| pid_mdoc_resident_country_no_cs | Requests resident_country from the PID (mdoc) without credential_sets | PID (mdoc) | resident_country | Positive test case |
| pid_sdjwt_a_region_no_cs | Requests address.region from the PID (SD-JWT) without credential_sets | PID (SD-JWT) | address.region | Positive test case |
| pid_mdoc_resident_state_no_cs | Requests resident_state from the PID (mdoc) without credential_sets | PID (mdoc) | resident_state | Positive test case |
| pid_sdjwt_a_locality_no_cs | Requests address.locality from the PID (SD-JWT) without credential_sets | PID (SD-JWT) | address.locality | Positive test case |
| pid_mdoc_resident_city_no_cs | Requests resident_city from the PID (mdoc) without credential_sets | PID (mdoc) | resident_city | Positive test case |
| pid_sdjwt_a_zip_no_cs | Requests address.postal_code from the PID (SD-JWT) without credential_sets | PID (SD-JWT) | address.postal_code | Positive test case |
| pid_mdoc_resident_postal_code_no_cs | Requests resident_postal_code from the PID (mdoc) without credential_sets | PID (mdoc) | resident_postal_code | Positive test case |
| pid_sdjwt_a_street_no_cs | Requests address.street_address from the PID (SD-JWT) without credential_sets | PID (SD-JWT) | address.street_address | Positive test case |
| pid_mdoc_resident_street_no_cs | Requests resident_street from the PID (mdoc) without credential_sets | PID (mdoc) | resident_street | Positive test case |
| pid_sdjwt_sdt_no_cs | Requests source_document_type from the PID (SD-JWT) without credential_sets | PID (SD-JWT) | source_document_type | Positive test case |
| pid_mdoc_source_document_type_no_cs | Requests source_document_type from the PID (mdoc) without credential_sets | PID (mdoc) | eu.europa.ec.eudi.pid.de.1/source_document_type | Positive test case |
| pid_sdjwt_birth_name_no_cs | Requests birth_name from the PID (SD-JWT) without credential_sets | PID (SD-JWT) | birth_name | Positive test case |
| pid_mdoc_birth_name_no_cs | Requests birth_name from the PID (mdoc) without credential_sets | PID (mdoc) | eu.europa.ec.eudi.pid.de.1/birth_name | Positive test case |
| pid_sdjwt_rbd_no_cs | Requests raw_eid_birth_date from the PID (SD-JWT) without credential_sets | PID (SD-JWT) | raw_eid_birth_date | Positive test case |
| pid_mdoc_raw_eid_birth_date_no_cs | Requests raw_eid_birth_date from the PID (mdoc) without credential_sets | PID (mdoc) | eu.europa.ec.eudi.pid.de.1/raw_eid_birth_date | Positive test case |
| pid_sdjwt_ia_no_cs | Requests issuing_authority from the PID (SD-JWT) without credential_sets | PID (SD-JWT) | issuing_authority | Positive test case |
| pid_mdoc_issuing_authority_no_cs | Requests issuing_authority from the PID (mdoc) without credential_sets | PID (mdoc) | issuing_authority | Positive test case |
| pid_sdjwt_ic_no_cs | Requests issuing_country from the PID (SD-JWT) without credential_sets | PID (SD-JWT) | issuing_country | Positive test case |
| pid_mdoc_issuing_country_no_cs | Requests issuing_country from the PID (mdoc) without credential_sets | PID (mdoc) | issuing_country | Positive test case |
| pid_sdjwt_a12_no_cs | Requests age_equal_or_over.12 from the PID (SD-JWT) without credential_sets | PID (SD-JWT) | age_equal_or_over.12 | Positive test case |
| pid_mdoc_age_over_12_no_cs | Requests age_over_12 from the PID (mdoc) without credential_sets | PID (mdoc) | eu.europa.ec.eudi.pid.de.1/age_over_12 | Positive test case |
| pid_sdjwt_a13_no_cs | Requests age_equal_or_over.13 from the PID (SD-JWT) without credential_sets | PID (SD-JWT) | age_equal_or_over.13 | Positive test case; needs new reg cert |
| pid_mdoc_age_over_13_no_cs | Requests age_over_13 from the PID (mdoc) without credential_sets | PID (mdoc) | eu.europa.ec.eudi.pid.de.1/age_over_13 | Positive test case |
| pid_sdjwt_a14_no_cs | Requests age_equal_or_over.14 from the PID (SD-JWT) without credential_sets | PID (SD-JWT) | age_equal_or_over.14 | Positive test case |
| pid_mdoc_age_over_14_no_cs | Requests age_over_14 from the PID (mdoc) without credential_sets | PID (mdoc) | eu.europa.ec.eudi.pid.de.1/age_over_14 | Positive test case |
| pid_sdjwt_a16_no_cs | Requests age_equal_or_over.16 from the PID (SD-JWT) without credential_sets | PID (SD-JWT) | age_equal_or_over.16 | Positive test case |
| pid_mdoc_age_over_16_no_cs | Requests age_over_16 from the PID (mdoc) without credential_sets | PID (mdoc) | eu.europa.ec.eudi.pid.de.1/age_over_16 | Positive test case |
| pid_sdjwt_a18_no_cs | Requests age_equal_or_over.18 from the PID (SD-JWT) without credential_sets | PID (SD-JWT) | age_equal_or_over.18 | Positive test case |
| pid_mdoc_age_over_18_no_cs | Requests age_over_18 from the PID (mdoc) without credential_sets | PID (mdoc) | eu.europa.ec.eudi.pid.de.1/age_over_18 | Positive test case |
| pid_sdjwt_a21_no_cs | Requests age_equal_or_over.21 from the PID (SD-JWT) without credential_sets | PID (SD-JWT) | age_equal_or_over.21 | Positive test case |
| pid_mdoc_age_over_21_no_cs | Requests age_over_21 from the PID (mdoc) without credential_sets | PID (mdoc) | eu.europa.ec.eudi.pid.de.1/age_over_21 | Positive test case |
| pid_sdjwt_a65_no_cs | Requests age_equal_or_over.65 from the PID (SD-JWT) without credential_sets | PID (SD-JWT) | age_equal_or_over.65 | Positive test case |
| pid_mdoc_age_over_65_no_cs | Requests age_over_65 from the PID (mdoc) without credential_sets | PID (mdoc) | eu.europa.ec.eudi.pid.de.1/age_over_65 | Positive test case |
| pid_both_name_age18_or | SD-JWT and mdoc PID as alternatives | PID (SD-JWT) + PID (mdoc) | given_name, family_name, age_equal_or_over.18, eu.europa.ec.eudi.pid.de.1/age_over_18 | Positive test case; needs new reg cert |
| pid_both_name_age18_and | SD-JWT and mdoc PID are both required | PID (SD-JWT) + PID (mdoc) | given_name, family_name, age_equal_or_over.18, eu.europa.ec.eudi.pid.de.1/age_over_18 | Positive test case; needs new reg cert |
| pid_mdoc_full | mdoc counterpart of pid_sdjwt_full (without age_over_13) | PID (mdoc) | given_name, family_name, birth_date, place_of_birth, nationality, resident_country, resident_state, resident_city, resident_postal_code, resident_street, eu.europa.ec.eudi.pid.de.1/source_document_type, eu.europa.ec.eudi.pid.de.1/age_over_12, eu.europa.ec.eudi.pid.de.1/age_over_14, eu.europa.ec.eudi.pid.de.1/age_over_16, eu.europa.ec.eudi.pid.de.1/age_over_18, eu.europa.ec.eudi.pid.de.1/age_over_21, eu.europa.ec.eudi.pid.de.1/age_over_65, eu.europa.ec.eudi.pid.de.1/academic_title, eu.europa.ec.eudi.pid.de.1/birth_name, eu.europa.ec.eudi.pid.de.1/raw_eid_birth_date, issuing_authority, issuing_country | Positive test case |
| pid_both_full_or | SD-JWT and mdoc PID as alternatives | PID (SD-JWT) + PID (mdoc) | given_name, family_name, birthdate, place_of_birth.locality, nationalities, address.country, address.region, address.locality, address.postal_code, address.street_address, source_document_type, age_equal_or_over.12, age_equal_or_over.14, age_equal_or_over.16, age_equal_or_over.18, age_equal_or_over.21, age_equal_or_over.65, title, birth_name, raw_eid_birth_date, issuing_authority, issuing_country, birth_date, place_of_birth, nationality, resident_country, resident_state, resident_city, resident_postal_code, resident_street, eu.europa.ec.eudi.pid.de.1/source_document_type, eu.europa.ec.eudi.pid.de.1/age_over_12, eu.europa.ec.eudi.pid.de.1/age_over_14, eu.europa.ec.eudi.pid.de.1/age_over_16, eu.europa.ec.eudi.pid.de.1/age_over_18, eu.europa.ec.eudi.pid.de.1/age_over_21, eu.europa.ec.eudi.pid.de.1/age_over_65, eu.europa.ec.eudi.pid.de.1/academic_title, eu.europa.ec.eudi.pid.de.1/birth_name, eu.europa.ec.eudi.pid.de.1/raw_eid_birth_date | Positive test case; needs new reg cert |
| pid_both_full_and | SD-JWT and mdoc PID are both required | PID (SD-JWT) + PID (mdoc) | given_name, family_name, birthdate, place_of_birth.locality, nationalities, address.country, address.region, address.locality, address.postal_code, address.street_address, source_document_type, age_equal_or_over.12, age_equal_or_over.14, age_equal_or_over.16, age_equal_or_over.18, age_equal_or_over.21, age_equal_or_over.65, title, birth_name, raw_eid_birth_date, issuing_authority, issuing_country, birth_date, place_of_birth, nationality, resident_country, resident_state, resident_city, resident_postal_code, resident_street, eu.europa.ec.eudi.pid.de.1/source_document_type, eu.europa.ec.eudi.pid.de.1/age_over_12, eu.europa.ec.eudi.pid.de.1/age_over_14, eu.europa.ec.eudi.pid.de.1/age_over_16, eu.europa.ec.eudi.pid.de.1/age_over_18, eu.europa.ec.eudi.pid.de.1/age_over_21, eu.europa.ec.eudi.pid.de.1/age_over_65, eu.europa.ec.eudi.pid.de.1/academic_title, eu.europa.ec.eudi.pid.de.1/birth_name, eu.europa.ec.eudi.pid.de.1/raw_eid_birth_date | Positive test case; needs new reg cert |
| pid_sdjwt_full_a13_cert | Same query as pid_sdjwt_full3 with a registration certificate that declares age 13 | PID (SD-JWT) | given_name, family_name, birthdate, place_of_birth.locality, nationalities, address.country, address.region, address.locality, address.postal_code, address.street_address, source_document_type, age_equal_or_over.12, age_equal_or_over.13, age_equal_or_over.14, age_equal_or_over.16, age_equal_or_over.18, age_equal_or_over.21, age_equal_or_over.65, title, birth_name, raw_eid_birth_date, issuing_authority, issuing_country | Positive test case; needs new reg cert |
| pid_mdoc_full_opt | mdoc counterpart of pid_sdjwt_full_opt | PID (mdoc) | given_name, family_name, birth_date, place_of_birth, nationality, resident_country, resident_city, resident_postal_code, resident_street, issuing_country, issuing_authority, eu.europa.ec.eudi.pid.de.1/age_over_18, eu.europa.ec.eudi.pid.de.1/age_over_12, eu.europa.ec.eudi.pid.de.1/age_over_14, eu.europa.ec.eudi.pid.de.1/age_over_16, eu.europa.ec.eudi.pid.de.1/age_over_21, eu.europa.ec.eudi.pid.de.1/age_over_65, resident_state, eu.europa.ec.eudi.pid.de.1/source_document_type, eu.europa.ec.eudi.pid.de.1/academic_title, eu.europa.ec.eudi.pid.de.1/birth_name, eu.europa.ec.eudi.pid.de.1/raw_eid_birth_date | Positive test case |
| pid_both_full_opt_or | SD-JWT and mdoc PID as alternatives | PID (SD-JWT) + PID (mdoc) | given_name, family_name, birthdate, place_of_birth.locality, nationalities, address.country, address.locality, address.postal_code, address.street_address, issuing_country, issuing_authority, age_equal_or_over.18, age_equal_or_over.12, age_equal_or_over.14, age_equal_or_over.16, age_equal_or_over.21, age_equal_or_over.65, address.region, source_document_type, title, birth_name, raw_eid_birth_date, birth_date, place_of_birth, nationality, resident_country, resident_city, resident_postal_code, resident_street, eu.europa.ec.eudi.pid.de.1/age_over_18, eu.europa.ec.eudi.pid.de.1/age_over_12, eu.europa.ec.eudi.pid.de.1/age_over_14, eu.europa.ec.eudi.pid.de.1/age_over_16, eu.europa.ec.eudi.pid.de.1/age_over_21, eu.europa.ec.eudi.pid.de.1/age_over_65, resident_state, eu.europa.ec.eudi.pid.de.1/source_document_type, eu.europa.ec.eudi.pid.de.1/academic_title, eu.europa.ec.eudi.pid.de.1/birth_name, eu.europa.ec.eudi.pid.de.1/raw_eid_birth_date | Positive test case; needs new reg cert |
| pid_both_full_opt_and | SD-JWT and mdoc PID are both required | PID (SD-JWT) + PID (mdoc) | given_name, family_name, birthdate, place_of_birth.locality, nationalities, address.country, address.locality, address.postal_code, address.street_address, issuing_country, issuing_authority, age_equal_or_over.18, age_equal_or_over.12, age_equal_or_over.14, age_equal_or_over.16, age_equal_or_over.21, age_equal_or_over.65, address.region, source_document_type, title, birth_name, raw_eid_birth_date, birth_date, place_of_birth, nationality, resident_country, resident_city, resident_postal_code, resident_street, eu.europa.ec.eudi.pid.de.1/age_over_18, eu.europa.ec.eudi.pid.de.1/age_over_12, eu.europa.ec.eudi.pid.de.1/age_over_14, eu.europa.ec.eudi.pid.de.1/age_over_16, eu.europa.ec.eudi.pid.de.1/age_over_21, eu.europa.ec.eudi.pid.de.1/age_over_65, resident_state, eu.europa.ec.eudi.pid.de.1/source_document_type, eu.europa.ec.eudi.pid.de.1/academic_title, eu.europa.ec.eudi.pid.de.1/birth_name, eu.europa.ec.eudi.pid.de.1/raw_eid_birth_date | Positive test case; needs new reg cert |
| pid_mdoc_full2 | Full PID plus the non-existent element status | PID (mdoc) | given_name, family_name, birth_date, place_of_birth, nationality, resident_country, resident_state, resident_city, resident_postal_code, resident_street, eu.europa.ec.eudi.pid.de.1/source_document_type, eu.europa.ec.eudi.pid.de.1/age_over_12, eu.europa.ec.eudi.pid.de.1/age_over_14, eu.europa.ec.eudi.pid.de.1/age_over_16, eu.europa.ec.eudi.pid.de.1/age_over_18, eu.europa.ec.eudi.pid.de.1/age_over_21, eu.europa.ec.eudi.pid.de.1/age_over_65, eu.europa.ec.eudi.pid.de.1/academic_title, eu.europa.ec.eudi.pid.de.1/birth_name, eu.europa.ec.eudi.pid.de.1/raw_eid_birth_date, issuing_authority, issuing_country, status | Error test case; needs new reg cert |
| pid_sdjwt_full2_cls | status is grouped out via claim_sets | PID (SD-JWT) | given_name, family_name, birthdate, place_of_birth.locality, nationalities, address.country, address.region, address.locality, address.postal_code, address.street_address, source_document_type, age_equal_or_over.12, age_equal_or_over.14, age_equal_or_over.16, age_equal_or_over.18, age_equal_or_over.21, age_equal_or_over.65, title, birth_name, raw_eid_birth_date, issuing_authority, issuing_country, status | Positive test case |
| pid_mdoc_full2_cls | status is grouped out via claim_sets | PID (mdoc) | given_name, family_name, birth_date, place_of_birth, nationality, resident_country, resident_state, resident_city, resident_postal_code, resident_street, eu.europa.ec.eudi.pid.de.1/source_document_type, eu.europa.ec.eudi.pid.de.1/age_over_12, eu.europa.ec.eudi.pid.de.1/age_over_14, eu.europa.ec.eudi.pid.de.1/age_over_16, eu.europa.ec.eudi.pid.de.1/age_over_18, eu.europa.ec.eudi.pid.de.1/age_over_21, eu.europa.ec.eudi.pid.de.1/age_over_65, eu.europa.ec.eudi.pid.de.1/academic_title, eu.europa.ec.eudi.pid.de.1/birth_name, eu.europa.ec.eudi.pid.de.1/raw_eid_birth_date, issuing_authority, issuing_country, status | Positive test case; needs new reg cert |
| pid_both_full2_or | SD-JWT and mdoc PID as alternatives with the claim status | PID (SD-JWT) + PID (mdoc) | given_name, family_name, birthdate, place_of_birth.locality, nationalities, address.country, address.region, address.locality, address.postal_code, address.street_address, source_document_type, age_equal_or_over.12, age_equal_or_over.14, age_equal_or_over.16, age_equal_or_over.18, age_equal_or_over.21, age_equal_or_over.65, title, birth_name, raw_eid_birth_date, status, issuing_authority, issuing_country, birth_date, place_of_birth, nationality, resident_country, resident_state, resident_city, resident_postal_code, resident_street, eu.europa.ec.eudi.pid.de.1/source_document_type, eu.europa.ec.eudi.pid.de.1/age_over_12, eu.europa.ec.eudi.pid.de.1/age_over_14, eu.europa.ec.eudi.pid.de.1/age_over_16, eu.europa.ec.eudi.pid.de.1/age_over_18, eu.europa.ec.eudi.pid.de.1/age_over_21, eu.europa.ec.eudi.pid.de.1/age_over_65, eu.europa.ec.eudi.pid.de.1/academic_title, eu.europa.ec.eudi.pid.de.1/birth_name, eu.europa.ec.eudi.pid.de.1/raw_eid_birth_date | Positive test case; needs new reg cert |
| pid_both_full2_and | SD-JWT and mdoc PID are both required with the claim status | PID (SD-JWT) + PID (mdoc) | given_name, family_name, birthdate, place_of_birth.locality, nationalities, address.country, address.region, address.locality, address.postal_code, address.street_address, source_document_type, age_equal_or_over.12, age_equal_or_over.14, age_equal_or_over.16, age_equal_or_over.18, age_equal_or_over.21, age_equal_or_over.65, title, birth_name, raw_eid_birth_date, status, issuing_authority, issuing_country, birth_date, place_of_birth, nationality, resident_country, resident_state, resident_city, resident_postal_code, resident_street, eu.europa.ec.eudi.pid.de.1/source_document_type, eu.europa.ec.eudi.pid.de.1/age_over_12, eu.europa.ec.eudi.pid.de.1/age_over_14, eu.europa.ec.eudi.pid.de.1/age_over_16, eu.europa.ec.eudi.pid.de.1/age_over_18, eu.europa.ec.eudi.pid.de.1/age_over_21, eu.europa.ec.eudi.pid.de.1/age_over_65, eu.europa.ec.eudi.pid.de.1/academic_title, eu.europa.ec.eudi.pid.de.1/birth_name, eu.europa.ec.eudi.pid.de.1/raw_eid_birth_date | Error test case; needs new reg cert |
| pid_both_full2_cls_or | SD-JWT and mdoc PID as alternatives; status is grouped out via claim_sets | PID (SD-JWT) + PID (mdoc) | given_name, family_name, birthdate, place_of_birth.locality, nationalities, address.country, address.region, address.locality, address.postal_code, address.street_address, source_document_type, age_equal_or_over.12, age_equal_or_over.14, age_equal_or_over.16, age_equal_or_over.18, age_equal_or_over.21, age_equal_or_over.65, title, birth_name, raw_eid_birth_date, issuing_authority, issuing_country, status, birth_date, place_of_birth, nationality, resident_country, resident_state, resident_city, resident_postal_code, resident_street, eu.europa.ec.eudi.pid.de.1/source_document_type, eu.europa.ec.eudi.pid.de.1/age_over_12, eu.europa.ec.eudi.pid.de.1/age_over_14, eu.europa.ec.eudi.pid.de.1/age_over_16, eu.europa.ec.eudi.pid.de.1/age_over_18, eu.europa.ec.eudi.pid.de.1/age_over_21, eu.europa.ec.eudi.pid.de.1/age_over_65, eu.europa.ec.eudi.pid.de.1/academic_title, eu.europa.ec.eudi.pid.de.1/birth_name, eu.europa.ec.eudi.pid.de.1/raw_eid_birth_date | Positive test case; needs new reg cert |
| pid_both_full2_cls_and | SD-JWT and mdoc PID are both required; status is grouped out via claim_sets | PID (SD-JWT) + PID (mdoc) | given_name, family_name, birthdate, place_of_birth.locality, nationalities, address.country, address.region, address.locality, address.postal_code, address.street_address, source_document_type, age_equal_or_over.12, age_equal_or_over.14, age_equal_or_over.16, age_equal_or_over.18, age_equal_or_over.21, age_equal_or_over.65, title, birth_name, raw_eid_birth_date, issuing_authority, issuing_country, status, birth_date, place_of_birth, nationality, resident_country, resident_state, resident_city, resident_postal_code, resident_street, eu.europa.ec.eudi.pid.de.1/source_document_type, eu.europa.ec.eudi.pid.de.1/age_over_12, eu.europa.ec.eudi.pid.de.1/age_over_14, eu.europa.ec.eudi.pid.de.1/age_over_16, eu.europa.ec.eudi.pid.de.1/age_over_18, eu.europa.ec.eudi.pid.de.1/age_over_21, eu.europa.ec.eudi.pid.de.1/age_over_65, eu.europa.ec.eudi.pid.de.1/academic_title, eu.europa.ec.eudi.pid.de.1/birth_name, eu.europa.ec.eudi.pid.de.1/raw_eid_birth_date | Positive test case; needs new reg cert |
| pid_both_name_or | SD-JWT and mdoc PID as alternatives | PID (SD-JWT) + PID (mdoc) | family_name, given_name | Positive test case |
| pid_both_name_and | SD-JWT and mdoc PID are both required | PID (SD-JWT) + PID (mdoc) | family_name, given_name | Positive test case |
| pid_mdoc_name_cls | Name in claim_sets | PID (mdoc) | family_name, given_name | Positive test case |
| pid_both_name_birth_name_or | SD-JWT and mdoc PID as alternatives | PID (SD-JWT) + PID (mdoc) | family_name, given_name, birth_name, eu.europa.ec.eudi.pid.de.1/birth_name | Positive test case; needs new reg cert |
| pid_both_name_birth_name_and | SD-JWT and mdoc PID are both required | PID (SD-JWT) + PID (mdoc) | family_name, given_name, birth_name, eu.europa.ec.eudi.pid.de.1/birth_name | Positive test case; needs new reg cert |
| pid_mdoc_name2_cls | Name and birth_name in claim_sets | PID (mdoc) | family_name, given_name, eu.europa.ec.eudi.pid.de.1/birth_name | Positive test case |
| pid_mdoc_check_03 | pid_mdoc_check with the current certificates | PID (mdoc) | family_name, given_name, place_of_birth, nationality, resident_country, resident_state, resident_city, resident_postal_code, resident_street, issuing_authority, issuing_country, eu.europa.ec.eudi.pid.de.1/birth_name, eu.europa.ec.eudi.pid.de.1/source_document_type, eu.europa.ec.eudi.pid.de.1/age_over_18, eu.europa.ec.eudi.pid.de.1/academic_title, eu.europa.ec.eudi.pid.de.1/raw_eid_birth_date | Positive test case |
| pid_mdoc_check_cls | pid_mdoc_check with claim_sets and current certificates | PID (mdoc) | family_name, given_name, place_of_birth, nationality, resident_country, resident_state, resident_city, resident_postal_code, resident_street, issuing_authority, issuing_country, eu.europa.ec.eudi.pid.de.1/birth_name, eu.europa.ec.eudi.pid.de.1/source_document_type, eu.europa.ec.eudi.pid.de.1/age_over_18, eu.europa.ec.eudi.pid.de.1/academic_title, eu.europa.ec.eudi.pid.de.1/raw_eid_birth_date | Positive test case |
| pid_sdjwt_invalid_claim_03 | pid_sdjwt_invalid_claim with current certificates | PID (SD-JWT) | bla_bla_bla, family_name, age_equal_or_over.18 | Error test case; needs new reg cert |
| pid_sdjwt_invalid_claim_cls | bla_bla_bla is grouped out via claim_sets | PID (SD-JWT) | bla_bla_bla, family_name, age_equal_or_over.18 | Positive test case; needs new reg cert |
| pid_sdjwt_invalid_claim_no_cs_03 | pid_sdjwt_invalid_claim_no_cs with current certificates | PID (SD-JWT) | bla_bla_bla, family_name, age_equal_or_over.18 | Error test case; needs new reg cert |
| pid_sdjwt_invalid_claim_no_cs_cls | bla_bla_bla is grouped out via claim_sets | PID (SD-JWT) | bla_bla_bla, family_name, age_equal_or_over.18 | Positive test case; needs new reg cert |
| pid_sdjwt_age_18_a_03 | Unknown id in credential_sets | PID (SD-JWT) | given_name, family_name, age_equal_or_over.18 | Error test case |
| pid_sdjwt_age_18_oa_03 | Name and age are requested with a registration certificate for address only | PID (SD-JWT) | given_name, family_name, age_equal_or_over.18 | Error test case |
| pid_sdjwt_nbf_03 | pid_sdjwt_nbf with current certificates | PID (SD-JWT) | nbf | Error test case; needs new reg cert |
| pid_sdjwt_claim_sets_aki_03 | pid_sdjwt_claim_sets_aki with current certificates | PID (SD-JWT) | given_name, family_name, birthdate, birth_name, title, place_of_birth.locality, address.street_address, address.locality, address.postal_code, address.country | Positive test case |
| pid_both_claim_sets_aki_or | SD-JWT and mdoc PID as alternatives | PID (SD-JWT) + PID (mdoc) | given_name, family_name, birthdate, birth_name, title, place_of_birth.locality, address.street_address, address.locality, address.postal_code, address.country, birth_date, eu.europa.ec.eudi.pid.de.1/birth_name, eu.europa.ec.eudi.pid.de.1/academic_title, place_of_birth, resident_street, resident_city, resident_postal_code, resident_country | Positive test case; needs new reg cert |
| pid_both_claim_sets_aki_and | SD-JWT and mdoc PID are both required | PID (SD-JWT) + PID (mdoc) | given_name, family_name, birthdate, birth_name, title, place_of_birth.locality, address.street_address, address.locality, address.postal_code, address.country, birth_date, eu.europa.ec.eudi.pid.de.1/birth_name, eu.europa.ec.eudi.pid.de.1/academic_title, place_of_birth, resident_street, resident_city, resident_postal_code, resident_country | Positive test case; needs new reg cert |
| pid_sdjwt_aki_03 | pid_sdjwt_aki with current certificates | PID (SD-JWT) | given_name, family_name, birthdate, birth_name, title, place_of_birth.locality, address.street_address, address.locality, address.postal_code, address.country | Positive test case |
| pid_both_aki_or | SD-JWT and mdoc PID as alternatives | PID (SD-JWT) + PID (mdoc) | given_name, family_name, birthdate, birth_name, title, place_of_birth.locality, address.street_address, address.locality, address.postal_code, address.country, birth_date, eu.europa.ec.eudi.pid.de.1/birth_name, eu.europa.ec.eudi.pid.de.1/academic_title, place_of_birth, resident_street, resident_city, resident_postal_code, resident_country | Positive test case; needs new reg cert |
| pid_both_aki_and | SD-JWT and mdoc PID are both required | PID (SD-JWT) + PID (mdoc) | given_name, family_name, birthdate, birth_name, title, place_of_birth.locality, address.street_address, address.locality, address.postal_code, address.country, birth_date, eu.europa.ec.eudi.pid.de.1/birth_name, eu.europa.ec.eudi.pid.de.1/academic_title, place_of_birth, resident_street, resident_city, resident_postal_code, resident_country | Positive test case; needs new reg cert |
| pid_sdjwt_claim_sets_03 | pid_sdjwt_claim_sets with current certificates | PID (SD-JWT) | given_name, family_name, birthdate, birth_name, title, place_of_birth.locality, address.street_address, address.locality, address.postal_code, address.country | Positive test case |
| pid_both_claim_sets_or | SD-JWT and mdoc PID as alternatives | PID (SD-JWT) + PID (mdoc) | given_name, family_name, birthdate, birth_name, title, place_of_birth.locality, address.street_address, address.locality, address.postal_code, address.country, birth_date, eu.europa.ec.eudi.pid.de.1/birth_name, eu.europa.ec.eudi.pid.de.1/academic_title, place_of_birth, resident_street, resident_city, resident_postal_code, resident_country | Positive test case; needs new reg cert |
| pid_both_claim_sets_and | SD-JWT and mdoc PID are both required | PID (SD-JWT) + PID (mdoc) | given_name, family_name, birthdate, birth_name, title, place_of_birth.locality, address.street_address, address.locality, address.postal_code, address.country, birth_date, eu.europa.ec.eudi.pid.de.1/birth_name, eu.europa.ec.eudi.pid.de.1/academic_title, place_of_birth, resident_street, resident_city, resident_postal_code, resident_country | Positive test case; needs new reg cert |
| empid_sdjwt_full_cls | All claims, fallback to the name | urn:company:employee_id:1 (SD-JWT) | given_name, family_name, employee_id, department, role | Positive test case |
| mdl_mdoc_full_nondomestic_cls | All claims, with a reduced fallback set | mDL (mdoc) | org.iso.18013.5.1/family_name, org.iso.18013.5.1/given_name, org.iso.18013.5.1/birth_date, org.iso.18013.5.1/birth_place, org.iso.18013.5.1/issue_date, org.iso.18013.5.1/expiry_date, org.iso.18013.5.1/issuing_country, org.iso.18013.5.1/issuing_authority, org.iso.18013.5.1/document_number, org.iso.18013.5.1/portrait, org.iso.18013.5.1/driving_privileges, org.iso.18013.5.1/un_distinguishing_sign, org.iso.18013.5.1/age_over_14, org.iso.18013.5.1/age_over_16, org.iso.18013.5.1/age_over_18, org.iso.18013.5.1/age_over_21 | Positive test case |
| mdl_mdoc_full_domestic_cls | All claims, with a reduced fallback set | mDL (mdoc) | org.iso.18013.5.1.DE/digital_issuer, org.iso.18013.5.1.DE/digital_issuedate, org.iso.18013.5.1.DE/portrait_present, org.iso.18013.5.1.DE/driving_privileges | Positive test case |
| mdl_mdoc_full_all_cls | All claims, with a reduced fallback set | mDL (mdoc) | org.iso.18013.5.1/family_name, org.iso.18013.5.1/given_name, org.iso.18013.5.1/birth_date, org.iso.18013.5.1/birth_place, org.iso.18013.5.1/issue_date, org.iso.18013.5.1/expiry_date, org.iso.18013.5.1/issuing_country, org.iso.18013.5.1/issuing_authority, org.iso.18013.5.1/document_number, org.iso.18013.5.1/portrait, org.iso.18013.5.1/driving_privileges, org.iso.18013.5.1/un_distinguishing_sign, org.iso.18013.5.1/age_over_14, org.iso.18013.5.1/age_over_16, org.iso.18013.5.1/age_over_18, org.iso.18013.5.1/age_over_21, org.iso.18013.5.1.DE/digital_issuer, org.iso.18013.5.1.DE/digital_issuedate, org.iso.18013.5.1.DE/portrait_present, org.iso.18013.5.1.DE/driving_privileges | Positive test case |
| pid_sdjwt_malformed_03 | Error test; missing nonce fields | PID (SD-JWT) | given_name | Error test case |
| pid_sdjwt_malformed2_03 | Error test; scope and dcql_query are declared at the same time | PID (SD-JWT) | given_name | Error test case |
| pid_sdjwt_malformed3_03 | Error test; invalid header typ value | PID (SD-JWT) | given_name | Error test case |
| pid_sdjwt_malformed4_03 | Error test; invalid response_mode value | PID (SD-JWT) | given_name | Error test case |
| multi_name_cls | multi_name with claim_sets per credential (full name, fallback given_name) | PID (SD-JWT) + urn:company:employee_id:1 (SD-JWT) + mDL (mdoc) | given_name, family_name, org.iso.18013.5.1/given_name, org.iso.18013.5.1/family_name | Positive test case |
| multi_name2_cls | multi_name2 with claim_sets per credential (full name, fallback given_name) | PID (SD-JWT) + PID (mdoc) + urn:company:employee_id:1 (SD-JWT) + mDL (mdoc) | given_name, family_name, org.iso.18013.5.1/given_name, org.iso.18013.5.1/family_name | Positive test case |
| multi_name3_cls | multi_name3 with claim_sets per credential (full name, fallback given_name) | PID (SD-JWT) + urn:company:employee_id:1 (SD-JWT) + mDL (mdoc) | given_name, family_name, org.iso.18013.5.1/given_name, org.iso.18013.5.1/family_name | Positive test case |
| multi_name4_cls | multi_name4 with claim_sets per credential (full name, fallback given_name) | PID (SD-JWT) + PID (mdoc) + urn:company:employee_id:1 (SD-JWT) + mDL (mdoc) | given_name, family_name, org.iso.18013.5.1/given_name, org.iso.18013.5.1/family_name | Positive test case |
| multi_name5_cls | multi_name5 with claim_sets per credential (full name, fallback given_name) | PID (SD-JWT) + PID (mdoc) + urn:company:employee_id:1 (SD-JWT) + mDL (mdoc) | given_name, family_name, org.iso.18013.5.1/given_name, org.iso.18013.5.1/family_name | Positive test case |
| pid_sdjwt_ages_cls | Fallback claim_set without age 13 | PID (SD-JWT) | age_equal_or_over.12, age_equal_or_over.13, age_equal_or_over.14, age_equal_or_over.16, age_equal_or_over.18, age_equal_or_over.21, age_equal_or_over.65 | Positive test case; needs new reg cert |
| pid_mdoc_ages_cls | Fallback claim_set without age 13 | PID (mdoc) | eu.europa.ec.eudi.pid.de.1/age_over_12, eu.europa.ec.eudi.pid.de.1/age_over_13, eu.europa.ec.eudi.pid.de.1/age_over_14, eu.europa.ec.eudi.pid.de.1/age_over_16, eu.europa.ec.eudi.pid.de.1/age_over_18, eu.europa.ec.eudi.pid.de.1/age_over_21, eu.europa.ec.eudi.pid.de.1/age_over_65 | Positive test case |
| pid_both_ages_cls_or | SD-JWT and mdoc PID as alternatives | PID (SD-JWT) + PID (mdoc) | age_equal_or_over.12, age_equal_or_over.13, age_equal_or_over.14, age_equal_or_over.16, age_equal_or_over.18, age_equal_or_over.21, age_equal_or_over.65, eu.europa.ec.eudi.pid.de.1/age_over_12, eu.europa.ec.eudi.pid.de.1/age_over_13, eu.europa.ec.eudi.pid.de.1/age_over_14, eu.europa.ec.eudi.pid.de.1/age_over_16, eu.europa.ec.eudi.pid.de.1/age_over_18, eu.europa.ec.eudi.pid.de.1/age_over_21, eu.europa.ec.eudi.pid.de.1/age_over_65 | Positive test case; needs new reg cert |
| pid_both_ages_cls_and | SD-JWT and mdoc PID are both required | PID (SD-JWT) + PID (mdoc) | age_equal_or_over.12, age_equal_or_over.13, age_equal_or_over.14, age_equal_or_over.16, age_equal_or_over.18, age_equal_or_over.21, age_equal_or_over.65, eu.europa.ec.eudi.pid.de.1/age_over_12, eu.europa.ec.eudi.pid.de.1/age_over_13, eu.europa.ec.eudi.pid.de.1/age_over_14, eu.europa.ec.eudi.pid.de.1/age_over_16, eu.europa.ec.eudi.pid.de.1/age_over_18, eu.europa.ec.eudi.pid.de.1/age_over_21, eu.europa.ec.eudi.pid.de.1/age_over_65 | Positive test case; needs new reg cert |
| pid_sdjwt_overasking_cls | birthdate is not registered; fallback claim_set without it. Observe whether the wallet still flags overasking | PID (SD-JWT) | given_name, family_name, age_equal_or_over.18, birthdate | Observe behaviour |
| pid_mdoc_overasking_cls | birth_date is not registered; fallback claim_set without it. Observe whether the wallet still flags overasking | PID (mdoc) | given_name, family_name, eu.europa.ec.eudi.pid.de.1/age_over_18, birth_date | Observe behaviour |
| pid_mdoc_crs_test | mdoc counterpart of pid_sdjwt_crs_test | PID (mdoc) | given_name, family_name, eu.europa.ec.eudi.pid.de.1/age_over_18 | Positive test case |
| pid_mdoc_crs_test2 | mdoc counterpart of pid_sdjwt_crs_test2 | PID (mdoc) | given_name, family_name, eu.europa.ec.eudi.pid.de.1/age_over_18 | Positive test case |
| pid_mdoc_crs_test3 | mdoc counterpart of pid_sdjwt_crs_test3 | PID (mdoc) | given_name, family_name, eu.europa.ec.eudi.pid.de.1/age_over_18 | Positive test case |
| pid_mdoc_crs_optional_only | The only set has required=false | PID (mdoc) | given_name | Positive test case |
| pid_both_crs_explicit | One set per format | PID (SD-JWT) + PID (mdoc) | given_name, family_name | Positive test case |
| pid_both_crs_implicit | One set per format | PID (SD-JWT) + PID (mdoc) | given_name, family_name | Positive test case |
| pid_both_crs_optional | One set per format | PID (SD-JWT) + PID (mdoc) | given_name, family_name | Positive test case |
| pid_sdjwt_single_invalid | Requests only the non-existent middle_name | PID (SD-JWT) | middle_name | Error test case |
| pid_sdjwt_single_invalid_cls | Requests only the non-existent middle_name | PID (SD-JWT) | middle_name | Error test case |
| pid_sdjwt_single_invalid_cs | Requests only the non-existent middle_name | PID (SD-JWT) | middle_name | Error test case |
| pid_sdjwt_single_invalid_cls_cs | Requests only the non-existent middle_name | PID (SD-JWT) | middle_name | Error test case |
| pid_mdoc_single_invalid | Requests only the non-existent middle_name | PID (mdoc) | middle_name | Error test case |
| pid_mdoc_single_invalid_cls | Requests only the non-existent middle_name | PID (mdoc) | middle_name | Error test case |
| pid_mdoc_single_invalid_cs | Requests only the non-existent middle_name | PID (mdoc) | middle_name | Error test case |
| pid_mdoc_single_invalid_cls_cs | Requests only the non-existent middle_name | PID (mdoc) | middle_name | Error test case |
| pid_sdjwt_multiple2_cls_unique | claim_sets does not reference the redundant id; claim ids must be unique | PID (SD-JWT) | given_name, family_name, birthdate, birth_name, title, place_of_birth.locality, address.street_address, address.locality, address.postal_code, address.country | Error test case |
| pid_sdjwt_multiple2_cls_redundant | claim_sets references the redundant id; claim ids must be unique | PID (SD-JWT) | given_name, family_name, birthdate, birth_name, title, place_of_birth.locality, address.street_address, address.locality, address.postal_code, address.country | Error test case |
| pid_mdoc_age18_v_cls | pid_mdoc_age18_v with claim_sets | PID (mdoc) | eu.europa.ec.eudi.pid.de.1/age_over_18 | Positive test case |
| pid_mdoc_age18_v_cs | pid_mdoc_age18_v with credential_sets | PID (mdoc) | eu.europa.ec.eudi.pid.de.1/age_over_18 | Positive test case |
| pid_mdoc_age18_v_cls_cs | pid_mdoc_age18_v with claim_sets + credential_sets | PID (mdoc) | eu.europa.ec.eudi.pid.de.1/age_over_18 | Positive test case |
| pid_mdoc_age18_v_multi | pid_mdoc_age18_v with several values | PID (mdoc) | eu.europa.ec.eudi.pid.de.1/age_over_18 | Positive test case |
| pid_mdoc_age18_v_incorrect_cls | pid_mdoc_age18_v_incorrect with claim_sets | PID (mdoc) | eu.europa.ec.eudi.pid.de.1/age_over_18 | Error test case |
| pid_mdoc_age18_v_incorrect_cs | pid_mdoc_age18_v_incorrect with credential_sets | PID (mdoc) | eu.europa.ec.eudi.pid.de.1/age_over_18 | Error test case |
| pid_mdoc_age18_v_incorrect_cls_cs | pid_mdoc_age18_v_incorrect with claim_sets + credential_sets | PID (mdoc) | eu.europa.ec.eudi.pid.de.1/age_over_18 | Error test case |
| pid_mdoc_age18_v_incorrect_multi | pid_mdoc_age18_v_incorrect with several values | PID (mdoc) | eu.europa.ec.eudi.pid.de.1/age_over_18 | Error test case |
| pid_mdoc_given_name_v_cls | pid_mdoc_given_name_v with claim_sets | PID (mdoc) | given_name | Positive test case |
| pid_mdoc_given_name_v_cs | pid_mdoc_given_name_v with credential_sets | PID (mdoc) | given_name | Positive test case |
| pid_mdoc_given_name_v_cls_cs | pid_mdoc_given_name_v with claim_sets + credential_sets | PID (mdoc) | given_name | Positive test case |
| pid_mdoc_given_name_v_multi | pid_mdoc_given_name_v with several values | PID (mdoc) | given_name | Positive test case |
| pid_mdoc_given_name_v2_cls | pid_mdoc_given_name_v2 with claim_sets | PID (mdoc) | given_name | Observe behaviour |
| pid_mdoc_given_name_v2_cs | pid_mdoc_given_name_v2 with credential_sets | PID (mdoc) | given_name | Observe behaviour |
| pid_mdoc_given_name_v2_cls_cs | pid_mdoc_given_name_v2 with claim_sets + credential_sets | PID (mdoc) | given_name | Observe behaviour |
| pid_mdoc_given_name_v2_multi | pid_mdoc_given_name_v2 with several values | PID (mdoc) | given_name | Positive test case |
| pid_mdoc_given_name_v3_cls | pid_mdoc_given_name_v3 with claim_sets | PID (mdoc) | given_name | Error test case |
| pid_mdoc_given_name_v3_cs | pid_mdoc_given_name_v3 with credential_sets | PID (mdoc) | given_name | Error test case |
| pid_mdoc_given_name_v3_cls_cs | pid_mdoc_given_name_v3 with claim_sets + credential_sets | PID (mdoc) | given_name | Error test case |
| pid_mdoc_given_name_v3_multi | pid_mdoc_given_name_v3 with several values | PID (mdoc) | given_name | Error test case |
| trust_regcert_missing | Request object without verifier_info | PID (SD-JWT) | given_name | Observe behaviour |
| trust_regcert_bad_signature | Signature of the registration certificate is corrupted | PID (SD-JWT) | given_name | Error test case |
| trust_regcert_unknown_issuer | Same content, signed with a self-signed key | PID (SD-JWT) | given_name | Error test case |
| trust_regcert_garbage | verifier_info.data is an arbitrary string | PID (SD-JWT) | given_name | Error test case |
| trust_regcert_revoked | Needs a certificate revoked in the status list | PID (SD-JWT) | given_name | Error test case |
| trust_regcert_other_rp | Registration certificate does not belong to the access certificate | PID (SD-JWT) | given_name | Error test case |
| trust_access_cert_revoked | Needs an access certificate listed in the CRL | PID (SD-JWT) | given_name | Error test case |
| trust_request_signature_broken | Valid certificates, corrupted request object signature | PID (SD-JWT) | given_name | Error test case |
| flow_scheme_haip_vp | Launch link uses haip-vp:// | PID (SD-JWT) | given_name | Positive test case |
| flow_scheme_eu_eaap | Launch link uses eu-eaap:// | PID (SD-JWT) | given_name | Positive test case |
| flow_request_uri_404 | request_uri answers 404 (not found) | PID (SD-JWT) | given_name | Error test case |
| flow_request_uri_410 | request_uri answers 410 (already consumed or expired) | PID (SD-JWT) | given_name | Error test case |
| flow_request_uri_500 | request_uri answers 500 (server error) | PID (SD-JWT) | given_name | Error test case |
| flow_request_uri_not_a_jwt | Status 200 with a body that is not a JWT | PID (SD-JWT) | given_name | Error test case |
| flow_request_uri_content_type | Valid request object served as text/plain | PID (SD-JWT) | given_name | Observe behaviour |
| flow_link_client_id_mismatch | Only the launch link carries a wrong client_id | PID (SD-JWT) | given_name | Error test case |
| flow_client_id_wrong_hash | Link and request object agree on a hash that does not match x5c | PID (SD-JWT) | given_name | Error test case |
| flow_response_uri_400 | Server answers the wallet's response with 400 | PID (SD-JWT) | given_name | Error test case |
| flow_response_uri_500 | Server answers the wallet's response with 500 | PID (SD-JWT) | given_name | Error test case |
| flow_response_uri_no_redirect | Server answers 200 with an empty object | PID (SD-JWT) | given_name | Observe behaviour |
| flow_redirect_uri_foreign_host | redirect_uri points to another domain | PID (SD-JWT) | given_name | Observe behaviour |
| flow_redirect_uri_http | redirect_uri uses http:// | PID (SD-JWT) | given_name | Observe behaviour |
| enc_a128gcm_only | Only A128GCM is offered | PID (SD-JWT) | given_name | Observe behaviour |
| enc_a256gcm_only | Only A256GCM is offered | PID (SD-JWT) | given_name | Observe behaviour |
| enc_values_missing | Member is omitted; A128GCM is the default | PID (SD-JWT) | given_name | Positive test case |
| enc_values_unsupported | Only a non-existent algorithm is offered | PID (SD-JWT) | given_name | Error test case |
| enc_key_p384 | Response encryption key on P-384 instead of P-256 | PID (SD-JWT) | given_name | Observe behaviour |
| enc_jwks_missing | client_metadata without jwks | PID (SD-JWT) | given_name | Error test case |
| enc_vp_formats_es384_only | vp_formats_supported only lists ES384 | PID (SD-JWT) | given_name | Observe behaviour |
| enc_vp_formats_missing | client_metadata without vp_formats_supported | PID (SD-JWT) | given_name | Observe behaviour |
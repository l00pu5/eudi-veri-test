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
ngrok http 3000 --url https://abc.de
```

If no user-defined URL can be provided (e.g. free ngrok plan):
```bash
ngrok http 3000
```

## Aux Tools
WIP

## APPENDIX A - RP Scenarios
| ID | Description | Credentials | Attributes | Remarks |
| --- | --- | --- | --- | --- |
| pid_sdjwt_name_age18 | Requests name and age from the PID (SD-JWT) | PID (SD) | given_name, family_name, age_equal_or_over.18 | N/A |
| pid_mdoc_name_age18 | Requests name and age from the PID (mdoc) | PID (mdoc) | given_name, family_name, age_over_18 | N/A |
| pid_sdjwt_empty_claims | Requests an empty claims set from the PID (SD-JWT) | PID (SD-JWT) | N/A | N/A |
| pid_mdoc_empty_claims | Requests an empty claims set from the PID (mdoc) | PID (mdoc) | N/A | N/A |
| pid_sdjwt_no_claims | Requests an undefined claims set from the PID (SD-JWT) | PID (SD-JWT) | N/A | N/A |
| pid_mdoc_no_claims | Requests an undefined claims set from the PID (mdoc) | PID (mdoc) | N/A | N/A |
| pid_sdjwt_full | Requests all claims from the PID (SD-JWT) | PID (SD-JWT) | tbd | N/A |
| pid_sdjwt_full_opt | Requests all claims from the PID (SD-JWT) in groups via claim_sets | PID (SD-JWT) | tbd | N/A
| pid_sdjwt_full2 | Requests all claims from the PID (SD-JWT) w/ invalid claim | PID (SD-JWT) | tbd | N/A |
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
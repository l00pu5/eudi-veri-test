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
  - pid_sdjwt_full_opt -> add variant that includes both SD-JWT & mdoc PID as options w/ credential_sets
  - pid_sdjwt_full_opt -> add variant that includes both SD-JWT & mdoc PID as non-options w/ credential_sets

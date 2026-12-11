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
WIP

### Running via Docker / Podman

Ensure that the Docker daemon is up and running.

Build and run the Docker image via the following command:
```bash
docker compose up -d --build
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
WIP
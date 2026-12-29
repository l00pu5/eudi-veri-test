# SECURITY_VIOLATION: Ursachen und Troubleshooting für den User Support

## General meaning

`SECURITY_VIOLATION` (HTTP 403) means in general: the backend service could not attestate, that either the app and/or the device have not been tampred with.

The error code may be thrown after starting the app, but also amidst operating the app since it renews its attestation in regular intervals (5min) in the background.

## Initial touchpoint: considerations from the support perspective

1. **Assess the number of impacted users** - if a wide-spread phenomenon is detected and a large user base is apparently impacted, please escalate matters
2. **Assess whether app has been installed from the official app store and is recent** - if not: please re-install the current app version from the official app store (Apple App Store or Google Play Store)
3. **Android: assess whether date & time are current and are not deviating** - even a few seconds of time skew may trigger an error
4. **Retry / restart the app** - resolved if the error does not return after restarting the app
5. **Assess whether the device has been tampered with?** - e.g. rooted, alternative OS / custom ROM, older app version, beta app that has exceeded its testing period
6. **Does the error persist?** - escalation required with the following information
- `trace_id`
- timestamp 
- platform / OS
- device brand / model
- OS version
- app version
- Android patch level
- what circumstances the error was seen in (immediately after launch, during operation, ...)

**Re-installation should not be the default troubleshooting resolution** - will generate a new MDVM registration while the previous one cannot be recovered anymore after that

## User-recoverable root causes

| Reason | Platform | How to determine | How to resolve | Internal error code |
| --- | --- | --- | --- | --- |
| App is not transmitting complete RASP data | Android, iOS | e.g. app is outdated, hasn't been updated for quite some time | Update app via app store / Play Store | `RASP_KEY_MISSING`, `RASP_RESPONSE_INVALID` |
| Clock skew / device time is deviating from current server time | Android | Clock time has been set manually | Set date & time acquisition to "auto" and retry | `KA_CERT_VALIDATION_ERROR` |
| App is not the official version or has been signed differently than expected | Android, iOS | e.g. side-loaded as APK, developer build | Un-install app and re.install from officiall distribution source (Play Store / App Store) | `KA_PACKAGE_NAME_MISMATCH`, `KA_SIGNATURE_DIGEST_MISMATCH`, `DCAT_RP_ID_MISMATCH`, `DCAS_RP_ID_MISMATCH` |
| App version is older than during its last official successful check | Android, iOS | e.g. reverted back to test version from store version | Re-install the previously working version | `KA_PLAUSIBILITY_VERSION_DECREASE`, `IDP_VERSION_DECREASE` |
| OS or OS patch level is older than during the last successful check | Android, iOS | e.g. beta completed, system reverted | Install system updates to reach or surpass the last known working state | `KA_PLAUSIBILITY_VERSION_DECREASE`, `IDP_VERSION_DECREASE` |
| One-time check failure: response doesn't match with current query or has been surpassed by a newer response | Android, iOS | Success expected on next try | Restart the app and retry | `KA_CHALLENGE_INVALID`, `DCAT_CHALLENGE_INVALID`, `DCAS_ATTESTATION_COUNTER_INVALID`, `DCAS_ASSERTION_VALIDATION_ERROR` |

## Device-specific reasons

These reasons can't be circumvented by app settings and can only be resolved by reverting the phone back to its original state (if possible) or using a new/different device.

| Reason | Platform | User Advice | Internal Error Code |
| --- | --- | --- | --- |
| Altered or alternative Android ROM + locked boorloader (e.g. GrapheneOS) | Android | Wallet requires the original manufacturer's OS ROM | `KA_BOOT_STATE_UNVERIFIED` |
| Rooting, manipulation / obfuscation tools, emulator, tampered app package | Android, iOS | Revert changes or use an unaltered device | `RASP_RESPONSE_INVALID`, `KA_CERT_VALIDATION_ERROR` |
| Security certificate locked (Google or local revocation / lock list) | Android | Can't be resolved by the user; different device shall be used | `KA_CERT_VALIDATION_ERROR` |
| No trusted / authorized / approved HW key storage available | Android | Security requirements not met; a different device needs to be used | `KA_SECURITY_LEVEL_MISMATCH`, `KA_KEY_NOT_GENERATED`, `KA_CERT_VALIDATION_ERROR` |
| Announced device data don't match actual device hardware | Android | Remove obfuscation / emulation tools; escalation if device is unaltered (potential false positive) | `KA_DEVICE_CLASS_MISMATCH` |
| Model deviates from registered device | Android, iOS | Re-installation of app | `KA_PLAUSIBILITY_DEVICE_MISMATCH`, `IDP_MODEL_MISMATCH` |

## Backend-specific reasons

`SECURITY_VIOLATION` may be fired on fully intact devices; a sudden influx peak could be a potential sign of a backend-related root cause.

| Root cause | Influx pattern / detection vector | User Advice | Internal Error Code |
| --- | --- | --- | --- |
| Backend is unable to load Google revocation list | Many Android users at the same time, different phone models, iOS not affected in parallel | Provider outage / service disruption, retry later | `KA_CERT_VALIDATION_ERROR` |
| Stored signature or app ID doesn't match with new app release | Many users with the same new app version (shortly following the new release deployment) | Escalate; re-install will not help | `KA_PACKAGE_NAME_MISMATCH`, `KA_SIGNATURE_DIGEST_MISMATCH`, `DCAT_RP_ID_MISMATCH` |
| App is sending invalid validation data | Repeatedly seen on a specific app version or model | Escalate | `KA_CERT_VALIDATION_ERROR`, `DCAT_CERT_VALIDATION_ERROR`, `DCAS_ASSERTION_VALIDATION_ERROR` |

## Similar situation with distinct / dedicated error codes

Backend checks will report a failure on the first failing check. Hence, after correcting the failing condition, a different check may fail afterwards along the chain of checks to be conducted. It's plausible that a different error code can be fired instead then, e.g.`OUTDATED_PATCH_LEVEL`.

| Error Code | Meaning | User Advice |
| --- | --- | --- |
| `OUTDATED_APP_VERSION` | App version is outdated and no longer officially supported | Update the app to the latest official version |
| `OUTDATED_OS_VERSION` | Operating system is outdated | Install system update (if available, depends heavily on manufacturer's update provision policy) |
| `OUTDATED_PATCH_LEVEL` | Android security patch level is too old (>=7 months) | Install latest security updates (if available, depends heavily on manufacturer's update policy) |
| `INVALID_BOOTLOADER_STATE` | Bootloader is unlocked | Use original system ROM with locked bootloader (could still fail if bootloader unlocking has tripped security fuses, e.g. Knox) |
| `DEVICE_VULNERABLE_FIXABLE` | Known vulnerability, can be patched / fixed | Install system update (if available, depends heavily on manufacturer's update policy) |
| `DEVICE_VULNERABLE_UNFIXABLE` | Known vulnerability, deemed unfixable | Use a different device |
| `ACCOUNT_REVOKED` | Existing wallet instance registration has been revoked (usally as a side effect of the revocation process usind the deletion key) | Re-install app or clear cache; set-up is usually offered on the dialog itself already |

## Recommended 2nd level approach

The `trace_id` from the error response (as displayed on the in-app error dialog) reveals the traces / logs, if provided (depends on the actual circumstances and user consent provision).

### `KA_CERT_VALIDATION_ERROR` sub-variants

This internal error code is potentially bundling multiple conditions:
- device clock time is incorrect / clock skew
- revocation list could not be retrieved (backend down / host not reachable)
- device certificate has been revoked
- root CA is not available / not trusted (e.g. emulator usage)

### Listing of internal error codes

These are the internal error codes that can be mapped to the user-facing `SECURITY_VIOLATION` error code.

| Internal code | Platform | Meaning |
| --- | --- | --- |
| `RASP_KEY_MISSING` | Android, iOS | Key ID of runtime protection is missing |
| `RASP_RESPONSE_INVALID` | Android, iOS | Runtime protection response is missing or has been rejected |
| `KA_CERT_VALIDATION_ERROR` | Android | Certificate invalid, invalid revocation status, invalid timestamp, invalid signing key |
| `KA_CHALLENGE_INVALID` | Android | Attestation does not match with request |
| `KA_SECURITY_LEVEL_MISMATCH` | Android | Key is not securely stored in hardware crypto module |
| `KA_KEY_NOT_GENERATED` | Android | Key has not been generated in HW crypto module |
| `KA_BOOT_STATE_UNVERIFIED` | Android | OS is not verified by manufaturer |
| `KA_PACKAGE_NAME_MISMATCH` | Android | Incorrect / invalid package name of the app installation |
| `KA_SIGNATURE_DIGEST_MISMATCH` | Android | Mismatching app signature |
| `KA_PLAUSIBILITY_DEVICE_MISMATCH` | Android | Model or device deviates from registered status quo |
| `KA_PLAUSIBILITY_VERSION_DECREASE` | Android | System, patch level or app version older than registered status quo |
| `KA_DEVICE_CLASS_MISMATCH` | Android | Model deviates from HW attestation |
| `DCAT_CERT_VALIDATION_ERROR` | iOS | Attestation invalid, missing or expired |
| `DCAT_CHALLENGE_INVALID` | iOS | Attestaion does not belong to current request |
| `DCAT_RP_ID_MISMATCH` | iOS | Incorrect app ID or dev env |
| `DCAT_ATTESTATION_COUNTER_INVALID` | iOS | Invalid counter |
| `DCAS_ASSERTION_VALIDATION_ERROR` | iOS | Signature or format invalid; stored attestation missing |
| `DCAS_CHALLENGE_INVALID` | iOS | Incorrect / invalid request |
| `DCAS_RP_ID_MISMATCH` | iOS | Incorrect app ID |
| `DCAS_ATTESTATION_COUNTER_INVALID` | iOS | Attestation count hasn't changed between requests |
| `IDP_MODEL_MISMATCH` | iOS | Model deviates from saved status quo |
| `IDP_VERSION_DECREASE` | iOS | OS or app version older than saved status quo |
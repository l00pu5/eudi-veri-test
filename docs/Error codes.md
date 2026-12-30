# User-facing error codes

## How to approach error codes from a user support perspective

1. **Determine Error Code and TraceID** - users copy&paste the required information into the contact form, email body or transmit a screenshot
2. **Watch out for related influx** - could potentially indicate a wide-spread / epidemic phenomenon; escalate immediately upon detection
3. **Look up error code** - this is to gain a rough direction & guidance on how to approach the error code
4. **No improvement / solution?** - escalate with: `error code`, `trace ID`, `time stamp`, `platform` / `OS`, `device brand & model`, `OS version` & `app version`

Please note that there's also a distinction between the production app and the sandbox, so the app variant needs to be determined & reported as well.

## Phone or app is rejected

If error codes `INVALID_BOOTLOADER_STATE`, `DEVICE_VULNERABLE_UNFIXABLE` or `ACCOUNT_REVOKED` are encountered, the app will trigger a self-wipe and will wipe its data (self-reset).

| Error Code | Root Cause | Dialog | User Advice |
| --- | --- | --- | --- |
| `OUTDATED_APP_VERSION` | App version is outdated and is no longer supported | „App-Update erforderlich“ | Update app via app store / Play Store; escalated if app version in use is already the latest one |
| `OUTDATED_OS_VERSION` | OS version is below the minimum required version | „Update deines Handys erforderlich“ | Install system update; depends on availability in accordance witzh the manufacturer's update policy; if no update can be provided: different phone required |
| `OUTDATED_PATCH_LEVEL` | Security patch level is outdated / too old (>= 7months) | „Update deines Handys erforderlich“ | Install security updates; depends on available in accordance with the mnufacturer's update policy; if no update can be provided: different phone required |
| `DEVICE_VULNERABLE_FIXABLE` | Known vulnerability, can be fixed / patched via a system update | „Update deines Handys erforderlich“ | Install system update |
| `DEVICE_VULNERABLE_UNFIXABLE` | Known vulnerability, can't be fixed | „Nutzung auf diesem Handy nicht möglich“ | Not a user-inudced fsilure; different phone required |
| `INVALID_BOOTLOADER_STATE` | Bootloader is unlocked | „Nutzung auf diesem Handy nicht möglich“ | Revert back to original system ROM & lock the bootloader afterwards |
| `ACCOUNT_REVOKED` | WI registration has been revoked; could have happened as a result of a conscious user interation (explicit revocation via the deletion key) or by the wallet provider | „d-you-Daten wurden gelöscht“ | Re-install d-you / srart first time installation after app wipe |

## wallet PIN incorrect or locked

Users have 3 attempts to provide the correct wallet PIN. upon request; counter is reset if the correct PIN has been provided, otherwise the wallet instance will be locked and is no longer usable.

| Error Code | Root Cause | Dialog | User Advice |
| --- | --- | --- | --- |
| `PIN_VERIFICATION_FAILED` | Incorrect PIN has been provided | „Falscher Code. Du hast noch x Versuche.“ | Ensure that the correct wallet PIN has been used (user has set the PIN during PID onboarding) |
| `ACCOUNT_LOCKED` | PIN has been entered incorrectly 3 times | Android: „Dein Digitaler Ausweis ist gesperrt“ | PID needs to be onboarded again + new wallet PIN needs to be set |
| `PIN_SESSION_TOKEN_VERIFICATION_FAILURE` | PIN entry session has expired / entry took too long | Generic error dialogue | Retry and enter PIN again |
| `PIN_KEY_DERIVATION_FAILED`, `PIN_SESSION_TOKEN_DECRYPTION_FAILED` | Unable to process code or backend response | Generic error dialogue | Restarts the app and re-try; escalate if error persists |

iOS: if "Incorrect code" is shown, even though the user is certain to have used the correct PIN, we could also be talking about a backend-related topic.

## Temporary issues

In general, a retry is recommended in these cases, provided the underlying conditions have changed and can be ruled out.

| Fehlercode | Ursache | Rat an den User |
| --- | --- | --- |
| `NO_INTERNET`, `WALLET_NO_NETWORK` | Phone is offline / network connection is disrupted / bad reception | Check internet connectivity, retry once connectivity is restored |
| `INTERMITTENT_NETWORK` | Connection too slow / intermittently disrupted | Retry, switch network or connectivity type |
| `RATE_LIMITED` | Too many requests within a short time span | Wait for a moment before trying again (mandated waiting time might be shown on the error dialog) |
| `CHALLENGE_EXPIRED` | Wallet response took too long | Try again, potnetially with a more stable internet connection or via a different connectivity type |
| `MDVM_TOKEN_EXPIRED` | Device attestation expired during the request | Try again |
| `DB_UNAVAILABLE` | Backend DB not available | Try again later; escalate if problem persists |
| `HSM_UNAVAILABLE` / `SERVER_UNAVAILABLE` | HSM not available | Try again later; escalate if problem persists |
| `INTERNAL_SERVER_ERROR` | Unexpected backend error | Try again later; escalate if problem persists |

## Device registration or key issues

First, restart the app. If the problem persists, a re-installation of the app (or clearing app data & cache) could be required. This implies that all credentials need to be issues into the wallet again.

| Error Code | Root Cause | User Advice |
| --- | --- | --- |
| `ACCOUNT_NOT_FOUND` | Device registration is unknown | Re-install d-you / clear app data & cache; escalate if problem is seen on a larger scale (unless this is an announced / expected effect) |
| `MDVM_KEY_NOT_FOUND`, `ACCOUNT_NOT_FOUND_LOCALLY`, `WB_ACCOUNT_UNKNOWN` | Registration is missing from local app state | Re-install d-you / clear app data & cache |
| `WALLET_REGISTRATION_STORAGE_ERROR` | Unable to store registration state | Check free storage on the phone, re-try |
| `WALLET_REGISTRATION_REVOCATION_CODE_DECRYPTION_ERROR` | App coukd not decode the deletion key | Re-install / clear app data & cache; escalate if problem persists |
| `KEY_ALREADY_REGISTERED` | Device key is already registered | Restart the app; escalate if problem persists |
| `ACCOUNT_EXPIRED` | Digital ID account is tied to expired key in backend | Delete PID and add it again |
| `ACCOUNT_INTEGRITY_FAILURE` | Digital ID account could not pass the authenticity check in the backend | Delete PID and add it again; escalate if problem persists or occurs on a larger scale |
| `WRAPPED_PRVK_VERIFICATION_FAILURE` | PID key not accepted by backend | Delete PID and add it again afterwards |
| `PIN_ALREADY_INITIALIZED`, `PIN_NOT_INITIALIZED` | App & backend state diverge from each other / not in sync | Escalate |

## Technical / protocol-level errors

Usually not fixable by users. Please ensure that the app is updated to the latest available version, retry and escalate if the problem persists.

| Error Code | Root Cause |
| --- | --- |
| `SIGNATURE_VERIFICATION_FAILURE` | Request signature does not match with the registered key |
| `CHALLENGE_VERIFICATION_FAILURE` | Request nonce is invalid or does not belong to the current session |
| `MDVM_TOKEN_VERIFICATION_FAILURE` | Device attestation is invalid or does not belong to the request |
| `WRONG_CONTENT_DIGEST` | Request content does not match with its checksum; could be VPN- or proxy-induced |
| `CONTENT_LENGTH_EXCEEDED` | Request body is too large and exceeds the maximum allowed content length |
| `BAD_REQUEST` | Request is invalid or incomplete / incorrect structure |
| `MALFORMED_KEY`, `MALFORMED_ENC_PUB_KEY`, `MALFORMED_WIA_PUB_KEY`, `MALFORMED_PIN_PUB_KEY`, `MALFORMED_DATA_HASH` | Key or checksum has been provided in an incorrect / invalid format |
| `UNKNOWN_ENCRYPTION_KID` | Unknown encryption key has been used |
| `SKIP_INTEGRITY_CHECKS_NOT_ALLOWED` | Attempt to skip integrity checks has been detected |
| `UNKNOWN` | Misc error |

## PID onboarding

| Error Code | Root Cause | User Advice |
| --- | --- | --- |
| `EID_CARD_DEACTIVATED`, `Connect_Card_Eid_Inactive` | Online function of eID card is inactive | Activate via Bürgeramt |
| `EID_PUK_INOPERATIVE`, `Reset_Retry_Counter_Puk_Inoperative` | eID PUK has been exhausted | Reset PIN via Bürgeramt |
| `EID_CARD_UNREADABLE` | eID card could not be read properly | Remove phone cover, hold card steadily, keep in proximity of NFC reader, don't remove card prematurely |
| `EID_AUTHENTICATION_FAILED`, `EID_AUTHENTICATION_START_FAILED` | eID authentication failed to initiate | Try again |
| `EID_CHANGE_PIN_FAILED` | Card PIN could not be set / changed | Try again |
| `EID_CERTIFICATE_MISSING`, `EID_INTERNAL_ERROR`, `EID_WRAPPER_ERROR`, `EID_SDK_START_FAILED`, `EID_BAD_STATE_…` | Error in embedded AusweisApp module | Restart app, try again; escalate if problem persists |
| `ISSUANCE_FAILED` | Issuance has failed | Try again later; escalate if problem persists or is encountered on a larger scale |
| `NO_PID_CONFIG_ADVERTISED`, `PID_CONFIG_RESOLVE_FAILED` | Issuing servince is not offering a suitable credential config, or config cannot be retrieved | Try again later; escalate if problem persists or is encountered on a larger scale |
| `ISSUANCE_INTERRUPTED` | Crednetial issuance has been interrupted unexpectedly | Start the issuance process again from the beginning (by scanning the credential offer QR code again or access the link again) |
| `EID_ACCESS_RIGHTS_MISSING` | Service or certificate error | Escalate |
| `EID_OPTIONAL_RIGHTS_NOT_DROPPED` | Service or certificate error | Escalate |
| `EID_REDIRECT_MISSING` | Service or certificate error | Escalate |
| `Get_TcToken_Client_Error` | Service or certificate error | Escalate |
| `Get_TcToken_Empty_Data` | Service or certifictae error | Escalate |
| `Certificate_Check_Failed_[...]` | Service or certificate error | Escalate |
| `Pre_Verification_No_Test_Environment` | Service or certificate error | Escalate |
| `Establish_Pace_Channel_Unknown_Password_Id` | Service or certificate error | Escalate |
| `Process_Certificates_From_Eac2_Cvc_Chain_Missing` | Service or certificate error | Escalate |
| `Did_Authenticate_Eac2_Invalid_Cvc_Chain`| Service or certificate error | Escalate |
| `Generic_Send_Receive_Paos_Unhandled` | Service or certificate error | Escalate |
| `Generic_Send_Receive_Paos_Unknown` | Service or certificate error | Escalate |
| `Generic_Send_Receive_Paos_Unexpected` | Service or certificate error | Escalate |
| `Generic_Send_Receive_Tls_Error` | Service or certificate error | Esclaate |
| `Generic_Send_Receive_Client_Error` | Service or certificate error | Escalate |
| `Generic_Send_Receive_Invalid_Ephemeral_Key_Length` | Service or certificate error | Escalate |
| `Generic_Send_Receive_Certificate_Error` | Service or certificate error | Escalate |
| `Check_Refresh_Address_Client_Error` | Service or certificate error | Escalate |
| `Check_Refresh_Address_Invalid_Http_Response` | Service or certificate error | Escalate |
| `Check_Refresh_Address_Empty` | Service or certificate error | Escalate |
| `Check_Refresh_Address_Invalid_Url` | Service or certificate error | Escalate |
| `Check_Refresh_Address_No_Https_Scheme` | Service or certificate error | Escalate |
| `Check_Refresh_Address_Unsupported_Certificate` | Service or certificate error | Escalate |
| `Check_Refresh_Address_Hash_Missing_In_Certificate` | Service or certificate error | Escalate |
| `Check_Refresh_Address_Invalid_Ephemeral_Key_Length` | Service or certificate error | Escalate |
| `Check_Refresh_Address_Fetch_Certificate_Error` | Service or certificate error | Escalate |
| `Parse_TcToken_[...]` | Service or certificate error | Escalate |
| `Get_TcToken_Invalid_[...]` | Service or certificate error | Escalate |
| `Pre_Verification_Invalid_[...]` | Service or certificate error | Escalate |
| `Extract_Cvcs_From_Eac1_[...]` | Service or certificate error | Escalate |
| `Start_Paos_Response_[...]` | Service or certificate error | Escalate |
| `Check_Refresh_Address_Fatal_Tls_Error_[...]` | Service or certificate error | Escalate |

## Presentation requests / RP-related errors

Root cause is usually located on the RP's side (logic errors, verification issues, malformed or otherwise improper requests) and can presumably only be reolved on that end. Very likely not a user error.

| Error Code (Android) | Error Code (iOS) | Root Cause | User Advice |
| --- | --- | --- | --- |
| `RELYING_PARTY_INVALID_REQUEST`, `RELYING_PARTY_RESPONSE_ENCRYPTION_REQUIRED`, `RELYING_PARTY_OTHER` | `invalid_request`, `invalid_client`, `invalid_scope`, `invalid_transaction_data`, `invalid_request_uri_method`, `vp_formats_not_supported`, `invalidQueryResolution`, `notSecuredRequest`, `responseEncryptionMissing` | Invalid / malformed / unencrypted request | Re-try; inform service if problem persists |
| `RELYING_PARTY_REJECTED` | `internalError` | Service has received the wallet response but rejectec | Contact service
| `RELYING_PARTY_UNREACHABLE` | - | Backend / RP host not reachable | Try again later; if problem persists, inform service
| `WALLET_MISSING_UNLOCK_DATA`, `WALLET_OTHER` | `storageError`, `fileAccessError`, `unsupportedAlgorithm`, `invalidStatusToken`, `wallet_unavailable` | App error | Restart app; escalate if problem persists
| no code | `internalError` or similar | Misc error | Re-try, escalate of problem persists

On iOS, the error code can be supplemented with a suffix after a dot (`.`), e.g. `invalid_request.missingNonce`. This suffix is essential to determine the root cause or zoom in on the potential root cause.

## Error dialogs without error code

| Hint | Root Cause | User Advice |
| --- | --- | --- |
| „Die Anfrage wurde zu deiner Sicherheit abgelehnt“ | Overasking or RP request contains invalid certificates | Contact service |
| „Du benötigst einen gültigen Nachweis“ | Request can't be fulfilled since the required credential(s) is/are not stored in the wallet | Ensure that the credentials are available |

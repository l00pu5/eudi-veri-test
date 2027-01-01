# d-you - user support error handling & troubleshooting

This document is an attempt to provide guidance on how to approach error message / error codes / error situations within or in conjunction with the d-you app, focusing on the following aspects:
- how to approach situations from a troubleshooting perspective
- how to assess situations
- how to gather details that help from an investigative POV / what details to watch out for / what details to gather

**Contents**

- [1. Quick start](#1-quick-start)
  - [1.1 Rules that prevent wrong advice](#11-rules-that-prevent-wrong-advice)
  - [1.2 What to ask the user](#12-what-to-ask-the-user)
- [2. What the user sees](#2-what-the-user-sees)
  - [2.1 Where to find the error code](#21-where-to-find-the-error-code)
  - [2.2 Diagnostic report](#22-diagnostic-report)
  - [2.3 What deletes data](#23-what-deletes-data)
- [3. Find an error](#3-find-an-error)
  - [3.1 By message title](#31-by-message-title)
  - [3.2 By error code family](#32-by-error-code-family)
- [4. Standard procedures](#4-standard-procedures)
  - [P1. Fix the NFC read](#p1-fix-the-nfc-read)
  - [P2. Fix the connection](#p2-fix-the-connection)
  - [P3. Check date and time](#p3-check-date-and-time)
  - [P4. Start the process again](#p4-start-the-process-again)
  - [P5. Cross-check with the AusweisApp](#p5-cross-check-with-the-ausweisapp)
  - [P6. Activate the online ID function or get a new card PIN](#p6-activate-the-online-id-function-or-get-a-new-card-pin)
  - [P7. Delete and re-add the Digital ID](#p7-delete-and-re-add-the-digital-id)
  - [P8. Reset d-you](#p8-reset-d-you)
  - [P9. Escalate](#p9-escalate)
- [5. Connection and server errors](#5-connection-and-server-errors)
  - [5.1 Messages](#51-messages)
  - [5.2 Temporary server error codes](#52-temporary-server-error-codes)
  - [5.3 Technical and protocol error codes](#53-technical-and-protocol-error-codes)
- [6. App start, registration and keys](#6-app-start-registration-and-keys)
  - [6.1 Messages at app start](#61-messages-at-app-start)
  - [6.2 Registration and key error codes](#62-registration-and-key-error-codes)
- [7. Blocking screens and device checks](#7-blocking-screens-and-device-checks)
  - [7.1 Overview](#71-overview)
  - [7.2 App or phone update required](#72-app-or-phone-update-required)
  - [7.3 DEVICE\_VULNERABLE\_UNFIXABLE](#73-device_vulnerable_unfixable)
  - [7.4 INVALID\_BOOTLOADER\_STATE](#74-invalid_bootloader_state)
  - [7.5 SECURITY\_VIOLATION](#75-security_violation)
  - [7.6 ACCOUNT\_REVOKED: d-you data has been deleted](#76-account_revoked-d-you-data-has-been-deleted)
  - [7.7 Screen lock and closing of the app](#77-screen-lock-and-closing-of-the-app)
- [8. Adding the Digital ID](#8-adding-the-digital-id)
  - [8.1 Four codes that are often confused](#81-four-codes-that-are-often-confused)
  - [8.2 Card PIN, CAN and PUK messages](#82-card-pin-can-and-puk-messages)
  - [8.3 Card scan messages](#83-card-scan-messages)
  - [8.4 What iOS shows instead](#84-what-ios-shows-instead)
  - [8.5 Reading AusweisApp SDK error codes](#85-reading-ausweisapp-sdk-error-codes)
  - [8.6 SDK error codes the user can usually resolve](#86-sdk-error-codes-the-user-can-usually-resolve)
  - [8.7 SDK error codes caused by the service, its certificates or the protocol](#87-sdk-error-codes-caused-by-the-service-its-certificates-or-the-protocol)
  - [8.8 SDK error codes not expected in d-you](#88-sdk-error-codes-not-expected-in-d-you)
  - [8.9 Error codes of the Android app (EID\_…)](#89-error-codes-of-the-android-app-eid_)
  - [8.10 Issuance by the server](#810-issuance-by-the-server)
- [9. Digital ID code and renewal](#9-digital-id-code-and-renewal)
- [10. Adding other credentials](#10-adding-other-credentials)
- [11. Sharing data with a service](#11-sharing-data-with-a-service)
  - [11.1 Messages](#111-messages)
  - [11.2 iOS error codes](#112-ios-error-codes)
  - [11.3 What the activity log says](#113-what-the-activity-log-says)
- [12. Deleting, and problems without a message](#12-deleting-and-problems-without-a-message)
- [13. Second level](#13-second-level)
  - [13.1 Tools and their limits](#131-tools-and-their-limits)
  - [13.2 Tracing a case](#132-tracing-a-case)
  - [13.3 Block list cases (DEVICE\_VULNERABLE\_UNFIXABLE)](#133-block-list-cases-device_vulnerable_unfixable)
  - [13.4 Internal error codes behind SECURITY\_VIOLATION](#134-internal-error-codes-behind-security_violation)
  - [13.5 Internal error codes behind the other device check error codes](#135-internal-error-codes-behind-the-other-device-check-error-codes)
- [14. Reply templates](#14-reply-templates) (*to be refined / only rough suggestions*)

## 1. Quick start

1. **Get the exact error code and Trace ID** - copied or as a screenshot. If there is no error code, use the title and text of the message ([section 3](#3-find-an-error)).
2. **Check how many users are affected** - if the same situation or error is being reported from several users in a short time, we could be dealing with an incident / a larger-scale disruption of services. Escalate accordingly ([P9](#p9-escalate))
3. **Search this guide for the error code** - (Ctrl+F or Cmd+F); if it is not listed, use the error code families in [section 3](#3-find-an-error)
4. **Follow the linked procedure** - P1 - P9 in [section 4](#4-standard-procedures)
5. **No improvement?** - escalate with complete details ([P9](#p9-escalate))

### 1.1 Rules that prevent wrong advice

- **Never suggest reinstalling as a first step** - this should be a last resort, unless specifically called for by the respective situation at hand; this suggestion will delete all credentials and will require the user to add all credentials afterwards again ([P8](#p8-reset-d-you))
- **Ask for the error code before anything is closed or deleted** - error code, Trace ID and logs are often gone afterwards; users should also be encounraged to send the diagnostic data via the button on the error dialog (if present or the respective situation even triggers a traditional error dialog)
- **“You’re offline” does not always prove a network problem** - VPN, firewall, certificate and server faults look the same
- **A wrong card PIN, CAN or PUK is not an error code** - the app simply asks again until the PIN type is exhausted
- **Three different error codes share the title “d-you can’t be used on this phone”** - only the speciifc error code shows what helps
- **Do not blame the user** - many error codes come from the service, the certificates or the phone model.

### 1.2 What to ask the user

The full list of aspects/details to capture can be found in [P9](#p9-escalate). Start with these five questions:

1. Which error code (and Trace ID) are shown? If none, what exactly do the title and the text say?
2. When did it happen, and at which step?
3. Which phone model, OS version and app version? Production app or sandbox?
4. Wi-Fi, mobile data, company (or otherwise potentially restricted) network or VPN? (may also include hotel, airport, public networks)
5. Does it happen every time, and what has been tried so far?

> ⚠️ **Never ask for** card PIN, one-time PIN, CAN, PUK, Digital ID code, deletion key or photos of the ID card. If a user sends any of these, do not repeat or forward them. Advise the user to change an exposed PIN.

## 2. What the user sees

### 2.1 Where to find the error code

| Situation | Android | iOS |
| --- | --- | --- |
| Error dialog | Expand *Technical error details*, then click on *Copy error code and ID* | Expand *Technical error details* |
| Blocking screen over the whole app | Below the explanatory text; the user may have to scroll down (depends on text length, screen size, density) | Below the text; not shown for a revoked wallet |
| Generic full-screen hint dialog | Only contains explanatory text, no error code and/or Trace ID | Follow the hints that the explanatory text provides |
| Failed ID card scan | “Scanning failed” shows no error code and no Trace ID | No AusweisApp SDK error codes at all, see [8.4](#84-what-ios-shows-instead) |
| Connection errors | Usually no error code and no Trace ID | Usually no error code |

### 2.2 Diagnostic report

Some error dialogs offer *Send diagnostic report*. It contains the app logs of the **last 5 minutes** and is sent only if the user taps the button (and therefore consciously consents). Once the dialog is dismissed or the app is closed, the logs are lost and can't be retained or be retroactively restored.

- Ask the user to send it straight away, with a working internet connection.
- The button appears only if the error has a Trace ID, and only once per Trace ID.
- If required, user can be asked to reproduce the error once again in order to be able to send the diagnostic report
- The contents of the logs are redacted, PII and other relevant data markers are redacted / removed from the logs prior to upload
- Only error-relevant prints are considered for the upload; if no errors are logged, nothing will be uploaded (despite the fact that a trace ID might be present)

Especially the last items requires a closer look at the error message & the circumstances and exact sequence under which it occurs.

### 2.3 What deletes data

Deleted credentials cannot be restored, and there is currently no possibility to back up credentials that were previously stored in the respective wallet instance. The respective error-induced deletion events protect the user’s data.

| Trigger | What is deleted |
| --- | --- |
| `DEVICE_VULNERABLE_UNFIXABLE`, `INVALID_BOOTLOADER_STATE`, `SECURITY_VIOLATION` | All credentials and activities |
| `ACCOUNT_REVOKED`, including use of the deletion key | All credentials and activities |
| Screen lock of the phone removed | All credentials and activities |
| Notice “Clearing app data; please restart.” | All credentials and activities |
| Uninstalling d-you or clearing its app data | All credentials and activities |
| Digital ID deleted by the user | The Digital ID only |
| Digital ID set up on a third phone | The oldest instance of the Digital ID, on the phone where it is stored |

If the Digital ID is revoked (e.g. by instantiating >2 PIDs, which will affect the oldest PID that was previously issued, or the oldest than [n-2] PIDs that were issued in general), it's important to know that the PID is not automatically deleted from the respective phone(s) and still be used during presentation sessions. However, due to the fact the PID's revocation status will change behind the scenes, the validation checks on the RP's side will fail subsequently since the TSL status bit is flipped accordingly.

`OUTDATED_APP_VERSION`, `OUTDATED_OS_VERSION` and `OUTDATED_PATCH_LEVEL` block the app but delete nothing.
The credentials will remain stored and will remain valid, i.e. won't be automatically deleted on the respective phone. They can be used again as soon that the phone and/or the app has been updated accordingly to allow the app to run again properly.

## 3. Find an error

### 3.1 By message title

| English title | German title | Go to |
| --- | --- | --- |
| Something went wrong | Etwas ist schiefgelaufen | By error code. No error code: [6.1](#61-messages-at-app-start), [8.3](#83-card-scan-messages), [9](#9-digital-id-error-code-and-renewal) and [11.1](#111-messages) |
| Oops! Something went wrong | Oops! Es ist ein Fehler aufgetreten | [10](#10-adding-other-credentials), [12](#12-deleting-and-problems-without-a-message); ask for the second line |
| You’re offline | Du bist offline | [5.1](#51-messages) |
| That took too long | Das hat zu lange gedauert | [5.1](#51-messages); adding the Digital ID [8.4](#84-what-ios-shows-instead), [8.10](#810-issuance-by-the-server); sharing [11.1](#111-messages) |
| The server is busy right now | Der Server ist zurzeit ausgelastet | [5.1](#51-messages) |
| Server can’t be reached | Server nicht erreichbar | [11.1](#111-messages) |
| Please be patient | Bitte hab etwas Geduld | [5.1](#51-messages) |
| App update required | App-Update erforderlich | [7.2](#72-app-or-phone-update-required) |
| Phone update required | Update deines Handys erforderlich | [7.2](#72-app-or-phone-update-required) |
| d-you can’t be used on this phone | Nutzung auf diesem Handy nicht möglich | [7.1](#71-overview), then by error code |
| d-you data has been deleted | d-you-Daten wurden gelöscht | [7.6](#76-account_revoked-d-you-data-has-been-deleted) |
| Your phone has no screen lock | Dein Handy hat keine Bildschirmsperre eingerichtet | [7.7](#77-screen-lock-and-closing-of-the-app) |
| Clearing app data; please restart. | Nutzerdaten gelöscht, bitte App neu starten. | [7.7](#77-screen-lock-and-closing-of-the-app) |
| Confirm it’s you | Bestätige, dass du es bist | [7.7](#77-screen-lock-and-closing-of-the-app) |
| NFC is turned off | Deine NFC-Funktion ist ausgeschaltet | [8.3](#83-card-scan-messages) |
| Ready to scan again | Bereit zum erneuten Scannen | [8.3](#83-card-scan-messages) |
| Scanning failed | Scannen fehlgeschlagen | [8.3](#83-card-scan-messages) |
| PIN paused: Enter your CAN to continue | PIN pausiert: Gib deine CAN ein, um fortzufahren | [8.2](#82-card-pin-can-and-puk-messages) |
| Last try: Enter your card PIN | Noch ein Versuch: Gib deine Karten-PIN ein | [8.2](#82-card-pin-can-and-puk-messages) |
| PIN blocked: Unlock it in the AusweisApp | PIN blockiert: Schalte sie in der AusweisApp frei | [8.2](#82-card-pin-can-and-puk-messages) |
| Incorrect code. You have 2 more tries. | Falscher Code. Du hast noch 2 Versuche. | Card PIN [8.2](#82-card-pin-can-and-puk-messages), Digital ID code [9](#9-digital-id-code-and-renewal) |
| Digital ID code entered incorrectly several times | Digitaler-Ausweis-Code mehrmals falsch eingegeben | [9](#9-digital-id-code-and-renewal) |
| Your Digital ID is locked | Dein Digitaler Ausweis ist gesperrt | [9](#9-digital-id-code-and-renewal) |
| Issuance interrupted | Ausstellung abgebrochen | [10](#10-adding-other-credentials) |
| Unsupported Deferred Credential | N/A | [10](#10-adding-other-credentials) |
| This request was rejected to protect you | Die Anfrage wurde zu deiner Sicherheit abgelehnt | [11.1](#111-messages) |
| The service rejected the verification | Der Dienst hat die Verifizierung abgelehnt | [11.1](#111-messages) |
| You need a valid credential to continue | Du benötigst einen gültigen Nachweis, um fortzufahren | [11.1](#111-messages) |
| You need a valid Digital ID to continue | Du benötigst einen gültigen Digitalen Ausweis, um fortzufahren | [11.1](#111-messages) |

### 3.2 By error code family or group

The error code prefix may reveal or at least give an approximate clue what direction an error might be coming from originally.
Look up the respective error code or related document section to get more details on the potential root cause and how to generally approach the respective error code.

| Error code prefix | Origin | Go to |
| --- | --- | --- |
| `OUTDATED_…`, `DEVICE_VULNERABLE_…`, `INVALID_BOOTLOADER_STATE`, `SECURITY_VIOLATION`, `ACCOUNT_REVOKED` | Device check | [7](#7-blocking-screens-and-device-checks) |
| `PIN_…`, `ACCOUNT_LOCKED` | Digital ID code | [9](#9-digital-id-code-and-renewal); `PIN_…_INITIALIZED` in [6.2](#62-registration-and-key-error-codes) |
| `ACCOUNT_…` (others), `WB_…`, `WALLET_REGISTRATION_…`, `KEY_ALREADY_REGISTERED`, `MDVM_KEY_NOT_FOUND`, `WRAPPED_PRVK_…` | Registration and keys | [6.2](#62-registration-and-key-codes) |
| `…_UNAVAILABLE`, `…_EXPIRED`, `INTERNAL_SERVER_ERROR` | Temporary server fault | [5.2](#52-temporary-server-codes); `ACCOUNT_EXPIRED` in [6.2](#62-registration-and-key-codes) |
| `…_VERIFICATION_FAILURE`, `MALFORMED_…`, `BAD_REQUEST`, `WRONG_CONTENT_DIGEST` | Protocol between app and backend | [5.3](#53-technical-and-protocol-codes) |
| `EID_…` | ID card scan in the Android app | [8.9](#89-error-codes-of-the-android-app-eid_) |
| Mixed case, for example `Card_Removed` | AusweisApp SDK | [8.5](#85-reading-ausweisapp-sdk-error-codes) |
| `ISSUANCE_…`, `…PID_CONFIG_…` | Issuance | [8.10](#810-issuance-by-the-server), [10](#10-adding-other-credentials) |
| `RELYING_PARTY_…`, `INTERMITTENT_…`, `WALLET_OTHER`, `WALLET_MISSING_…`, `WALLET_NO_NETWORK` | Sharing data (Android) | [11.1](#111-messages) |
| Lower case, for example `invalid_request.missingNonce` | Sharing data / presentation requests (iOS) | [11.2](#112-ios-error-codes) |
| `KA_…`, `DCAT_…`, `DCAS_…`, `IDP_…`, `RASP_…`, `DV_…` | Internal error codes, visible only in the trace | [13.4](#134-internal-error-codes-behind-security_violation), [13.5](#135-internal-error-codes-behind-the-other-device-check-error-codes) |

**Unknown error code?** - backend may send error codes that the app passes through. They might be temporary: [P4](#p4-start-the-process-again) once, then escalate (see [P9](#p9-escalate)) with the exact wording of the error, including the error code that is being displayed.

## 4. Standard procedures

This section lists nine procedures (P1 to P9) that cover almost every case. They run from harmless to drastic in terms of how "invasive" the respective procedure is impacting the wallet and the data stored within: only P7 and P8 delete data (implying that users would have to obtain the lost credentials again).

### P1. Fix the NFC read

1. Check that NFC is switched on (Android: quick settings).
2. Remove the phone case, magnetic mounts and any other cards near the phone. In other words: additional protection layers will increase the distance between the eID card and the phone's NFC reader, whereas it needs to be considered that the NFC reader can only read the eID in very close proximity, so the distance between these 2 actors needs to be reduced as much as possible to guarantee proper communication.
3. Charge the phone to a sufficient degree and turn off battery saver.
4. Place the ID card on a **non-metallic, non-conductive** surface or hold it firmly against the phone manually.
5. Hold the phone against the card. On Android, the scan sheet says whether the top, middle or bottom of the phone must touch it. If the card is not found, move it in small steps. If in doubt, consult the phone's manual or the manufacturer specification to pinpoint where the NFC reader is physically located. On iPhones (incl. the iPhone Duo), the NFC reader is part of the camera assembly, so holding the eID card against the camera module will usually work.
6. Once reading starts, **do not move the phone or card** until the app confirms success. This takes about 10 seconds, potentially less.
7. Try up to three times, then restart the phone and try once more.
8. If it still fails, continue with P5.

Deoending on the individual UI behavior of some phones, please ensure that NFC is enabled *before* d-you is being launched in order to avoid situations where a propagation delay enables the NFC functionality later than expected or later than indicated in the UI.

Background: the phone powers the chip in the card. A poor position, a weak NFC field or a conductive surface interrupts that power. Some cards need more power at first, so another phone may work more reliably or yield slightly different results, depending on hardware capabilities and design features that may impact the NFC reader performance.

Please also ensure that a correct and compatible eID card is presented to the NFC reader.
Currently, if e.g. a passport is presented instead of an eID / eAT card, the scan process will never finish.

### P2. Fix the connection

1. Turn off flight mode and switch between Wi-Fi and mobile data.
2. Turn off VPN, proxy, ad blockers, private DNS and security apps that filter traffic.
3. On public Wi-Fi, complete the login page in the browser (captive portal). Better still, leave company, school, hotel and guest networks, which may block, inspect or alter encrypted traffic.
4. Open `https://www.ausweisapp.bund.de` in the browser on the same network to confirm that the connection works.
5. Check date and time (P3).
6. Try again.

On company-managed phones, the company’s IT department has to change proxy or VPN settings. Never advise users to bypass a certificate warning, if a corresponding warning is presented at any stage.

### P3. Check date and time

Set date, time and time zone to **automatic** in the phone settings and - to be on the safe side - enforce another date & time synd, then restart d-you. A wrong clock causes three different errors:

- Valid certificates may either look expired or not yet valid (depending on the actual direction of the time skew / deviatoon), so connections and the ID card reading attempts may fail.
- If the clock is off by a certain amount in either direction, the app rejects signed server replies and shows `UNKNOWN`.
- Even a few seconds of clock time skew / deviation can make the device check fail with `SECURITY_VIOLATION`.

Please note that minimal time deviations may already cause errors, even if the deviation is small enough to slip past a quick glance.

### P4. Start the process again

1. Cancel and return to the overview / home screen / dashboard.
2. Close the app completely and reopen it.
3. Start the process again and finish it without long pauses. For the Digital ID, have the card and PIN ready.

Background: each attempt uses its own time-limited request. An old request cannot be continued and may have already expired in the background thereby causing problems or triggering error messages, but a new attempt creates a new one.

Please ensure to close the app completely, i.e. dimissing it from memory by closing it e.g. via the app drawer. This is to ensure that no remnant UI state is being inherited over to the new attempt, which may impact results or trigger additional / new / different issues. It's strongly advised to always start new attempts from scratch, with a clean slate.

### P5. Cross-check with the AusweisApp

This is the fastest way to separate a card or phone problem from a d-you or service problem. The user installs the official AusweisApp on the **same phone** and runs *Check device and ID card*. Then they run *See my personal data* with the **same card**.
Since the AusweisApp is using same facilities and hardware capabilities, results should be comparable, which allows for a decent situation assessment as to what direction a problem might be originating from.

| Result in the AusweisApp | Conclusion | Next step |
| --- | --- | --- |
| Both work | Card, phone, PIN and online ID function are fine | d-you or PID Provider: P9 |
| Device check fails | Phone or card position | P1, then try another phone (if available) |
| Fails on several phones | Card probably defective | Issuing authority / referral to Bürgeramt |
| Online ID function reported as inactive | Function is switched off | P6 / referral to Bügeramt |
| Works on mobile data, not on Wi-Fi | Network filtering / network data alteration | P2 |

### P6. Activate the online ID function or get a new card PIN

| Option | For whom | Notes |
| --- | --- | --- |
| Citizens’ office (*Bürgeramt*) | German ID card, eID card for EU citizens | In person. Search at `https://servicesuche.bund.de` |
| Immigration office (*Ausländerbehörde*) | Residence permit | In person. The only option for residence permits |
| [PIN reset letter](https://www.pin-ruecksetzbrief-bestellen.de) | German ID card and eID card only, age 16 or over, registered address in Germany | Also activates the online ID function. Needs the AusweisApp and the CAN. Delivered by POSTIDENT to the registered address, usually within seven working days. The activation code is valid for 90 days |

> ⚠️ **Warn the user before mentioning the reset letter.** Ordering it immediately invalidates the current PIN and switches off the online ID function. The order cannot be cancelled. Preferably never suggest it to someone who knows their PIN. Supplemental to this document, please verify & check that the service is currently still available and follow current communication & usage guidelines.

### P7. Delete and re-add the Digital ID

This removes only the Digital ID. Other credentials and the activities linked to them stay in d-you.

1. **Before deleting**, check that the user has the eID card, knows the 6-digit card PIN and has the online ID function switched on. If not, start with P6.
2. Open the Digital ID in the overview and delete it there. This requires an active internet connection (otherwise, the error message "you are offline" or error code `NO_INTERNET` will be presented).
3. Add the Digital ID again and set a new Digital ID code.

A Digital ID can be active on two phones at a time. Setting up a third PID (or beyond) one invalidates the oldest PID respectively (n-2, depending on the qty of PID instances that have been issued beyond 2).

### P8. Reset d-you

> ⚠️ **This deletes all credentials and activities on the phone. There is no backup or general way to restore any information past this point!** Use it only where this guide says so, and only after P4 has failed.

1. Save the error code and Trace ID first. The case and the origin of the respective error can hardly be traced back afterwards once this info is lost.
2. Tell the user what they will lose, to what extend and what consequences will result from it. Every credential has to be requested again from its respective issuer. Adding the Digital ID requires the eID card and its card PIN (which needs to be known by its holder).
3. Android: clear app data and cache in the phone settings, or uninstall and re-install d-you subsequently. iOS: uninstall d-you and re-install it afterwards.
4. Install the current version from Google Play Store or the Apple App Store and start the setup process again.

Background: a reset registers the phone (=it's individual wallet installation) as a new wallet. The previous registration cannot be recovered anymore at this point, which is why this step should never be taken lightly or be the first choice, unless there are very specific reasons to proceed in that regard. The consequences for the user are not to be taken lightly.

### P9. Escalate

First level hands the case to second level with preferably **all** details below. Second level assesses the nature of the case and finds / addresses the corresponding owner.

- Error code and Trace ID, copied or as a screenshot
- Exact title and text of the message
- Date, time and time zone of the error
- Phone brand, model and exact model number
- OS version; on Android also the date of the security update
- App version, variant (production or sandbox) and where it was obtained/installed from
- The step at which the error ocurred, or the specific sequence after which the error has been reproduced: start, adding the Digital ID, adding another credential, sharing data, deleting, or running in the background
- Name and web address of the service or issuer, if one is involved
- Network type: Wi-Fi, mobile data, company network or VPN; result on a second network and/or different connectivity type
- What was already tried, including the result of P5
- Earlier messages, and whether it happens once or every time
- Number of affected users and first occurrence
- Whether a diagnostic report was sent (and if so, to which trace ID it has been coupled)

| Owner | Responsible for |
| --- | --- |
| **PID Provider** (Bundesdruckerei) | eID server, its certificates and the issuance of the Digital ID |
| **Operations** | Wallet backend: outages, accounts, device check, trace lookup |
| **App team** | Errors inside the app or the embedded AusweisApp SDK. The app team contacts the SDK vendor (Governikus) if needed |
| **Security team** | `SECURITY_VIOLATION` without a harmless explanation |
| **Service or issuer** | Their own requests and offers |

If several users are reporting the same issue within a short period of time, escalate at once and do not troubleshoot individual phones.
These conditions could potentially indicate an incident / a wider-spread outage with (semi-)epidemic proportions that requires immediate action to limit the spread.

The likelihood of several users reporting the respective behavior within a short period of time depends on the respective service and its popularity in terms of usage count per time unit, which is making the `time window` component volatile to some degree and needs to be judged with an adequate level of relativity.

## 5. Connection and server errors

These errors look the same in every part of the app. Most are of temporary nature and don't require any form of reset or manual intervention.

### 5.1 Messages

| Message | When it appears | What to do | Notes for support |
| --- | --- | --- | --- |
| **You’re offline** (*Du bist offline*), `NO_INTERNET`, `WALLET_NO_NETWORK` | The phone reports no internet, **or** any request fails to connect: DNS, Wi-Fi login page / captive portal, VPN, firewall, ad blocker, rejected server certificate, refused connection, proxy settings | [P2](#p2-fix-the-connection), then *Try again* | Being online by definition does not necessarily rule this out. Usually shown without code or Trace ID. If many users report it at once, suspect the respective server or its certificate |
| **That took too long** (*Das hat zu lange gedauert*), `INTERMITTENT_NETWORK` | No answer within 30 seconds, HTTP 408, or an expired session | *Try again*, better / more stable / faster network, [P4](#p4-start-the-process-again) | Usually without an error code. **On iOS this message also covers server and certificate faults** while adding the Digital ID, see [section 8](#8-adding-the-digital-id) |
| **The server is busy right now** (*Der Server ist zurzeit ausgelastet*), `RATE_LIMITED`, `INTERMITTENT_RATE_LIMITED` | The server limits requests (HTTP 429) and (optionally) names a waiting time of up to 1 hour | Wait for the countdown to finish / wait for the indicated waiting time window to expire | Restarting the app does not shorten the waiting time |
| **Please be patient** (*Bitte hab etwas Geduld*) | Preparation takes longer than 5 seconds, or the wallet server reports overload | Wait. After 20 seconds, *Try again later* appears | If it becomes frequent, Operations would have to check the server load (unless the condition is communicated or expected at the moment) |
| **Server can’t be reached** (*Server nicht erreichbar*) | The server of a service does not respond | Try again at the service in a few minutes | See [section 11](#11-sharing-data-with-a-service). If another service works, the fault is very likely with the first one |
| **Something went wrong** (*Etwas ist schiefgelaufen*) with `UNKNOWN` | The server’s reply was unreadable or its signature invalid. Typical cause: the phone clock is off by some amunt | [P3](#p3-check-date-and-time), restart the app, turn off VPN | Ask for the time shown on the phone. If it is correct, ask for a diagnostic report and escalate, see [P9](#p9-escalate) |

### 5.2 Temporary server error codes

Advice for all of them: wait a few minutes, then try again ([P4](#p4-start-the-process-again)). Escalate (see [P9](#p9-escalate)) if the error persists or affects several users (unless the condition has been communicated already and is expected at the moment).

| Error code | Meaning | Notes |
| --- | --- | --- |
| `CHALLENGE_EXPIRED` | The app’s answer reached the server too late | One user: use a more stable or faster connection. Several users within a short period of time: potential server problem |
| `MDVM_TOKEN_EXPIRED` | The device check result expired during the request | A new attempt usually works. The result is valid for only 5 minutes |
| `DB_UNAVAILABLE` | Backend database not available | Could indicate an outage; escalate (see [P9](#p9-escalate), unless the condition has been communicated already and is expected at the moment) |
| `HSM_UNAVAILABLE` | Hardware security module of the backend not available | iOS shows this device-check fault as `SERVER_UNAVAILABLE` |
| `SERVER_UNAVAILABLE` | iOS name for `HSM_UNAVAILABLE` | Treat both as the same type of incident |
| `MESSAGING_UNAVAILABLE` | Internal messaging of the backend not available | |
| `INTERNAL_SERVER_ERROR` | Unexpected backend error | |

### 5.3 Technical and protocol error codes

Users can rarely fix these by themselves since there usually is no workaround or manual fix that can be applied to circumvent the situation. Ask them to update d-you, check the clock for any amount of time skey ([P3](#p3-check-date-and-time)), restart the app and try once more. If the error returns or persists, especially with a larger number of impacted users who are reporting the situation within a short period of time, escalate ([P9](#p9-escalate)).

| Error code | Meaning | Owner |
| --- | --- | --- |
| `SIGNATURE_VERIFICATION_FAILURE` | The signature of the request does not match the registered key | Operations |
| `CHALLENGE_VERIFICATION_FAILURE` | The one-time value in the request is invalid or belongs to another session | Operations |
| `MDVM_TOKEN_VERIFICATION_FAILURE` | The device check result is invalid or belongs to another request | Operations |
| `WRONG_CONTENT_DIGEST` | The content does not match its checksum. A VPN or proxy can cause this: check [P2](#p2-fix-the-connection) first and switch networks or the connectivity type / medium in general | App team |
| `CONTENT_LENGTH_EXCEEDED` | The request is larger than allowed | App team |
| `BAD_REQUEST` | The request is invalid or incomplete | App team |
| `MALFORMED_KEY`, `MALFORMED_ENC_PUB_KEY`, `MALFORMED_WIA_PUB_KEY`, `MALFORMED_PIN_PUB_KEY`, `MALFORMED_DATA_HASH` | A key or checksum has the wrong format | App team |
| `UNKNOWN_ENCRYPTION_KID` | The app used an encryption key the server does not know | App team |
| `SKIP_INTEGRITY_CHECKS_NOT_ALLOWED` | A request tried to skip the device check. Typical cause: a test version talking to the wrong server. Ask for the app variant | App team (only if app variant appears to be plausible and/or if a significant amount of users are reporting the situation with a short period of time) |

## 6. App start, registration and keys

At start, d-you registers with the wallet server and has the phone (integrity / validity) checked. If that fails, the user stays on the start screen.

### 6.1 Messages at app start

| Message | Cause | What to do | Error codes and next step |
| --- | --- | --- | --- |
| **Something went wrong**, button *Got it* closes the app | The device check is temporarily disrupted | Wait a few minutes, reopen the app | `CHALLENGE_EXPIRED`, `DB_UNAVAILABLE`, `HSM_UNAVAILABLE`: see 5.2 |
| **Something went wrong**, “Please try again later”, button *Got it* | Wallet server disrupted or request rejected | The button retries at once. If the error stays, reopen the app later | `WB_SERVICE_UNAVAILABLE`, `WB_BAD_REQUEST`, `WB_INTERNAL_ERROR`: Operations, with Trace ID |
| **Something went wrong**, “… contact d-you”, button *Try again later* | Any other registration or device check error | The button retries at once. Then update the app, restart the phone, [P3](#p3-check-date-and-time) | Look up the error code in [6.2](#62-registration-and-key-error-codes), [5.2](#52-temporary-server-error-codes) or [5.3](#53-technical-and-protocol-error-codes) |
| Start screen stays, no message | The user dismissed the error dialog | Close and reopen the app | Note the error at the next start |
| A blocking screen covers the app | The phone, app version or wallet was rejected; can be deduced from the explanation text presented on the blocking screen | See [section 7](#7-blocking-screens-and-device-checks) | [Section 7](#7-blocking-screens-and-device-checks) |

### 6.2 Registration and key error codes

Work from left to right and stop as soon as the error is gone. Always restart the app first. [P7](#p7-delete-and-re-add-the-digital-id) deletes the Digital ID, [P8](#p8-reset-d-you) deletes everything.

| Error code | Cause | After a restart, try | If it persists |
| --- | --- | --- | --- |
| `ACCOUNT_NOT_FOUND`, `ACCOUNT_UNKNOWN` | The server does not know this registration. During first setup the app registers again by itself | [P8](#p8-reset-d-you). **Several users: do not reset, escalate at once** | Operations, see [P9](#p9-escalate) |
| `ACCOUNT_NOT_FOUND_LOCALLY` | Account data for the Digital ID is missing on the phone | [P7](#p7-delete-and-re-add-the-digital-id), then [P8](#p8-reset-d-you) | App team |
| `MDVM_KEY_NOT_FOUND` | The key for the device check is missing on the phone | [P8](#p8-reset-d-you) | App team |
| `WB_ACCOUNT_UNKNOWN` | Registration data is missing or unreadable on the phone | [P8](#p8-reset-d-you) | Operations, with Trace ID |
| `KEY_ALREADY_REGISTERED` | The key of this phone is already registered. At start the app corrects this by itself | Nothing further | Operations |
| `WALLET_REGISTRATION_STORAGE_ERROR` | The registration could not be saved | Free up storage on the phone, try again | App team |
| `WALLET_REGISTRATION_REVOCATION_CODE_DECRYPTION_ERROR` | The app could not decrypt the deletion key | Check free storage, then [P8](#p8-reset-d-you) | App team |
| `ACCOUNT_EXPIRED` | The Digital ID account is tied to an expired server key | [P7](#p7-delete-and-re-add-the-digital-id) | Operations |
| `ACCOUNT_INTEGRITY_FAILURE` | The Digital ID account failed its authenticity check on the server | [P7](#p7-delete-and-re-add-the-digital-id) | Operations. Several users: at once |
| `WRAPPED_PRVK_VERIFICATION_FAILURE` | The server no longer accepts the key of the Digital ID | [P3](#p3-check-date-and-time), then [P7](#p7-delete-and-re-add-the-digital-id) | Operations |
| `PIN_ALREADY_INITIALIZED`, `PIN_NOT_INITIALIZED` | App and server disagree on whether a Digital ID code is set | [P7](#p7-delete-and-re-add-the-digital-id) once | App team and Operations |
| `ANDROID_ATTESTATION_FAILURE`, `IOS_ATTESTATION_FAILURE` | Phone or app failed the authenticity check | Install d-you from the official store. Ask whether the system was modified | Operations. The current backend reports this as `SECURITY_VIOLATION`, see [section 7](#7-blocking-screens-and-device-checks) |
| `NO_ATTESTATION`, `WB_AUTH_VERIFICATION_FAILED`, `AUTH_VERIFICATION_FAILED` | The wallet could not prove its identity to the server | Try again later | Operations |

## 7. Blocking screens and device checks

A blocking screen covers the whole app and can appear at any time or context (e.g. after executing actions in the app), not only at start. d-you repeats the device check in the background because each result is valid for only 5 minutes. A phone can therefore be blocked after months of normal use.

### 7.1 Overview

Error code and Trace ID are usually located below the text of the screen; the user may have to scroll. Exception: 7.6 on iOS.

| Error code | Title | Data deleted? | What helps | Details |
| --- | --- | --- | --- | --- |
| `OUTDATED_APP_VERSION` | App update required (*App-Update erforderlich*) | No | Update d-you | 7.2 |
| `OUTDATED_OS_VERSION` | Phone update required (*Update deines Handys erforderlich*) | No | System update | 7.2 |
| `OUTDATED_PATCH_LEVEL` | Phone update required | No | Security update (Android) | 7.2 |
| `DEVICE_VULNERABLE_FIXABLE` | Phone update required | No | System update, as soon as the manufacturer offers it | 7.2 |
| `DEVICE_VULNERABLE_UNFIXABLE` | d-you can’t be used on this phone (*Nutzung auf diesem Handy nicht möglich*) | **Yes** | A different phone | 7.3 |
| `INVALID_BOOTLOADER_STATE` | d-you can’t be used on this phone | **Yes** | Original system, locked bootloader | 7.4 |
| `SECURITY_VIOLATION` | d-you can’t be used on this phone | **Yes** | Depends on the cause | 7.5 |
| `ACCOUNT_REVOKED` | d-you data has been deleted (*d-you-Daten wurden gelöscht*) | **Yes** | Set up d-you again | 7.6 |
| No error code | Your phone has no screen lock (*Dein Handy hat keine Bildschirmsperre eingerichtet*) | **Yes**, if d-you was already set up | Set up a screen lock | 7.7 |

Three rules apply to all of them:

- **Always read & assess the error code.** Three different error codes share the title “d-you can’t be used on this phone”.
- **The server reports only the first failed check.** Once that is fixed, a different error code can appear. That is not necessarily a new fault but could rather be a fault that was already present before but only now comes to light since the integrity checks fails at a later stage.
- **After “d-you can’t be used on this phone”, the platforms differ.** Android stores the blocking state, so it will persist without having to require a backend-powered check again, hence a restart won't change anything. Only removing the app data ([P8](#p8-reset-d-you)) triggers a new check. iOS does not store the blocking state; restarting the app should be sufficient to trigger the check again. Either way, a new check will only be helpful and will only yield a different outcome if the underlying condition or cause is gone.

### 7.2 App or phone update required

| Error code | Requirement | What to do |
| --- | --- | --- |
| `OUTDATED_APP_VERSION` | The installed version is no longer supported | *Update d-you* opens the respective app store. Suggest automatic updates. **Escalate if the user already has the latest version**; see [P9](#p9-escalate) |
| `OUTDATED_OS_VERSION` | At least Android 14 or iOS 26.4 (at the time of compiling this document); refer to the official FAQ section for the authoritative status quo | Install the system update, restart the phone |
| `OUTDATED_PATCH_LEVEL` | Android security update not older than 7 months | Install the security update, restart the phone |
| `DEVICE_VULNERABLE_FIXABLE` | The model has a known vulnerability that an update closes. The screen says “A critical security issue was found on your phone” | Install the system update, restart the phone |

Whether an update exists depends on the manufacturer and their respective update policy for the affected device / model / series. If there is none, d-you stays blocked on this phone and the user needs to use a different one, either indefinitely or until an update can be provided (which is beyond our immediately knowledge and control).

**Where to find the details on the phone** (names vary by manufacturer and version):

| Detail | Samsung Galaxy | Other Android phones | iPhone |
| --- | --- | --- | --- |
| Model and model number | Settings > About phone | Settings > About phone | Settings > General > About |
| OS version | Settings > About phone > Software information | Settings > About phone > Android version | Settings > General > About, “iOS Version” |
| Security update date | Settings > About phone > Software information | Settings > About phone > Android version, “Android security update” | Not needed; the iOS version is enough |
| Check for updates | Settings > Software update | Settings > System > Software updates | Settings > General > Software Update |

Instructions in German: [Android](https://support.google.com/android/answer/7680439?hl=de), [Samsung](https://www.samsung.com/de/support/mobile-devices/software-smartphone-aktualisieren), [iOS version](https://support.apple.com/de-de/109065), [iPhone](https://support.apple.com/de-de/108044).

Please note that these menu paths are examples and will be vastly different depending on the manufaturer, device brand, UI flavor and OS version. Hence, the paths may also h´change after an update without any warning, so this section is merely a rough guidance and should be treatet as such.

### 7.3 `DEVICE_VULNERABLE_UNFIXABLE`

The phone model is on the block list of the d-you backend, and the vulnerability is classified as not fixable by an update. This says nothing about the user’s behaviour and is no sign of an actual attack, it merely indicates the possibility of a vulnerability than can be exploited.
The security of the user's data has utmost priority, therefore a conservative approach is taken in order to provide no headroom for security vulnerabilities to be used against the user.

**How users run into it**

| Situation | Explanation |
| --- | --- |
| Error right at first setup | The model was already listed. No credentials existed yet, even though the text says all data was deleted |
| d-you worked before, now it is blocked | The model was listed or reclassified at a later moment in time |
| First “Phone update required”, then this error after the update | The fixable vulnerability is closed; a second one that cannot be fixed is now reported |
| First “d-you data has been deleted”, then this error when setting up again | Operations can revoke all wallets on affected models at once. The app suggests a new setup, which the will subsequently fail on the now blacklisted model |
| Model has since been released, but Android still shows the error | The Android app stored the block: [P8](#p8-reset-d-you); an app re-install or data wipe might be required to recover the app installation (no data loss in this case since the situation implies that the data has been wiped already) |

**What to check with the user**

1. Confirm the exact error code, ideally with a screenshot, before the app is closed or deleted.
2. Find the exact model. On Android, the model number counts too, for example SM-A146P.
3. Compare it with the list below. Watch the suffixes: “S24” and “S24 Ultra” are different models.
4. Note the OS version and security update date. This does not fix the error but helps in assessing the situation further.
5. Ask about earlier messages and whether d-you has been installed from the official store.

| Result | Assessment | Next step |
| --- | --- | --- |
| Model is on the list | Expected | Reply using the official wording suggestion / wording guidance, close the case |
| Model is not on the list | List outdated or special case | Reply using the official wording suggestion / wording guidance, escalate; further investigation is potentially required |
| iPhone | No iPhone is publicly listed | Reply using the official wording suggestion / wording guidance, escalate; further invesigation is potentially required |
| Sandbox or development version | Possibly simulated through the debug menu | Responsible test team |

**Unsupported models** The current version of the [EUDI Wallet FAQ](https://eudi-wallet.gov.de/faq) always takes precedence. Please note that the device list could be dynamic and may change over time.

The following list is merely a snapshot and might be outdated:

| Manufacturer | Models |
| --- | --- |
| Samsung Galaxy A | A05, A13 (4G/5G), A14 (4G/5G), A15 (4G/5G), A16 5G, A22, A24, A25 5G, A26 5G, A33 5G, A34 5G, A35 5G, A53 5G, A54 5G, A55 5G, A56 5G; also regional variants such as Galaxy Buddy3/4 and Quantum4/5/6 |
| Xiaomi | 11T, 12T |
| Redmi | 10 5G, 12, 12C, 13, 13C, 14C, 15C, Note 12 Pro 5G, Note 12 Pro+, Note 12S, Note 13 Pro+ 5G |
| Poco | C65, C75, M4 5G, M5, M6, X4 GT |
| Cubot | KingKong X, KingKong AX, KingKong Star 2, KingKong Power 3, KingKong ACE 2, KingKong ACE 3, MAX 5, TAB KingKong 2 |
| Others | Infinix Hot 50 Pro and Hot 50 Pro+, Fairphone 4, Nothing CMF Phone 1, Vivo X80 Pro (only the variant with a MediaTek processor) |

**Do not speculate about the reason** for a specific model, its chip or its manufacturer. No setting or app can show whether a model is potentially on the internal list. Security check apps, virus scanners and a current patch level prove nothing, so speculative / explorative troubleshooting should be avoided.

**Advise against:**

- Custom ROMs, rooting or unlocking the bootloader. They trigger further blocks and potentially weaken the phone's security.
- Repeated reinstalling or a factory reset.
- Apps that fake a different model. They bypass a protection and can cause a block themselves.

If the error code reached the user by email, text message or a website, suspect phishing. The real message appears only in the app and is never proactively sent to users via mail or similar communication mediums.

### 7.4 `INVALID_BOOTLOADER_STATE`

The bootloader is unlocked, often because of a custom ROM.

1. Install the manufacturer’s original system.
2. Lock the bootloader.
3. Remove the d-you app data and set d-you up again ([P8](#p8-reset-d-you)).

This can still fail if unlocking permanently triggered a hardware security fuse, for example Samsung Knox. In that case the user needs a different phone as the original one cannot be easily recovered from this state, perhaps not at all even.

### 7.5 `SECURITY_VIOLATION`

The backend could not confirm that the phone and the app are unmodified. The screen speaks of a possible attack and says d-you can no longer be used on this phone. **Some causes are harmless and can be fixed**, so check before you recommend a new phone.
Please note that this message merely indicates the danger rather than sating the fact that an actual attack has been executed and thereby compromised the phone.

**Steps for first level**

1. Save the error code, Trace ID and timestamp.
2. Check whether several users are affected (last table in this section). If so, escalate at once (see [P9](#p9-escalate)).
3. Check the app: installed from the official store, and current version?
4. Check the clock ([P3](#p3-check-date-and-time)). On Android, a few seconds of deviation in either direction can be enough.
5. Ask whether the phone is rooted, runs an alternative system or a beta version, or was recently downgraded.
6. Fix what you find. Then trigger a new check: on iOS restart the app; on Android remove the app data to ensure that a new validty check has been triggered ([P8](#p8-reset-d-you)).
7. If nothing was found or the error returns, escalate accordingly ([P9](#p9-escalate)). Do not ask the user to reinstall the app or the phone repeatedly as this will not have any beneficial effect on the situation.

**Causes the user can fix**

| Cause | Platform | How to recognise it | Fix |
| --- | --- | --- | --- |
| App sends incomplete protection data | Both | App not updated for a long time | Update the app |
| Phone clock deviates from server time | Android | Time was set manually | [P3](#p3-check-date-and-time) |
| App is not the official version or is signed differently | Both | Installed as an APK file (side-loaded), developer build | Uninstall, install latest official version from the official store |
| App is older than at the last successful check | Both | Switched back from a store version to a test version | Install the previous, newer version; alternativels: uninstall the app and re-install the latest version from the official sources |
| System or patch level is older than at the last successful check | Both | Beta ended, system rolled back | Install updates until the last working state is reinstatet |
| One-time mismatch between request and reply | Both | Happens once, nothing else unusual | New check, as stated in step 6 |

**Causes in the phone itself**

| Cause | Platform | Advice |
| --- | --- | --- |
| Alternative system with a **locked** bootloader, for example GrapheneOS | Android | d-you needs the manufacturer’s original system (unless the respective alternative operating system is officially and explicitly permitted) |
| Rooting, manipulation or obfuscation tools, emulator, modified app package | Both | Undo the changes or use an unmodified phone |
| The phone’s security certificate is revoked | Android | The user cannot fix this; different phone |
| No approved hardware key storage | Android | Requirements not met; different phone |
| Reported device data does not match the hardware | Android | Remove spoofing tools. **If the phone is unmodified, escalate:** possible false alarm; see [P9](#p9-escalate) |
| Model differs from the registered phone | Both | [P8](#p8-reset-d-you) |

Please note and consider that some changes might be irreversible and require a different / new phone to be used.

**Causes in the backend: look at the pattern**

| Pattern | Likely cause | Advice |
| --- | --- | --- |
| Many Android users at once, different models, iOS not affected | The backend cannot load Google’s certificate revocation list | Incident. Users wait; reset only after the all-clear |
| Many users with the same new app version, shortly after a release | Stored signature or app ID does not match the release | Incident. Reinstalling does not help |
| Repeatedly on one app version or one phone model | The app sends invalid check data | Escalate (see [P9](#p9-escalate)) |

### 7.6 `ACCOUNT_REVOKED`: d-you data has been deleted

The wallet was revoked on the server, and all credentials and activities on the phone were deleted. Sometimes a push message announces it (if enabled / permitted by the OS settings and app permissions). There are three possible reasons:

- The user, or in general someone with the deletion key, deleted the data remotely at `d-you.gov.de/lost-phone`.
- The wallet provider revoked the wallet because of a security risk.
- Operations revoked all wallets on an affected phone model, see [7.3](#73-device_vulnerable_unfixable).

The error code does not tell these conditions apart, and on iOS this screen shows neither error code nor Trace ID. Ask: was the phone reported lost? Was the deletion key used? Also consider official coomunications as to whether any bulk revocation actions had to be performed.

**Solution:** tap *Set up d-you again*, then add the Digital ID and the other credentials again. If the button does not help, use [P8](#p8-reset-d-you). On a blocked model, setup then fails with `DEVICE_VULNERABLE_UNFIXABLE`.

**iOS only:** if the app cannot confirm a suspected revocation, it shows “Something went wrong – Please connect to the internet and try again.” This screen deletes nothing. Restore the connection ([P2](#p2-fix-the-connection)) and tap *Try again*.

**Deletion key not accepted:** the backend answers `REVOCATION_CODE_NOT_FOUND` when a deletion key is mistyped or matches no wallet. Ask the user to compare it with their saved copy. Never ask for the key itself.

### 7.7 Screen lock and closing of the app

These cases have no error code. Ask about changes to the screen lock, app updates, a phone reset or a data transfer.

| What the user sees | Cause | Data deleted? | What to do |
| --- | --- | --- | --- |
| **Your phone has no screen lock** | No device PIN, pattern or password is set | **Yes**, if d-you was already set up | *Set up screen lock now*, then open d-you |
| Brief notice **Clearing app data; please restart.** (*Nutzerdaten gelöscht, bitte App neu starten.*), then the app closes | Screen lock removed, security key of the phone invalid or lost, or stored data does not fit the new version after an update | **Yes** | Open the app and set it up again |
| **Confirm it’s you** (*Bestätige, dass du es bist*), then the app closes without a message | Encrypted storage is locked and the confirmation was cancelled or failed | No | Reopen the app and confirm with fingerprint, face or device PIN. Otherwise restart the phone |

Please note that it could be up to the manufacturer's discretion to decide what screen lock mechanisms are deemed `secure`, depending on the UI flavor.

## 8. Adding the Digital ID

Most cases are contact problems during the NFC scan or a wrong PIN. The user needs a German ID card, an eID card for EU citizens or a residence permit, with the online ID function being enabled. A passport does not work.

### 8.1 Four codes that are often confused

| Code | Digits | Where it comes from |
| --- | --- | --- |
| **One-time PIN** (formerly transport PIN) | 5 | PIN letter. Used once, to set the card PIN |
| **Card PIN** | 6 | Set by the user. Belongs to the ID card |
| **CAN** | 6 | Printed on the front of the ID card |
| **Digital ID code** | 6 | Set by the user in d-you. Belongs to the app, not to the ID card. See [section 9](#9-digital-id-code-and-renewal) |

The **PUK** is a 10-digit number in the PIN letter. It unblocks the card PIN, up to ten times.

### 8.2 Card PIN, CAN and PUK messages

**A wrong PIN, CAN or PUK never produces an error code.** The app simply asks again. Do not explain an error code with “you typed the wrong PIN”.

| Message | Meaning | What to do |
| --- | --- | --- |
| **Incorrect code. You have 2 more tries.** (*Falscher Code. Du hast noch 2 Versuche.*) | First wrong PIN entry | Check that the user enters the 6-digit card PIN, not the 5-digit one-time PIN or the Digital ID code; also enure that the PIN is correct and is not being confused with a different 6-digit PIN |
| **PIN paused: Enter your CAN to continue** (*PIN pausiert …*) | Two wrong entries. Normal protection of the card | Enter the 6-digit CAN from the front of the card |
| **Incorrect CAN. Try again.** (*Falsche CAN …*) | CAN wrong | Check the digits. CAN attempts are unlimited |
| **Last try: Enter your card PIN** (or one-time PIN) (*Noch ein Versuch …*) | Last attempt after the correct CAN | Continue only if the PIN is known for certain. Otherwise stop and use [P6](#p6-activate-the-online-id-function-or-get-a-new-card-pin) |
| **PIN blocked: Unlock it in the AusweisApp** (*PIN blockiert …*) | Three wrong entries | Enter the PUK from the PIN letter in the AusweisApp, then start again in d-you. No PIN letter: [P6](#p6-activate-the-online-id-function-or-get-a-new-card-pin) |
| **No PIN letter or forgot your card PIN** (*Kein PIN-Brief vorhanden …*) | Information page, not an error | [P6](#p6-activate-the-online-id-function-or-get-a-new-card-pin) |
| **No ID card available** (*Keine Ausweiskarte vorhanden*) | Information page, not an error | The user has to apply for an ID card first |
| **The two codes don’t match** (*Die Codes stimmen nicht überein*) | The second entry differs from the first | Enter it again, or go back and set a new code |

### 8.3 Card scan messages

| Message | Cause | What to do |
| --- | --- | --- |
| **NFC is turned off** (*Deine NFC-Funktion ist ausgeschaltet*) | NFC is disabled in Android | *Turn on NFC now*. The app continues by itself |
| **Ready to scan again** (*Bereit zum erneuten Scannen*) | Card removed too early or moved / connectivity was interrupted, e.g. by not holding the card steady enough | Place the card again on the NFC reader and keep it still for about 10 seconds |
| **Scanning failed** (*Scannen fehlgeschlagen*), “Your ID card couldn’t be read.” | Contact problem. Network errors and unknown scan errors also end up here | [P1](#p1-fix-the-nfc-read), then [P5](#p5-cross-check-with-the-ausweisapp). **Android shows no code and no Trace ID here** |
| **Something went wrong** with *Try again* and *Cancel* | The same errors, but outside the scan window | *Try again*, then restart the app. Look up the error code in 8.6 or 8.9 |
| **Something went wrong**, “The online ID function of your ID card is switched off.” | Online ID function not activated | [P6](#p6-activate-the-online-id-function-or-get-a-new-card-pin). Error codes `EID_CARD_DEACTIVATED`, `Connect_Card_Eid_Inactive` |
| **Something went wrong**, “Can’t find your PIN letter …” | The PUK has been used ten times | [P6](#p6-activate-the-online-id-function-or-get-a-new-card-pin). Error codes `EID_PUK_INOPERATIVE`, `Reset_Retry_Counter_Puk_Inoperative` |
| **Something went wrong** with *Try again later* during the scan | Problem with the eID service or its certificates | Look up the error code in [8.7](#87-sdk-error-codes-caused-by-the-service-its-certificates-or-the-protocol) |

### 8.4 What iOS shows instead

In iOS app will not relay the corresponding AusweisApp error codes and will behave slightly different from what the Android app would expose.

| What the iOS user reports | What is behind it | Continue with |
| --- | --- | --- |
| “That took too long. Please add your Digital ID again.” | All `Get_TcToken_…` error codes, the network, TLS and HTTP error codes of `Generic_Send_Receive_…`, and `Certificate_Check_Failed_Hash_Missing_In_Description`. **Not necessarily a timeout** | [P4](#p4-start-the-process-again), then [P2](#p2-fix-the-connection) |
| Scan stops, the app returns to the start without an error | `User_Cancelled`, `Card_Removed`, sometimes `Did_Authenticate_Eac2_Card_Command_Failed` | [P1](#p1-fix-the-nfc-read) |
| “PIN blocked: Unlock it in the AusweisApp” | Three wrong PIN entries | 8.2 |
| Card is detected but the process never continues | Possibly the online ID function is switched off; iOS shows no dialog for it | [P6](#p6-activate-the-online-id-function-or-get-a-new-card-pin) |
| Scan fails and nothing else happens, or loading does not end | Any other SDK code | [P4](#p4-start-the-process-again), [P1](#p1-fix-the-nfc-read), then [P9](#p9-escalate) to the App team |

### 8.5 Reading AusweisApp SDK error codes

d-you reads the ID card through the embedded AusweisApp SDK. Its error codes use mixed-case notation, for example `Card_Removed`. The SDK keeps only the first failure, so the error code names the original cause. “Service provider” in the SDK documentation means the PID Provider here. Do not send users there; support escalates for them.

The Android app reacts to an error code in one of three ways:

| Reaction | Buttons | Meaning |
| --- | --- | --- |
| **Retry** | *Try again*, *Cancel* | A new attempt can succeed. Error codes the app does not know are also treated this way |
| **Stop** | *Try again later* | The app ends the process. The user starts again from the overview |
| **Office** | *Find a citizens’ office near you*, *Cancel* | Nothing in the app can fix this |

If a Retry error occurs while the scan window is open, the user sees only “Scanning failed” without an error code. Retry codes are therefore mainly visible outside the scan. Stop and Office codes always appear in a dialog.

**The prefix shows how far the process got.** Steps 1 and 2 happen before the user enters the PIN or scans the card, so card-related advice would not be useful there.

| Step | Prefix | Card involved? | Usually responsible | Section |
| --- | --- | --- | --- | --- |
| 1. Load request | `Parse_TcToken_`, `Get_TcToken_` | No | Network or PID Provider | [8.6](#86-sdk-error-codes-the-user-can-usually-resolve), [8.7](#87-sdk-error-codes-caused-by-the-service-its-certificates-or-the-protocol), [8.8](#88-sdk-error-codes-not-expected-in-d-you) |
| 2. Check the provider | `Extract_Cvcs_`, `Pre_Verification_`, `Certificate_Check_Failed_` | No | PID Provider; also phone clock or network filtering | [8.6](#86-sdk-error-codes-the-user-can-usually-resolve), [8.7](#87-sdk-error-codes-caused-by-the-service-its-certificates-or-the-protocol) |
| 3. Connect card, enter PIN | `Connect_Card_`, `Establish_Pace_`, `Maintain_Card_`, `Reset_Retry_Counter_` | Yes | User or card | [8.6](#86-sdk-error-codes-the-user-can-usually-resolve) |
| 4. Read card | `Card_Removed`, `Did_Authenticate_`, `Process_Certificates_`, `Transmit_` | Yes | User or card; `…_Cvc_Chain…`: PID Provider | [8.6](#86-sdk-error-codes-the-user-can-usually-resolve), [8.7](#87-sdk-error-codes-caused-by-the-service-its-certificates-or-the-protocol) |
| 1 to 4. Server communication | `Generic_Send_Receive_`, `Start_Paos_Response_` | Partly | Network or PID Provider | [8.6](#86-sdk-error-codes-the-user-can-usually-resolve), [8.7](#87-sdk-error-codes-caused-by-the-service-its-certificates-or-the-protocol) |
| 5. Return to d-you | `Check_Refresh_Address_` | Already read | Network or PID Provider | [8.6](#86-sdk-error-codes-the-user-can-usually-resolve), [8.7](#87-sdk-error-codes-caused-by-the-service-its-certificates-or-the-protocol) |
| PIN change | `Change_Pin_` | Yes | User or card | [8.6](#86-sdk-error-codes-the-user-can-usually-resolve), [8.8](#88-sdk-error-codes-not-expected-in-d-you) |
| App itself | `EID_` | Depends | App team | [8.9](#89-error-codes-of-the-android-app-eid_) |

### 8.6 SDK error codes the user can usually resolve

Android treats all error codes in this section as Retry operations unless noted otherwise.

**Card and NFC**

| Error code | Background | What to do |
| --- | --- | --- |
| `Card_Removed` | Contact was lost while reading. This phase starts only after the card has accepted the PIN | [P1](#p1-fix-the-nfc-read). Reassure the user: the PIN was correct and no attempt was lost (no PIN entry attempt would have counted as a failed attenmpt at this point). Escalate only if [P5](#p5-cross-check-with-the-ausweisapp) works but d-you fails repeatedly |
| `Connect_Card_Connection_Failed` | The phone detected a card but could not connect. Typical: card at the edge of the antenna, several cards on top of each other, phone case or metal in between | [P1](#p1-fix-the-nfc-read). Only the ID card may touch the phone, all other cards are to be removed from the phone's proximity |
| `Maintain_Card_Connection_Pace_Unrecoverable` | The secure channel to the card failed for a technical reason. **The PIN, CAN or PUK had no influence** | [P1](#p1-fix-the-nfc-read), then [P5](#p5-cross-check-with-the-ausweisapp). Fails on several phones: card may be defective, referral to issuing authority / Bürgeramt |
| `Maintain_Card_Connection_Unknown_Error` | Unknown error while connecting | Same as the row above |
| `Did_Authenticate_Eac1_Card_Command_Failed` | The card did not answer correctly while the provider’s authorization was checked. The PIN has been accepted | [P1](#p1-fix-the-nfc-read) |
| `Did_Authenticate_Eac2_Card_Command_Failed` | A command failed while card and provider authenticated each other. Usually points towards a contact problem | [P1](#p1-fix-the-nfc-read), then [P5](#p5-cross-check-with-the-ausweisapp). If P5 works but d-you **always** fails at this point, the card may be rejecting the provider’s certificate: PID Provider; escalate accordingly (see [P9](#p9-escalate)) |
| `Transmit_Card_Command_Failed` | The connection failed during the longest data transfer | [P1](#p1-fix-the-nfc-read). Stress step 6: keep still until the app confirms |
| `User_Cancelled` | The process was cancelled, or the system stopped the SDK in the background. On iOS, closing Apple’s scan window may also cause it | [P4](#p4-start-the-process-again) and stay in the app. If it persists or re-occurs: close other apps, turn off battery saver, restart the phone. If re-occurring without user action: escalate (see [P9](#p9-escalate)) |

**Connection and temporary faults**

If several users are affected, skip the troubleshooting and escalate accordingly as per [P9](#p9-escalate).

| Error code | Background | What to do |
| --- | --- | --- |
| `Get_TcToken_Network_Error` | The request could not be loaded. A wrong phone clock also potentially ends up here | [P3](#p3-check-date-and-time), [P2](#p2-fix-the-connection), [P4](#p4-start-the-process-again) |
| `Generic_Send_Receive_Network_Error` | The connection to the eID server dropped, for example when switching between Wi-Fi and mobile data amidst the interaction | [P2](#p2-fix-the-connection). Stay on one network with stable reception; avoid network drift / hopping |
| `Check_Refresh_Address_Service_Timeout` | The card was read, but the return address did not answer within 30 seconds | [P2](#p2-fix-the-connection), [P4](#p4-start-the-process-again). If it recurs: PID Provider |
| `Check_Refresh_Address_Proxy_Error` | A proxy on the phone did not work. Typical: company phone, manual Wi-Fi proxy, filter app | Use mobile data or remove the proxy. Managed phones: company IT |
| `Check_Refresh_Address_Unknown_Network_Error` | Unspecified network error on the way back to d-you | [P2](#p2-fix-the-connection), [P4](#p4-start-the-process-again) |
| `Pre_Verification_Certificate_Expired` | According to the phone’s clock, the provider’s authorisation certificate is not valid now | [P3](#p3-check-date-and-time). Clock correct or many users affected: PID Provider, high priority |
| `Get_TcToken_ServiceUnavailable`, `Get_TcToken_Server_Error` | Server fault while loading the request (HTTP 503 or other 5xx) | Wait, then [P4](#p4-start-the-process-again). Check for a known outage. If it lasts: PID Provider |
| `Generic_Send_Receive_Service_Unavailable`, `Generic_Send_Receive_Server_Error` | The same, during the process | Same as above |
| `Check_Refresh_Address_Service_Unavailable`, `Check_Refresh_Address_Server_Error` | The same, when returning to d-you | Same as above |

**PUK and online ID function**

| Error code | Background | What to do | Android |
| --- | --- | --- | --- |
| `Connect_Card_Eid_Inactive` | The online ID function is switched off: never activated, switched off later, or a PIN reset letter was ordered and not yet used. In d-you, Android usually shows `EID_CARD_DEACTIVATED` instead | [P6](#p6-activate-the-online-id-function-or-get-a-new-card-pin). Retrying does not help. Ask whether a reset letter is on its way | Office |
| `Reset_Retry_Counter_Puk_Inoperative` | The PUK has been used ten times. It cannot be reactivated | [P6](#p6-activate-the-online-id-function-or-get-a-new-card-pin): the user needs a new card PIN | Office |
| `Establish_Pace_Channel_Puk_Inoperative` | Older name of the same error, up to and including SDK 2.4.1 | [P6](#p6-activate-the-online-id-function-or-get-a-new-card-pin). Android offers *Try again*, but retrying is pointless | Retry |
| `Reset_Retry_Counter_Unexpected_StatusCode` | The card answered the unblock command unexpectedly after PUK entry. Appears only after an SDK update | Repeat the unblocking in the AusweisApp with [P1](#p1-fix-the-nfc-read). If it recurs: AusweisApp support or issuing authority | Retry |

**Setting the card PIN with the one-time PIN**

| Error code | Background | What to do |
| --- | --- | --- |
| `Change_Pin_Unrecoverable` | The PIN change could not be continued, often because of the card connection | [P1](#p1-fix-the-nfc-read), then start again. **It may be unclear whether the new PIN was saved.** If the one-time PIN is no longer accepted, try the new PIN once |
| `Change_Pin_Unexpected_Transmit_Status` | The card answered with an empty, unknown or unexpected status | Same as above. If it recurs, change the PIN in the AusweisApp |
| `Change_Pin_No_SetEidPinCommand_Response` | Internal SDK error: the answer belonged to a different command | [P4](#p4-start-the-process-again) and restart the phone. If it recurs: App team |

### 8.7 SDK error codes caused by the service, its certificates or the protocol

The user cannot fix these. **Same handling for every error code in this section:**

1. If several users report the error code, escalate at once; see [P9](#p9-escalate)
2. Otherwise ask the user to start again once ([P4](#p4-start-the-process-again)). This rules out an expired request.
3. Ask them to try **once on another network** without VPN, for example mobile data.
4. If the error stays, escalate to the respective owner in the table ([P9](#p9-escalate)). Do not have the user repeat P1, change the PIN or replace the card.

**\[N\] = suspect network filtering when only one user is affected.** A company proxy, security app or VPN may inspect encrypted traffic and present its own certificate. The SDK accepts only certificates the provider has declared, so it stops. Never advise bypassing this protection; use a different network.

Android treats all error codes in this section as Stop, except `Generic_Send_Receive_Session_Resumption_Failed` (Retry).

**Loading the request**

| Error code | Background | Triage hint | Owner |
| --- | --- | --- | --- |
| `Get_TcToken_Client_Error` | Server rejected the request (HTTP 4xx) | Most likely an expired or already used request. **P4 usually solves it** | PID Provider |
| `Get_TcToken_Invalid_Url` | The address of the request is empty or not HTTPS | Configuration error | PID Provider, App team |
| `Get_TcToken_Invalid_Redirect_Url` | Redirect to an invalid or non-HTTPS address | Hotel or guest Wi-Fi login pages can also cause this | PID Provider |
| `Get_TcToken_Invalid_Server_Reply` | Neither content nor a valid redirect | Test another network | PID Provider |
| `Get_TcToken_Empty_Data` | Empty content | Service fault | PID Provider |
| `Get_TcToken_Invalid_Data` | Content does not match the required format | Guest Wi-Fi login pages can return such content | PID Provider |
| `Get_TcToken_Invalid_Certificate_Key_Length` **\[N\]** | TLS certificate uses too short a key | Server configuration | PID Provider |
| `Get_TcToken_Invalid_Ephemeral_Key_Length` **\[N\]** | Session key of the TLS connection is too short | Server configuration | PID Provider |

**Checking the provider’s certificates.** These checks run before the consent screen. No PIN has been entered yet.

| Error code | Background | Triage hint | Owner |
| --- | --- | --- | --- |
| `Certificate_Check_Failed_Hash_Missing_In_Description` **\[N\]** | A TLS certificate is not listed in the provider’s authorisation certificate | One user: network filtering. **Many users:** the provider probably changed a TLS certificate without updating the authorisation | PID Provider |
| `Certificate_Check_Failed_No_Description` | No certificate description sent | Service fault | PID Provider |
| `Certificate_Check_Failed_No_SubjectUrl_In_Description` | Provider address missing from the description | Service fault | PID Provider |
| `Certificate_Check_Failed_Hash_Mismatch` | Description and certificate do not belong together | Service fault | PID Provider |
| `Certificate_Check_Failed_Same_Origin_Policy_Violation` | Request address and certified provider address differ | Configuration error, for example after a domain change | PID Provider |
| `Pre_Verification_Invalid_Certificate_Chain` | Certificate chain unknown to the SDK | Ask for the app version: an outdated app may lack a new root certificate | PID Provider, App team |
| `Pre_Verification_Invalid_Certificate_Signature` | A signature in the chain is wrong | Report immediately | PID Provider |
| `Pre_Verification_No_Test_Environment` | SDK in developer mode against the production service | Should not occur in store versions. Ask where the app came from. Test builds need test cards and the test service | App team |
| `Extract_Cvcs_From_Eac1_No_Unique_At` | More than one terminal certificate sent | Service fault | PID Provider |
| `Extract_Cvcs_From_Eac1_No_Unique_Dv` | More than one issuer (DV) certificate sent | Service fault | PID Provider |
| `Extract_Cvcs_From_Eac1_At_Missing` | Terminal certificate missing | Service fault | PID Provider |
| `Extract_Cvcs_From_Eac1_Dv_Missing` | Issuer (DV) certificate missing | Service fault | PID Provider |

**Communication with the eID server.** PAOS is the message protocol between the SDK and the eID server.

| Error code | Background | Triage hint | Owner |
| --- | --- | --- | --- |
| `Generic_Send_Receive_Tls_Error` **\[N\]** | TLS connection rejected because of the certificate | **Check the phone clock first** ([P3](#p3-check-date-and-time)), then another network | PID Provider |
| `Generic_Send_Receive_Certificate_Error` **\[N\]** | TLS certificate has too short a key or is not listed in the authorisation certificate | As for `Certificate_Check_Failed_Hash_Missing_In_Description` | PID Provider |
| `Generic_Send_Receive_Invalid_Ephemeral_Key_Length` **\[N\]** | Session key too short | Server configuration | PID Provider |
| `Generic_Send_Receive_Session_Resumption_Failed` **\[N\]** | The secure session could not be resumed | Can be temporary. Many users: server or load balancer setting | PID Provider, App team |
| `Generic_Send_Receive_Client_Error` | eID server rejected a message (HTTP 4xx) | Session may have expired after a long pause: P4 | PID Provider, App team |
| `Generic_Send_Receive_Paos_Unhandled` | Message could not be fully processed | Protocol error | App team, PID Provider |
| `Generic_Send_Receive_Paos_Unknown` | Unknown message type received | Protocol error | PID Provider |
| `Generic_Send_Receive_Paos_Unexpected` | Known message at the wrong time | Protocol error | PID Provider |
| `Start_Paos_Response_Missing` | Final server message missing | Protocol error | App team, PID Provider |
| `Start_Paos_Response_Error` | Server ended the process with an error | Ask whether the card is **valid and not reported lost or blocked**, then [P5](#p5-cross-check-with-the-ausweisapp). The server log has the actual reason | PID Provider |

**Card and provider do not match.** The card trusts a root certificate that is not part of the chain sent by the server.

| Error code | Triage hint | Owner |
| --- | --- | --- |
| `Process_Certificates_From_Eac2_Cvc_Chain_Missing` | Check first: is it a genuine card? Test cards do not work with the production service. If the card works in [P5](#p5-cross-check-with-the-ausweisapp), escalate (as per [P9](#p9-escalate)) | PID Provider |
| `Did_Authenticate_Eac2_Invalid_Cvc_Chain` | Same as above | PID Provider |

**Returning to d-you after reading.** The card was read successfully; card, PIN and position are not the cause. The Digital ID was not added, so the user has to repeat the process.

| Error code | Background | Triage hint | Owner |
| --- | --- | --- | --- |
| `Check_Refresh_Address_Client_Error` | Return address rejected the call (HTTP 4xx) | Session may have expired: P4 | PID Provider, App team |
| `Check_Refresh_Address_Fatal_Tls_Error_Before_Reply` **\[N\]** | TLS certificate of the return address rejected | Phone clock, then another network | PID Provider |
| `Check_Refresh_Address_Fatal_Tls_Error_After_Reply` **\[N\]** | TLS connection could not be completed | [P2](#p2-fix-the-connection) first | PID Provider |
| `Check_Refresh_Address_Fetch_Certificate_Error` **\[N\]** | Certificate of the final address could not be retrieved | Often a dropped connection: [P2](#p2-fix-the-connection) first | PID Provider |
| `Check_Refresh_Address_Hash_Missing_In_Certificate` **\[N\]** | Certificate of the return address not listed in the authorisation certificate | One user: network filtering. Many users: certificate change | PID Provider |
| `Check_Refresh_Address_Unsupported_Certificate` **\[N\]** | Unsupported algorithms or key lengths | Server configuration | PID Provider |
| `Check_Refresh_Address_Invalid_Ephemeral_Key_Length` **\[N\]** | Session key too short | Server configuration | PID Provider |
| `Check_Refresh_Address_Invalid_Http_Response` | Return address did not redirect as required | Service fault | PID Provider |
| `Check_Refresh_Address_Empty` | Redirect without a target address | Service fault | PID Provider |
| `Check_Refresh_Address_Invalid_Url` | Redirect to a malformed address | Service fault | PID Provider |
| `Check_Refresh_Address_No_Https_Scheme` | Redirect to an unencrypted address | Service fault | PID Provider |

### 8.8 SDK error codes not expected in d-you

These error codes belong to SDK features d-you does not use, or to conditions that should not arise. First confirm that the error code **really came from d-you** and not from the AusweisApp. If so, try [P4](#p4-start-the-process-again) once, then escalate to the App team (see [P9](#p9-escalate)).

| Error code | Belongs to | Meaning |
| --- | --- | --- |
| `Parse_TcToken_Invalid_Url` | Start by an external call | Start address of the request is invalid |
| `Parse_TcToken_Missing_Url` | Start by an external call | Start address of the request is missing |
| `Establish_Pace_Channel_Basic_Reader_No_Pin` | Internal | Entered PIN, CAN or PUK did not reach the SDK |
| `Establish_Pace_Channel_Unknown_Password_Id` | Internal | Unsupported password type |
| `Establish_Pace_Channel_User_Cancelled` | Card reader with keypad | Entry cancelled on the reader |
| `Change_Pin_Input_Timeout` | Card reader with keypad | New PIN not entered within 60 seconds |
| `Change_Pin_User_Cancelled` | Card reader with keypad | PIN change cancelled on the reader |
| `Change_Pin_Card_User_Cancelled` | Card reader with keypad | Same, reported at another level |
| `Change_Pin_New_Pin_Mismatch` | Card reader with keypad | The two new PIN entries differ |
| `Change_Pin_Card_New_Pin_Mismatch` | Card reader with keypad | Same; older SDK versions only |
| `Change_Pin_New_Pin_Invalid_Length` | Card reader with keypad | New PIN has the wrong length |
| `Start_Ifd_Service_Failed` | Phone as card reader | Local reader service could not start. Can also affect the embedded SDK on Android: restart the phone |
| `Prepare_Pace_Ifd_Unknown` | Phone as card reader | Unsupported password type requested |
| `Establish_Pace_Ifd_Unknown` | Phone as card reader | Unsupported password type requested |
| `Enter_Pace_Password_Ifd_User_Cancelled` | Phone as card reader | PIN, CAN or PUK entry cancelled |
| `Enter_New_Pace_Pin_Ifd_User_Cancelled` | Phone as card reader | New PIN entry cancelled |
| `Browser_Send_Failed` | AusweisApp on desktop | Browser connection lost |
| `Get_SelfAuthData_Invalid_Or_Empty` | *See my personal data* in the AusweisApp | Data was read but not returned correctly |
| `Generic_Provider_Communication_Network_Error` | Services started in the AusweisApp | Network error |
| `Generic_Provider_Communication_Invalid_Ephemeral_Key_Length` | Services started in the AusweisApp | Session key too short |
| `Generic_Provider_Communication_Certificate_Error` | Services started in the AusweisApp | Certificate key too short |
| `Generic_Provider_Communication_Tls_Error` | Services started in the AusweisApp | Certificate rejected |
| `Generic_Provider_Communication_ServiceUnavailable` | Services started in the AusweisApp | HTTP 503 |
| `Generic_Provider_Communication_Server_Error` | Services started in the AusweisApp | Other HTTP 5xx |
| `Generic_Provider_Communication_Client_Error` | Services started in the AusweisApp | HTTP 4xx |

Android treats the two `Parse_TcToken_…` error codes and `Establish_Pace_Channel_Unknown_Password_Id` as Stop, all others as Retry.

**Smart-eID error codes.** - unused by d-you, such as: `Install_Smart_`, `Delete_Smart_`, `Delete_Personalization_`, `Update_Support_Info_`, `Insert_Card_`, `Smart_`, `Check_Applet_`, `Check_Status_`, `Change_Smart_`, `Prepace_Pace_Smart_`, `Get_Challenge_`, `Get_Session_Id_`, `Initialize_Personalization_`, `Finalize_Personalization_`, `Start_Paos_Response_Personalization_` or `Transmit_Personalization_`.

### 8.9 Errror codes of the Android app (`EID_…`)

The Android app uses these when the SDK reports no error code of its own.

| Error code | Background | What to do | Owner if it persists | Android |
| --- | --- | --- | --- | --- |
| `EID_CARD_DEACTIVATED` | Online ID function is switched off | [P6](#p6-activate-the-online-id-function-or-get-a-new-card-pin). Ask whether a PIN reset letter is on its way | – | Office |
| `EID_PUK_INOPERATIVE` | PUK used ten times | [P6](#p6-activate-the-online-id-function-or-get-a-new-card-pin): new card PIN | – | Office |
| `EID_CARD_UNREADABLE` | PIN or PUK was due but no card information was available | [P1](#p1-fix-the-nfc-read), then [P5](#p5-cross-check-with-the-ausweisapp) | App team | Retry |
| `EID_AUTHENTICATION_FAILED` | Process failed without a detailed error code | [P4](#p4-start-the-process-again), then [P1](#p1-fix-the-nfc-read) and [P2](#p2-fix-the-connection) | App team, with diagnostic report | Retry |
| `EID_AUTHENTICATION_START_FAILED` | SDK did not start the process, for example because of an invalid request address | [P4](#p4-start-the-process-again) | App team | Retry |
| `EID_CHANGE_PIN_FAILED` | PIN change failed without a detailed error code | As for `Change_Pin_Unrecoverable` in 8.6 | App team | Retry |
| `EID_SDK_START_FAILED` | SDK did not start within 15 seconds | Close other apps, restart the phone, update d-you | App team | Retry |
| `EID_CERTIFICATE_MISSING` | Provider details for the consent screen did not arrive within 15 seconds | [P4](#p4-start-the-process-again) | App team and PID Provider | Retry |
| `EID_INTERNAL_ERROR` | SDK reported an internal error | Restart the phone, then [P4](#p4-start-the-process-again) | App team, with diagnostic report | Retry |
| `EID_WRAPPER_ERROR` | Error in the layer between app and SDK | Same as above | App team, with diagnostic report | Retry |
| `EID_BAD_STATE_<command>` | SDK refused a command because it was busy or no longer active, for example `EID_BAD_STATE_RUN_AUTH` or `EID_BAD_STATE_SET_PIN` | Close d-you completely, start again | App team, with the **full** error code | Retry |
| `EID_ACCESS_RIGHTS_MISSING` | SDK did not report which data the provider wants to read | Escalate (see [P9](#p9-escalate)) | App team | Stop |
| `EID_OPTIONAL_RIGHTS_NOT_DROPPED` | Provider requested additional optional data that could not be deselected. The app stops rather than read more than it shows | Escalate. Not a user error | PID Provider and App team | Stop |
| `EID_REDIRECT_MISSING` | Card read successfully, but no return address was supplied | [P4](#p4-start-the-process-again) once | PID Provider | Stop |

### 8.10 Issuance by the server

| Message or error code | Cause | What to do | Owner |
| --- | --- | --- | --- |
| `NO_PID_CONFIG_ADVERTISED`, `PID_CONFIG_RESOLVE_FAILED` when tapping *Add* in the overview, sometimes with the text “Something went wrong issuing your document(s)” | The offer of the PID Provider is empty or cannot be retrieved | Check the connection, try again later | PID Provider |
| **That took too long**, “Please add your Digital ID again.” (Android) | The session expired because too much time passed between start and finish. Not a server fault | *Start again* and finish without a pause | – |
| `ISSUANCE_FAILED` | Issuance failed, or took more than 60 seconds after the Digital ID code was set | The button starts the ID card scan again. Otherwise try later | (usually) PID Provider |
| `PIN_VERIFICATION_FAILED` while **setting** the Digital ID code | An earlier, aborted attempt already set a code, and the new one differs | See [section 9](#9-digital-id-code-and-renewal) before the user tries again. Every wrong entry counts | – |
| `WB_ACCOUNT_UNKNOWN` | Registration data on the phone is missing or unreadable | See [6.2](#62-registration-and-key-error-codes) | Operations |

`ISSUANCE_INTERRUPTED` concerns other credentials, see [section 10](#10-adding-other-credentials).

## 9. Digital ID code and renewal

The Digital ID code (also called wallet PIN) is the 6-digit code the user set in d-you during the PID onboarding process. This is not the PIN associated to the eID card, but a custom PIN that the user defined themselves during PID onboarding; this code is linked to the wallet instance. **After three wrong entries in a row the Digital ID is locked for good.** A correct entry resets the counter. Support cannot reset the code or release the lock / alter the lock status in any way.

| Message or error code | Meaning | What to do |
| --- | --- | --- |
| **Incorrect code. You have 2 more tries.** `PIN_VERIFICATION_FAILED` | The code is wrong | Check that the user is not entering the card PIN (or any other similar PIN that the user might have confused it with). |
| **Incorrect code. You have 1 more try. …** | One attempt left | Continue only if the code is known for certain. Otherwise [P7](#p7-delete-and-re-add-the-digital-id) |
| **Digital ID code entered incorrectly several times** (*Digitaler-Ausweis-Code mehrmals falsch eingegeben*), “Try again in …” `PIN_RETRY_BLOCKED` | The server has set a waiting time | Wait for the countdown; restarting does not help. Code forgotten: *Forgot Digital ID code*, delete the Digital ID and add it again |
| **Your Digital ID is locked** (*Dein Digitaler Ausweis ist gesperrt*) `ACCOUNT_LOCKED` | Three wrong entries | *Add Digital ID again* and set a new code. The user needs the ID card and card PIN ([P7](#p7-delete-and-re-add-the-digital-id)) |
| **Your Digital ID has expired or been used up. …** | Renewal is due; not an error | Enter the Digital ID code. The ID card is not needed |
| **Something went wrong** while renewing, no code and no Trace ID | Renewal failed or took more than 60 seconds | [P2](#p2-fix-the-connection), try again later. Only the time and a screenshot are available for escalation |
| **Something went wrong** after entering the code, with a code | Server fault while checking the code | Try again later. Look up the code in [section 5](#5-connection-and-server-errors) or 6 |
| `PIN_SESSION_TOKEN_VERIFICATION_FAILURE` | The confirmation expired because the step took too long | Try again and enter the code again. If it recurs: [P3](#p3-check-date-and-time), restart, Operations |
| `PIN_KEY_DERIVATION_FAILED`, `PIN_SESSION_TOKEN_DECRYPTION_FAILED` | The app could not process the code or the server’s reply | Restart the app, then [P7](#p7-delete-and-re-add-the-digital-id). If it persists: App team |

**Forgotten code:** it cannot be reset. The user has to delete the Digital ID and add it again ([P7](#p7-delete-and-re-add-the-digital-id)).

**`PIN_VERIFICATION_FAILED` while setting the code:** an earlier attempt to add the Digital ID was aborted after a code had been set. The user should enter **the code from that first attempt**. If they do not know it, the only way out is [P8](#p8-reset-d-you), which deletes all credentials.

**iOS shows “Incorrect code” although the code is certainly correct:** the iOS app also uses this message for other server-related errors. Stop further attempts, ask for time and app version, and escalate accordingly.

## 10. Adding other credentials

The app shows neither an error code nor a Trace ID here, with one exception (`ISSUANCE_INTERRUPTED`). The title is almost always **Oops! Something went wrong** (*Oops! Es ist ein Fehler aufgetreten*), so **ask for the second line** of the dialog that will reveal the actual error code. The texts below come from the Android app.

| Second line or message | Cause | What to do | Notes for support |
| --- | --- | --- | --- |
| **The provider could not be verified. This is not a problem with your wallet. …** | The issuer’s signature is missing, invalid or not trusted | The user cannot fix this. Refer them to the issuer | Note the issuer’s name and the link or QR code of the offer |
| **The credential issuance was interrupted. Please try again.** | The user left the browser before finishing, or the issuer answered too slowly (5 seconds after returning, 20 seconds after consent) | *Try again* and complete the login in the browser | If it happens despite finishing: issuer slow or unreachable |
| **Something went wrong issuing your document(s)** | Issuance failed, also when the fingerprint or device PIN prompt was cancelled | Open the offer again and confirm the prompt | Note time and issuer |
| **If the issue persists, please contact customer support** | Error without further detail | Open the offer again, switch networks | Note time and issuer |
| Other technical text in English | The app shows its internal error text, often with network problems or expired offers | [P2](#p2-fix-the-connection), request a new offer from the issuer | Pass the text on word for word to the App team |
| **Invalid transaction code format. Length should be between 4 to 6 digits …** | The issuer requires a code that the app does not support | The user cannot fix this | Issuer and App team |
| **Unable to fetch and process the credential offer** | The offer contains no credential | Request a new offer | Refer to the issuer |
| **Your code entry was incorrect. Try again.** (*Deine Code-Eingabe war falsch …*) | The issuer’s transaction code is wrong or expired | Check the code or request a new one | The code comes from the issuer, not from d-you |
| **Unsupported Deferred Credential** (as the title) | The issuer wants to deliver the credential later, which this flow does not support | The user cannot fix this | Refer to the issuer |
| **Issuance interrupted** (*Ausstellung abgebrochen*), `ISSUANCE_INTERRUPTED` | Android closed d-you while the user was in the browser | Close other apps, then open the QR code or link again | The only message here with code and Trace ID |

## 11. Sharing data with a service

In most cases the cause lies with the service, not with d-you or the user. The process can only be restarted **at the service**, not from within the app (i.e. a new presentation or issuance session needs to be initiated, new QR code / deep link needs to be created). Always note the name and web address of the service so a potential service-related problem can be triangulated.

### 11.1 Messages

| Message | Cause | What to do | Error code |
| --- | --- | --- | --- |
| **This request was rejected to protect you** (*Die Anfrage wurde zu deiner Sicherheit abgelehnt*): not allowed or not registered | The service is not registered or its certificate is invalid | **Do not bypass.** Contact the service. If suspicious: *Report suspicious activity* | None visible. Internal: `RELYING_PARTY_TRUST_FAILURE` |
| Same title: “asking for more data than it’s registered for” | The service requests data it is not registered for | As above | None visible. Internal: `RELYING_PARTY_UNKNOWN_SCOPE` |
| **The service rejected the verification** (*Der Dienst hat die Verifizierung abgelehnt*) | The service received the data and refused it | Contact the service | `RELYING_PARTY_REJECTED` |
| **Server can’t be reached** (*Server nicht erreichbar*) | The service’s server cannot be reached | Start again at the service in a few minutes; if it persists, inform the service | `RELYING_PARTY_UNREACHABLE` |
| **That took too long**, with *Back to service* | The service did not answer in time | *Back to service* and start again there | Trace ID only. Internal: `RELYING_PARTY_TIMEOUT` |
| **That took too long**, with *Try again* | The connection was too slow or dropped while sending | *Try again*, switch networks | `INTERMITTENT_NETWORK` |
| **You’re offline** | No connection to the service | [P2](#p2-fix-the-connection) | `WALLET_NO_NETWORK` (Android) |
| **Something went wrong**, “Go back to where you started …” | The request is faulty, unencrypted or expired, or the credential lacks requested details | Start again at the service. If it recurs, report it to the service | `RELYING_PARTY_INVALID_REQUEST`, `RELYING_PARTY_RESPONSE_ENCRYPTION_REQUIRED`, `RELYING_PARTY_OTHER`. No error code: the credential lacks requested details |
| **Something went wrong**, “… start verification of your credential again” | Unexpected error that could not be classified | Start again at the service | No error code. Ask for Trace ID and diagnostic report |
| **Something went wrong** | Fault in the app itself | Restart the app, try again. If it persists: App team, with diagnostic report | `WALLET_OTHER`, `WALLET_MISSING_UNLOCK_DATA` |
| **Something went wrong**, “… add your digital ID again” | The wallet server does not know the Digital ID account | [P7](#p7-delete-and-re-add-the-digital-id). On Android the button only closes the dialog, so delete the Digital ID in the overview | Operations, with Trace ID |
| **You need a valid credential to continue** (*Du benötigst einen gültigen Nachweis …*) | The requested credential is missing, expired or has the wrong format | Add the credential, then start again at the service. Which credential is required? Is it in the overview? | None visible. Internal: `RELYING_PARTY_UNSUPPORTED_FORMATS` |
| **You need a valid Digital ID to continue** (*Du benötigst einen gültigen Digitalen Ausweis …*) | The Digital ID is missing, expired or could not be renewed | *Add a valid Digital ID*. Check the validity in its details | None |

### 11.2 iOS error codes

iOS uses different error code names. A suffix after the dot gives the exact cause, for example `invalid_request.missingNonce`. **Always record the full error code including the suffix.**

| iOS error code | Android counterpart | Cause | What to do |
| --- | --- | --- | --- |
| `invalid_request`, `invalid_client`, `invalid_scope`, `invalid_transaction_data`, `invalid_request_uri_method`, `vp_formats_not_supported`, `invalidQueryResolution`, `notSecuredRequest`, `responseEncryptionMissing` | `RELYING_PARTY_INVALID_REQUEST`, `RELYING_PARTY_RESPONSE_ENCRYPTION_REQUIRED`, `RELYING_PARTY_OTHER` | Invalid, malformed or unencrypted request | Try again. If it persists, inform the service |
| `internalError` | `RELYING_PARTY_REJECTED`, or no error code | The service rejected the answer, or an unclassified error. iOS shows only “Something went wrong” in both cases | Try again, then contact the service. If other services fail too: App team |
| `storageError`, `fileAccessError`, `unsupportedAlgorithm`, `invalidStatusToken`, `wallet_unavailable` | `WALLET_OTHER`, `WALLET_MISSING_UNLOCK_DATA` | Fault in the app | Restart the app. If it persists: App team |
| None (Trace ID only) | `RELYING_PARTY_UNREACHABLE` | Service cannot be reached. iOS shows “That took too long” | Try again later at the service |

### 11.3 What the activity log says

d-you records rejected requests under *Activities*. The entry names the reason:

| Text of the entry | Meaning |
| --- | --- |
| You rejected this request. | The user declined |
| … because the service requested too much data. | Automatic rejection |
| … because the service is unknown. | Automatic rejection |
| This request was rejected by the service. | The service refused |

In addition to logging presentation requests regardless of their respective outcome (`success` or `failure`), the activity log also contains issuance and credential deletion activities.
Each activity can be deleted manually by the user, if desired.

Please note that there's no way to retrieve the activity log remotely.

For each access attempt, a biometric authentication (or other lock type, depending on the phone's screen lock setup) will be required.

## 12. Deleting, and problems without a message

| What the user sees | Cause | What to do | Notes for support |
| --- | --- | --- | --- |
| **Oops! Something went wrong** while deleting the Digital ID, with an error code such as `NO_INTERNET` in the second line | Deleting needs the wallet server, and the request failed | [P2](#p2-fix-the-connection), then *Try again* | The second line is the server error code. The Digital ID still exists |
| *Delete Digital ID now* on the waiting screen does nothing | Deleting failed; the app does not report it here | Check the connection, then delete the Digital ID in the overview | Deleting from the overview shows the error code |
| App jumps back while sharing, no message | Fingerprint, face or device PIN prompt was cancelled | Repeat and confirm | No log entry needed |
| App closes at start | Confirmation cancelled or storage locked | See [7.7](#77-screen-lock-and-closing-of-the-app) | If no prompt appears, it is a crash: could be a manipulated phone; escalate if in doubt |
| Start screen stays | Error dialog was dismissed | See [6.1](#61-messages-at-app-start) |  |
| “Diagnostic report sent”, but nothing arrives | The app shows success at once, even if sending fails | Trigger the error again with a working connection and resend | Compare times, ask about network problems |

## 13. Second level

Error code, Trace ID and diagnostic report are the only three ways to the cause in the production app. A log export exists only in test versions (e.g. Sandbox).

### 13.1 Tools and their limits

| Tool | What it provides | Limits |
| --- | --- | --- |
| Error code | Assigns the error to a system | Missing for connection errors and other credentials |
| Trace ID | 32-character ID under which the backend logs the request | No entry if the request never reached the server. After automatic retries, the ID of the last attempt applies |
| Diagnostic report | App logs of the last 5 minutes (at most 1,000 entries), stored in the telemetry backend under the Trace ID | Only from an error dialog with a Trace ID, once per Trace ID, empty after an app restart; only uploaded upon explicit user interaction & only under the condition that an error-related log is generally present |
| *Contact d-you* | Opens the support form in the browser and passes on the Trace ID | The error code is not passed on and has to be copied |
| *Activities* in the app | Time and reason of rejected requests | No technical errors |
| Log export (settings, debug menu) | Complete log files | Only in the `sandbox` app |

### 13.2 Tracing a case

1. Search for the Trace ID in the telemetry backend. The flows are called `Issuance` (adding) and `Presentation` (sharing data / presenting data to RPs).
2. **No result:** check the time and time range. If they are right and no corresponding entry is found that could be associated, a network problem on the user’s side would be plausible.
3. **Result with a server error:** find the system behind the error code and pass the case to its owner ([P9](#p9-escalate)).

### 13.3 Block list cases (`DEVICE_VULNERABLE_UNFIXABLE`)

**What the backend compares:** on iPhones the hardware identifier, for example iPhone15,3. On Android up to three identifiers: model, product and device code. For a Galaxy A14 5G these are SM-A146P, a14xmeea and a14xm.

**Rare special cases** (possible according to the error code):

- **Variant blocked by accident:** an entry may name a single identifier. If several variants share it, unaffected phones are blocked too.
- **Contradictory entry:** it says “unfixable” but names a patch level or iOS version that solves the problem. The backend does not prevent this.
- **Entry limited to certain Android versions:** a major Android update can lift the block, although the error code suggests otherwise.

**Types of vulnerabilities behind the list.** Which type applies to which model is not published.

| Type | Meaning | Why an update often does not help |
| --- | --- | --- |
| Boot chain (bootloader, chain of trust) | The secure start of the phone can be bypassed | An error in the start code burned into the chip cannot be changed |
| Key storage (TEE, secure hardware storage) | Secret keys could be read or misused | Hardware errors remain. Firmware errors remain if the manufacturer supplies no fix |
| Privilege escalation (rooting) | An app could gain full control of the system | No patch available for this model |
| Remote code execution | Attackers could run code without holding the phone | No patch available for this model |

A publicly documented example of the first type is the [boot ROM flaw in the MediaTek Dimensity 7300](https://decrypt.co/350867/ledger-smartphone-chip-vulnerable-unpatchable-attacks) (December 2025). It only illustrates why “unfixable” exists. It is no evidence that d-you blocks a model for this reason. Do not mention it to users.

### 13.4 Internal error codes behind `SECURITY_VIOLATION`

The user sees only `SECURITY_VIOLATION` (HTTP 403). The trace shows one of these internal error codes. “New check” means restarting the app on iOS and [P8](#p8-reset-d-you) on Android.

| Internal error code | Platform | Meaning | Possible causes and next step |
| --- | --- | --- | --- |
| `RASP_KEY_MISSING` | Both | Key ID of the runtime protection is missing | Outdated app: update, new check |
| `RASP_RESPONSE_INVALID` | Both | Runtime protection reply is missing or was rejected | Outdated app, rooting, manipulation tools, emulator |
| `KA_CERT_VALIDATION_ERROR` | Android | Certificate, revocation status, time stamp or signing key invalid | **Collects several causes:** wrong phone clock; revocation list not retrievable (many users); phone certificate revoked; root certificate not trusted, for example on an emulator; invalid data from the app |
| `KA_CHALLENGE_INVALID` | Android | Attestation does not match the request | One-time mismatch: new check |
| `KA_SECURITY_LEVEL_MISMATCH` | Android | Key is not stored in secure hardware | Different phone |
| `KA_KEY_NOT_GENERATED` | Android | Key was not generated in secure hardware | Different phone |
| `KA_BOOT_STATE_UNVERIFIED` | Android | System is not verified by the manufacturer | Alternative system with locked bootloader: original system needed |
| `KA_PACKAGE_NAME_MISMATCH` | Android | Wrong package name of the app | One user: unofficial app. Many users after a release: backend configuration |
| `KA_SIGNATURE_DIGEST_MISMATCH` | Android | App signature does not match | As above |
| `KA_PLAUSIBILITY_DEVICE_MISMATCH` | Android | Model or device differs from the registration | [P8](#p8-reset-d-you) |
| `KA_PLAUSIBILITY_VERSION_DECREASE` | Android | System, patch level or app version is older than registered | Update to at least the last working state |
| `KA_DEVICE_CLASS_MISMATCH` | Android | Reported model differs from the hardware attestation | Remove spoofing tools. Unmodified phone: possible false alarm |
| `DCAT_CERT_VALIDATION_ERROR` | iOS | Attestation invalid, missing or expired | App sends invalid data: App team |
| `DCAT_CHALLENGE_INVALID` | iOS | Attestation does not belong to the current request | One-time mismatch: new check |
| `DCAT_RP_ID_MISMATCH` | iOS | Wrong app ID or development environment | One user: unofficial app. Many users after a release: backend configuration |
| `DCAT_ATTESTATION_COUNTER_INVALID` | iOS | Counter invalid | New check. If it recurs: Operations |
| `DCAS_ASSERTION_VALIDATION_ERROR` | iOS | Signature or format invalid, or stored attestation missing | New check. Repeated on one version or model: App team |
| `DCAS_CHALLENGE_INVALID` | iOS | Request wrong or invalid | One-time mismatch: new check. If it recurs: Operations |
| `DCAS_RP_ID_MISMATCH` | iOS | Wrong app ID | Unofficial app: install from the App Store |
| `DCAS_ATTESTATION_COUNTER_INVALID` | iOS | Counter did not change between two requests | Reply overtaken by a newer one: new check |
| `IDP_MODEL_MISMATCH` | iOS | Model differs from the stored one | [P8](#p8-reset-d-you) |
| `IDP_VERSION_DECREASE` | iOS | System or app version is older than the stored one | Update to at least the last working state |

### 13.5 Internal error codes behind the other device check error codes

| User sees | Internal error codes |
| --- | --- |
| `OUTDATED_APP_VERSION` | `KA_MINIMUM_APP_VERSION`, `RASP_UNKNOWN_KEY` |
| `OUTDATED_OS_VERSION` | `KA_OS_MINIMUM_VERSION`, `IDP_MINIMUM_OS_VERSION` |
| `OUTDATED_PATCH_LEVEL` | `KA_MINIMUM_PATCH_LEVEL` |
| `INVALID_BOOTLOADER_STATE` | `KA_BOOTLOADER_UNLOCKED` |
| `DEVICE_VULNERABLE_FIXABLE` | `DV_VULNERABLE_DEVICE_CLASS_FIXABLE` |
| `DEVICE_VULNERABLE_UNFIXABLE` | `DV_VULNERABLE_DEVICE_CLASS_UNFIXABLE` |
| `ACCOUNT_REVOKED` | `DV_ACCOUNT_REVOKED` |
| `ACCOUNT_NOT_FOUND` | `DV_ACCOUNT_NOT_FOUND`, `DV_WRONG_DEVICE_TYPE` |
| `KEY_ALREADY_REGISTERED` | `DV_KEY_ALREADY_REGISTERED` |
| `MALFORMED_KEY` | `DV_MALFORMED_KEY` |
| `BAD_REQUEST` | `KA_MALFORMED_OS_VERSION`, `IDP_MALFORMED_OS_VERSION` |
| `SKIP_INTEGRITY_CHECKS_NOT_ALLOWED` | `DV_SKIP_INTEGRITY_CHECKS_NOT_ALLOWED` |

## 14. Reply templates (to be refined)

Replace the text in \[brackets\] and send the reply in the user’s language.

**A: Card could not be read** (8.3, 8.6)

> Thank you for getting in touch. The connection between your phone and your ID card was interrupted, so the card could not be read completely. Please remove your phone case, place the card on a non-metal surface, and hold the phone still against it until d-you confirms success. If it still doesn’t work after three attempts, please run “Check device and ID card” in the free AusweisApp and tell us the result.

**B: Connection problem** (5.1, 8.6)

> Thank you for getting in touch. d-you could not reach the service it needs. Please set your phone’s date and time to automatic, turn off any VPN, and switch between Wi-Fi and mobile data. Then try again. If the message comes back, please send us the error code and Trace ID.

**C: Service fault** (8.7, after one retry on another network)

> Thank you for trying again. The problem is on the service side, so there is nothing you need to change on your phone or ID card. We have passed your report to the responsible team \[reference\]. Please try again \[time frame\].

**D: Online ID function switched off** (8.2, 8.3)

> Thank you for getting in touch. The online function of your ID card is currently switched off, and d-you needs it to add your Digital ID. Your citizens’ office can switch it on for you. If you have a residence permit, please contact your immigration office. After that, you can start again in d-you.

**E: Phone model is on the list of unsupported models** (7.3)

> Hello \[name\],
>
> Thank you for your message. Unfortunately, d-you can’t currently be used on your \[model\]. The app has reported a security issue for this model that an update can’t fix. The cause is the phone model, not anything you did, and it doesn’t mean your phone was attacked.
>
> To protect your Digital ID, the app deleted its data on this phone. You can set up d-you on a supported phone and add your credentials again. For this, you need your ID card with the online ID function switched on and your 6-digit card PIN. You can find the models that are currently not supported at https://eudi-wallet.gov.de/faq.
>
> Your physical ID card or residence permit remains valid. Using d-you is voluntary.

**F: Phone model is not on the list, or it is an iPhone** (7.3)

> Hello \[name\],
>
> Thank you for your message. Your \[model\] is not on the published list of unsupported phones, so we are taking a closer look. Please send us a screenshot of the message with the error code and Trace ID, the exact model number, the version of the operating system, and the approximate time of the error.
>
> We don’t need your PIN, your Digital ID code or your deletion key. Please don’t send them to us.

**G: “But my phone is up to date”** (7.3)

> Your phone can have every update and still be affected. Some vulnerabilities are in the hardware or in parts for which no update exists. That is why d-you checks the model as well as the update status.

**H: “Will my phone be supported later?”** (7.3)

> The project is working on making d-you available on more models. We can’t give you a date for your model. You can find the current status at https://eudi-wallet.gov.de/faq.

**I: “Where are my credentials?”** (7.1)

> The app deleted them on this phone, and there is no backup. You can add them again on another phone. You can use your Digital ID on up to two phones at the same time. If you set it up a third time, the oldest one becomes invalid.
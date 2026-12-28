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
| App ist nicht die offizielle Version oder anders signiert | Android, iOS | z. B. als APK-Datei installiert, Entwicklerversion | App deinstallieren, aus dem offiziellen Store installieren | `KA_PACKAGE_NAME_MISMATCH`, `KA_SIGNATURE_DIGEST_MISMATCH`, `DCAT_RP_ID_MISMATCH`, `DCAS_RP_ID_MISMATCH` |
| App-Version ist älter als bei der letzten erfolgreichen Prüfung | Android, iOS | z. B. von der Testversion zurück zur Store-Version gewechselt | Mindestens die vorherige Version installieren | `KA_PLAUSIBILITY_VERSION_DECREASE`, `IDP_VERSION_DECREASE` |
| Betriebssystem oder Android-Patchstand ist älter als bei der letzten erfolgreichen Prüfung | Android, iOS | z. B. Beta beendet, System zurückgestuft | Systemupdates installieren, bis der frühere Stand erreicht ist | `KA_PLAUSIBILITY_VERSION_DECREASE`, `IDP_VERSION_DECREASE` |
| Einmaliger Prüffehler: Antwort passt nicht zur aktuellen Anfrage oder wurde von einer neueren überholt | Android, iOS | Nächster Versuch klappt | App neu starten, einmal neu versuchen. Bei Wiederholung eskalieren. | `KA_CHALLENGE_INVALID`, `DCAT_CHALLENGE_INVALID`, `DCAS_ATTESTATION_COUNTER_INVALID`, `DCAS_ASSERTION_VALIDATION_ERROR` |

## Gründe, die am Gerät liegen

Diese Fälle lassen sich durch Einstellungen in der App nicht lösen. Meist hilft nur das Originalsystem oder ein anderes Gerät.

| Grund | Plattform | Was dem User sagen | Interner Code |
| --- | --- | --- | --- |
| Verändertes oder alternatives Android bei gesperrtem Bootloader, z. B. GrapheneOS | Android | Die Wallet braucht das Originalsystem des Herstellers. | `KA_BOOT_STATE_UNVERIFIED` |
| Root, Manipulationswerkzeuge, Emulator oder veränderte App | Android, iOS | Veränderungen entfernen oder ein unverändertes Gerät nutzen. | `RASP_RESPONSE_INVALID` (siehe „Offene Punkte“), `KA_CERT_VALIDATION_ERROR` |
| Sicherheitszertifikat des Geräts ist gesperrt, bei Google oder in der eigenen Sperrliste | Android | Der User hat nichts falsch gemacht und kann es nicht beheben. Anderes Gerät nutzen. | `KA_CERT_VALIDATION_ERROR` |
| Gerät hat keinen anerkannten Hardware-Schlüsselspeicher | Android | Das Gerät erfüllt die Voraussetzungen nicht. Anderes Gerät nutzen. | `KA_SECURITY_LEVEL_MISMATCH`, `KA_KEY_NOT_GENERATED`, `KA_CERT_VALIDATION_ERROR` |
| Gemeldete Modellangaben passen nicht zu den Angaben der Gerätehardware | Android | Werkzeuge entfernen, die ein anderes Modell vortäuschen. Bei unverändertem Gerät eskalieren: mögliche Fehlablehnung. | `KA_DEVICE_CLASS_MISMATCH` |
| Gerätemodell weicht vom registrierten Gerät ab | Android, iOS | Eskalieren. Danach kann eine Neuinstallation mit neuer Registrierung helfen. | `KA_PLAUSIBILITY_DEVICE_MISMATCH`, `IDP_MODEL_MISMATCH` |

## Ursachen in Backend oder App: sofort eskalieren

`SECURITY_VIOLATION` kann auch bei völlig intakten Geräten erscheinen. Das wichtigste Signal ist eine Häufung.

| Ursache | Muster in den Anfragen | Was dem User sagen | Interner Code |
| --- | --- | --- | --- |
| Das Backend kann die Google-Sperrliste nicht laden und lehnt deshalb ab | Viele Android-User gleichzeitig, verschiedene Modelle, iOS nicht betroffen | Störung auf Anbieterseite, später erneut versuchen | `KA_CERT_VALIDATION_ERROR` |
| Hinterlegte Signatur oder App-ID passt nicht zu einem neuen App-Release | Viele User mit derselben neuen App-Version | Fall wird technisch geprüft, eine Neuinstallation hilft nicht | `KA_PACKAGE_NAME_MISMATCH`, `KA_SIGNATURE_DIGEST_MISMATCH`, `DCAT_RP_ID_MISMATCH` |
| App sendet fehlerhafte oder nicht zusammenpassende Prüfdaten | Wiederholt bei einer App-Version oder einem Modell | Fall wird technisch geprüft | `KA_CERT_VALIDATION_ERROR`, `DCAT_CERT_VALIDATION_ERROR`, `DCAS_ASSERTION_VALIDATION_ERROR` |

## Abgrenzung: Diese Fälle haben eigene Fehlercodes

Das Backend meldet immer nur die erste fehlgeschlagene Prüfung. Nach einer Korrektur kann deshalb ein anderer Code erscheinen, etwa `OUTDATED_PATCH_LEVEL`.

| Fehlercode | Bedeutung | Rat an den User |
| --- | --- | --- |
| `OUTDATED_APP_VERSION` | App-Version wird nicht mehr unterstützt | App aktualisieren |
| `OUTDATED_OS_VERSION` | Betriebssystem ist zu alt | Systemupdate installieren |
| `OUTDATED_PATCH_LEVEL` | Android-Sicherheitspatch ist zu alt | Sicherheitsupdate installieren |
| `INVALID_BOOTLOADER_STATE` | Bootloader ist entsperrt | Originalsystem mit gesperrtem Bootloader nutzen |
| `DEVICE_VULNERABLE_FIXABLE` | Bekannte Schwachstelle, per Update behebbar | Systemupdate installieren |
| `DEVICE_VULNERABLE_UNFIXABLE` | Bekannte Schwachstelle, nicht behebbar | Anderes Gerät nutzen |
| `ACCOUNT_REVOKED` | Registrierung wurde gesperrt | Eigener Prozess, kein Geräte-Troubleshooting |

## Nachschlagen für den 2nd Level

Die `trace_id` aus der Fehlerantwort führt zu Trace und Log mit dem Text der Ausnahme. Den internen Code selbst (`mdvm.internal_error_code`) enthält der Trace nur bei aktivem `traceDebugInfo`, die Analysetabelle nur bei aktivem `saveAnalytics`. Beide sind standardmäßig aus. Wie oft welcher Code auftritt, zeigt die Metrik `mdvm_device_rejected`.

### `KA_CERT_VALIDATION_ERROR` genauer bestimmen

Dieser Code bündelt mehrere Ursachen. Der Ausnahmetext unterscheidet sie:

| Text enthält | Ursache |
| --- | --- |
| `creation time too far in the future` oder `in the past` | Geräteuhr falsch |
| `Could not init revocation list` | Sperrliste nicht erreichbar, Backend-Störung |
| `Certificate … revoked` | Zertifikat des Geräts gesperrt |
| `No matching root certificate` | Keine anerkannte Herstellerkette, z. B. Emulator |
| `Requested attested key mismatch` | App hat den falschen Schlüssel geprüft, App-Fehler |

### Listing of internal error codes

| Internal code | Platform | Meaning |
| --- | --- | --- |
| `RASP_KEY_MISSING` | Android, iOS | Key ID of runtime protection is missing |
| `RASP_RESPONSE_INVALID` | Android, iOS | Runtime protection response is missing or has been rejected |
| `KA_CERT_VALIDATION_ERROR` | Android | Zertifikat, Sperrstatus, Zeitstempel oder Schlüssel ungültig |
| `KA_CHALLENGE_INVALID` | Android | Nachweis gehört nicht zur aktuellen Anfrage |
| `KA_SECURITY_LEVEL_MISMATCH` | Android | Schlüssel liegt nicht in sicherer Hardware |
| `KA_KEY_NOT_GENERATED` | Android | Schlüssel wurde nicht in der Hardware erzeugt |
| `KA_BOOT_STATE_UNVERIFIED` | Android | System ist nicht vom Hersteller verifiziert |
| `KA_PACKAGE_NAME_MISMATCH` | Android | Falscher Paketname der App |
| `KA_SIGNATURE_DIGEST_MISMATCH` | Android | App ist anders signiert |
| `KA_PLAUSIBILITY_DEVICE_MISMATCH` | Android | Modell, Produkt oder Gerät weicht vom gespeicherten Stand ab |
| `KA_PLAUSIBILITY_VERSION_DECREASE` | Android | System, Patchstand oder App älter als gespeichert |
| `KA_DEVICE_CLASS_MISMATCH` | Android | Von der App gemeldetes Modell passt nicht zum Hardware-Nachweis |
| `DCAT_CERT_VALIDATION_ERROR` | iOS, Einrichtung | Apple-Nachweis ungültig, abgelaufen oder fehlerhaft |
| `DCAT_CHALLENGE_INVALID` | iOS, Einrichtung | Apple-Nachweis gehört nicht zur aktuellen Anfrage |
| `DCAT_RP_ID_MISMATCH` | iOS, Einrichtung | Falsche App-ID oder Entwicklungsumgebung |
| `DCAT_ATTESTATION_COUNTER_INVALID` | iOS, Einrichtung | Zähler ungültig; wird derzeit nicht erreicht |
| `DCAS_ASSERTION_VALIDATION_ERROR` | iOS | Signatur oder Format ungültig, oder gespeicherter Nachweis fehlt |
| `DCAS_CHALLENGE_INVALID` | iOS | Falsche Anfrage; wird derzeit nicht erreicht |
| `DCAS_RP_ID_MISMATCH` | iOS | Falsche App-ID |
| `DCAS_ATTESTATION_COUNTER_INVALID` | iOS | Zähler nicht höher als beim letzten Mal |
| `IDP_MODEL_MISMATCH` | iOS | Modell weicht vom gespeicherten Stand ab |
| `IDP_VERSION_DECREASE` | iOS | iOS oder App älter als gespeichert, oder App-Version fehlt |
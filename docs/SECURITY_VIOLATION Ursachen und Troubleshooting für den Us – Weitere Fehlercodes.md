# Weitere Fehlercodes, die User sehen können

28\. Dez. 2026 · @Sebastian

Neben `SECURITY_VIOLATION` führen sieben weitere Codes zu einem eigenen Sperrbildschirm. Die meisten übrigen stehen im allgemeinen Fehlerdialog hinter „Technische Details zum Fehler“, zusammen mit der Trace-ID.

Die Übersicht gilt für Android 0.121.8 und iOS 0.8.3 (veröffentlichter Code vom 18.12.2026). Die Ursachen stammen aus dem Code. Der Rat an die User ist daraus abgeleitet und nicht am Gerät getestet.

## So findet der Support den passenden Abschnitt

1. **Code und Trace-ID erfragen.** User klappen „Technische Details zum Fehler“ auf und kopieren beides, oder sie schicken einen Screenshot.
2. **Melden sich viele User mit demselben Code?** Dann als Störung melden, statt die Fälle einzeln zu bearbeiten.
3. **Code in diesem Tab suchen** und den Rat aus der Tabelle geben.
4. **Hilft das nicht?** Eskalieren mit Code, Trace-ID, Zeitpunkt, Plattform, Gerätemodell, System- und App-Version. Bietet der Dialog „Diagnosebericht senden“ an, sollte der User das vorher tun.

## Handy oder App wird abgelehnt

Bei `INVALID_BOOTLOADER_STATE`, `DEVICE_VULNERABLE_UNFIXABLE` und `ACCOUNT_REVOKED` löscht die App alle d-you-Daten auf dem Handy. Bei den anderen vier Codes bleiben sie erhalten.

| Fehlercode | Ursache | Bildschirm | Rat an den User |
| --- | --- | --- | --- |
| `OUTDATED_APP_VERSION` | App-Version wird nicht mehr unterstützt | „App-Update erforderlich“ | App im Store aktualisieren. Ist sie schon aktuell: eskalieren |
| `OUTDATED_OS_VERSION` | Android oder iOS ist älter als die Mindestversion | „Update deines Handys erforderlich“ | Systemupdate installieren. Gibt es keines: anderes Handy nutzen |
| `OUTDATED_PATCH_LEVEL` | Nur Android: Sicherheitspatch ist zu alt, fehlt oder liegt mehr als einen Monat in der Zukunft | „Update deines Handys erforderlich“ | Sicherheitsupdate installieren. Gibt es keines: anderes Handy nutzen |
| `DEVICE_VULNERABLE_FIXABLE` | Bekannte Schwachstelle, die ein Systemupdate schließt | „Update deines Handys erforderlich“ | Systemupdate installieren |
| `DEVICE_VULNERABLE_UNFIXABLE` | Bekannte Schwachstelle im Gerätemodell, die kein Update schließt | „Nutzung auf diesem Handy nicht möglich“ | Anderes Handy nutzen. Der User hat nichts falsch gemacht |
| `INVALID_BOOTLOADER_STATE` | Nur Android: Bootloader ist entsperrt | „Nutzung auf diesem Handy nicht möglich“ | Zuerst das Originalsystem des Herstellers installieren, dann den Bootloader schließen und d-you neu installieren. Vorher Daten sichern, denn das löscht in der Regel das ganze Handy |
| `ACCOUNT_REVOKED` | Registrierung wurde widerrufen: mit dem Löschschlüssel des Users oder durch den Betreiber, z. B. wegen einer nicht behebbaren Schwachstelle | „d-you-Daten wurden gelöscht“; iOS zeigt den Code nicht an | „d-you neu einrichten“ antippen. Hat der User den Löschschlüssel nicht selbst benutzt: eskalieren |

## Digitaler-Ausweis-Code falsch oder gesperrt

User haben drei Versuche. Eine richtige Eingabe setzt den Zähler zurück.

| Fehlercode | Ursache | Anzeige | Rat an den User |
| --- | --- | --- | --- |
| `PIN_VERIFICATION_FAILED` | Code falsch eingegeben | „Falscher Code. Du hast noch 2 Versuche.“, ohne Fehlercode | Vor dem nächsten Versuch im Passwort-Manager nachsehen |
| `ACCOUNT_LOCKED` | Code dreimal falsch eingegeben | Android: „Dein Digitaler Ausweis ist gesperrt“. Beim Vorzeigen kann iOS den Fehlercode anzeigen | Digitalen Ausweis neu hinzufügen und dabei einen neuen Code festlegen |
| `PIN_RETRY_BLOCKED` | Wartezeit nach einer Fehleingabe läuft noch. Mit den Standardwerten des Backends gibt es keine | „Digitaler-Ausweis-Code mehrmals falsch eingegeben“ mit Countdown, ohne Fehlercode | Countdown abwarten |
| `PIN_SESSION_TOKEN_VERIFICATION_FAILURE` | Code-Eingabe ist abgelaufen. Sie gilt 1 Minute | Allgemeiner Fehlerdialog | Vorgang neu starten und den Code erneut eingeben |
| `PIN_KEY_DERIVATION_FAILED`, `PIN_SESSION_TOKEN_DECRYPTION_FAILED` | Nur Android: Die App konnte den Code oder die Antwort des Backends nicht verarbeiten | Allgemeiner Fehlerdialog | App neu starten. Bei Wiederholung eskalieren |

**iOS meldet auch Serverfehler als falschen Code.** Scheitert die Prüfung aus einem anderen Grund, etwa `DB_UNAVAILABLE`, steht dort trotzdem „Falscher Code. Du hast noch 2 Versuche.“ Ist sich ein iPhone-User sicher, richtig getippt zu haben, zuerst eine Störung ausschließen.

## Vorübergehende Störungen

Hier hilft meist ein neuer Versuch, die Daten bleiben erhalten. Häufen sich die letzten drei Codes der Tabelle, liegt die Störung beim Anbieter.

| Fehlercode | Ursache | Rat an den User |
| --- | --- | --- |
| `NO_INTERNET`, `WALLET_NO_NETWORK` | Handy ist offline. Meist steht nur „Du bist offline“ da | Internetverbindung prüfen |
| `INTERMITTENT_NETWORK` | Verbindung zu langsam oder unterbrochen | Erneut versuchen, möglichst in einem anderen Netz |
| `RATE_LIMITED` | Zu viele Anfragen in kurzer Zeit | Angezeigte Wartezeit abwarten, sonst einige Minuten |
| `CHALLENGE_EXPIRED` | Die App hat länger als 1 Minute für ihre Antwort gebraucht | Mit stabiler Verbindung erneut versuchen |
| `MDVM_TOKEN_EXPIRED` | Die Freigabe des Handys (5 Minuten gültig) lief während des Vorgangs ab | Vorgang neu starten |
| `DB_UNAVAILABLE` | Datenbank des Backends nicht erreichbar | Später erneut versuchen |
| `HSM_UNAVAILABLE`, auf iOS auch `SERVER_UNAVAILABLE` | Sicherheitsmodul für die Schlüssel nicht erreichbar | Später erneut versuchen |
| `INTERNAL_SERVER_ERROR` | Unerwarteter Fehler im Backend | Später erneut versuchen. Bei Wiederholung eskalieren |

## Registrierung oder Schlüssel passen nicht mehr

Zuerst die App neu starten. Bleibt der Fehler, vor einer Neueinrichtung eskalieren: Danach müssen User den Digitalen Ausweis und alle Nachweise neu hinzufügen.

| Fehlercode | Ursache | Nächster Schritt |
| --- | --- | --- |
| `ACCOUNT_NOT_FOUND` | Das Backend kennt die Registrierung dieses Handys nicht. Bei der Einrichtung registriert sich die App einmal selbst neu | Eskalieren, dann d-you neu einrichten |
| `MDVM_KEY_NOT_FOUND`, `ACCOUNT_NOT_FOUND_LOCALLY`, `WB_ACCOUNT_UNKNOWN` | Nur Android: Die Registrierung fehlt auf dem Handy | Eskalieren, dann d-you neu einrichten |
| `WALLET_REGISTRATION_STORAGE_ERROR` | Nur Android: Die App konnte die Registrierung nicht auf dem Handy speichern oder lesen | Freien Speicherplatz prüfen, Einrichtung wiederholen |
| `WALLET_REGISTRATION_REVOCATION_CODE_DECRYPTION_ERROR` | Nur Android: Die App konnte den Löschschlüssel nicht entschlüsseln | Einrichtung wiederholen, sonst eskalieren |
| `KEY_ALREADY_REGISTERED` | Der Schlüssel dieses Handys ist schon registriert. Bei der Einrichtung versucht die App es einmal selbst neu | Eskalieren |
| `ACCOUNT_EXPIRED` | Das Konto des Digitalen Ausweises hängt an einem abgelaufenen Schlüssel des Backends | Digitalen Ausweis löschen und neu hinzufügen |
| `ACCOUNT_INTEGRITY_FAILURE` | Das Konto des Digitalen Ausweises hat die Echtheitsprüfung im Backend nicht bestanden | Eskalieren, dann Digitalen Ausweis löschen und neu hinzufügen |
| `WRAPPED_PRVK_VERIFICATION_FAILURE` | Das Backend akzeptiert den Schlüssel des Digitalen Ausweises nicht | Digitalen Ausweis löschen und neu hinzufügen |
| `PIN_ALREADY_INITIALIZED`, `PIN_NOT_INITIALIZED` | App und Backend sind uneins, ob ein Digitaler-Ausweis-Code festgelegt ist | Eskalieren |

## Technische Fehler: mit Trace-ID eskalieren

User können diese Ursachen meist nicht beheben. App aktualisieren, einmal neu versuchen, dann eskalieren.

| Fehlercode | Ursache |
| --- | --- |
| `SIGNATURE_VERIFICATION_FAILURE` | Unterschrift der Anfrage passt nicht zum registrierten Schlüssel |
| `CHALLENGE_VERIFICATION_FAILURE` | Einmalwert der Anfrage ist ungültig oder gehört nicht zu diesem Vorgang |
| `MDVM_TOKEN_VERIFICATION_FAILURE` | Freigabe des Handys ist fehlerhaft oder passt nicht zur Anfrage |
| `WRONG_CONTENT_DIGEST` | Inhalt der Anfrage passt nicht zu ihrer Prüfsumme. Einmal ohne VPN oder Firmennetz versuchen |
| `CONTENT_LENGTH_EXCEEDED` | Anfrage ist größer als 1 MiB |
| `BAD_REQUEST` | Anfrage ist unvollständig oder falsch aufgebaut |
| `MALFORMED_KEY`, `MALFORMED_ENC_PUB_KEY`, `MALFORMED_WIA_PUB_KEY`, `MALFORMED_PIN_PUB_KEY`, `MALFORMED_DATA_HASH` | App hat einen Schlüssel oder eine Prüfsumme im falschen Format geschickt |
| `UNKNOWN_ENCRYPTION_KID` | Backend kennt den verwendeten Verschlüsselungsschlüssel nicht. Die App versucht es selbst ein zweites Mal |
| `SKIP_INTEGRITY_CHECKS_NOT_ALLOWED` | App wollte die Geräteprüfung überspringen, was nur in Testumgebungen erlaubt ist. Prüfen, ob die App aus dem Store stammt |
| `UNKNOWN` | Nur Android: nicht eingeordneter Fehler, z. B. eine ungültig unterschriebene Antwort des Backends |

## Digitalen Ausweis hinzufügen

Diese Codes zeigt nur Android. Auf dem iPhone sehen User in denselben Fällen nur die Trace-ID.

| Fehlercode | Ursache | Rat an den User |
| --- | --- | --- |
| `EID_CARD_DEACTIVATED`, `Connect_Card_Eid_Inactive` | Online-Funktion des Ausweises ist ausgeschaltet | Im Bürgeramt einschalten lassen |
| `EID_PUK_INOPERATIVE`, `Reset_Retry_Counter_Puk_Inoperative` | PUK des Ausweises ist aufgebraucht | Im Bürgeramt eine neue Karten-PIN setzen lassen |
| `EID_CARD_UNREADABLE` | Karte wurde nicht richtig gelesen | Handyhülle abnehmen, Karte ruhig anlegen, erneut versuchen |
| `EID_AUTHENTICATION_FAILED`, `EID_AUTHENTICATION_START_FAILED` | Online-Ausweisen ist gescheitert oder konnte nicht starten | Erneut versuchen |
| `EID_CHANGE_PIN_FAILED` | Karten-PIN konnte nicht geändert werden | Erneut versuchen |
| `EID_CERTIFICATE_MISSING`, `EID_INTERNAL_ERROR`, `EID_WRAPPER_ERROR`, `EID_SDK_START_FAILED`, `EID_BAD_STATE_…` | Fehler in der eingebauten AusweisApp-Technik | App neu starten, erneut versuchen, sonst eskalieren |
| `EID_ACCESS_RIGHTS_MISSING`, `EID_OPTIONAL_RIGHTS_NOT_DROPPED`, `EID_REDIRECT_MISSING`, `Get_TcToken_Client_Error`, `Certificate_Check_Failed_…` und [weitere](https://github.com/german-national-wallet/de-eudi-wallet-android/blob/4c8ad948bde025ef057143cfc45ecf2050c03264/card-reader-feature/src/main/java/org/sprind/wallet/cardreaderfeature/domain/EidFailureCodes.kt) | Fehler beim Dienst oder seinen Zertifikaten | Ein neuer Versuch hilft nicht. Eskalieren |
| Andere Codes in dieser Schreibweise, z. B. `Connect_Card_…` | Originalcodes der AusweisApp, Bedeutung in deren [Liste](https://www.ausweisapp.bund.de/sdk/failurecodes.html) | Erneut versuchen |
| `ISSUANCE_FAILED` | Ausstellung ist gescheitert | Später erneut versuchen, dann eskalieren |
| `NO_PID_CONFIG_ADVERTISED`, `PID_CONFIG_RESOLVE_FAILED` | Ausstellender Dienst bietet keinen passenden Ausweis an, oder sein Angebot lässt sich nicht laden | Später erneut versuchen, dann eskalieren |
| `ISSUANCE_INTERRUPTED` | Ausstellung eines Nachweises wurde unterbrochen | QR-Code erneut scannen oder Link erneut öffnen |

## Vorzeigen bei einem Dienst

Hier liegt die Ursache meist beim Dienst, nicht beim User. Die beiden Plattformen verwenden unterschiedliche Codes.

| Ursache | Code auf Android | Code auf iOS | Rat an den User |
| --- | --- | --- | --- |
| Anfrage des Dienstes ist fehlerhaft oder unverschlüsselt | `RELYING_PARTY_INVALID_REQUEST`, `RELYING_PARTY_RESPONSE_ENCRYPTION_REQUIRED`, `RELYING_PARTY_OTHER` | `invalid_request`, `invalid_client`, `invalid_scope`, `invalid_transaction_data`, `invalid_request_uri_method`, `vp_formats_not_supported`, `invalidQueryResolution`, `notSecuredRequest`, `responseEncryptionMissing` | Beim Dienst neu beginnen. Bei Wiederholung den Dienst informieren |
| Dienst hat die Antwort erhalten und abgelehnt | `RELYING_PARTY_REJECTED` | `internalError` | Dienst kontaktieren |
| Server des Dienstes ist nicht erreichbar | `RELYING_PARTY_UNREACHABLE` | ohne Code | In einigen Minuten erneut versuchen |
| Fehler in der App selbst | `WALLET_MISSING_UNLOCK_DATA`, `WALLET_OTHER` | `storageError`, `fileAccessError`, `unsupportedAlgorithm`, `invalidStatusToken`, `wallet_unavailable` | App neu starten, sonst eskalieren |
| Nicht eingeordneter Fehler | ohne Code | `internalError` und weitere Namen in dieser Schreibweise | Erneut versuchen, sonst eskalieren |

Auf iOS kann hinter dem Code nach einem Punkt der genaue Prüfschritt stehen, z. B. `invalid_request.missingNonce`. Diesen Zusatz mit eskalieren.

Zwei Meldungen haben keinen Code: Bei „Die Anfrage wurde zu deiner Sicherheit abgelehnt“ ist der Dienst nicht registriert oder fragt zu viele Daten an. Bei „Du benötigst einen gültigen Nachweis“ fehlt in d-you der passende Nachweis.

## Codes, die User nicht sehen

Meldet jemand einen dieser Codes, stammt er vermutlich nicht aus der App:

- **Widerruf mit dem Löschschlüssel:** `REVOCATION_CODE_NOT_FOUND`, `MESSAGING_UNAVAILABLE`. Diese Schnittstelle rufen die Apps nicht auf.
- **Statuslisten für prüfende Dienste:** `NO_SUCH_LIST`, `MALFORMED_ACCEPT_HEADER`, `NOT_ACCEPTABLE`.
- **Verwaltung:** `LEAKED_KEY_NOT_FOUND`, `LEAKED_KEY_CONFLICT`, `REVOCATION_JOB_NOT_FOUND`, `REVOCATION_JOB_IN_PROGRESS`.
- **Push-Dienst:** Seine Fehler landen nur im Protokoll der App.

## Offene Punkte

- **Welche Mindestversionen gelten in Produktion?** Veröffentlicht ist nur das Testprofil: Android 14, iOS 18 und ein höchstens 7 Monate alter Sicherheitspatch. Auch mögliche Wartezeiten beim Digitaler-Ausweis-Code sind nicht öffentlich.
- **Was zeigt d-you.gov.de/handy-verloren bei einem falschen Löschschlüssel?** Das Backend meldet `REVOCATION_CODE_NOT_FOUND`. Der Code der Webseite wurde nicht geprüft.
- **Ist der Text „Falscher Code“ bei Serverfehlern auf iOS gewollt?** Das sollte das App-Team klären.
- **Welche Codes kommen am häufigsten vor?** Dazu gibt es keine öffentlichen Zahlen.

## Quellen

Backend: Commit `b27fb9b`. Android: Commit `4c8ad94`. iOS: Commit `2ae5ceb`. Alle vom 18.12.2026.

- Backend: [MDVM](https://github.com/german-national-wallet/de-eudi-wallet-backend/blob/b27fb9be4e7d97b37de708530e22fc8cc2573b88/src/main/kotlin/de/eudiwallet/backend/mdvm/MdvmErrorHandling.kt), [WPB](https://github.com/german-national-wallet/de-eudi-wallet-backend/blob/b27fb9be4e7d97b37de708530e22fc8cc2573b88/src/main/kotlin/de/eudiwallet/backend/wpb/WpbErrorHandling.kt), [RWSCA](https://github.com/german-national-wallet/de-eudi-wallet-backend/blob/b27fb9be4e7d97b37de708530e22fc8cc2573b88/src/main/kotlin/de/eudiwallet/backend/rwsca/RwscaErrorHandling.kt), [Prüfsumme und Größe](https://github.com/german-national-wallet/de-eudi-wallet-backend/blob/b27fb9be4e7d97b37de708530e22fc8cc2573b88/src/main/kotlin/de/eudiwallet/backend/shared/httpsignature/ContentDigestFilter.kt)
- Android: [Einordnung der Gerätefehler](https://github.com/german-national-wallet/de-eudi-wallet-android/blob/4c8ad948bde025ef057143cfc45ecf2050c03264/network-logic/src/main/java/org/sprind/wallet/networklogic/mdvm/model/error/MdvmErrorCategory.kt), [Fehler beim Vorzeigen](https://github.com/german-national-wallet/de-eudi-wallet-android/blob/4c8ad948bde025ef057143cfc45ecf2050c03264/core-logic/src/main/java/org/sprind/wallet/corelogic/presentationerror/PresentationError.kt), [Fehler beim Lesen des Ausweises](https://github.com/german-national-wallet/de-eudi-wallet-android/blob/4c8ad948bde025ef057143cfc45ecf2050c03264/core-logic/src/main/java/org/sprind/wallet/corelogic/eid/EidWorkflow.kt)
- iOS: [Einordnung der Gerätefehler](https://github.com/german-national-wallet/de-eudi-wallet-ios/blob/2ae5cebf179b32caf6da6aca164430d7de6b655e/Modules/logic-api/Sources/Model/MDVM/MDVMError.swift), [Fehler beim Vorzeigen](https://github.com/german-national-wallet/de-eudi-wallet-ios/blob/2ae5cebf179b32caf6da6aca164430d7de6b655e/Modules/logic-core/Sources/Error/PresentationErrorClassifier.swift), [Code-Eingabe](https://github.com/german-national-wallet/de-eudi-wallet-ios/blob/2ae5cebf179b32caf6da6aca164430d7de6b655e/Modules/feature-common/Sources/UI/PIN/PINViewModel%2BExtension.swift)

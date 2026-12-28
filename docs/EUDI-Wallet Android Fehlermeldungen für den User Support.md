# EUDI-Wallet Android: Fehlermeldungen für den User Support

28\. Dez. 2026 · @Sebastian

## Das Wichtigste in Kürze

Fehlercode und Trace ID sind die wichtigsten Angaben für jeden Supportfall, denn derselbe Titel „Etwas ist schiefgelaufen“ steht für Dutzende verschiedene Ursachen.

- **„Du bist offline“ beweist kein fehlendes Internet.** Die App zeigt den Text bei fast jedem Verbindungsfehler, auch bei VPN, Firewall, WLAN-Anmeldeseite, DNS- oder Zertifikatsproblemen.
- **Einige Meldungen bedeuten Datenverlust.** Bei „Nutzung auf diesem Handy nicht möglich“, „d-you-Daten wurden gelöscht“ und „Nutzerdaten gelöscht, bitte App neu starten.“ sind die Nachweise auf dem Handy bereits gelöscht. Der Support kann sie nicht wiederherstellen.
- **Den Diagnosebericht vor dem Schließen der App senden.** Die Logs der letzten 5 Minuten liegen nur im Arbeitsspeicher und sind nach einem Neustart der App weg.
- **Bei anderen Nachweisen als dem Digitalen Ausweis fehlen Code und Trace ID.** Dort zeigt die App „Oops! Es ist ein Fehler aufgetreten“, teils mit englischem Techniktext. Dann helfen nur Screenshot, Uhrzeit und Name des Anbieters.

Grundlage ist der öffentliche Quellcode der App, [Version 0.121.8 (Build 1331)](https://github.com/german-national-wallet/de-eudi-wallet-android), Stand 18. Dezember 2026. Die Meldungen wurden im Code nachverfolgt, nicht auf einem Handy ausgelöst.

## Vorgehen im Supportfall

Mit sechs Angaben lässt sich fast jeder Fall einordnen. Die ersten beiden sollten vorliegen, bevor der Nutzer die App schließt.

1. **Fehlercode und Trace ID:** im Fehlerdialog „Technische Details zum Fehler“ aufklappen und „Code und ID kopieren“ tippen. Auf Sperrbildschirmen stehen beide Werte direkt unter dem Text.
2. **Diagnosebericht:** im selben Dialog „Diagnosebericht senden“ tippen. Der Button erscheint nur, wenn es eine Trace ID gibt.
3. **Wortlaut:** Titel, Text und Buttons der Meldung, am besten als Screenshot.
4. **Zeitpunkt:** Datum und Uhrzeit auf die Minute genau.
5. **Vorgang:** App-Start, Ausweis hinzufügen, anderen Nachweis hinzufügen, Daten teilen, erneuern oder löschen. Beim Teilen und bei anderen Nachweisen auch der Name des Dienstes oder Anbieters.
6. **Gerät:** Modell, Android-Version, Stand des Sicherheitsupdates und App-Version. Die App-Version steht in den Einstellungen von d-you als „Version: … Build: …“.

Karten-PIN, CAN, PUK, Digitaler-Ausweis-Code und Löschschlüssel darf der Support nie abfragen.

### Schnellzuordnung nach Titel

| Titel der Meldung | Wahrscheinliche Ursache | Erster Schritt |
| --- | --- | --- |
| Etwas ist schiefgelaufen | Sammelmeldung | Fehlercode in der Codetabelle nachschlagen |
| Du bist offline | Verbindung kommt nicht zustande | Zwischen WLAN und Mobilfunk wechseln, VPN ausschalten |
| Das hat zu lange gedauert | Langsames Netz, langsamer Server oder abgelaufene Sitzung | Erneut versuchen oder Vorgang neu beginnen |
| Der Server ist zurzeit ausgelastet | Zu viele Anfragen (HTTP 429) | Countdown abwarten |
| Server nicht erreichbar | Server des Dienstes antwortet nicht | In ein paar Minuten erneut versuchen |
| Bitte hab etwas Geduld | Wallet-Server überlastet | Warten, nach 20 Sekunden erscheint ein Button |
| App-Update erforderlich | App-Version gesperrt | App im Play Store aktualisieren |
| Update deines Handys erforderlich | Android oder Sicherheitsupdate veraltet | Systemupdate installieren |
| Nutzung auf diesem Handy nicht möglich | Gerät gilt als unsicher | Fehlercode erfragen, Daten sind gelöscht |
| d-you-Daten wurden gelöscht | Wallet wurde gesperrt | Klären, ob der Löschschlüssel benutzt wurde |
| Dein Handy hat keine Bildschirmsperre eingerichtet | Keine PIN, kein Muster, kein Passwort gesetzt | Bildschirmsperre einrichten |
| Scannen fehlgeschlagen | Kontakt zwischen Ausweis und Handy gestört | Hülle abnehmen, Position ändern, 10 Sekunden ruhig halten |
| PIN blockiert: Schalte sie in der AusweisApp frei | Karten-PIN oder Einmal-PIN dreimal falsch | PUK aus dem PIN-Brief in der AusweisApp eingeben |
| Digitaler-Ausweis-Code mehrmals falsch eingegeben | Wartezeit nach falschen Codes | Countdown abwarten |
| Dein Digitaler Ausweis ist gesperrt | Code endgültig zu oft falsch | Digitalen Ausweis neu hinzufügen |
| Die Anfrage wurde zu deiner Sicherheit abgelehnt | Dienst ist nicht berechtigt oder fragt zu viel ab | Nicht umgehen, Dienst kontaktieren oder melden |
| Der Dienst hat die Verifizierung abgelehnt | Dienst hat die Daten erhalten, aber nicht akzeptiert | An den Dienst verweisen |
| Du benötigst einen gültigen Nachweis (oder Digitalen Ausweis), um fortzufahren | Passender Nachweis fehlt oder ist abgelaufen | Nachweis hinzufügen, danach beim Dienst neu starten |
| Ausstellung abgebrochen | App wurde während der Anmeldung im Browser beendet | QR-Code oder Link des Anbieters erneut öffnen |
| Oops! Es ist ein Fehler aufgetreten | Fehler bei einem Nachweis oder beim Löschen | Zweite Zeile der Meldung erfragen |

## Fehlerkatalog

Der Katalog folgt den Abläufen in der App. Verbindungsfehler stehen zuerst, weil sie in jedem Ablauf gleich aussehen.

### Verbindung und Server

| Meldung | Wann sie auftritt | Behebung | Diagnose |
| --- | --- | --- | --- |
| **Du bist offline** – „Bitte verbinde dich mit dem Internet und versuche es danach erneut.“ | Android meldet kein Internet, oder eine Anfrage scheitert an der Verbindung: DNS, WLAN-Anmeldeseite, VPN, Firewall, Werbeblocker, abgelehntes Serverzertifikat, abgewiesene Verbindung | Netz wechseln, VPN und privates DNS ausschalten, WLAN-Anmeldung im Browser abschließen, „Erneut versuchen“ | Meist ohne Code und Trace ID. Lädt eine Webseite im selben Netz? Klappt es über Mobilfunk? Wenn viele Nutzer gleichzeitig betroffen sind: Server oder Zertifikat prüfen |
| **Das hat zu lange gedauert** – „Dafür kann es verschiedene Gründe geben, z. B. eine langsame Internetverbindung oder eine verzögerte Serverantwort.“ | Keine Antwort innerhalb von 30 Sekunden oder HTTP 408 | „Erneut versuchen“, besseres Netz suchen | Meist ohne Code und Trace ID. Uhrzeit mit der Serverauslastung vergleichen |
| **Der Server ist zurzeit ausgelastet** – „Versuche es bitte in m:ss erneut.“ | Der Server begrenzt Anfragen (HTTP 429) und nennt eine Wartezeit, höchstens 1 Stunde | Countdown abwarten, der Button wird danach frei. App-Neustart verkürzt die Wartezeit nicht | HTTP 429 zur Uhrzeit im Gateway suchen |
| **Etwas ist schiefgelaufen** mit Code `UNKNOWN` | Antwort des Servers war unlesbar oder ihre Signatur ungültig. Typischer Auslöser: Die Uhr des Handys geht mehr als 5 Minuten falsch | Datum und Uhrzeit auf „automatisch“ stellen, App neu starten, VPN ausschalten | Uhrzeit am Handy erfragen. Bei korrekter Uhr Diagnosebericht anfordern und Trace ID weitergeben |

### App-Start und Einrichtung

Beim Start registriert sich die App beim Wallet-Server und lässt das Gerät prüfen. Scheitert das, bleibt der Nutzer auf dem Startbildschirm.

| Meldung | Wann sie auftritt | Behebung | Diagnose |
| --- | --- | --- | --- |
| **Etwas ist schiefgelaufen**, Button „Alles klar“ schließt die App | Geräteprüfung vorübergehend gestört | Einige Minuten warten, App neu öffnen | Codes `CHALLENGE_EXPIRED`, `DB_UNAVAILABLE`, `HSM_UNAVAILABLE`: Serverstörung, bei Häufung an den Betrieb |
| **Etwas ist schiefgelaufen** – „Versuche es bitte später erneut.“, Button „Alles klar“ | Wallet-Server gestört oder Anfrage abgelehnt | Der Button startet sofort einen neuen Versuch. Bleibt der Fehler, später erneut öffnen | Codes `WB_SERVICE_UNAVAILABLE`, `WB_BAD_REQUEST`, `WB_INTERNAL_ERROR` mit Trace ID an den Betrieb |
| **Etwas ist schiefgelaufen** – „… kontaktiere d-you.“, Button „Später erneut versuchen“ | Jeder andere Fehler bei Registrierung oder Geräteprüfung | Der Button versucht es sofort erneut. Danach App aktualisieren, Handy neu starten, Uhrzeit auf „automatisch“ stellen | Fehlercode in der Codetabelle nachschlagen. `ANDROID_ATTESTATION_FAILURE` weist auf ein Gerät, das die Echtheitsprüfung nicht besteht |
| Startbildschirm bleibt stehen, ohne Meldung | Der Nutzer hat den Fehlerdialog weggetippt | App schließen und neu öffnen | Fehler beim nächsten Start notieren |

### Sperrbildschirme

Sperrbildschirme verdecken die ganze App und können jederzeit erscheinen, nicht nur beim Start. Fehlercode und Trace ID stehen direkt unter dem Text.

| Meldung | Wann sie auftritt | Daten gelöscht? | Behebung | Diagnose |
| --- | --- | --- | --- | --- |
| **App-Update erforderlich** | Diese App-Version ist gesperrt | Nein | „d-you aktualisieren“ öffnet den Play Store | Code `OUTDATED_APP_VERSION`. Ohne Code kam die Sperre über die Fernkonfiguration |
| **Update deines Handys erforderlich** – „… erfüllt die aktuellen Sicherheitsanforderungen nicht.“ | Android-Version oder Sicherheitsupdate zu alt | Nein | Systemupdate installieren, Handy neu starten. Gibt es kein Update vom Hersteller, bleibt d-you auf diesem Gerät gesperrt | Codes `OUTDATED_OS_VERSION`, `OUTDATED_PATCH_LEVEL`. Android-Version und Datum des Sicherheitsupdates erfragen |
| **Update deines Handys erforderlich** – „… kritische Sicherheitslücke erkannt.“ | Bekannte Lücke, für die es ein Update gibt | Nein | Wie oben | Code `DEVICE_VULNERABLE_FIXABLE` |
| **Nutzung auf diesem Handy nicht möglich** – „Installiere d-you auf einem anderen Handy …“ | Kritische Lücke ohne verfügbares Update | **Ja** | d-you auf einem anderen Handy einrichten | Code `DEVICE_VULNERABLE_UNFIXABLE` |
| **Nutzung auf diesem Handy nicht möglich** – „Der Bootloader deines Handys ist entsperrt.“ | Bootloader entsperrt, oft bei Custom-ROMs | **Ja** | Offizielles System installieren und Bootloader schließen, danach d-you neu installieren und einrichten | Code `INVALID_BOOTLOADER_STATE` |
| **Nutzung auf diesem Handy nicht möglich** – „… möglicher Angriff auf deine Daten erkannt.“ | Geräteprüfung meldet eine Sicherheitsverletzung | **Ja** | Anderes Handy verwenden. Fall an das Sicherheitsteam geben | Code `SECURITY_VIOLATION` mit Trace ID |
| **d-you-Daten wurden gelöscht**, teils auch als Push-Mitteilung | Das Wallet wurde auf dem Server gesperrt: wegen eines Sicherheitsrisikos oder weil der Nutzer es selbst mit dem Löschschlüssel gesperrt hat | **Ja** | „d-you neu einrichten“ tippen, danach Digitalen Ausweis und Nachweise neu hinzufügen | Code `ACCOUNT_REVOKED`. Die App unterscheidet die beiden Gründe nicht. Fragen: Handy als verloren gemeldet? Löschschlüssel benutzt? |
| **Dein Handy hat keine Bildschirmsperre eingerichtet** | Keine Geräte-PIN, kein Muster und kein Passwort gesetzt | **Ja**, wenn d-you schon eingerichtet war | „Jetzt Bildschirmsperre einrichten“, danach d-you öffnen | Ohne Code. Fragen: Bildschirmsperre kürzlich entfernt oder geändert? |

Die Sperre „Nutzung auf diesem Handy nicht möglich“ ist in der App gespeichert und übersteht einen Neustart. Sie verschwindet erst, wenn die App-Daten weg sind, etwa nach einer Neuinstallation. Besteht die Ursache weiter, sperrt die nächste Prüfung erneut.

### Kurzmeldung und Schließen der App

| Meldung | Wann sie auftritt | Behebung | Diagnose |
| --- | --- | --- | --- |
| **Nutzerdaten gelöscht, bitte App neu starten.** (kurze Einblendung, danach schließt die App) | Bildschirmsperre entfernt, Sicherheitsschlüssel des Handys ungültig oder verloren, oder die gespeicherten Daten passen nach einem App-Update nicht mehr zur neuen Version | App neu öffnen und neu einrichten. Die Daten sind nicht wiederherstellbar | Ohne Code. Fragen: Bildschirmsperre geändert? App gerade aktualisiert? Handy zurückgesetzt oder Daten übertragen? |
| **Bestätige, dass du es bist**, danach schließt die App ohne Meldung | Der verschlüsselte Speicher ist gesperrt, und die Bestätigung wurde abgebrochen oder ist gescheitert | App neu öffnen und mit Fingerabdruck, Gesicht oder Geräte-PIN bestätigen. Hilft das nicht: Handy neu starten | Ohne Code. Fragen: Funktioniert das Entsperren des Handys normal? |

### Digitalen Ausweis hinzufügen

Die meisten Fälle sind Kontaktprobleme beim NFC-Scan oder eine falsche PIN. Vier Codes werden oft verwechselt:

| Code | Länge | Woher er kommt |
| --- | --- | --- |
| Einmal-PIN (früher Transport-PIN) | 5 Ziffern | PIN-Brief, nur zum Festlegen der Karten-PIN |
| Karten-PIN | 6 Ziffern | Vom Nutzer selbst festgelegt, gehört zum Ausweis |
| CAN | 6 Ziffern | Auf der Ausweiskarte aufgedruckt |
| Digitaler-Ausweis-Code | 6 Ziffern | Vom Nutzer in d-you festgelegt, gehört zur App und nicht zum Ausweis |

#### Ausweis scannen

| Meldung | Wann sie auftritt | Behebung | Diagnose |
| --- | --- | --- | --- |
| **Deine NFC-Funktion ist ausgeschaltet** | NFC in Android ausgeschaltet | „Jetzt NFC einschalten“, danach geht es automatisch weiter | Kein Code nötig |
| **Bereit zum erneuten Scannen** | Ausweis zu früh entfernt oder verrutscht | Ausweis wieder anlegen und etwa 10 Sekunden nicht bewegen | Kein Code |
| **Scannen fehlgeschlagen** – „Deine Ausweiskarte konnte nicht gelesen werden.“ | Kontakt gestört. Auch Netzfehler und unbekannte Fehler des Ausweis-Scans landen hier | Hülle abnehmen, Akku laden, Energiesparmodus aus, Handy an anderer Stelle auflegen, „Erneut versuchen“ | Die App zeigt hier keinen Code. Bei Wiederholung in der AusweisApp testen: Scheitert der Scan auch dort, liegt es an Handy oder Karte |
| **Etwas ist schiefgelaufen** mit „Erneut versuchen“ und „Abbrechen“ | Gleiche Fehler, aber außerhalb des Scan-Fensters | „Erneut versuchen“, sonst App neu starten | Code notieren, zum Beispiel `EID_SDK_START_FAILED` |
| **Etwas ist schiefgelaufen** – „Die Online-Ausweisfunktion deines Ausweises ist ausgeschaltet.“ | Online-Ausweisfunktion nicht aktiviert | Nur das Bürgeramt kann sie einschalten. Bei Aufenthaltstiteln die Ausländerbehörde | Codes `EID_CARD_DEACTIVATED`, `Connect_Card_Eid_Inactive` |
| **Etwas ist schiefgelaufen** – „Falls du deinen PIN-Brief nicht mehr findest …“ | PUK zu oft benutzt, sie kann die PIN nicht mehr freischalten | Neue Karten-PIN vor Ort setzen lassen: Bürgeramt oder Ausländerbehörde | Codes `EID_PUK_INOPERATIVE`, `Reset_Retry_Counter_Puk_Inoperative` |
| **Etwas ist schiefgelaufen** mit „Später erneut versuchen“ während des Scans | Problem beim Ausweis-Dienst oder seinen Zertifikaten | Vom Nutzer nicht behebbar, später erneut versuchen | Code und Trace ID weitergeben. Bedeutung der Codes: [Fehlerliste der AusweisApp](https://www.ausweisapp.bund.de/sdk/failurecodes.html) |

#### PIN, CAN und PUK

| Meldung | Wann sie auftritt | Behebung | Diagnose |
| --- | --- | --- | --- |
| **Falscher Code. Du hast noch 2 Versuche.** | Karten-PIN oder Einmal-PIN falsch | Prüfen, ob der richtige Code eingegeben wurde (siehe Tabelle oben) | Erster Fehlversuch |
| **PIN pausiert: Gib deine CAN ein, um fortzufahren** | PIN zweimal falsch | 6-stellige CAN von der Ausweiskarte eingeben | Normaler Schutz der Karte |
| **Falsche CAN. Versuche es erneut.** | CAN falsch | Ziffern auf der Karte prüfen | CAN-Versuche sind nicht begrenzt |
| **Noch ein Versuch: Gib deine Karten-PIN (oder Einmal-PIN) ein** | Letzter Versuch nach korrekter CAN | Nur fortfahren, wenn die PIN sicher bekannt ist | Danach ist die PIN blockiert |
| **PIN blockiert: Schalte sie in der AusweisApp frei** | PIN dreimal falsch | PUK aus dem PIN-Brief in der AusweisApp eingeben. Danach in d-you neu beginnen | Ohne PIN-Brief: neue PIN beim Amt |
| **Kein PIN-Brief vorhanden oder Karten-PIN vergessen** (Infoseite) | Der Nutzer gibt an, die PIN nicht zu kennen | Neue Karten-PIN vor Ort setzen lassen | Kein Fehler |
| **Keine Ausweiskarte vorhanden** (Infoseite) | Der Nutzer hat weder Personalausweis noch Aufenthaltstitel | Ausweis beantragen. Ein Reisepass funktioniert nicht | Kein Fehler |
| **Die Codes stimmen nicht überein. Versuche es erneut.** | Zweite Eingabe weicht von der ersten ab | Erneut eingeben oder zurückgehen und neu festlegen | Kein Fehler |

#### Ausstellung durch den Server

| Meldung | Wann sie auftritt | Behebung | Diagnose |
| --- | --- | --- | --- |
| **Bitte hab etwas Geduld** – „Wir bereiten die App für dich vor“ | Vorbereitung dauert länger als 5 Sekunden oder der Wallet-Server meldet Überlast | Warten. Nach 20 Sekunden erscheint „Später erneut versuchen“ | Bei Häufung Serverauslastung prüfen |
| **Etwas ist schiefgelaufen** beim Antippen von „Hinzufügen“ in der Übersicht, mit dem englischen Text „Something went wrong issuing your document(s)“ | Angebot der Ausweisstelle nicht abrufbar oder leer | Internet prüfen, später erneut versuchen | Codes `PID_CONFIG_RESOLVE_FAILED`, `NO_PID_CONFIG_ADVERTISED` |
| **Das hat zu lange gedauert** – „Bitte füge deinen Digitalen Ausweis erneut hinzu.“ | Sitzung abgelaufen, weil zwischen Start und Abschluss zu viel Zeit verging | „Erneut beginnen“ und den Vorgang ohne Pause durchführen | Kein Code. Kein Serverfehler |
| **Etwas ist schiefgelaufen** mit Code `ISSUANCE_FAILED` | Ausstellung ist gescheitert oder dauerte nach der Code-Vergabe länger als 60 Sekunden | Der Button startet den Ausweis-Scan neu | Trace ID an den Betrieb |
| **Etwas ist schiefgelaufen** mit Code `WB_ACCOUNT_UNKNOWN` | Registrierungsdaten auf dem Handy fehlen oder sind unlesbar | App neu starten. Hilft das nicht: App neu installieren, dabei gehen alle Nachweise verloren | Trace ID an den Betrieb |
| **Etwas ist schiefgelaufen** mit Code `PIN_VERIFICATION_FAILED` beim Festlegen des Digitaler-Ausweis-Codes | Bei einem früheren, abgebrochenen Versuch wurde schon ein Code gesetzt. Der neue Code weicht davon ab | Den Code vom ersten Versuch eingeben. Weitere falsche Eingaben zählen als Fehlversuche. Ist er unbekannt: App neu installieren, dabei gehen alle Nachweise verloren | Fragen: War das Hinzufügen schon einmal gescheitert, nachdem der Code festgelegt war? |

### Daten mit einem Dienst teilen

In den meisten Fällen liegt die Ursache beim Dienst, nicht bei d-you oder beim Nutzer. Ein Neustart des Vorgangs gelingt nur beim Dienst selbst, nicht aus der App heraus.

| Meldung | Wann sie auftritt | Behebung | Diagnose |
| --- | --- | --- | --- |
| **Die Anfrage wurde zu deiner Sicherheit abgelehnt** – „Dieser Dienst besitzt keine Berechtigung …“ oder „… ist nicht registriert …“ | Dienst ist nicht registriert oder sein Zertifikat ist ungültig | Nicht vom Nutzer behebbar. Dienst kontaktieren, bei Verdacht „Verdacht melden“ | Ohne sichtbaren Code. Name und Webadresse des Dienstes notieren. Interner Code: `RELYING_PARTY_TRUST_FAILURE` |
| **Die Anfrage wurde zu deiner Sicherheit abgelehnt** – „Dieser Dienst fragt mehr Daten an, als er registriert hat.“ | Dienst verlangt Daten, für die er nicht registriert ist | Wie oben | Interner Code: `RELYING_PARTY_UNKNOWN_SCOPE` |
| **Der Dienst hat die Verifizierung abgelehnt** – „Frag den Dienst um Hilfe.“ | Der Dienst hat die Antwort erhalten und zurückgewiesen | An den Support des Dienstes verweisen | Code `RELYING_PARTY_REJECTED` |
| **Server nicht erreichbar** | Server des Dienstes nicht erreichbar | In einigen Minuten beim Dienst neu starten | Code `RELYING_PARTY_UNREACHABLE`. Klappt es bei einem anderen Dienst? Dann liegt es am ersten |
| **Das hat zu lange gedauert** – „Bitte starte die Verifizierung beim Dienst erneut.“ | Der Dienst hat nicht rechtzeitig geantwortet | „Zurück zum Dienst“ und dort neu starten | Trace ID ohne Code |
| **Das hat zu lange gedauert** mit „Erneut versuchen“ | Verbindung war beim Senden zu langsam oder unterbrochen | „Erneut versuchen“, Netz wechseln | Code `INTERMITTENT_NETWORK` |
| **Etwas ist schiefgelaufen** – „Geh zurück zu der Stelle, an der du begonnen hast …“ | Anfrage des Dienstes ist fehlerhaft oder abgelaufen, oder der Nachweis enthält nicht alle verlangten Angaben | Beim Dienst neu starten. Tritt es wieder auf, dem Dienst melden | Codes `RELYING_PARTY_INVALID_REQUEST`, `RELYING_PARTY_RESPONSE_ENCRYPTION_REQUIRED`, `RELYING_PARTY_OTHER`. Ohne Code fehlen Angaben im Nachweis |
| **Etwas ist schiefgelaufen** – „Bitte starte die Verifizierung deines Nachweises erneut …“ | Unerwarteter Fehler ohne Zuordnung | Beim Dienst neu starten | Ohne Code. Trace ID und Diagnosebericht anfordern |
| **Etwas ist schiefgelaufen** mit Code `WALLET_OTHER` oder `WALLET_MISSING_UNLOCK_DATA` | Fehler in der App selbst | App neu starten, erneut versuchen | Diagnosebericht anfordern und an die Entwicklung geben |
| **Etwas ist schiefgelaufen** – „Füge deinen digitalen Ausweis erneut hinzu.“ | Der Wallet-Server kennt das Konto zum Digitalen Ausweis nicht | Der Button schließt laut Code nur den Dialog. Digitalen Ausweis in der Übersicht löschen und neu hinzufügen | Trace ID an den Betrieb |
| **Du benötigst einen gültigen Nachweis, um fortzufahren** | Verlangter Nachweis fehlt oder hat das falsche Format | Nachweis hinzufügen, danach beim Dienst neu starten | Welchen Nachweis verlangt der Dienst? Ist er in der Übersicht vorhanden? |
| **Du benötigst einen gültigen Digitalen Ausweis, um fortzufahren** | Digitaler Ausweis fehlt, ist abgelaufen oder ließ sich nicht erneuern | „Gültigen Digitalen Ausweis hinzufügen“ | Gültigkeit in den Details des Ausweises prüfen |

Die App vermerkt abgelehnte Anfragen unter „Aktivitäten“. Der Eintrag nennt den Grund:

| Text im Eintrag | Bedeutung |
| --- | --- |
| Du hast diese Anfrage abgelehnt. | Der Nutzer hat selbst abgelehnt |
| … weil der Dienst zu viele Daten angefragt hat. | Automatische Ablehnung |
| … weil der Dienst unbekannt ist. | Automatische Ablehnung |
| Diese Anfrage wurde vom Dienst abgelehnt. | Ablehnung durch den Dienst |

### Digitaler-Ausweis-Code und Erneuerung

Ein vergessener Digitaler-Ausweis-Code lässt sich nicht zurücksetzen. Der Nutzer muss den Digitalen Ausweis löschen und neu hinzufügen; dafür braucht er Ausweiskarte und Karten-PIN.

| Meldung | Wann sie auftritt | Behebung | Diagnose |
| --- | --- | --- | --- |
| **Falscher Code. Du hast noch 2 Versuche.** | Code falsch | Prüfen, ob versehentlich die Karten-PIN eingegeben wurde | Der Text steht fest im Code und kann von der echten Zahl der Versuche abweichen |
| **Falscher Code. Du hast noch 1 Versuch. …** | Code falsch, nur noch ein Versuch übrig | Nur fortfahren, wenn der Code sicher bekannt ist | Nach dem nächsten Fehler ist der Ausweis gesperrt |
| **Digitaler-Ausweis-Code mehrmals falsch eingegeben** – „Versuche es erneut in …“ | Wartezeit nach mehreren falschen Codes | Countdown abwarten. Code vergessen: „Digitaler-Ausweis-Code vergessen“ und Ausweis löschen, Aktivitäten bleiben erhalten | Servercode `PIN_RETRY_BLOCKED`. Neustart der App hilft nicht |
| **Dein Digitaler Ausweis ist gesperrt** | Zu viele falsche Codes | „Digitalen Ausweis neu hinzufügen“. Dabei wird ein neuer Code festgelegt | Servercode `ACCOUNT_LOCKED`. Der Support kann die Sperre nicht aufheben |
| **Dein digitaler Ausweis ist abgelaufen oder aufgebraucht. …** | Erneuerung nötig, kein Fehler | Digitaler-Ausweis-Code eingeben. Die Ausweiskarte ist nicht nötig | Kein Code |
| **Etwas ist schiefgelaufen** beim Erneuern, ohne Code und Trace ID | Erneuerung gescheitert oder länger als 60 Sekunden | Netz prüfen, später erneut versuchen | Nur Uhrzeit und Screenshot verfügbar |
| **Etwas ist schiefgelaufen** nach der Code-Eingabe, mit Code | Serverfehler bei der Prüfung des Codes | Später erneut versuchen | Code in der Codetabelle nachschlagen, Trace ID an den Betrieb |

Beim gesperrten Ausweis gibt es den zweiten Button „Digitalen Ausweis löschen und zur Übersicht“. Laut Code führt er nur zur Übersicht und löscht den Ausweis nicht.

### Andere Nachweise hinzufügen

Hier zeigt die App weder Fehlercode noch Trace ID, und der Titel lautet fast immer „Oops! Es ist ein Fehler aufgetreten“. Entscheidend ist die zweite Zeile. Teile davon sind auch in der deutschen App englisch.

| Zweite Zeile oder Meldung | Wann sie auftritt | Behebung | Diagnose |
| --- | --- | --- | --- |
| **Der Anbieter konnte nicht verifiziert werden. Das liegt nicht an deiner Wallet. …** | Signatur des Anbieters fehlt, ist ungültig oder nicht vertrauenswürdig | Nicht vom Nutzer behebbar. An den Anbieter verweisen | Name des Anbieters und Link oder QR-Code des Angebots notieren |
| **Die Ausstellung des Dokuments wurde abgebrochen. Bitte versuchen Sie es erneut.** | Browser ohne Abschluss verlassen, oder der Anbieter antwortet nach der Rückkehr zu langsam (5 Sekunden, nach der Zustimmung 20 Sekunden) | „WIEDERHOLEN“ und die Anmeldung im Browser ganz abschließen | Tritt es trotz Abschluss auf: Anbieter langsam oder nicht erreichbar |
| **Something went wrong issuing your document(s)** | Ausstellung gescheitert, auch bei abgebrochener Bestätigung per Fingerabdruck oder Geräte-PIN | Angebot erneut öffnen und Abfrage bestätigen | Uhrzeit und Anbieter notieren |
| **Wenn das Problem weiterhin besteht, wenden Sie sich bitte an den Kundenservice.** | Fehler ohne nähere Angabe | Angebot erneut öffnen, Netz wechseln | Uhrzeit und Anbieter notieren |
| Anderer englischer Techniktext | Die App zeigt den internen Fehlertext, oft bei Netzproblemen oder abgelaufenen Angeboten | Netz prüfen, neues Angebot beim Anbieter anfordern | Text wörtlich an die Entwicklung geben |
| **Invalid transaction code format. Length should be between 4 to 6 digits …** | Der Anbieter verlangt einen Code, den die App nicht unterstützt | Nicht vom Nutzer behebbar | An den Anbieter und die Entwicklung geben |
| **Unable to fetch and process the credential offer** (auf der Angebotsseite) | Das Angebot enthält keinen Nachweis | Neues Angebot anfordern | An den Anbieter verweisen |
| **Deine Code-Eingabe war falsch. Versuch es erneut.** | Code des Anbieters falsch oder abgelaufen | Code prüfen, sonst neuen Code anfordern | Der Code kommt vom Anbieter, nicht von d-you |
| **Unsupported Deferred Credential** (als Titel) | Der Anbieter will den Nachweis später liefern, das unterstützt die App in diesem Ablauf nicht | Nicht vom Nutzer behebbar | An den Anbieter verweisen |
| **Ausstellung abgebrochen** – „… scannen Sie den QR-Code erneut …“ | Android hat d-you beendet, während der Nutzer im Browser war | QR-Code oder Link erneut öffnen, andere Apps vorher schließen | Einzige Meldung hier mit Code (`ISSUANCE_INTERRUPTED`) und Trace ID |

### Löschen und Fälle ohne Meldung

| Was der Nutzer sieht | Ursache | Behebung | Diagnose |
| --- | --- | --- | --- |
| **Oops! Es ist ein Fehler aufgetreten** beim Löschen des Digitalen Ausweises, darunter ein Code wie `NO_INTERNET` | Das Löschen braucht den Wallet-Server, und die Anfrage ist gescheitert | Internet prüfen, „WIEDERHOLEN“ | Die zweite Zeile ist der Servercode, siehe Codetabelle. Der Ausweis ist noch vorhanden |
| „Jetzt Digitalen Ausweis löschen“ im Wartezeit-Bildschirm bewirkt nichts | Löschen gescheitert, die App meldet das hier nicht | Internet prüfen. Danach den Ausweis in der Übersicht öffnen und dort löschen | Beim Löschen über die Übersicht erscheint der Code |
| App springt beim Teilen ohne Meldung zurück | Bestätigung per Fingerabdruck, Gesicht oder Geräte-PIN abgebrochen | Vorgang wiederholen und bestätigen | Kein Eintrag nötig |
| App schließt sich beim Start | Bestätigung abgebrochen oder Speicher gesperrt | Siehe „Kurzmeldung und Schließen der App“ | Wenn keine Abfrage erscheint: Absturz, Uhrzeit und Gerät an die Entwicklung |
| „Diagnosebericht gesendet“, aber im Backend ist nichts zu finden | Die App zeigt den Erfolg sofort an, auch wenn der Versand scheitert | Mit Internetverbindung erneut auslösen und Bericht senden | Uhrzeit vergleichen, Nutzer nach Netzproblemen fragen |

## Diagnosewerkzeuge

In der Version für Endnutzer gibt es nur drei Wege zur Ursache: Fehlercode, Trace ID und Diagnosebericht. Ein Log-Export ist dort nicht möglich.

| Werkzeug | Was es liefert | Grenzen |
| --- | --- | --- |
| Fehlercode | Ordnet den Fehler einem System zu (Codetabelle unten) | Fehlt bei Verbindungsfehlern und bei anderen Nachweisen |
| Trace ID | 32-stellige Kennung, unter der das Backend die Anfrage protokolliert | Hat die Anfrage den Server nie erreicht, gibt es dort keinen Eintrag. Bei automatischen Wiederholungen gilt die ID des letzten Versuchs |
| Diagnosebericht | App-Logs der letzten 5 Minuten (höchstens 1.000 Einträge), im Telemetrie-Backend unter der Trace ID | Nur im Fehlerdialog mit Trace ID, einmal je Trace ID, nach App-Neustart leer |
| „d-you kontaktieren“ | Öffnet das Supportformular im Browser, die Trace ID wird mitgegeben | Der Fehlercode wird nicht mitgegeben und muss kopiert werden |
| Aktivitäten in der App | Zeitpunkt und Grund abgelehnter Anfragen | Keine technischen Fehler |
| Logs exportieren (Einstellungen, „Debug Menü“) | Vollständige Logdateien | Nur in den Testversionen `dev` und `sandbox` |

### Ablauf für den Second Level

1. Trace ID im Telemetrie-Backend suchen. Die Abläufe heißen dort `Issuance` (Ausstellung) und `Presentation` (Datenfreigabe).
2. Kein Treffer: Zeitraum und Uhrzeit prüfen. Dann ist ein Netzproblem beim Nutzer wahrscheinlich.
3. Treffer mit Serverfehler: Code einem System zuordnen und an das zuständige Team geben.
4. Diagnosebericht unter derselben Trace ID öffnen. Hilfreiche Log-Kennungen sind `SplashViewModel` (Start), `LoggingMdvmInteractor` (Geräteprüfung), `LoggingRwscaInteractor` (Digitaler-Ausweis-Code), `AusweisSdkPort` und `EidEngine` (Ausweis-Scan), `RefreshUrlInteractor` (Abschluss des Ausweis-Scans) und `IssuanceEvent` (Ausstellung).
5. In den Testversionen lassen sich Geräteprüfungsfehler und HTTP 429 über das Debug-Menü nachstellen („MDVM-Fehler“, „Ratenlimits“).

### Codetabelle

Die Bedeutung der Servercodes ist aus ihren Namen und ihrer Verwendung in der App abgeleitet. Verbindlich ist die Dokumentation der Backends.

| Fehlercode | System | Bedeutung | Nächster Schritt |
| --- | --- | --- | --- |
| `NO_INTERNET` | App | Verbindung kam nicht zustande | Netz, VPN und Firewall prüfen |
| `RATE_LIMITED`, `INTERMITTENT_RATE_LIMITED` | App | Server begrenzt Anfragen | Warten |
| `UNKNOWN` | App | Antwort unlesbar oder Signatur ungültig | Uhrzeit des Handys prüfen |
| `OUTDATED_APP_VERSION` | Geräteprüfung | App-Version gesperrt | App aktualisieren |
| `OUTDATED_OS_VERSION`, `OUTDATED_PATCH_LEVEL`, `DEVICE_VULNERABLE_FIXABLE` | Geräteprüfung | Android oder Sicherheitsupdate zu alt | Systemupdate |
| `DEVICE_VULNERABLE_UNFIXABLE`, `INVALID_BOOTLOADER_STATE`, `SECURITY_VIOLATION` | Geräteprüfung | Gerät unsicher, Daten gelöscht | Siehe Sperrbildschirme |
| `ACCOUNT_REVOKED` | Geräteprüfung, Wallet-Server | Wallet gesperrt, Daten gelöscht | Neu einrichten |
| `ANDROID_ATTESTATION_FAILURE` | Geräteprüfung | Echtheitsprüfung von Gerät oder App gescheitert | App aus dem Play Store? System verändert? Sonst Betrieb |
| `CHALLENGE_EXPIRED`, `DB_UNAVAILABLE`, `HSM_UNAVAILABLE`, `INTERNAL_SERVER_ERROR` | Geräteprüfung, Code-Server | Vorübergehende Serverstörung | Später erneut, bei Häufung Betrieb |
| `ACCOUNT_NOT_FOUND` | Geräteprüfung, Code-Server | Konto auf dem Server unbekannt | App neu starten, sonst Betrieb |
| `BAD_REQUEST`, `MALFORMED_KEY`, `MALFORMED_DATA_HASH`, `MALFORMED_ENC_PUB_KEY`, `MALFORMED_PIN_PUB_KEY`, `WRONG_CONTENT_DIGEST`, `UNKNOWN_ENCRYPTION_KID` | Geräteprüfung, Code-Server | Server versteht die Anfrage der App nicht | App aktualisieren, sonst Entwicklung |
| `CHALLENGE_VERIFICATION_FAILURE`, `SIGNATURE_VERIFICATION_FAILURE`, `MDVM_TOKEN_VERIFICATION_FAILURE`, `PIN_SESSION_TOKEN_VERIFICATION_FAILURE`, `WRAPPED_PRVK_VERIFICATION_FAILURE` | Geräteprüfung, Code-Server | Sicherheitsnachweis der App abgelehnt | App neu starten, Uhrzeit prüfen, sonst Betrieb |
| `SKIP_INTEGRITY_CHECKS_NOT_ALLOWED` | Geräteprüfung | Testversion gegen falschen Server | Entwicklung |
| `MDVM_KEY_NOT_FOUND` | App | Schlüssel für die Geräteprüfung fehlt auf dem Handy | App neu starten, sonst neu einrichten |
| `WB_SERVICE_UNAVAILABLE`, `WB_INTERNAL_ERROR`, `WB_BAD_REQUEST`, `KEY_ALREADY_REGISTERED` | Wallet-Server | Registrierung gescheitert | Später erneut, sonst Betrieb |
| `WB_ACCOUNT_UNKNOWN` | App | Registrierungsdaten fehlen auf dem Handy | App neu starten, sonst neu einrichten |
| `WB_AUTH_VERIFICATION_FAILED`, `NO_ATTESTATION` | Wallet-Server | Wallet konnte sich nicht ausweisen | Später erneut, sonst Betrieb |
| `WALLET_REGISTRATION_STORAGE_ERROR`, `WALLET_REGISTRATION_REVOCATION_CODE_DECRYPTION_ERROR` | App | Registrierung ließ sich nicht speichern oder entschlüsseln | Speicherplatz prüfen, App neu starten, sonst Entwicklung |
| `PIN_VERIFICATION_FAILED`, `PIN_RETRY_BLOCKED`, `ACCOUNT_LOCKED` | Code-Server | Digitaler-Ausweis-Code falsch, Wartezeit oder Sperre | Siehe Digitaler-Ausweis-Code |
| `PIN_NOT_INITIALIZED`, `PIN_ALREADY_INITIALIZED` | Code-Server | App und Server sind sich uneinig, ob ein Code gesetzt ist | Digitalen Ausweis löschen und neu hinzufügen |
| `ACCOUNT_NOT_FOUND_LOCALLY`, `PIN_KEY_DERIVATION_FAILED`, `PIN_SESSION_TOKEN_DECRYPTION_FAILED` | App | Schlüssel oder Kontodaten auf dem Handy fehlen oder sind unbrauchbar | App neu starten, sonst Ausweis neu hinzufügen |
| `NO_PID_CONFIG_ADVERTISED`, `PID_CONFIG_RESOLVE_FAILED` | Ausweisstelle (Bundesdruckerei) | Angebot leer oder nicht abrufbar | Später erneut, sonst Betrieb |
| `ISSUANCE_FAILED` | Ausweisstelle oder App | Ausstellung gescheitert | Erneut beginnen, Trace ID an Betrieb |
| `ISSUANCE_INTERRUPTED` | App | App während der Anmeldung im Browser beendet | Angebot erneut öffnen |
| `RELYING_PARTY_…` | Dienst | Fehler beim Dienst | Siehe Daten mit einem Dienst teilen |
| `INTERMITTENT_NETWORK` | Netz | Verbindung beim Teilen unterbrochen | Erneut versuchen |
| `WALLET_OTHER`, `WALLET_MISSING_UNLOCK_DATA`, `WALLET_NO_NETWORK` | App | Fehler in der App beim Teilen | Erneut versuchen, Diagnosebericht |
| `EID_SDK_START_FAILED`, `EID_WRAPPER_ERROR`, `EID_INTERNAL_ERROR`, `EID_BAD_STATE_…` | Ausweis-Scan in der App | Scan-Komponente startet nicht oder ist blockiert | App beenden und neu öffnen, sonst Entwicklung |
| `EID_CARD_UNREADABLE` | Ausweis-Scan | Karte nicht lesbar | Neu auflegen, Karte in der AusweisApp testen |
| `EID_CARD_DEACTIVATED`, `EID_PUK_INOPERATIVE` | Ausweiskarte | Online-Funktion aus oder PUK verbraucht | Bürgeramt oder Ausländerbehörde |
| `EID_AUTHENTICATION_FAILED`, `EID_AUTHENTICATION_START_FAILED`, `EID_CHANGE_PIN_FAILED` | Ausweis-Scan | Vorgang ohne genaue Ursache gescheitert | Erneut versuchen, sonst Diagnosebericht |
| `EID_ACCESS_RIGHTS_MISSING`, `EID_OPTIONAL_RIGHTS_NOT_DROPPED`, `EID_CERTIFICATE_MISSING`, `EID_REDIRECT_MISSING` | Ausweis-Dienst | Dienst liefert unvollständige Angaben | Betrieb |
| Gemischte Schreibweise, z. B. `Connect_Card_Eid_Inactive` | AusweisApp-Komponente | Siehe [Fehlerliste der AusweisApp](https://www.ausweisapp.bund.de/sdk/failurecodes.html) | Je nach Code |

## Offene Punkte

Diese Punkte lassen sich aus dem öffentlichen Quellcode nicht klären oder sollten vor dem Einsatz geprüft werden.

- **Supportformular:** Im öffentlichen Code ist die Adresse leer, dort fehlt der Button „d-you kontaktieren“. In der Play-Store-Version bitte prüfen.
- **Servercodes:** Das Backend kann Codes senden, die diese App-Version nicht kennt. Sie erscheinen dann unverändert im Dialog.
- **Wartezeiten beim Digitaler-Ausweis-Code:** Dauer und Zahl der Versuche legt der Server fest.
- **Zugriff auf Trace ID und Diagnosebericht:** Wer im Support darf im Telemetrie-Backend suchen, und wie lange werden Daten aufbewahrt?
- **Sprache:** Bei Handys mit einer anderen Sprache als Deutsch erscheinen die Meldungen auf Englisch. Der Fehlercode bleibt gleich.

### Auffälligkeiten für die Entwicklung

Diese Stellen erschweren den Support und sind im Code nachvollziehbar.

| Stelle | Auswirkung |
| --- | --- |
| Fast jeder Verbindungsfehler wird zu „Du bist offline“ | Serverausfälle sehen wie ein Problem des Nutzers aus |
| Fehler bei anderen Nachweisen ohne Code und Trace ID, teils englisch | Keine Zuordnung im Backend möglich |
| Erneuerung scheitert ohne Code und Trace ID | Kein Diagnosebericht möglich |
| „Falscher Code. Du hast noch 2 Versuche.“ ist ein fester Text | Angezeigte und echte Zahl der Versuche können abweichen |
| „Digitalen Ausweis löschen und zur Übersicht“ löscht nicht | Nutzer glauben, der Ausweis sei gelöscht |
| Gescheitertes Löschen im Wartezeit-Bildschirm bleibt ohne Meldung | Nutzer sehen keine Reaktion |
| Neuer Code nach abgebrochener Ausstellung führt zu `PIN_VERIFICATION_FAILED` ohne Erklärung | Nutzer verbrauchen unbemerkt Versuche |
| „Diagnosebericht gesendet“ erscheint auch bei gescheitertem Versand | Support sucht vergeblich |

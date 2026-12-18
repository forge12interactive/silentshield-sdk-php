# Changelog — SilentShield PHP SDK

All notable changes to `forge12interactive/silentshield-sdk`.
This project follows [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [1.6.0] — 2026-12-05

Erste veröffentlichte Fassung nach 1.4.1. **1.5.0 wurde nie als Tag veröffentlicht** (über Composer nicht
installierbar); wer von 1.4.1 aktualisiert, bekommt mit 1.6.0 auch alles aus dem Abschnitt [1.5.0] unten — darunter
zwei Verhaltensänderungen: ohne `trusted_proxies` oder `direct_connection` tragen `observe()` und die Sperrmeldung
keine Besucheradresse mehr (1.5.0), und unsichere Adressen in den Optionen werfen im Konstruktor (siehe „Changed“).

### Security

**Enforcer: Drosselung `ip_path` gegen die Pfad-Flut einer Adresse abgesichert (SIL-2956).** Bisher war jeder neue Pfad ein neuer Zähler: eine einzige Adresse, die wechselnde Pfade abruft (`/x1`, `/x2`, …), füllte die Zählertabelle (ohne APCu: 20 000 Dateien je Fenster, danach wurde kein neuer Eimer mehr gezählt — auch nicht der Login anderer Besucher; mit APCu wuchs der Cache). Jetzt bekommt ein Besucher (Regel + Adresse bzw. IPv6-`/64`) je Fenster höchstens 256 eigene Pfadzähler; jeder weitere neue Pfad zählt in einen gemeinsamen Überlauf-Zähler dieses Besuchers mit derselben Grenze. Eine Flut belegt so höchstens 258 Einträge und drosselt nur den, der sie schickt; Besucher mit wenigen Pfaden zählen unverändert je Pfad.

**`Client`: Bot-Verzeichnis und Planhinweis im privaten Cache-Verzeichnis (SIL-2892).** Ohne `cache_dir` lagen `silentshield_bot_directory.json` (welche Agenten `observe()` erkennt) und die Merkdatei des Planhinweises direkt im gemeinsamen System-Temp; ein anderes Konto auf demselben Shared Hosting konnte dort ein eigenes Bot-Verzeichnis unterschieben oder per Symlink das Schreiben umlenken. Jetzt nutzt der `Client` dasselbe private Verzeichnis wie der `Enforcer` (`silentshield-<Benutzer>`, `0700`, Besitzer und Rechte geprüft, kein Symlink). Ist es nicht privat, liest und schreibt der Client dort nichts (die eingebaute Agentenliste gilt, kein Abruf je Anfrage) und schreibt den Planhinweis nicht; eine Zeile im `error_log`. Ein ausdrückliches `cache_dir` gilt unverändert.

**`Enforcer`: eigenes Cache-Verzeichnis statt des gemeinsamen `/tmp` (SIL-2881).** Ohne `cache_dir` lagen Bündel, Signaturschlüssel und Zähler bisher mit vorhersagbaren Namen direkt im System-Temp. Auf Shared Hosting konnte ein anderes Konto dort einen Symlink unter einem Zählernamen ablegen (das Schreiben folgte dem Link und kürzte die Zieldatei) oder ein Bündel unterschieben. Jetzt nutzt der Enforcer `silentshield-<Benutzer>` unter dem System-Temp (angelegt mit `0700`, Besitzer und Rechte werden geprüft, kein Symlink). Ist das Verzeichnis nicht privat, setzt er aus (jede Anfrage geht durch, eine Zeile im `error_log`); setzen Sie dann `cache_dir` auf ein Verzeichnis in Ihrem Konto. Die Zähler ohne APCu liegen in `<cache_dir>/silentshield_counters/` je Zeitfenster in einem Unterverzeichnis, das nach Ablauf des Fensters als Ganzes entfernt wird (kein Durchsuchen des ganzen Verzeichnisses mehr), höchstens 20 000 Zähler je Fenster; ein Symlink anstelle einer Zählerdatei wird nicht beschrieben.

**Ein Urteil in einer Fehlerantwort ist ein Urteil (SIL-2528).** Der Dienst antwortet auf eine Absendung ohne Nonce mit `400` und `"verdict": "bot"`. `lastFailure()` meldete das als `FAILURE_HTTP`; mit `fail_open_on => ['http']` gab `verify()` damit für einen Bot ohne Nonce `true` zurück. Jetzt gilt jede Nicht-2xx-Antwort mit Urteil (außer `401` und `429`, die am Status eingeordnet bleiben) als `FAILURE_BOT` und wird nie durchgelassen. `FAILURE_HTTP` bleibt für Antworten ohne Urteil (etwa ein `502` vom Proxy).

**Ein Ausfall beim Dienst ist kein Urteil (SIL-2528, Entscheidung Q16).** Jede `5xx`-Antwort gilt jetzt als `FAILURE_HTTP`, auch wenn ein älterer Server noch `"verdict": "bot"` mitschickt; der Dienst selbst antwortet bei eigenen Fehlern (etwa einem Datenbankfehler) seit dieser Version ohne Urteil. Damit greift `fail_open_on => ['http']` wieder bei unseren Ausfällen — Ihre Wahl. Die Vorgabe bleibt fail-closed (`verify()` gibt `false`). Abweisungen mit Urteil (`400`, `403`, `413` …) bleiben `FAILURE_BOT` und werden nie durchgelassen. Netzfehler und Zeitüberschreitung bleiben `FAILURE_TRANSPORT`.

**Fail-open ist sichtbar (SIL-2528).** Lässt `fail_open_on` eine Absendung durch, meldet `lastFailedOpen()` wie bisher `true`, und das SDK schreibt je Absendung eine Zeile ins `error_log` mit dem Grund — ohne Schlüssel und ohne Besucherdaten.

**`Enforcer`-Option `report_url` wird geprüft (SIL-2568).** Die Adresse für die Sperrmeldung wurde ungeprüft übernommen; mit `http://…` ging der Schlüssel (`x-api-key`) im Klartext ins Netz. Jetzt gilt dieselbe Regel wie für `report_block_url` im `Client`: nur `https`, `http` nur für `localhost`, `127.0.0.1` und `[::1]`; eine andere Adresse lässt den Konstruktor eine `InvalidArgumentException` werfen, leer heißt Standardadresse. Wer nur `Enforcer.php` einbindet, bekommt `Client.php` aus demselben Ordner nachgeladen.

### Fixed

**Enforcer: Drosselung je Agent überspringt keine spätere Sperre mehr (SIL-2808).** Eine Drosselregel ohne Besucher-Schlüssel (je Agent, etwa eine gedrosselte Verhaltensweise) war bisher der erste Treffer: unter der Grenze ließ sie die Anfrage durch, und eine spätere Sperrregel (etwa ein gesperrter User-Agent) griff nie. Jetzt gilt dasselbe Muster wie bei der Drosselung je Besucher: die Drosselung wird gesammelt, eine spätere Sperre gewinnt, sonst zählt jede zutreffende Drosselung — je Regel und Agent (vorher teilten sich alle Drosselregeln eines Agenten einen Zähler), weiterhin nur mit `quota_enabled`. Geprüft gegen den neuen gemeinsamen Testvektor `sdks/testvectors/agent_rate.json`. Beim Update beginnen laufende Zähler je Agent einmal neu.

**`Enforcer`: `ip`-Regeln nur mit belastbarer Besucheradresse (SIL-2891).** Ohne `trusted_proxies` oder `direct_connection` kann `REMOTE_ADDR` die Adresse Ihres Proxys sein; eine Regel „diese Adresse sperren“ hätte dann alle Besucher dahinter getroffen. Ohne eine der beiden Optionen wertet der Enforcer `ip`-Regeln jetzt nicht mehr aus und meldet `caps=behaviors,header,user_agent` (ohne `ip`), wie das Go- und das Node-SDK. Mit einer der Optionen unverändert (`caps=…,ip,spoof,…`).

**`Enforcer`: Zähler je Besucher hängen an der Regel, nicht an ihrer Position (SIL-2883).** Kam im Dashboard eine Regel vor einer Drosselung hinzu, begann deren Zähler wieder bei null, und eine neue Regel an der alten Stelle erbte fremde Zählerstände. Die Kennung ist jetzt der Inhalt der Regel (Bedingung, Pfad, Methoden, Schlüssel) — wie im Go-Durchsetzer. Wer nur Grenze oder Fenster ändert, behält den Zähler.

### Changed

⚠️ **Verhaltensänderung: unsichere Adressen werfen im Konstruktor (SIL-2577).** Eine Adresse mit `http://`, deren Host nicht `localhost`, `127.0.0.1` oder `[::1]` ist (ebenso eine Adresse ohne Schema oder Host, mit Benutzerangabe oder mit Fragment), lässt den Konstruktor eine `InvalidArgumentException` werfen, statt still übernommen zu werden:

- `Enforcer`: Option `report_url`. Diese Option gab es schon in 1.4.1 — wer dort `http://…` (etwa einen internen Proxy) eingetragen hat, bekommt nach dem Update beim Erzeugen des `Enforcer` eine Ausnahme. Bitte auf `https://` umstellen oder die Option leer lassen (Standardadresse).
- `Client`: Optionen `verify_url`, `report_block_url`, `observe_url` und `directory_url` (neu in dieser Version, siehe „Added“) prüfen von Anfang an nach derselben Regel.

Die Ausnahme nennt die Option. Bisher ging der Schlüssel bei einer `http://`-Adresse im Klartext ins Netz; ein Fehler beim Erzeugen fällt beim ersten Seitenaufruf auf statt nie.

### Added

**`Client::formKeyForMarker($marker)` (SIL-2867)** berechnet den `form_key` eines Formulars mit `data-ss-form="…"` genau wie das Widget; das Ergebnis geht als drittes Argument an `verify()`. Bisher trugen die Erweiterungen für Shopware, TYPO3 und Joomla je eine eigene Kopie dieser Rechnung. Dazu liegt die Lizenzdatei (`LICENSE`, MIT) jetzt im Paket.

**`true` ohne Prüfung ist erkennbar: `lastUnprotected()` (SIL-2731).** Nach jedem `verify()` sagt `lastUnprotected()`, ob ein `true` ohne Prüfung des Besuchers zustande kam, und `lastUnprotectedReason()` nennt den Fall: `UNPROTECTED_QUOTA_EXHAUSTED` (Konto über dem Monatskontingent), `UNPROTECTED_PROTECTION_PAUSED` (Schutz pausiert, kein Tarif nach der Testphase — dann wird nichts blockiert, auch ein gemessener Mensch ist kein Schutz) oder `UNPROTECTED_FAIL_OPEN` (per `fail_open_on` durchgelassen). Erkannt an Antwortfeld oder Kopfzeile `X-SilentShield-Protection`. Bisher sah der Aufrufer bei pausiertem Schutz nichts davon.

**Status-Code der letzten Antwort: `lastHttpStatus()` (SIL-2793).** `FAILURE_HTTP` fasst eine `5xx`-Störung beim Dienst und eine `4xx` ohne Urteil zusammen; `lastHttpStatus()` trennt sie (`null`, wenn keine Antwort kam).

**Drosselung je Besucher im `Enforcer` (SIL-2799, plan/234 I3).** Drosselregeln mit Besucher-Schlüssel (etwa die Vorlage „Login schützen“: höchstens 10 `POST`s je Minute und IP) zählt der Enforcer jetzt je Besucher — Schlüssel `ip` (IPv6 je `/64`), `ip_prefix` (IPv4 `/24`, IPv6 `/64`) oder `ip_path`; über der Grenze `429` mit `Retry-After`. Festes Fenster, Zähler in APCu oder als gesperrte Datei in `cache_dir`. Das läuft nur mit `trusted_proxies` oder `direct_connection` — nur dann meldet der Enforcer die Fähigkeit `visitor_rate`, und nur dann liefert der Server solche Regeln aus; `disable_visitor_rate => true` schaltet sie ausdrücklich ab. Eine spätere Sperrregel gewinnt über eine Drosselung unter der Grenze, wie im Server. Dazu versteht der Enforcer die verwalteten Bedingungen `ip`, `user_agent` und `header` und meldet sie (`caps=behaviors,header,user_agent`, plus `ip`, `spoof` und `visitor_rate` mit belastbarer Besucheradresse, siehe SIL-2891). Prüfung gegen den gemeinsamen Testvektor: `tests/VisitorRateVectorsTest.php`.

**Formular-Prüfhelfer `verifyRequest()` (K2).** `$client->verifyRequest(?array $post = null, ?string $pageUrl = null, ?string $formKey = null, string $field = 'behavior_nonce'): bool` liest die Nonce aus `$_POST` (bei JSON-Anfragen aus dem JSON-Rumpf, nie aus der Query) und ruft `verify()`. `true` nur bei ausdrücklichem „human“ — `suspicious` gibt `false`, auch mit `ok:false`. Ohne Nonce wird der Dienst nicht gefragt: `false`, `lastFailure()` ist das neue `FAILURE_NO_NONCE` (`'no_nonce'`), auch mit `fail_open_on`. Netzfehler folgen unverändert `fail_open_on` (Vorgabe fail-closed). `$formKey` kommt nur aus Ihrem Code, nie aus dem Formular. Bestehende Methoden bleiben unverändert.

**Urteil an das eigene Formular binden (SIL-2722).** `verify()` hat einen optionalen dritten Parameter `?string $formKey = null`: das Formular, das der Kundenserver prüft, geht als `form_key` mit. Der Dienst bewertet die Nonce dann an diesem Formular statt an dem, das der Browser genannt hat (sofern die Formularbindung für das Konto, dem der Schlüssel gehört, als Rollout-Stufe eingeschaltet ist; in der Beobachten-Stufe bleibt die Antwort gleich, eine Abweichung wird nur gezählt und protokolliert). Den vollen `form_key` zeigt das Dashboard in den Formulardetails des Schlüssels. Ohne Angabe, mit `null` oder `''` bleibt der Body unverändert.

**Sperrgrund `script_not_allowed` (SILP-159).** Neue Konstante `Client::BLOCK_SCRIPT_NOT_ALLOWED` für `reportBlock`: der Text einer Absendung stand überwiegend in einer Schrift, die die Seite nicht erlaubt. Der Dienst zählt ihn als eigenen Grund (`SCRIPT_NOT_ALLOWED`) statt als allgemeine Fremdsperre.

**Eigene Verify-Adresse (SIL-2554).** Neue Option `verify_url` für `Client`, wie `WithVerifyURL` in Go und `verifyUrl` in Node: ersetzt die volle Verify-Adresse, etwa für den EU-Endpunkt (`https://api-eu.silentshield.io/v1/verify`). Nur `https`; `http` nur für `localhost`, `127.0.0.1` und `[::1]` (Tests). Eine andere Adresse lässt den Konstruktor eine `InvalidArgumentException` werfen. Ohne Option bleibt alles wie bisher. Der Test, dass der Verify-Aufruf nie Origin, Referer oder Besucheradresse mitschickt, läuft damit jetzt als echter Aufruf gegen einen lokalen PHP-Server statt als Quelltextprüfung.

**Eigene Adressen für Sperrmeldung, Telemetrie und Bot-Verzeichnis (SIL-2554).** Bisher galt eine eigene Adresse nur für verify; `reportBlock()`, `observe()` und das Bot-Verzeichnis gingen immer an `api.silentshield.io`, auch wer den EU-Endpunkt eingestellt hatte. Neue Optionen `report_block_url`, `observe_url` und `directory_url`, wie `WithReportBlockURL`, `WithObserveURL` und `WithDirectoryURL` in Go: volle Adresse, dieselbe Prüfung wie `verify_url` (nur `https`, `http` nur für Loopback), leer oder nicht gesetzt = Standardadresse. Eine signierte Sperrmeldung signiert den Pfad der eigenen Adresse. Belegt als echte Aufrufe gegen einen lokalen PHP-Server (`tests/EndpointOverridesTest.php`).

**Signierte Vorab-Meldungen (SIL-1919, plan/222 Ink. 4).** Neue Option `signing_secret` für `reportBlock()`, dazu `Client::signRequest(...)`. Ein ungültiges Geheimnis sendet nichts und schreibt eine Zeile ins `error_log`. Mit dem Signiergeheimnis aus dem Dashboard (`sss_…`) trägt jede Meldung `X-SS-Timestamp`, `X-SS-Nonce` und `X-SS-Signature` (HMAC-SHA256 über Methode, Pfad, Rumpf-Hash, Zeitstempel und Nonce); der Dienst kann damit gefälschte und wiederholte Meldungen erkennen. Ohne Geheimnis bleibt alles wie bisher. Gemeinsamer Testvektor aller SDKs: `sdks/testvectors/report_block_signature.json`.

## [1.5.0] — 2026-11-21 — nicht veröffentlicht

Diese Fassung wurde nie getaggt und ist über Composer nicht installierbar; ihr Inhalt ist Teil von 1.6.0.

### Security

**`observe()` und die Sperrmeldung des `Enforcer` tragen hinter Proxys nicht mehr
die Proxy-Adresse (SIL-1726).** Beide meldeten `REMOTE_ADDR` — hinter nginx,
Traefik oder Cloudflare also den Proxy, der Enforcer sogar mit gesetztem
`trusted_proxies`. Der Dienst prüft die Adresse gegen die veröffentlichten Bereiche
des Agenten; jeder echte Agent erschien damit als gefälscht. Neu für `Client`:
`'trusted_proxies' => [...]` (Ihre Reverse-Proxys; `X-Forwarded-For` wird von rechts
gelesen, nur hinter einer vertrauten Gegenstelle) und `'direct_connection' => true`
(`REMOTE_ADDR` ist der Besucher), wie beim `Enforcer`. Die Sperrmeldung nutzt
dieselbe Regel.

⚠️ **Verhaltensänderung:** Ohne eine der beiden Optionen tragen Sichtung und
Sperrmeldung **keine** Adresse mehr (Feld `ip` entfällt). Besuche werden weiter
gezählt, ein Agent lässt sich dann aber nicht mehr über seine Adresse bestätigen
(signierte Agenten weiterhin). Direktinstallationen ohne Proxy setzen
`direct_connection`, um die Bestätigung zu behalten.

### Added

**Option „volle URI senden“ (SIL-602).** `'send_full_uri' => true` für `Client`
(`observe()`) bzw. `Enforcer` (Sperrmeldung) schickt den Pfad samt Query-String
(`/suche?q=schuhe`), nie das Fragment, höchstens 1024 Byte. Standard bleibt aus.
Gespeichert wird die Query nur, wenn am Schlüssel zusätzlich die Query-Erfassung
eingeschaltet ist; sonst entfernt der Dienst sie beim Eingang.

**Hinweis, wenn der Tarif keine Agentendaten enthält (plan/140 Ink. 4, SIL-300).**
Antwortet der Dienst auf die Telemetrie von `observe()` mit
`X-SilentShield-Agent-Status: not_in_plan`, steht das jetzt im PHP-Fehlerprotokoll (`error_log`), höchstens einmal am Tag je Cache-Verzeichnis,
samt Link zum Tarif. Vorher ging die Antwort stumm verloren; die Besuche
werden in diesem Fall nur gezählt, nicht gespeichert.

**Ein abgewiesener Schlüssel hat jetzt einen eigenen Grund:
`Client::FAILURE_AUTH` (`'auth'`).** Ein 401 (Schlüssel fehlt oder ist
unbekannt) und ein 403 der Schlüsselprüfung (`api_key_inactive`,
`api_key_expired`, `account_suspended`) meldeten bisher `FAILURE_HTTP` — nicht
zu unterscheiden von einer Störung, obwohl der Fehler in der Einbindung liegt und
jeden echten Besucher trifft. `verify()` gibt in diesem Fall weiter `false`
zurück; das Standardverhalten ändert sich nicht (SIL-1326). Andere 403 der Wächter
(`domain_mismatch` …) bleiben `FAILURE_HTTP`.

**Neue Option `fail_open_on` — fail-open nur, wenn Sie es ausdrücklich wollen.**
Für die genannten `FAILURE_*`-Gründe gibt `verify()` `true` zurück;
`lastFailedOpen()` (neu) ist dann `true`, `lastFailure()` nennt weiter den
Grund. Standard: leer, also fail-closed wie bisher. `FAILURE_BOT` wird nie
berücksichtigt.

### Fixed

**Der Enforcer meldet jetzt seine Fassung (`X-SS-SDK: php/<Version>`, SIL-385).**
Bündelabruf (`/agent/policy`) und Sperrmeldung (`/agent/telemetry`) gingen
ohne die Kopfzeile raus; ein Kunde, der nur den Enforcer einsetzt, erschien im
Dashboard ohne Einbindung, und der Hinweis „veraltet“ erreichte ihn nie.

**Regeln `unsigned` und `any` treffen nur noch erkannte Agenten (SIL-1455).**
Eine Anfrage ohne Agentenkennung (Browser, unbekannter Client) ist von ihnen
nie betroffen. Vorher sperrte eine ältere Policy „nur bestätigte Agenten“
(`unsigned` → `deny`) im Modus `enforce` jeden menschlichen Besucher. Das
Verhalten folgt jetzt dem Server (`matchApplies` in der Policy-Auswertung).

## [1.4.1] — 2026-10-08

### Fixed

**`lastFailure()` meldet eine Abweisung des Dienstes jetzt als `bot`, nicht
mehr als `http`.** `/v1/verify` antwortet einem abgewiesenen Besucher mit
HTTP 403 **und** einem Urteil im Körper (`{"ok":false,"verdict":"suspicious",…}`).
Das SDK hat jede Nicht-2xx-Antwort außer 429 als `FAILURE_HTTP` gemeldet — eine
Integration suchte dann ein Transportproblem statt den Besucher anzusehen.
Gemessen am 07.10.2026 bei einem OpenCart-Kunden: Der Dienst war erreichbar und
hat ein Urteil gefällt, das SDK sagte `http`. Jetzt: 403 mit `verdict` im Körper
→ `FAILURE_BOT`. 403 der Wächter (`domain_mismatch`, `api_key_inactive` …)
tragen kein Urteil und bleiben `FAILURE_HTTP`, ebenso jeder andere Status.

`verify()` selbst ändert sich nicht: es gibt weiter `false` zurück. Wer nur den
Rückgabewert liest, merkt nichts; wer `lastFailure()` auswertet, sieht bei einer
Abweisung `bot` statt `http`.

## [1.4.0] — 2026-09-23

### Fixed

**„KI-Agenten blockieren" wirkt jetzt auch für Agenten, die sich anders
verhalten, als ihre Kategorie sagt.** Das Policy-Bündel führt je Agent seine
Verhaltensweisen (`behaviors`), etwa `search` **und** `training` beim
Googlebot. Eine Regel vom Typ `agent_category` trifft jetzt — genau wie im
SilentShield-Server —, wenn ihr Wert der Kategorie **oder** einer dieser
Verhaltensweisen gleicht (exakter Vergleich, Groß-/Kleinschreibung zählt).
Bisher verglich dieses SDK nur die Kategorie: eine Regel „Training blockieren"
erreichte Googlebot (Kategorie `search`) nie, obwohl das Dashboard sie als aktiv
zeigte. Liefert der Dienst keine Verhaltensweisen, bleibt es beim bisherigen
Kategorievergleich.

### Added

**Regeln vom Typ `spoof` greifen jetzt — gefälschte Agenten lassen sich
gezielt abweisen, sobald das SDK die Besucheradresse kennt.** Behauptet der
User-Agent einen bekannten Agenten, veröffentlicht dessen Betreiber IP-Bereiche
für die Adressfamilie der Anfrage (IPv4 bzw. IPv6) und liegt die Besucheradresse
in keinem davon, gilt die Identität als widerlegt — genau wie im
SilentShield-Server. Was sich nicht prüfen lässt, ist **nie** `spoof`, sondern
nur unbestätigt: keine veröffentlichten Bereiche, nur Bereiche der anderen
Adressfamilie (etwa ein Googlebot über IPv6, wenn nur IPv4-Bereiche bekannt
sind), keine auswertbare Adresse — und eine Adresse, die ebenso gut die eines
Proxys sein kann.

Deshalb ist das Urteil **nur mit einer der beiden neuen Optionen** eingeschaltet:

- `trusted_proxies` — Ihre eigenen Reverse-Proxys (CIDRs oder einzelne
  Adressen, als Liste oder kommagetrennt). Ist `REMOTE_ADDR` einer davon, wird
  `X-Forwarded-For` von **rechts** gelesen und die erste Adresse genommen, die
  kein vertrauter Proxy ist (dieselbe Regel wie im Server). Ist die Gegenstelle
  kein vertrauter Proxy, zählt sie selbst, und `X-Forwarded-For` wird
  ignoriert — die Kopfzeile kann jeder mitschicken.
- `direct_connection => true` — vor PHP steht kein Proxy, `REMOTE_ADDR` ist
  der Besucher.

Mit einer Option entscheidet dieselbe Adresse auch über „verifiziert". Ohne
Option bleibt es bei `REMOTE_ADDR` für „verifiziert", eine `spoof`-Regel greift
nie — sonst würde sie hinter jedem Proxy den echten Googlebot abweisen. Eine
IPv4-Adresse in IPv6-Schreibweise (`::ffff:a.b.c.d`, wie sie
Dual-Stack-Server liefern) gilt dabei als IPv4 — sie wird jetzt auch beim
Abgleich auf „verifiziert" gegen die IPv4-Bereiche geprüft.

**Der Enforcer meldet sich beim Abruf des Policy-Bündels an** — mit der
Kopfzeile `X-SilentShield-Enforcer: sdk-php/<Version> caps=behaviors`, mit
`trusted_proxies` oder `direct_connection` `caps=behaviors,spoof`. Daran
erkennt das Dashboard, welche Einbindung die Regeln ausführt und ob sie Regeln
auf Verhaltensweisen und auf gefälschte Agenten tatsächlich umsetzt.

## [1.3.0] — 2026-09-09

### Added

**`Client::reportBlock()` — melden, was Ihr eigener Code abweist.**

Sperren, die Sie selbst vornehmen, bevor SilentShield gefragt wird, sind für den
Dienst bisher **unsichtbar**: ein Bot ohne JavaScript lädt das Widget nie, sendet
nie Telemetrie und taucht in keiner Statistik auf — obwohl er abgewehrt wurde.
Auf einer echten Kundenseite gemessen (08.09.2026): 6.079 solcher Sperren in
sieben Tagen gegen 2 Absendungen, die den Dienst überhaupt erreichten.

Gemeldete Sperren zählen in „Bots geblockt" und verbrauchen **kein Kontingent**.

Dreizehn Gründe stehen als Konstanten bereit (`Client::BLOCK_HONEYPOT` …): `no_nonce`,
`javascript_missing`, `too_fast`, `token_missing`, `token_unknown`,
`token_reused`, `gibberish`, `ip_blacklisted`, `browser_check`,
`captcha_failed`, `honeypot`, `rate_limited`, `custom_rule`.

🔴 **Nur für Sperren, die den Dienst nie erreicht haben.** Wenn `verify` gefragt
wurde und „nicht menschlich" antwortete, ist die Absendung dort bereits
verzeichnet — eine zusätzliche Meldung zählte dieselbe Absendung ein zweites Mal.
Genau deshalb gibt es für diesen Fall **keine** Konstante: was doppelt zählen
würde, lässt sich mit dieser Schnittstelle gar nicht erst melden.

Die Meldung beeinflusst Ihren Ablauf nicht. Die Sperre ist bei Ihnen bereits
erfolgt, und ein Fehler beim Melden darf daran nichts ändern.

**Die eigene Version wandert als `X-SS-SDK`-Kopfzeile mit** — bei `verify()`,
`observe()` und `reportBlock()`. Ohne sie sieht der Dienst nur Anfragen, aber
nie, womit sie gestellt wurden, und kann Ihnen deshalb auch nicht sagen, wenn
Ihre Einbindung veraltet ist.

## [1.2.0] — 2026-08-07

Two of these are corrections to behaviour that turned real visitors away. If you
run 1.1.0 or older, this is the release to take.

### Fixed

- **A verdict the service called human is no longer rejected by the SDK.**
  `verify()` required a confidence of at least `0.7` on top of the service's
  answer. But the service already decides human-or-not against the bot threshold
  the site owner configured in their dashboard (0.30 by default) and then reports
  the score as `confidence`. The second threshold here silently overrode that
  setting and rejected the whole band in between. Measured on production: a
  submission scored 0.345, came back `ok` with verdict `human`, was counted as a
  passed check in the dashboard — and this SDK still answered "not human", so the
  site turned a real visitor away. The SDK now trusts the verdict; raise the bar
  yourself with the `human_threshold` option if you deliberately want to be
  stricter.

- **An exhausted monthly quota no longer looks like a bot.** `verify()` returned
  `false` for *every* non-2xx answer, so a 429 "quota used up" was
  indistinguishable from "this visitor is a bot" — and a site whose quota ran out
  rejected every real submission until the first of the next month, while the
  operator saw only "bot check failed". `verify()` keeps its meaning (nothing
  breaks), but the reason is now readable:

  ```php
  if (!$client->verify($nonce)) {
      if ($client->lastFailure() === Client::FAILURE_QUOTA_EXCEEDED) {
          // Our fault, not the visitor's — let them through, alert ops.
          error_log('SilentShield quota exhausted, retry after '
              . $client->lastRetryAfter() . 's');
      }
  }
  ```

### Added

- `lastFailure()` returns why the last `verify()` failed, as one of
  `FAILURE_NONE`, `FAILURE_BOT`, `FAILURE_QUOTA_EXCEEDED`, `FAILURE_RATE_LIMITED`,
  `FAILURE_HTTP`, `FAILURE_TRANSPORT`, `FAILURE_MALFORMED`. An answer the SDK
  cannot read is never reported as a quota problem — that would invite an
  integration to wave traffic through on a response nobody understood.
- `lastRetryAfter()` returns the seconds from the `Retry-After` header, or `null`.
  A quota reset is days away, a rate limit is seconds — the number is what tells
  them apart.
- `verify()` takes an optional second argument, the page URL the form sits on;
  when omitted it is auto-detected from `$_SERVER`. A server-to-server verify
  carries no `Referer`, so this is the only way the dashboard can name a form
  that the server checks but no scan ever found. It never affects the verdict.

[1.2.0]: https://github.com/forge12interactive/silentshield-sdk-php/releases/tag/v1.2.0

## [1.1.0] — 2026-07-24

### Added

- Policy enforcer (`SilentShield\Enforcer`) — apply your AI-agent policy in your
  own application, with block reporting back to telemetry.

## [1.0.0] — 2026-07-24

Initial release: human/form verification, AI-agent observation.

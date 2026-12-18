<?php

declare(strict_types=1);

/**
 * Plain-PHP test runner (no PHPUnit dependency).
 *
 * Run: C:\xampp\php\php.exe tests\ClientTest.php
 * Prints PASS/FAIL per assertion; exits non-zero if any assertion fails.
 */

require __DIR__ . '/bootstrap.php';

use SilentShield\Client;

// SIL-2892: Kindprozess mit eigenem System-Temp (siehe unten) — liefert das
// Temp-Verzeichnis und die Verzeichnis-Token eines Clients ohne cache_dir.
if (($argv[1] ?? '') === '--sil2892-child') {
    $m = new ReflectionMethod(Client::class, 'loadDirectoryTokens');
    $m->setAccessible(true);
    echo json_encode(['temp' => rtrim(sys_get_temp_dir(), '/\\'), 'tokens' => $m->invoke(new Client('test-key'))]), "\n";
    exit(0);
}

$failures = 0;

/**
 * Assert that $actual equals the expected $expected (strict) and log it.
 */
function check(string $label, $expected, $actual): void
{
    global $failures;
    if ($expected === $actual) {
        echo "PASS  {$label}\n";
    } else {
        $failures++;
        echo 'FAIL  ' . $label
            . '  (expected ' . var_export($expected, true)
            . ', got ' . var_export($actual, true) . ")\n";
    }
}

$client = new Client('test-key');

// A known AI-agent token in the UA => candidate.
check(
    "isBotCandidate('...GPTBot...', '') === true",
    true,
    $client->isBotCandidate('Mozilla/5.0 (compatible; GPTBot/1.2; +https://openai.com/gptbot)', '')
);

// A plain browser UA with no signature => not a candidate.
check(
    "isBotCandidate('...Chrome...', '') === false",
    false,
    $client->isBotCandidate('Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36', '')
);

// A signed request (Signature header material) => candidate even for a browser UA.
check(
    "isBotCandidate('Chrome', 'sig=:x:') === true (signed)",
    true,
    $client->isBotCandidate('Chrome', 'sig=:x:')
);

// currentPageUrl() builds the page from $_SERVER (private → reflection).
$pageUrl = (function (Client $c): string {
    $m = new ReflectionMethod(Client::class, 'currentPageUrl');
    $m->setAccessible(true);
    return $m->invoke($c);
});

$_SERVER['HTTP_HOST']   = 'shop.example';
$_SERVER['REQUEST_URI'] = '/checkout?step=2';
$_SERVER['HTTPS']       = 'on';
check(
    "currentPageUrl builds https URL from \$_SERVER",
    'https://shop.example/checkout?step=2',
    $pageUrl($client)
);

// No host/URI (e.g. CLI) => empty, so verify() simply sends no page.
unset($_SERVER['HTTP_HOST'], $_SERVER['REQUEST_URI']);
check(
    "currentPageUrl returns '' when \$_SERVER has no host/URI",
    '',
    $pageUrl($client)
);

// SIL-602: „volle URI senden“ ist ein Opt-in. Ohne Option verlässt kein
// Query-String den Server; mit Option Pfad + Query, nie das Fragment, gekappt
// oberhalb der Server-Grenze (512 Byte + längste E-Mail).
$sightingPath = (function (Client $c, array $server): string {
    $m = new ReflectionMethod(Client::class, 'sightingPath');
    $m->setAccessible(true);
    return $m->invoke($c, $server);
});
$searchUri = ['REQUEST_URI' => '/search?q=shoes&page=2#top'];
check('SIL-602: observe strips the query by default', '/search', $sightingPath($client, $searchUri));
check(
    'SIL-602: send_full_uri => false keeps stripping',
    '/search',
    $sightingPath(new Client('test-key', ['send_full_uri' => false]), $searchUri)
);
$fullClient = new Client('test-key', ['send_full_uri' => true]);
check('SIL-602: send_full_uri keeps the query, drops the fragment', '/search?q=shoes&page=2', $sightingPath($fullClient, $searchUri));
check('SIL-602: send_full_uri without query stays bare', '/plain', $sightingPath($fullClient, ['REQUEST_URI' => '/plain?']));
check('SIL-602: no REQUEST_URI => empty path', '', $sightingPath($fullClient, []));
check(
    'SIL-602: send_full_uri caps at 1024 bytes',
    1024,
    strlen($sightingPath($fullClient, ['REQUEST_URI' => '/s?q=' . str_repeat('a', 5000)]))
);

// ---------------------------------------------------------------------
// classifyErrorBody — telling the three different 429s apart (plan 1.9).
//
// This is the whole point: verify() returns a bool, so an exhausted monthly
// quota and a real bot look identical to the caller. Measured against the
// service on 2026-08-06: the quota middleware answers 429 with
// {"error":"quota_exceeded"}, the API-key guard answers 429 with
// {"error":"rate_limited"}, and the generic rate limiter answers 429 with
// {"error":"too many requests"}. One status code, three meanings — and only
// one of them lasts until the 1st of next month.
// ---------------------------------------------------------------------
$classify = (function (int $status, string $body) {
    $m = new ReflectionMethod(Client::class, 'classifyErrorBody');
    $m->setAccessible(true);
    return $m->invoke(null, $status, $body);
});

check(
    'quota 429 is classified as quota_exceeded',
    Client::FAILURE_QUOTA_EXCEEDED,
    $classify(429, '{"error":"quota_exceeded","month":{"ResetSecs":1728000}}')
);

check(
    'api-key-guard 429 is classified as rate_limited',
    Client::FAILURE_RATE_LIMITED,
    $classify(429, '{"error":"rate_limited"}')
);

check(
    'generic limiter 429 is classified as rate_limited',
    Client::FAILURE_RATE_LIMITED,
    $classify(429, '{"error":"too many requests"}')
);

// A 429 we cannot read must NOT be reported as an exhausted quota: that would
// invite an integration to wave submissions through on a body we never
// understood. Unknown stays on the safe side.
check(
    'unreadable 429 body falls back to rate_limited, never to quota',
    Client::FAILURE_RATE_LIMITED,
    $classify(429, 'not json at all')
);

check(
    '500 is a plain http failure',
    Client::FAILURE_HTTP,
    $classify(500, '{"error":"boom"}')
);

// /v1/verify answers a rejected visitor with 403 AND a verdict. Measured on
// 2026-10-07 (OpenCart checkout): 403, "suspicious", 0.445, NO_TYPING_PAUSES /
// LINEAR_MOUSE_PATH. The SDK reported it as "http" - a transport problem -
// instead of "the service said no".
check(
    '403 with a verdict is the service answering no, not an http failure',
    Client::FAILURE_BOT,
    $classify(403, '{"ok":false,"verdict":"suspicious","confidence":0.445,"reason_codes":["NO_TYPING_PAUSES","LINEAR_MOUSE_PATH"]}')
);

check(
    '403 "nonce not found" (never saw the submission) carries verdict bot',
    Client::FAILURE_BOT,
    $classify(403, '{"ok":false,"verdict":"bot","error":"nonce not found","confidence":0}')
);

// The guards answer 403 too, but they carry an error and no verdict: those ARE
// something the integration has to fix, not a visitor the service turned away.
check(
    '403 domain_mismatch (guard, no verdict) stays an http failure',
    Client::FAILURE_HTTP,
    $classify(403, '{"error":"domain_mismatch"}')
);

// SIL-1326: der Schluesselwaechter ist kein Transportfehler, sondern ein
// Einbindungsfehler — eigener Grund FAILURE_AUTH (vorher http).
check(
    '403 api_key_inactive (guard, no verdict) is an auth failure',
    Client::FAILURE_AUTH,
    $classify(403, '{"error":"api_key_inactive"}')
);

check(
    '403 with an unreadable body stays an http failure',
    Client::FAILURE_HTTP,
    $classify(403, '<html>Forbidden</html>')
);

// Ein 401 traegt nie ein Urteil: er ist immer ein Schluesselfehler (SIL-1326).
check(
    '401 with a verdict-looking body is auth, never bot',
    Client::FAILURE_AUTH,
    $classify(401, '{"verdict":"bot"}')
);

check(
    '403 is a plain http failure, not a rate limit',
    Client::FAILURE_HTTP,
    $classify(403, '{"error":"forbidden"}')
);

// A fresh client has nothing to report yet.
check(
    'lastFailure starts empty',
    Client::FAILURE_NONE,
    (new Client('k'))->lastFailure()
);

check(
    'lastRetryAfter starts null',
    null,
    (new Client('k'))->lastRetryAfter()
);


// ── reportBlock: was IHR Code abweist, bevor SilentShield gefragt wird ──────
//
// 🔴 Diese Sperren sind sonst unsichtbar: ein Bot ohne JavaScript laedt das
// Widget nie und taucht in keiner Statistik auf, obwohl er abgewehrt wurde.
//
// ⚠️ Der Ruf selbst geht ueber curl und ist ohne Netz nicht pruefbar. Geprueft
// wird deshalb, was ohne Netz pruefbar ist und trotzdem brechen kann: das
// Vokabular und die Version.

$blockKonstanten = array_filter(
    (new ReflectionClass(Client::class))->getConstants(),
    static fn (string $name) => str_starts_with($name, 'BLOCK_'),
    ARRAY_FILTER_USE_KEY
);

check(
    'reportBlock: das Vokabular deckt alle 14 Sperrgruende ab',
    14,
    count($blockKonstanten)
);

// SILP-159: eigener Sperrgrund fuer Text in einer nicht erlaubten Schrift.
check(
    'reportBlock: script_not_allowed heisst script_not_allowed',
    'script_not_allowed',
    Client::BLOCK_SCRIPT_NOT_ALLOWED
);

check(
    'reportBlock: no_nonce heisst weiterhin no_nonce',
    'no_nonce',
    Client::BLOCK_NO_NONCE
);

// Alle Gruende sind kleingeschrieben mit Unterstrichen — der Dienst gleicht
// ohne Normalisierung gegen seine Whitelist ab, ein Tippfehler faellt still
// auf "EXTERNAL_BLOCK".
check(
    'reportBlock: alle Gruende sind in der Schreibweise der Whitelist',
    true,
    count(array_filter($blockKonstanten, static fn ($v) => (bool) preg_match('/^[a-z_]+$/', (string) $v)))
        === count($blockKonstanten)
);

// ---------------------------------------------------------------------
// SIL-1326: ein Schluesselfehler ist FAILURE_AUTH, nicht FAILURE_HTTP. Sonst
// sieht die Einbindung nicht, dass IHR Schluessel falsch ist, und weist jeden
// echten Besucher ab. Koerper wie im api_key_guard (legacyProblem: code + error).
// ---------------------------------------------------------------------
check('401 missing key is auth', Client::FAILURE_AUTH,
    $classify(401, '{"code":"missing_api_key","error":"missing_api_key","status":401}'));
check('401 unknown key is auth', Client::FAILURE_AUTH,
    $classify(401, '{"code":"invalid_api_key","error":"invalid site key","status":401}'));
check('401 with an unreadable body is still auth', Client::FAILURE_AUTH,
    $classify(401, '<html>'));
check('403 key deactivated is auth', Client::FAILURE_AUTH,
    $classify(403, '{"code":"api_key_inactive","error":"api_key_inactive","status":403}'));
check('403 key expired is auth', Client::FAILURE_AUTH,
    $classify(403, '{"code":"api_key_expired","error":"api_key_expired","status":403}'));
check('403 account suspended is auth', Client::FAILURE_AUTH,
    $classify(403, '{"code":"account_suspended","error":"account_suspended","status":403}'));
check('403 domain_mismatch stays http', Client::FAILURE_HTTP,
    $classify(403, '{"error":"domain_mismatch"}'));

// Fail-open nur auf ausdrueckliche Wahl; der Standard bleibt fail-closed.
$failOpen = (function (Client $c, string $failure, bool $human): array {
    $p = new ReflectionProperty(Client::class, 'lastFailure');
    $p->setAccessible(true);
    $p->setValue($c, $failure);
    $m = new ReflectionMethod(Client::class, 'applyFailOpen');
    $m->setAccessible(true);
    return [$m->invoke($c, $human), $c->lastFailedOpen(), $c->lastFailure()];
});
check('default: an auth failure stays false', [false, false, Client::FAILURE_AUTH],
    $failOpen(new Client('k'), Client::FAILURE_AUTH, false));
check('fail_open_on auth lets an auth failure through and says so', [true, true, Client::FAILURE_AUTH],
    $failOpen(new Client('k', ['fail_open_on' => [Client::FAILURE_AUTH]]), Client::FAILURE_AUTH, false));
check('fail_open_on covers only the listed reasons', [false, false, Client::FAILURE_HTTP],
    $failOpen(new Client('k', ['fail_open_on' => [Client::FAILURE_AUTH]]), Client::FAILURE_HTTP, false));
check('fail_open_on never waves a bot verdict through', [false, false, Client::FAILURE_BOT],
    $failOpen(new Client('k', ['fail_open_on' => [Client::FAILURE_BOT, Client::FAILURE_AUTH]]), Client::FAILURE_BOT, false));
check('a human stays human and is not marked as failed open', [true, false, Client::FAILURE_NONE],
    $failOpen(new Client('k', ['fail_open_on' => [Client::FAILURE_AUTH]]), Client::FAILURE_NONE, true));

// 🔴 SIL-2528: 400 "missing nonce" traegt verdict "bot" (api/handlers/captcha_handler.go,
// PostVerifyNonce). Das ist ein Urteil — mit fail_open_on ['http'] kam vorher ein Bot ohne
// Nonce als Mensch durch. Klassifizierung und Fail-open-Politik zusammen, wie verify() sie
// hintereinander ausfuehrt.
$allFailOpen = new Client('k', ['fail_open_on' => [
    Client::FAILURE_HTTP, Client::FAILURE_AUTH, Client::FAILURE_QUOTA_EXCEEDED,
    Client::FAILURE_RATE_LIMITED, Client::FAILURE_TRANSPORT, Client::FAILURE_MALFORMED,
]]);
$verdictErrors = [
    '400 missing nonce'               => [400, '{"ok":false,"error":"missing nonce","verdict":"bot","confidence":0,"request_nonce":""}'],
    '413 guard with verdict'          => [413, '{"ok":false,"error":"request_too_large","verdict":"bot"}'],
];
foreach ($verdictErrors as $label => [$status, $body]) {
    check("fail_open_on http + {$label} is rejected as bot (SIL-2528)", [false, false, Client::FAILURE_BOT],
        $failOpen($allFailOpen, $classify($status, $body), false));
}

// 🔴 Q16 / SIL-2528 (Entscheidung 01.12.2026): eine 5xx ist eine Stoerung beim Dienst, kein
// Urteil — auch mit verdict "bot" im Koerper (aelterer Server). Sie ist http: Vorgabe
// fail-closed, mit fail_open_on ['http'] durch, aber sichtbar (lastFailedOpen() und eine
// Zeile im error_log).
$failOpenDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'ss-fail-open-' . bin2hex(random_bytes(4));
@mkdir($failOpenDir);
$failOpenLog = $failOpenDir . DIRECTORY_SEPARATOR . 'php-error.log';
$prevFailOpenLog = ini_set('error_log', $failOpenLog);
$serverErrors = [
    '500 without verdict (server since Q16)' => [500, '{"ok":false,"error":"internal error","code":"internal_error"}'],
    '500 with verdict (older server)'        => [500, '{"ok":false,"verdict":"bot","error":"internal error","confidence":0}'],
    '503 proxy'                              => [503, '<html>Service Unavailable</html>'],
];
foreach ($serverErrors as $label => [$status, $body]) {
    check("Q16: {$label} is http", Client::FAILURE_HTTP, $classify($status, $body));
    check("Q16: {$label} stays fail-closed by default", [false, false, Client::FAILURE_HTTP],
        $failOpen(new Client('k'), $classify($status, $body), false));
    check("Q16: {$label} passes with fail_open_on http", [true, true, Client::FAILURE_HTTP],
        $failOpen(new Client('k', ['fail_open_on' => [Client::FAILURE_HTTP]]), $classify($status, $body), false));
}
$failOpenLogged = (string) @file_get_contents($failOpenLog);
check('Q16: every fail-open writes one UNVERIFIED line naming the reason', 3,
    substr_count($failOpenLogged, 'verify failed (http), submission let through UNVERIFIED'));
if ($prevFailOpenLog !== false) {
    ini_set('error_log', (string) $prevFailOpenLog);
}
@unlink($failOpenLog);
@rmdir($failOpenDir);
// 401 und 429 tragen auf den Verify-Wegen ebenfalls verdict "bot", bleiben aber am Status
// eingeordnet; ein 502 ohne Urteil bleibt http und darf per fail_open_on durch.
check('401 with a verdict stays auth', Client::FAILURE_AUTH,
    $classify(401, '{"ok":false,"code":"invalid_api_key","error":"invalid_api_key","verdict":"bot"}'));
check('429 quota with a verdict stays quota_exceeded', Client::FAILURE_QUOTA_EXCEEDED,
    $classify(429, '{"ok":false,"error":"quota_exceeded","verdict":"bot"}'));
check('429 rate limit with a verdict stays rate_limited', Client::FAILURE_RATE_LIMITED,
    $classify(429, '{"ok":false,"error":"rate_limited","verdict":"bot"}'));
check('502 without a verdict stays http and honours fail_open_on', [true, true, Client::FAILURE_HTTP],
    $failOpen(new Client('k', ['fail_open_on' => [Client::FAILURE_HTTP]]), $classify(502, '<html>Bad Gateway</html>'), false));

// Die Version wandert als Kopfzeile mit — ohne sie kann das Dashboard nicht
// sagen, dass eine Einbindung veraltet ist.
check(
    'die eigene Version ist gesetzt',
    1,
    preg_match('/^\d+\.\d+\.\d+$/', Client::VERSION)
);

// SIL-1337: und sie muss die oberste veroeffentlichte im Changelog sein. Meldet sich ein Release als die vorherige
// Fassung, haelt das Dashboard den Kunden fuer veraltet, obwohl er aktuell ist.
preg_match('/^## \[(\d+\.\d+\.\d+)\]/m', (string) file_get_contents(__DIR__ . '/../CHANGELOG.md'), $topRelease);
check('SIL-1337: Client::VERSION matches the newest CHANGELOG release', $topRelease[1] ?? null, Client::VERSION);

// ---------------------------------------------------------------------
// plan/140 Ink. 4 (SIL-300): "not_in_plan" from /agent/telemetry reaches the
// PHP error log — at most once per day and cache directory. The curl call
// itself needs the network; checked here is the decision behind it.
// ---------------------------------------------------------------------
$noticeDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'ss-plan-notice-' . bin2hex(random_bytes(4));
@mkdir($noticeDir);
$noticeLog = $noticeDir . DIRECTORY_SEPARATOR . 'php-error.log';
$prevErrorLog = ini_set('error_log', $noticeLog);
$planNotice = (function (Client $c, string $status, string $body): bool {
    $m = new ReflectionMethod(Client::class, 'notePlanNotice');
    $m->setAccessible(true);
    return $m->invoke($c, $status, $body);
});
$noticeBody = '{"status":"not_in_plan","feature":"agent_gateway_observe","upgrade_url":"https://silentshield.io/en/pricing"}';

check('plain 202 (no status header) logs nothing', false,
    $planNotice(new Client('k', ['cache_dir' => $noticeDir]), '', ''));
$first = new Client('k', ['cache_dir' => $noticeDir]);
check('not_in_plan is logged', true, $planNotice($first, 'not_in_plan', $noticeBody));
check('not_in_plan is logged once per client', false, $planNotice($first, 'not_in_plan', $noticeBody));
check('not_in_plan is not logged again within a day (next request)', false,
    $planNotice(new Client('k', ['cache_dir' => $noticeDir]), 'NOT_IN_PLAN', $noticeBody));
$logged = (string) @file_get_contents($noticeLog);
check('the log line names the reason', true, str_contains($logged, 'plan does not include'));
check('the log line names the upgrade url', true, str_contains($logged, 'https://silentshield.io/en/pricing'));
check('exactly one line was written', 1, substr_count($logged, 'plan does not include'));

if ($prevErrorLog !== false) {
    ini_set('error_log', (string) $prevErrorLog);
}
@unlink($noticeLog);
@unlink($noticeDir . DIRECTORY_SEPARATOR . 'silentshield_plan_notice');
@rmdir($noticeDir);

// --- SIL-1726: observe() meldet nur eine belegte Besucheradresse ---
// Bisher stand REMOTE_ADDR in der Sichtung — hinter einem Proxy dessen Adresse,
// und der Dienst fuehrte jeden echten Agenten als gefaelscht. Signierte Anfrage,
// damit isBotCandidate ohne Verzeichnisabruf greift.
$observedIpOf = function (array $opts, string $peer, string $xff = '') {
    $c = new Client('test-key', $opts);
    $m = new ReflectionMethod(Client::class, 'observeSighting');
    $m->setAccessible(true);
    $server = ['REMOTE_ADDR' => $peer, 'HTTP_USER_AGENT' => 'Mozilla/5.0 (compatible; GPTBot/1.2)',
        'HTTP_SIGNATURE' => 'sig=:x:', 'REQUEST_URI' => '/', 'REQUEST_METHOD' => 'GET'];
    if ($xff !== '') {
        $server['HTTP_X_FORWARDED_FOR'] = $xff;
    }
    $s = $m->invoke($c, $server);
    return is_array($s) && array_key_exists('ip', $s) ? $s['ip'] : null;
};
$inRange  = '20.171.207.10';
$attacker = '198.51.100.66';
check('SIL-1726: no option → no address (REMOTE_ADDR may be the proxy)', null, $observedIpOf([], '10.0.0.2', $inRange));
check('SIL-1726: behind a trusted proxy → the visitor, not the proxy', $inRange, $observedIpOf(['trusted_proxies' => ['10.0.0.0/8']], '10.0.0.2', $inRange));
check('SIL-1726: forged left entry is ignored', $attacker, $observedIpOf(['trusted_proxies' => '10.0.0.0/8'], '10.0.0.2', $inRange . ', ' . $attacker));
check('SIL-1726: untrusted peer → its own address, its header ignored', $attacker, $observedIpOf(['trusted_proxies' => ['10.0.0.0/8']], $attacker, $inRange));
check('SIL-1726: only own proxies in the chain → no address', null, $observedIpOf(['trusted_proxies' => ['10.0.0.0/8']], '10.0.0.2', '10.0.0.9'));
check('SIL-1726: garbage stops the walk → peer is a proxy → no address', null, $observedIpOf(['trusted_proxies' => ['10.0.0.0/8']], '10.0.0.2', $inRange . ', kaputt'));
check('SIL-1726: direct_connection → REMOTE_ADDR (IPv4 in IPv6 notation)', $inRange, $observedIpOf(['direct_connection' => true], '::ffff:' . $inRange, $attacker));
check('SIL-1726: IPv6 visitor behind a trusted proxy', '2001:db8::7', $observedIpOf(['trusted_proxies' => ['10.0.0.0/8']], '10.0.0.2', '2001:db8::7'));
check('SIL-1726: all-garbage trusted_proxies = not configured', null, $observedIpOf(['trusted_proxies' => 'kaputt'], $inRange));

// --- SIL-2892: Bot-Verzeichnis und Planhinweis nicht im gemeinsamen Temp ---
// Ohne cache_dir lagen silentshield_bot_directory.json und
// silentshield_plan_notice direkt im System-Temp. Ein Nachbar auf demselben
// Shared Hosting konnte dort ein Bot-Verzeichnis unterschieben (welche Agenten
// erkannt werden) oder per Symlink das Schreiben umlenken. Jetzt: das private
// Verzeichnis silentshield-<Benutzer> wie beim Enforcer (SIL-2881).
$tokensOf = function (Client $c): array {
    $m = new ReflectionMethod(Client::class, 'loadDirectoryTokens');
    $m->setAccessible(true);
    return $m->invoke($c);
};
$cacheDirOf = function (Client $c): string {
    $p = new ReflectionProperty(Client::class, 'cacheDir');
    $p->setAccessible(true);
    return (string) $p->getValue($c);
};
$defaultClient = new Client('test-key');
check('SIL-2892: default cache_dir is the private directory, not the shared temp',
    Client::privateCacheDirPath(), $cacheDirOf($defaultClient));
check('SIL-2892: the private directory differs from the shared temp', true,
    rtrim(Client::privateCacheDirPath(), '/\\') !== rtrim(sys_get_temp_dir(), '/\\'));
// Ein eigenes, frisches System-Temp für einen Kindprozess (TMP/TEMP/TMPDIR),
// damit eine echte Cache-Datei im gemeinsamen Temp den Fall nicht verdeckt.
$sharedTemp = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'ss-shared-temp-' . bin2hex(random_bytes(4));
mkdir($sharedTemp);
file_put_contents($sharedTemp . DIRECTORY_SEPARATOR . 'silentshield_bot_directory.json',
    '{"agents":[{"slug":"x","ua_tokens":["plantedbot-sil2892"]}]}');
$childEnv = ['TMP' => $sharedTemp, 'TEMP' => $sharedTemp, 'TMPDIR' => $sharedTemp];
foreach (['PATH', 'SystemRoot', 'SYSTEMROOT', 'USERNAME', 'USER'] as $k) {
    if (getenv($k) !== false) {
        $childEnv[$k] = (string) getenv($k);
    }
}
$proc = proc_open([PHP_BINARY, __FILE__, '--sil2892-child'], [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, null, $childEnv);
$childOut = is_resource($proc) ? (string) stream_get_contents($pipes[1]) : '';
if (is_resource($proc)) {
    fclose($pipes[1]);
    fclose($pipes[2]);
    proc_close($proc);
}
$child = json_decode(trim($childOut), true);
check('SIL-2892: child process sees the fresh shared temp', rtrim($sharedTemp, '/\\'), $child['temp'] ?? null);
check('SIL-2892: a bot directory planted in the shared temp is not read', false,
    in_array('plantedbot-sil2892', $child['tokens'] ?? ['plantedbot-sil2892'], true));
@unlink($sharedTemp . DIRECTORY_SEPARATOR . 'silentshield_bot_directory.json');
foreach ((array) glob($sharedTemp . DIRECTORY_SEPARATOR . 'silentshield-*' . DIRECTORY_SEPARATOR . '*') as $f) {
    @unlink((string) $f);
}
foreach ((array) glob($sharedTemp . DIRECTORY_SEPARATOR . 'silentshield-*') as $d) {
    @rmdir((string) $d);
}
@rmdir($sharedTemp);
// Ist das Standardverzeichnis nicht privat (hier: eine Datei an seiner
// Stelle), wird dort nichts gelesen oder geschrieben, und der Planhinweis
// unterbleibt, statt bei jeder Anfrage zu protokollieren.
$blockedFile = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'ss-not-private-' . bin2hex(random_bytes(4));
file_put_contents($blockedFile, 'x');
check('SIL-2892: a file in place of the directory is not private', false, Client::ensurePrivateDir($blockedFile));
@unlink($blockedFile);
// Die Prüfung selbst (Symlink, fremder Besitzer, offene Rechte) belegt
// CounterStorageTest unter POSIX; hier: was der Client aus „nicht privat“ macht.
// Ein Verzeichnis MIT untergeschobener Datei, als nicht privat markiert.
$blockedDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'ss-not-private-dir-' . bin2hex(random_bytes(4));
mkdir($blockedDir);
file_put_contents($blockedDir . DIRECTORY_SEPARATOR . 'silentshield_bot_directory.json',
    '{"agents":[{"slug":"x","ua_tokens":["plantedbot-sil2892"]}]}');
$notPrivate = new Client('test-key');
$cp = new ReflectionProperty(Client::class, 'cacheDir');
$cp->setAccessible(true);
$cp->setValue($notPrivate, $blockedDir);
$up = new ReflectionProperty(Client::class, 'cacheDirUsable');
$up->setAccessible(true);
$up->setValue($notPrivate, false);
$prevLog = ini_set('error_log', $blockedDir . '.log');
check('SIL-2892: not-private default dir → no directory tokens from cache', [], $tokensOf($notPrivate));
check('SIL-2892: not-private default dir → no plan notice', false, $planNotice($notPrivate, 'not_in_plan', $noticeBody));
check('SIL-2892: not-private default dir → no marker written', false,
    file_exists($blockedDir . DIRECTORY_SEPARATOR . 'silentshield_plan_notice'));
check('SIL-2892: not-private default dir → isBotCandidate still uses the embedded list', true,
    $notPrivate->isBotCandidate('Mozilla/5.0 (compatible; GPTBot/1.2; +https://openai.com/gptbot)', ''));
if ($prevLog !== false) {
    ini_set('error_log', (string) $prevLog);
}
@unlink($blockedDir . '.log');
@unlink($blockedDir . DIRECTORY_SEPARATOR . 'silentshield_plan_notice');
@unlink($blockedDir . DIRECTORY_SEPARATOR . 'silentshield_bot_directory.json');
@rmdir($blockedDir);

echo "\n";
if ($failures > 0) {
    echo "RESULT: {$failures} test(s) FAILED\n";
    exit(1);
}

echo "RESULT: all tests PASSED\n";
exit(0);

<?php

declare(strict_types=1);

/**
 * SIL-2554 (Z2): Die eigene Adresse galt im PHP-SDK nur für verify (`verify_url`). Telemetrie, Sperrmeldung und
 * Bot-Verzeichnis gingen immer an api.silentshield.io — wer den EU-Endpunkt einstellte, schickte diese drei
 * trotzdem dorthin. Jetzt gibt es wie im Go-SDK (WithReportBlockURL, WithObserveURL, WithDirectoryURL) die
 * Optionen `report_block_url`, `observe_url` und `directory_url`, mit derselben Prüfung wie `verify_url`.
 *
 * Geprüft als echte Aufrufe (curl) gegen einen lokalen PHP-Server (`php -S`) unter einem eigenen Präfix
 * `/eu/…`: kommt der Aufruf dort an, hat das SDK die Option benutzt. Die Signatur der Sperrmeldung muss über
 * den Pfad der eigenen Adresse laufen, denn der Server sieht genau diesen Pfad.
 *
 * Run: php tests/EndpointOverridesTest.php
 */

require __DIR__ . '/bootstrap.php';

use SilentShield\Client;

$failures = 0;

function check(string $label, bool $ok): void
{
    global $failures;
    if ($ok) {
        echo "PASS  {$label}\n";
    } else {
        $failures++;
        echo "FAIL  {$label}\n";
    }
}

/** Liefert true, wenn der Konstruktor die Adresse für $option ablehnt. */
function rejectsOption(string $option, string $url): bool
{
    try {
        new Client('test-key', [$option => $url]);
        return false;
    } catch (\InvalidArgumentException $e) {
        return strpos($e->getMessage(), $option) !== false;
    }
}

// --- Validierung: dieselbe Regel wie verify_url --------------------------------------------------------

foreach (['report_block_url', 'observe_url', 'directory_url'] as $option) {
    foreach ([
        'https://api-eu.silentshield.io/api/v1/x',
        'http://localhost:8081/api/v1/x',
        'http://127.0.0.1:8081/api/v1/x',
        'http://[::1]:8081/api/v1/x',
        '',
    ] as $url) {
        check("{$option} '{$url}' wird angenommen", !rejectsOption($option, $url));
    }
    foreach ([
        'http://api.silentshield.io/api/v1/x',
        'http://localhost.attacker.example/api/v1/x',
        'ftp://api.silentshield.io/api/v1/x',
        'api.silentshield.io/api/v1/x',
        'https://user:pass@api.silentshield.io/api/v1/x',
        'https://api.silentshield.io/api/v1/x#frag',
    ] as $url) {
        check("{$option} '{$url}' wird abgelehnt (Meldung nennt die Option)", rejectsOption($option, $url));
    }
}

// --- Lokaler Server ---------------------------------------------------------------------------------------

$dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'ss-php-endpoints-' . bin2hex(random_bytes(6));
mkdir($dir);
$capture = $dir . DIRECTORY_SEPARATOR . 'capture.jsonl';
$router  = $dir . DIRECTORY_SEPARATOR . 'router.php';
file_put_contents($router, '<?php
$headers = [];
foreach (getallheaders() as $name => $value) { $headers[strtolower($name)] = $value; }
$path = parse_url($_SERVER["REQUEST_URI"], PHP_URL_PATH);
file_put_contents(' . var_export($capture, true) . ', json_encode([
    "method"  => $_SERVER["REQUEST_METHOD"],
    "path"    => $path,
    "headers" => $headers,
    "body"    => file_get_contents("php://input"),
]) . "\n", FILE_APPEND | LOCK_EX);
header("Content-Type: application/json");
if ($path === "/eu/api/v1/agent/bot-directory") {
    echo json_encode(["agents" => [["ua_tokens" => ["ZweiZetBot"]]]]);
    return;
}
http_response_code(202);
echo "{}";
');

$probe = stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
$name  = stream_socket_get_name($probe, false);
fclose($probe);
$port = (int) substr((string) $name, strrpos((string) $name, ':') + 1);
$base = "http://127.0.0.1:{$port}/eu";

$proc = proc_open(
    [PHP_BINARY, '-S', "127.0.0.1:{$port}", $router],
    [0 => ['pipe', 'r'], 1 => ['file', $dir . DIRECTORY_SEPARATOR . 'out.log', 'a'], 2 => ['file', $dir . DIRECTORY_SEPARATOR . 'err.log', 'a']],
    $pipes
);
check('lokaler PHP-Server gestartet', is_resource($proc));

$ready = false;
for ($i = 0; $i < 50 && !$ready; $i++) {
    $sock = @fsockopen('127.0.0.1', $port, $errno, $errstr, 0.2);
    if ($sock !== false) {
        fclose($sock);
        $ready = true;
    } else {
        usleep(100000);
    }
}
check('lokaler PHP-Server erreichbar', $ready);

/** @return array<int,array<string,mixed>> alle mitgeschriebenen Aufrufe */
function captured(string $capture): array
{
    if (!is_file($capture)) {
        return [];
    }
    $out = [];
    foreach (file($capture, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [] as $line) {
        $row = json_decode($line, true);
        if (is_array($row)) {
            $out[] = $row;
        }
    }
    return $out;
}

/** @return array<string,mixed>|null erster Aufruf auf $path */
function firstOn(string $capture, string $method, string $path): ?array
{
    foreach (captured($capture) as $row) {
        if ($row['method'] === $method && $row['path'] === $path) {
            return $row;
        }
    }
    return null;
}

$secret = 'sss_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8';

// --- 1. Sperrmeldung (report_block_url), signiert -----------------------------------------------------------

$client = new Client('test-key', [
    'report_block_url' => "{$base}/api/v1/captcha/report-block",
    'signing_secret'   => $secret,
]);
$client->reportBlock(Client::BLOCK_HONEYPOT, 'contact', 'https://shop.example/kontakt');

$rb = firstOn($capture, 'POST', '/eu/api/v1/captcha/report-block');
check('reportBlock() ging an report_block_url', $rb !== null);
if ($rb !== null) {
    $h = $rb['headers'];
    check('Sperrmeldung trägt den Schlüssel', ($h['api-key'] ?? '') === 'test-key');
    $expected = Client::signRequest(
        $secret,
        'POST',
        '/eu/api/v1/captcha/report-block',
        (string) $rb['body'],
        (int) ($h['x-ss-timestamp'] ?? 0),
        (string) ($h['x-ss-nonce'] ?? '')
    );
    check('Signatur läuft über den Pfad der eigenen Adresse', hash_equals($expected, (string) ($h['x-ss-signature'] ?? '')));
}

// --- 2. Bot-Verzeichnis (directory_url) -----------------------------------------------------------------------

$cacheDir = $dir . DIRECTORY_SEPARATOR . 'cache';
mkdir($cacheDir);
$client = new Client('test-key', [
    'directory_url' => "{$base}/api/v1/agent/bot-directory",
    'cache_dir'     => $cacheDir,
]);
check('Token aus dem eigenen Verzeichnis wird erkannt', $client->isBotCandidate('ZweiZetBot/1.0', '') === true);
check('Verzeichnis wurde per GET von directory_url geholt', firstOn($capture, 'GET', '/eu/api/v1/agent/bot-directory') !== null);

// --- 3. Telemetrie (observe_url) ----------------------------------------------------------------------------
// observe() sendet erst im Shutdown — deshalb in einem eigenen PHP-Prozess, der danach endet.

$child = $dir . DIRECTORY_SEPARATOR . 'observe.php';
file_put_contents($child, '<?php
define("SILENTSHIELD_SDK_OFFLINE_TESTS", true); // SIL-2569
require ' . var_export(realpath(__DIR__ . '/../src/Client.php'), true) . ';
$client = new SilentShield\Client("test-key", [
    "observe_url"       => ' . var_export("{$base}/api/v1/agent/telemetry", true) . ',
    "directory_url"     => ' . var_export("{$base}/api/v1/agent/bot-directory", true) . ',
    "cache_dir"         => ' . var_export($cacheDir, true) . ',
    "direct_connection" => true,
]);
$client->observe([
    "HTTP_USER_AGENT" => "ZweiZetBot/1.0",
    "REMOTE_ADDR"     => "198.51.100.9",
    "REQUEST_METHOD"  => "GET",
    "REQUEST_URI"     => "/produkte",
    "HTTP_HOST"       => "shop.example",
]);
');
$obs = proc_open([PHP_BINARY, $child], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $obsPipes);
fclose($obsPipes[0]);
stream_get_contents($obsPipes[1]);
$obsErr = stream_get_contents($obsPipes[2]);
fclose($obsPipes[1]);
fclose($obsPipes[2]);
check('observe-Prozess endet sauber' . ($obsErr !== '' ? " ({$obsErr})" : ''), proc_close($obs) === 0);

$tel = firstOn($capture, 'POST', '/eu/api/v1/agent/telemetry');
check('observe() ging an observe_url', $tel !== null);
if ($tel !== null) {
    $payload = json_decode((string) $tel['body'], true);
    check('Telemetrie trägt die Sichtung', is_array($payload) && isset($payload['sightings'][0]));
    check('Telemetrie trägt den Schlüssel', ($tel['headers']['x-api-key'] ?? '') === 'test-key');
}

proc_terminate($proc);
proc_close($proc);

// Kein Aufruf darf am Präfix vorbei gegangen sein.
$stray = array_filter(captured($capture), static fn (array $r): bool => strpos((string) $r['path'], '/eu/') !== 0);
check('alle Aufrufe trafen die eigenen Adressen', count($stray) === 0);

foreach (glob($cacheDir . DIRECTORY_SEPARATOR . '*') ?: [] as $f) {
    @unlink($f);
}
@rmdir($cacheDir);
foreach (glob($dir . DIRECTORY_SEPARATOR . '*') ?: [] as $f) {
    @unlink($f);
}
@rmdir($dir);

echo "\n";
if ($failures > 0) {
    echo "RESULT: {$failures} test(s) FAILED\n";
    exit(1);
}
echo "RESULT: all tests PASSED\n";
exit(0);

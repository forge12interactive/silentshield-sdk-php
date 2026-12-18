<?php

declare(strict_types=1);

/**
 * SIL-2532 (Diagnose V3, Runde 107): Ein 403 ohne Urteil auf /v1/verify (Herkunft domain_mismatch,
 * IP-/Länderregeln) kann ein Angreifer nur dann gezielt auslösen, wenn der Verify-Aufruf Kopfzeilen oder
 * Adresse des BESUCHERS trägt. Der Aufruf kommt vom Server des Kunden und darf nie Origin, Referer oder eine
 * Besucher-IP durchreichen.
 *
 * SIL-2554: Seit es die Option `verify_url` gibt, läuft der Test wie in Go und Node als echter Aufruf
 * (curl) gegen einen lokalen PHP-Server (`php -S`). verify() wird im Kontext einer Besucheranfrage gerufen
 * ($_SERVER mit Origin, Referer, X-Forwarded-For, Besucheradresse); der Server schreibt mit, was ankommt.
 * Geprüft wird eine Positivliste der Kopfzeilen und der Body (nur nonce und page_url). Dazu die Prüfung der
 * Option selbst: nur https, http nur für localhost.
 *
 * Run: php tests/VerifyForwardsNoVisitorTest.php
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

/** Liefert true, wenn der Konstruktor die Verify-Adresse ablehnt. */
function rejectsVerifyUrl(string $url): bool
{
    try {
        new Client('test-key', ['verify_url' => $url]);
        return false;
    } catch (\InvalidArgumentException $e) {
        return true;
    }
}

// --- Option verify_url: Validierung -----------------------------------------------------------------

foreach ([
    'https://api-eu.silentshield.io/v1/verify',
    'HTTPS://api.silentshield.io/v1/verify',
    'http://localhost:8081/v1/verify',
    'http://127.0.0.1:8081/v1/verify',
    'http://[::1]:8081/v1/verify',
] as $url) {
    check("verify_url {$url} wird angenommen", !rejectsVerifyUrl($url));
}
foreach ([
    'http://api.silentshield.io/v1/verify',      // Klartext ins Netz
    'http://localhost.attacker.example/v1/verify', // nur der Name localhost, nicht das Präfix
    'http://127.0.0.2/v1/verify',
    'ftp://api.silentshield.io/v1/verify',
    'https:///v1/verify',
    'api.silentshield.io/v1/verify',
    'https://user:pass@api.silentshield.io/v1/verify',
    'https://api.silentshield.io/v1/verify#x',
] as $url) {
    check("verify_url {$url} wird abgelehnt", rejectsVerifyUrl($url));
}

// --- Echter Aufruf gegen einen lokalen Server ---------------------------------------------------------

$dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'ss-php-verify-' . bin2hex(random_bytes(6));
mkdir($dir);
$capture = $dir . DIRECTORY_SEPARATOR . 'capture.json';
$router  = $dir . DIRECTORY_SEPARATOR . 'router.php';
file_put_contents($router, '<?php
$headers = [];
foreach (getallheaders() as $name => $value) { $headers[strtolower($name)] = $value; }
file_put_contents(' . var_export($capture, true) . ', json_encode([
    "method"  => $_SERVER["REQUEST_METHOD"],
    "path"    => parse_url($_SERVER["REQUEST_URI"], PHP_URL_PATH),
    "headers" => $headers,
    "body"    => file_get_contents("php://input"),
]));
header("Content-Type: application/json");
echo json_encode(["ok" => true, "verdict" => "human", "confidence" => 0.9]);
');

// Freien Port finden.
$probe = stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
$name  = stream_socket_get_name($probe, false);
fclose($probe);
$port = (int) substr((string) $name, strrpos((string) $name, ':') + 1);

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

// Besucheranfrage nachstellen: alles, was ein Angreifer im Browser setzen kann.
$_SERVER['HTTP_ORIGIN']          = 'https://attacker.example';
$_SERVER['HTTP_REFERER']         = 'https://attacker.example/form';
$_SERVER['HTTP_X_FORWARDED_FOR'] = '203.0.113.7';
$_SERVER['HTTP_X_REAL_IP']       = '203.0.113.7';
$_SERVER['HTTP_USER_AGENT']      = 'VisitorBrowser/1.0';
$_SERVER['HTTP_COOKIE']          = 'session=visitor';
$_SERVER['REMOTE_ADDR']          = '203.0.113.7';
$_SERVER['HTTP_HOST']            = 'shop.example';
$_SERVER['REQUEST_URI']          = '/kontakt';
$_SERVER['HTTPS']                = 'on';

$client = new Client('test-key', [
    'verify_url'        => "http://127.0.0.1:{$port}/v1/verify",
    'direct_connection' => true, // die Besucheradresse wäre bekannt — sie darf trotzdem nicht mitgehen
]);
$human = $client->verify('nonce-123');

proc_terminate($proc);
proc_close($proc);

check('verify() gegen den lokalen Server ergibt human', $human === true);
$got = is_file($capture) ? json_decode((string) file_get_contents($capture), true) : null;
check('der lokale Server hat den Aufruf empfangen', is_array($got));
$got = is_array($got) ? $got : ['method' => '', 'path' => '', 'headers' => [], 'body' => ''];

check('Methode POST auf /v1/verify', $got['method'] === 'POST' && $got['path'] === '/v1/verify');

$names = array_keys($got['headers']);
sort($names);
// Host und Content-Length setzt curl selbst; alles andere bestimmt das SDK.
$allowed = ['accept', 'api-key', 'content-length', 'content-type', 'host', 'x-ss-sdk'];
check(
    'Kopfzeilen = ' . implode(', ', $allowed) . ' (war: ' . implode(', ', $names) . ')',
    $names === $allowed
);
check('Host ist der Verify-Server, nicht die Besucherseite', ($got['headers']['host'] ?? '') === "127.0.0.1:{$port}");
check('api-key ist der Schlüssel', ($got['headers']['api-key'] ?? '') === 'test-key');
check('X-SS-SDK nennt das SDK', ($got['headers']['x-ss-sdk'] ?? '') === 'php/' . Client::VERSION);

$raw = (string) $got['body'];
foreach (['attacker.example', '203.0.113.7', 'VisitorBrowser', 'session=visitor'] as $needle) {
    check("Body enthält kein {$needle}", strpos($raw, $needle) === false);
}
foreach ($got['headers'] as $hName => $hValue) {
    foreach (['attacker.example', '203.0.113.7', 'VisitorBrowser', 'session=visitor'] as $needle) {
        if (strpos((string) $hValue, $needle) !== false) {
            check("Kopfzeile {$hName} enthält kein {$needle}", false);
        }
    }
}

$body = json_decode($raw, true);
$keys = is_array($body) ? array_keys($body) : [];
sort($keys);
check('Body-Felder = nonce, page_url (war: ' . implode(', ', $keys) . ')', $keys === ['nonce', 'page_url']);
check('Body nonce = nonce-123', is_array($body) && ($body['nonce'] ?? null) === 'nonce-123');

@unlink($capture);
@unlink($router);
@unlink($dir . DIRECTORY_SEPARATOR . 'out.log');
@unlink($dir . DIRECTORY_SEPARATOR . 'err.log');
@rmdir($dir);

echo "\n";
if ($failures > 0) {
    echo "RESULT: {$failures} test(s) FAILED\n";
    exit(1);
}
echo "RESULT: all tests PASSED\n";
exit(0);

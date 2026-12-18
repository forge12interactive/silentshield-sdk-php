<?php

declare(strict_types=1);

/**
 * K2: Client::verifyRequest() — liest die Nonce aus dem Formular und ruft verify(). Bestanden nur bei
 * ausdrücklichem "human"; fehlende Nonce nie fail-open; form_key kommt nur vom eigenen Server.
 *
 * Echter Aufruf (curl) gegen einen lokalen PHP-Server (`php -S`) als Verify-Stub, der jeden Body mitschreibt.
 * Dazu ein zweiter `php -S` als Kundenanwendung, der verifyRequest() ohne Argumente aufruft — so laufen
 * $_POST und der JSON-Rumpf (php://input) wirklich durch PHP.
 *
 * Run: php tests/VerifyRequestTest.php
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

function freePort(): int
{
    $probe = stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
    $name  = stream_socket_get_name($probe, false);
    fclose($probe);
    return (int) substr((string) $name, strrpos((string) $name, ':') + 1);
}

/** @return resource */
function startServer(string $dir, int $port, string $router)
{
    $proc = proc_open(
        [PHP_BINARY, '-S', "127.0.0.1:{$port}", $router],
        [0 => ['pipe', 'r'], 1 => ['file', $dir . DIRECTORY_SEPARATOR . 'out.log', 'a'], 2 => ['file', $dir . DIRECTORY_SEPARATOR . 'err.log', 'a']],
        $pipes
    );
    for ($i = 0; $i < 50; $i++) {
        $sock = @fsockopen('127.0.0.1', $port, $errno, $errstr, 0.2);
        if ($sock !== false) {
            fclose($sock);
            return $proc;
        }
        usleep(100000);
    }
    return $proc;
}

$dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'ss-php-verifyrequest-' . bin2hex(random_bytes(6));
mkdir($dir);
$capture = $dir . DIRECTORY_SEPARATOR . 'bodies.log';

// Verify-Stub: die Antwort hängt am Pfad (/human, /bot, /suspicious403, /suspicious200, /down).
$stub = $dir . DIRECTORY_SEPARATOR . 'stub.php';
file_put_contents($stub, '<?php
file_put_contents(' . var_export($capture, true) . ', base64_encode(file_get_contents("php://input")) . "\n", FILE_APPEND);
header("Content-Type: application/json");
$answers = [
    "/human"         => [200, ["ok" => true, "verdict" => "human", "confidence" => 0.9]],
    "/bot"           => [200, ["ok" => true, "verdict" => "bot", "confidence" => 0.9]],
    "/bot403"        => [403, ["ok" => false, "verdict" => "bot"]],
    "/suspicious403" => [403, ["ok" => false, "verdict" => "suspicious"]],
    "/suspicious200" => [200, ["ok" => true, "verdict" => "suspicious", "confidence" => 0.5]],
];
[$code, $body] = $answers[parse_url($_SERVER["REQUEST_URI"], PHP_URL_PATH)] ?? [500, ["error" => "?"]];
http_response_code($code);
echo json_encode($body);
');
$stubPort = freePort();
$stubProc = startServer($dir, $stubPort, $stub);
$stubUrl  = "http://127.0.0.1:{$stubPort}";
$closed   = 'http://127.0.0.1:' . freePort() . '/v1/verify'; // Netzfehler: niemand hört zu

/** @return list<array<string,string>> */
function takeBodies(string $capture): array
{
    $lines = is_file($capture) ? array_values(array_filter(explode("\n", (string) file_get_contents($capture)))) : [];
    @unlink($capture);
    return array_map(static fn ($l) => json_decode((string) base64_decode($l), true), $lines);
}

$page = 'https://shop.example/contact';
$cases = [
    // [Name, Pfad|null=Netzfehler, Optionen, $post, formKey, bestanden, Aufrufe, lastFailure, gesendeter Body|null, failedOpen]
    ['bestanden', '/human', [], ['behavior_nonce' => 'n1'], null, true, 1, Client::FAILURE_NONE,
        ['nonce' => 'n1', 'page_url' => $page], false],
    ['bot (200)', '/bot', [], ['behavior_nonce' => 'n1'], null, false, 1, Client::FAILURE_BOT, null, false],
    ['suspicious mit ok:false (403)', '/suspicious403', [], ['behavior_nonce' => 'n1'], null, false, 1, Client::FAILURE_BOT, null, false],
    ['suspicious mit ok:true ist nicht bestanden', '/suspicious200', [], ['behavior_nonce' => 'n1'], null, false, 1, Client::FAILURE_BOT, null, false],
    ['fehlende Nonce', '/human', [], ['name' => 'x'], null, false, 0, Client::FAILURE_NO_NONCE, null, false],
    ['leere Nonce', '/human', [], ['behavior_nonce' => ' '], null, false, 0, Client::FAILURE_NO_NONCE, null, false],
    ['Nonce als Array zählt nicht', '/human', [], ['behavior_nonce' => ['n1']], null, false, 0, Client::FAILURE_NO_NONCE, null, false],
    ['fehlende Nonce bleibt auch mit fail_open_on abgewiesen', '/human',
        ['fail_open_on' => ['transport', 'http', 'auth', 'no_nonce']], [], null, false, 0, Client::FAILURE_NO_NONCE, null, false],
    ['Netzfehler, Vorgabe fail-closed', null, [], ['behavior_nonce' => 'n1'], null, false, 0, Client::FAILURE_TRANSPORT, null, false],
    ['Netzfehler mit fail_open_on transport', null, ['fail_open_on' => ['transport']], ['behavior_nonce' => 'n1'], null,
        true, 0, Client::FAILURE_TRANSPORT, null, true],
    ['bot bleibt mit fail_open_on abgewiesen', '/bot403', ['fail_open_on' => ['bot', 'http', 'transport']],
        ['behavior_nonce' => 'n1'], null, false, 1, Client::FAILURE_BOT, null, false],
    ['form_key wird durchgereicht', '/human', [], ['behavior_nonce' => 'n1'], 'f1a2b3', true, 1, Client::FAILURE_NONE,
        ['nonce' => 'n1', 'page_url' => $page, 'form_key' => 'f1a2b3'], false],
    ['form_key aus dem Browser wird NICHT übernommen', '/human', [], ['behavior_nonce' => 'n1', 'form_key' => 'lenient'], null,
        true, 1, Client::FAILURE_NONE, ['nonce' => 'n1', 'page_url' => $page], false],
];

// Die fail-open-Zeile im error_log nicht in die Testausgabe schreiben.
ini_set('error_log', $dir . DIRECTORY_SEPARATOR . 'php-error.log');

foreach ($cases as [$name, $path, $opts, $post, $formKey, $pass, $calls, $failure, $sent, $failedOpen]) {
    $client = new Client('test-key', ['verify_url' => $path === null ? $closed : $stubUrl . $path] + $opts);
    $got    = $client->verifyRequest($post, $page, $formKey);
    $bodies = takeBodies($capture);
    check("{$name}: bestanden = " . var_export($pass, true), $got === $pass);
    check("{$name}: lastFailure = '{$failure}' (war '{$client->lastFailure()}')", $client->lastFailure() === $failure);
    check("{$name}: lastFailedOpen = " . var_export($failedOpen, true), $client->lastFailedOpen() === $failedOpen);
    check("{$name}: {$calls} Verify-Aufruf(e) (waren " . count($bodies) . ')', count($bodies) === $calls);
    if ($sent !== null) {
        check("{$name}: ausgehender Body", ($bodies[0] ?? null) === $sent);
    }
}

// Eigener Feldname.
$client = new Client('test-key', ['verify_url' => $stubUrl . '/human']);
check('eigenes Feld: bestanden', $client->verifyRequest(['ss_nonce' => 'nx'], $page, null, 'ss_nonce'));
$b = takeBodies($capture);
check('eigenes Feld: Nonce gesendet', ($b[0]['nonce'] ?? null) === 'nx');

// r667: fehlende Nonce setzt auch die Zustände zurück, die nach K2 dazukamen (lastHttpStatus SIL-2793).
$client = new Client('test-key', ['verify_url' => $stubUrl . '/bot403']);
$client->verify('n1', $page);
takeBodies($capture);
$before = $client->lastHttpStatus();
$client->verifyRequest(['name' => 'x'], $page);
check("fehlende Nonce: lastHttpStatus zurückgesetzt (vorher {$before})", $before === 403 && $client->lastHttpStatus() === null);

// Kundenanwendung: verifyRequest() ohne Argumente liest $_POST bzw. den JSON-Rumpf.
$offline = 'define("SILENTSHIELD_SDK_OFFLINE_TESTS", true);'; // Kindprozess lädt die Quellen selbst (SIL-2569)
$src = realpath(__DIR__ . '/../src/Client.php');
$app = $dir . DIRECTORY_SEPARATOR . 'app.php';
file_put_contents($app, '<?php
' . $offline . '
require ' . var_export($src, true) . ';
$client = new SilentShield\Client("test-key", ["verify_url" => ' . var_export($stubUrl . '/human', true) . ']);
$ok = $client->verifyRequest(null, "https://shop.example/contact", "fk");
http_response_code($ok ? 200 : 403);
echo $ok ? "ok" : $client->lastFailure();
');
$appPort = freePort();
$appProc = startServer($dir, $appPort, $app);

function post(int $port, string $type, string $body): array
{
    $ch = curl_init("http://127.0.0.1:{$port}/contact?behavior_nonce=from-query");
    curl_setopt_array($ch, [
        CURLOPT_POST => true, CURLOPT_POSTFIELDS => $body, CURLOPT_RETURNTRANSFER => true,
        CURLOPT_HTTPHEADER => ["Content-Type: {$type}"], CURLOPT_TIMEOUT => 10,
    ]);
    $out  = (string) curl_exec($ch);
    $code = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
    curl_close($ch);
    return [$code, $out];
}

[$c1, $o1] = post($appPort, 'application/x-www-form-urlencoded', 'behavior_nonce=nf&name=x');
$b1 = takeBodies($capture);
check("App urlencoded: 200 (war {$c1} {$o1})", $c1 === 200);
check('App urlencoded: Nonce und form_key gesendet', ($b1[0]['nonce'] ?? null) === 'nf' && ($b1[0]['form_key'] ?? null) === 'fk');

[$c2, $o2] = post($appPort, 'application/json; charset=utf-8', '{"behavior_nonce":"nj","name":"x"}');
$b2 = takeBodies($capture);
check("App JSON: 200 (war {$c2} {$o2})", $c2 === 200);
check('App JSON: Nonce gesendet', ($b2[0]['nonce'] ?? null) === 'nj');

[$c3, $o3] = post($appPort, 'application/x-www-form-urlencoded', 'name=x');
$b3 = takeBodies($capture);
check("App ohne Nonce (nur in der Query): 403 no_nonce (war {$c3} {$o3})", $c3 === 403 && $o3 === 'no_nonce');
check('App ohne Nonce: kein Verify-Aufruf', count($b3) === 0);

proc_terminate($appProc);
proc_close($appProc);
proc_terminate($stubProc);
proc_close($stubProc);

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

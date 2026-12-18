<?php

declare(strict_types=1);

/**
 * SIL-2722: /v1/verify bindet das Urteil an das Formular, das der Kundenserver nennt (`form_key` im Body).
 * verify() schickt das Feld nur, wenn der Aufrufer es angibt — ohne Angabe (oder leer) bleibt der Body wie vorher.
 *
 * Echter Aufruf (curl) gegen einen lokalen PHP-Server (`php -S`), der jeden Body mitschreibt.
 *
 * Run: php tests/VerifyFormKeyTest.php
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

$dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'ss-php-formkey-' . bin2hex(random_bytes(6));
mkdir($dir);
$capture = $dir . DIRECTORY_SEPARATOR . 'bodies.log';
$router  = $dir . DIRECTORY_SEPARATOR . 'router.php';
file_put_contents($router, '<?php
file_put_contents(' . var_export($capture, true) . ', base64_encode(file_get_contents("php://input")) . "\n", FILE_APPEND);
header("Content-Type: application/json");
echo json_encode(["ok" => true, "verdict" => "human", "confidence" => 0.9]);
');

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

$client = new Client('test-key', ['verify_url' => "http://127.0.0.1:{$port}/v1/verify"]);

// page_url ausdrücklich gesetzt, damit der Body nicht von $_SERVER abhängt.
$h1 = $client->verify('nonce-1', 'https://shop.example/login', 'f1a2b3c4d5e6f7');
$h2 = $client->verify('nonce-2', 'https://shop.example/login');
$h3 = $client->verify('nonce-3', 'https://shop.example/login', '');
$h4 = $client->verify('nonce-4', 'https://shop.example/login', null);

proc_terminate($proc);
proc_close($proc);

check('alle vier Aufrufe ergeben human', $h1 && $h2 && $h3 && $h4);

$lines  = is_file($capture) ? array_values(array_filter(explode("\n", (string) file_get_contents($capture)))) : [];
$bodies = array_map(static fn ($l) => json_decode((string) base64_decode($l), true), $lines);
check('vier Aufrufe empfangen (waren: ' . count($bodies) . ')', count($bodies) === 4);

check(
    'mit formKey: Body = nonce, page_url, form_key',
    ($bodies[0] ?? null) === ['nonce' => 'nonce-1', 'page_url' => 'https://shop.example/login', 'form_key' => 'f1a2b3c4d5e6f7']
);
foreach ([1 => 'ohne formKey', 2 => 'formKey leer', 3 => 'formKey null'] as $i => $label) {
    $b = $bodies[$i] ?? null;
    check(
        "{$label}: Body unverändert, kein form_key",
        $b === ['nonce' => 'nonce-' . ($i + 1), 'page_url' => 'https://shop.example/login']
    );
}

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

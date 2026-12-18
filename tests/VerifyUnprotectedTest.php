<?php

declare(strict_types=1);

/**
 * SIL-2731: verify() gibt true zurück, ohne dass der Besucher geprüft wurde — über dem Kontingent, bei pausiertem
 * Schutz oder per fail_open_on. lastUnprotected()/lastUnprotectedReason() sagen das. Vorher sah der Aufrufer bei
 * pausiertem Schutz nichts davon.
 *
 * SIL-2793: lastHttpStatus() liefert den Status jeder Antwort, damit FAILURE_HTTP eine 5xx-Störung von einer
 * 4xx ohne Urteil trennen kann.
 *
 * Echter Aufruf (curl, mit Kopfzeilen) gegen einen lokalen PHP-Server (`php -S`), der je Nonce antwortet.
 *
 * Run: php tests/VerifyUnprotectedTest.php
 */

require __DIR__ . '/bootstrap.php';

use SilentShield\Client;

$failures = 0;

function check(string $label, $expected, $actual): void
{
    global $failures;
    if ($expected === $actual) {
        echo "PASS  {$label}\n";
    } else {
        $failures++;
        echo 'FAIL  ' . $label . '  (expected ' . var_export($expected, true) . ', got ' . var_export($actual, true) . ")\n";
    }
}

$dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'ss-php-unprot-' . bin2hex(random_bytes(6));
mkdir($dir);
$router = $dir . DIRECTORY_SEPARATOR . 'router.php';
file_put_contents($router, <<<'PHP'
<?php
$in = json_decode((string) file_get_contents('php://input'), true);
$nonce = is_array($in) ? (string) ($in['nonce'] ?? '') : '';
$human = ['ok' => true, 'verdict' => 'human', 'confidence' => 0.9, 'score_source' => 'measured'];
switch ($nonce) {
    case 'checked':
        $status = 200; $body = $human; break;
    case 'quota-body':
        $status = 200; $body = ['ok' => true, 'verdict' => 'human', 'confidence' => 1.0, 'unprotected' => true,
            'reason' => 'QUOTA_EXHAUSTED_UNCHECKED', 'score_source' => 'quota_pass_through'];
        header('X-SilentShield-Protection: suspended-quota'); break;
    case 'quota-header-only':
        $status = 200; $body = $human; header('X-SilentShield-Protection: suspended-quota'); break;
    case 'paused-no-nonce':
        $status = 200; $body = ['ok' => true, 'verdict' => 'human', 'confidence' => 1.0, 'protection' => 'paused', 'score_source' => 'paused_plan'];
        header('X-SilentShield-Protection: paused-plan'); break;
    case 'paused-measured':
        $status = 200; $body = $human + ['protection' => 'paused']; header('X-SilentShield-Protection: paused-plan'); break;
    case 'paused-header-only':
        $status = 200; $body = $human; header('X-SilentShield-Protection: Paused-Plan'); break;
    case 'paused-bot':
        $status = 403; $body = ['ok' => false, 'verdict' => 'bot', 'protection' => 'paused']; break;
    case 'bad-gateway':
        $status = 502; $body = null; break;
    case 'server-error':
        $status = 500; $body = ['ok' => false, 'error' => 'internal error']; break;
    case 'not-found':
        $status = 404; $body = null; break;
    default:
        $status = 200; $body = ['ok' => true, 'verdict' => 'bot', 'confidence' => 0.1];
}
http_response_code($status);
if ($body === null) {
    header('Content-Type: text/html');
    echo '<html>error</html>';
} else {
    header('Content-Type: application/json');
    echo json_encode($body);
}
PHP);

$probe = stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
$name  = stream_socket_get_name($probe, false);
fclose($probe);
$port = (int) substr((string) $name, strrpos((string) $name, ':') + 1);

$proc = proc_open(
    [PHP_BINARY, '-S', "127.0.0.1:{$port}", $router],
    [0 => ['pipe', 'r'], 1 => ['file', $dir . DIRECTORY_SEPARATOR . 'out.log', 'a'], 2 => ['file', $dir . DIRECTORY_SEPARATOR . 'err.log', 'a']],
    $pipes
);
check('lokaler PHP-Server gestartet', true, is_resource($proc));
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
check('lokaler PHP-Server erreichbar', true, $ready);

$url    = "http://127.0.0.1:{$port}/v1/verify";
$client = new Client('test-key', ['verify_url' => $url]);
$run = function (Client $c, string $nonce): array {
    $human = $c->verify($nonce, 'https://shop.example/form');
    return [$human, $c->lastUnprotected(), $c->lastUnprotectedReason(), $c->lastFailure(), $c->lastHttpStatus()];
};

// --- SIL-2731 ---
check('geprüfter Mensch: nicht ungeschützt', [true, false, '', '', 200], $run($client, 'checked'));
check('Kontingent erschöpft (Körper + Kopfzeile)', [true, true, Client::UNPROTECTED_QUOTA_EXHAUSTED, '', 200], $run($client, 'quota-body'));
check('Kontingent erschöpft nur an der Kopfzeile', [true, true, Client::UNPROTECTED_QUOTA_EXHAUSTED, '', 200], $run($client, 'quota-header-only'));
check('Schutz pausiert ohne Nonce', [true, true, Client::UNPROTECTED_PROTECTION_PAUSED, '', 200], $run($client, 'paused-no-nonce'));
check('Schutz pausiert, als Mensch gemessen: trotzdem ungeschützt', [true, true, Client::UNPROTECTED_PROTECTION_PAUSED, '', 200], $run($client, 'paused-measured'));
check('Schutz pausiert nur an der Kopfzeile (Groß/klein egal)', [true, true, Client::UNPROTECTED_PROTECTION_PAUSED, '', 200], $run($client, 'paused-header-only'));
check('Bot-Urteil ist nie ungeschützt', [false, false, '', Client::FAILURE_BOT, 200], $run($client, 'bot'));
check('Abweisung in der Pause bleibt ein Urteil', [false, false, '', Client::FAILURE_BOT, 403], $run($client, 'paused-bot'));
// Der Wert wird je Aufruf zurückgesetzt.
$run($client, 'paused-no-nonce');
check('nächster geprüfter Aufruf setzt zurück', [true, false, '', '', 200], $run($client, 'checked'));

$open = new Client('test-key', ['verify_url' => $url, 'fail_open_on' => [Client::FAILURE_HTTP]]);
$prevLog = ini_set('error_log', $dir . DIRECTORY_SEPARATOR . 'php-error.log');
check('fail_open_on http: durchgelassen, ungeschützt, Status 502', [true, true, Client::UNPROTECTED_FAIL_OPEN, Client::FAILURE_HTTP, 502],
    $run($open, 'bad-gateway'));
if ($prevLog !== false) {
    ini_set('error_log', (string) $prevLog);
}

// --- SIL-2793 ---
check('5xx: http mit Status 500', [false, false, '', Client::FAILURE_HTTP, 500], $run($client, 'server-error'));
check('4xx ohne Urteil: http mit Status 404', [false, false, '', Client::FAILURE_HTTP, 404], $run($client, 'not-found'));

proc_terminate($proc);
proc_close($proc);

$dead = new Client('test-key', ['verify_url' => "http://127.0.0.1:{$port}/v1/verify", 'verify_timeout' => 2]);
check('ohne Antwort: transport, kein Status', [false, false, '', Client::FAILURE_TRANSPORT, null], $run($dead, 'checked'));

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

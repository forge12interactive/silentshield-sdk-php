<?php

declare(strict_types=1);

/**
 * SIL-2569 (Wächter): PHP-SDK-Tests gehen ohne eigene Adresse nie ins Netz.
 *
 * Bei einer Gegenprobe gingen Aufrufe mit `test-key` an api.silentshield.io. Seitdem lädt jeder Test die
 * Quellen über tests/bootstrap.php, das SILENTSHIELD_SDK_OFFLINE_TESTS setzt; alle Standardadressen zeigen dann
 * auf https://127.0.0.1:9. Geprüft wird:
 *   1. jede Testdatei lädt bootstrap.php, und wer die Quellen in einem Kindprozess selbst lädt, setzt die
 *      Konstante in der Zeile davor;
 *   2. mit der Konstante zeigt keine Standardadresse von Client und Enforcer auf silentshield.io;
 *   3. ohne die Konstante bleiben die Standardadressen unverändert (der Schalter wirkt nur in Tests).
 *
 * Run: php tests/OfflineDefaultsTest.php
 */

require __DIR__ . '/bootstrap.php';

use SilentShield\Client;
use SilentShield\Enforcer;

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

function propertyOf(object $o, string $name): string
{
    $p = new ReflectionProperty(get_class($o), $name);
    $p->setAccessible(true);
    return (string) $p->getValue($o);
}

// --- 1. Jede Testdatei geht über bootstrap.php ---------------------------------------------------------------

$files = glob(__DIR__ . DIRECTORY_SEPARATOR . '*.php') ?: [];
check('Testdateien gefunden', count($files) >= 6);
foreach ($files as $file) {
    $name = basename($file);
    if ($name === 'bootstrap.php') {
        continue;
    }
    $lines = file($file, FILE_IGNORE_NEW_LINES) ?: [];
    check("{$name} lädt bootstrap.php", in_array("require __DIR__ . '/bootstrap.php';", $lines, true));
    foreach ($lines as $i => $line) {
        if (strpos($line, '/../' . 'src/') === false) { // geteilt, damit diese Zeile sich nicht selbst trifft
            continue;
        }
        $previous = $lines[$i - 1] ?? '';
        check("{$name}:" . ($i + 1) . ' lädt die Quellen nur mit gesetzter Offline-Konstante',
            strpos($previous, 'SILENTSHIELD_SDK_OFFLINE_TESTS') !== false);
    }
}

// --- 2. Mit der Konstante: keine Standardadresse zeigt ins Netz ----------------------------------------------

check('bootstrap.php hat die Konstante gesetzt',
    defined('SILENTSHIELD_SDK_OFFLINE_TESTS') && constant('SILENTSHIELD_SDK_OFFLINE_TESTS') === true);

$client   = new Client('test-key');
$enforcer = new Enforcer('test-key', ['disable_block_reports' => true]);
$defaults = [
    'Client verifyUrl'      => propertyOf($client, 'verifyUrl'),
    'Client reportBlockUrl' => propertyOf($client, 'reportBlockUrl'),
    'Client observeUrl'     => propertyOf($client, 'observeUrl'),
    'Client directoryUrl'   => propertyOf($client, 'directoryUrl'),
    'Enforcer policyUrl'    => propertyOf($enforcer, 'policyUrl'),
    'Enforcer keysUrl'      => propertyOf($enforcer, 'keysUrl'),
    'Enforcer reportUrl'    => propertyOf($enforcer, 'reportUrl'),
];
foreach ($defaults as $label => $url) {
    check("{$label} zeigt auf 127.0.0.1:9 ({$url})",
        strpos($url, 'https://127.0.0.1:9/') === 0 && strpos($url, 'silentshield.io') === false);
}
// Nur senden, wenn die Adresse wirklich lokal ist — sonst ginge genau diese Prüfung bei einer Gegenprobe
// an den Dienst.
check('verify() ohne eigene Adresse scheitert lokal statt den Dienst zu erreichen',
    strpos($defaults['Client verifyUrl'], 'https://127.0.0.1:9/') === 0
    && $client->verify('nonce') === false && $client->lastFailure() !== Client::FAILURE_BOT);

// --- 3. Ohne Konstante: Standardadressen unverändert ---------------------------------------------------------

$child = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'ss-offline-defaults-' . bin2hex(random_bytes(6)) . '.php';
file_put_contents($child, '<?php
// bewusst OHNE SILENTSHIELD_SDK_OFFLINE_TESTS: geprüft werden die echten Standardadressen (es wird nichts gesendet)
require ' . var_export(realpath(__DIR__ . '/../src/Client.php'), true) . ';
$p = new ReflectionProperty(SilentShield\Client::class, "verifyUrl");
$p->setAccessible(true);
echo $p->getValue(new SilentShield\Client("k"));
');
$out = trim((string) shell_exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg($child) . ' 2>&1'));
@unlink($child);
check("ohne Konstante bleibt die Standardadresse ({$out})", $out === 'https://api.silentshield.io/v1/verify');

echo "\n";
if ($failures > 0) {
    echo "RESULT: {$failures} test(s) FAILED\n";
    exit(1);
}
echo "RESULT: all tests PASSED\n";
exit(0);

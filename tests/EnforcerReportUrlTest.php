<?php

declare(strict_types=1);

/**
 * SIL-2568: Die Enforcer-Option `report_url` wurde ungeprüft übernommen. In der Sperrmeldung reist der
 * Schlüssel mit (x-api-key) — eine http-Adresse schickte ihn im Klartext ins Netz. Jetzt gilt dieselbe Regel
 * wie für `report_block_url` im Client (eine Funktion, Client::validateEndpointUrl): https, http nur für
 * localhost, 127.0.0.1 und [::1]; leer heißt Standard.
 *
 * Run: php tests/EnforcerReportUrlTest.php
 */

require __DIR__ . '/bootstrap.php';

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

/** Liefert true, wenn der Konstruktor die Adresse ablehnt und die Meldung report_url nennt. */
function rejectsReportUrl(string $url): bool
{
    try {
        new Enforcer('test-key', ['report_url' => $url, 'disable_block_reports' => true]);
        return false;
    } catch (\InvalidArgumentException $e) {
        return strpos($e->getMessage(), 'report_url') !== false;
    }
}

function reportUrlOf(Enforcer $e): string
{
    $p = new ReflectionProperty(Enforcer::class, 'reportUrl');
    $p->setAccessible(true);
    return (string) $p->getValue($e);
}

foreach ([
    'https://api-eu.silentshield.io/api/v1/agent/telemetry',
    'http://localhost:8081/api/v1/agent/telemetry',
    'http://127.0.0.1:8081/api/v1/agent/telemetry',
    'http://[::1]:8081/api/v1/agent/telemetry',
    '',
] as $url) {
    check("report_url '{$url}' wird angenommen", !rejectsReportUrl($url));
}
foreach ([
    'http://api.silentshield.io/api/v1/agent/telemetry',
    'http://localhost.attacker.example/api/v1/agent/telemetry',
    'http://127.0.0.2/api/v1/agent/telemetry',
    'ftp://api.silentshield.io/api/v1/agent/telemetry',
    'api.silentshield.io/api/v1/agent/telemetry',
    'https://user:pass@api.silentshield.io/api/v1/agent/telemetry',
    'https://api.silentshield.io/api/v1/agent/telemetry#frag',
] as $url) {
    check("report_url '{$url}' wird abgelehnt (Meldung nennt die Option)", rejectsReportUrl($url));
}

$own = 'https://api-eu.silentshield.io/api/v1/agent/telemetry';
check('eigene report_url wird übernommen', reportUrlOf(new Enforcer('test-key', ['report_url' => $own])) === $own);
$default = reportUrlOf(new Enforcer('test-key', ['report_url' => '']));
check('leere report_url fällt auf den Standard-Pfad zurück', substr($default, -strlen('/api/v1/agent/telemetry')) === '/api/v1/agent/telemetry');

// Nur Enforcer.php eingebunden (README erlaubt das): der Konstruktor lädt Client.php nach, statt abzubrechen.
$child = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'ss-enforcer-only-' . bin2hex(random_bytes(6)) . '.php';
file_put_contents($child, '<?php
define("SILENTSHIELD_SDK_OFFLINE_TESTS", true); // SIL-2569
require ' . var_export(realpath(__DIR__ . '/../src/Enforcer.php'), true) . ';
try {
    new \SilentShield\Enforcer("test-key", ["report_url" => "http://api.silentshield.io/x", "disable_block_reports" => true]);
    echo "ANGENOMMEN";
} catch (\InvalidArgumentException $e) {
    echo "ABGELEHNT";
}
');
$out = (string) shell_exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg($child) . ' 2>&1');
@unlink($child);
check('nur Enforcer.php eingebunden: Prüfung greift trotzdem (Ausgabe: ' . trim($out) . ')', trim($out) === 'ABGELEHNT');

echo "\n";
if ($failures > 0) {
    echo "RESULT: {$failures} test(s) FAILED\n";
    exit(1);
}
echo "RESULT: all tests PASSED\n";
exit(0);

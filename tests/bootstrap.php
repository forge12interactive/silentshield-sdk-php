<?php

declare(strict_types=1);

/**
 * Gemeinsamer Einstieg aller PHP-SDK-Tests (SIL-2569).
 *
 * Bei einer Gegenprobe gingen Aufrufe mit `test-key` an api.silentshield.io: ein Test ohne eigene Adresse
 * landete auf der Standardadresse, also in Produktion. Die Konstante biegt alle Standardadressen von Client und
 * Enforcer auf https://127.0.0.1:9 (nicht erreichbar) — ein Test, der ins Netz will, muss seine Adresse
 * ausdrücklich setzen (etwa auf einen lokalen `php -S`). Kindprozesse, die die Quellen selbst laden,
 * definieren die Konstante ebenfalls. Der Wächter: tests/OfflineDefaultsTest.php.
 */

if (!defined('SILENTSHIELD_SDK_OFFLINE_TESTS')) {
    define('SILENTSHIELD_SDK_OFFLINE_TESTS', true);
}

require_once __DIR__ . '/../src/Client.php';
require_once __DIR__ . '/../src/Enforcer.php';

<?php

declare(strict_types=1);

/**
 * Client::formKeyForMarker() (SIL-2867): derselbe Schlüssel wie im Widget.
 *
 * Erwartete Werte: aus dem Widget-Code selbst (cyrb53/hashKey in
 * api/frontend/src/behavior-captcha/utils/form.js mit Node ausgeführt,
 * Eingabe "m:" + Marker) — "typo3:contact-12" ist derselbe Wert wie in
 * integrations/typo3/Tests/Unit/Verification/FormKeyTest.php. Ein anderer
 * Schlüssel hieße: der Dienst bindet das Urteil an ein anderes Formular.
 *
 * Run: php tests/FormKeyForMarkerTest.php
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

$widget = [
    'typo3:contact-12'           => 'f14b3e320102c98',
    'kontakt'                    => 'f189b22b8bd1d73',
    'Anfrage Übersicht'          => 'f1eb78fe190a189',
    'emoji😀'                    => 'f17d02ba66b4e4e', // Zeichen außerhalb der BMP: Ersatzpaar wie charCodeAt
    'joomla:com_contact.contact' => 'f1a85535e263ece',
];
foreach ($widget as $marker => $key) {
    check("marker {$marker}", $key, Client::formKeyForMarker($marker));
}
check('marker is trimmed like the widget', 'f14b3e320102c98', Client::formKeyForMarker("  typo3:contact-12\n"));
check('empty marker → no key', '', Client::formKeyForMarker(''));
check('blank marker → no key', '', Client::formKeyForMarker('   '));
check('invalid UTF-8 → no key', '', Client::formKeyForMarker("kontakt\xff"));

// Die Rechnung selbst gegen die Vektoren der Erweiterungen (hashKey über die Signatur).
$cyrb = new \ReflectionMethod(Client::class, 'cyrb53');
$cyrb->setAccessible(true);
foreach ([
    ''                                          => 'fbdcb81aee8d83',
    'a'                                         => 'f1c2ba782c97901',
    'n:loginform|log,pwd,rememberme,wp-submit'  => 'fa0033f1c9a053',
    'n:Anfrage Übersicht|e-mail,nachricht'      => 'f4664bac745ecd',
    'n:emoji😀|a'                               => 'fee35373bf96f5',
] as $sig => $key) {
    check("hashKey '{$sig}'", $key, 'f' . $cyrb->invoke(null, $sig));
}

echo "\n";
if ($failures > 0) {
    echo "RESULT: {$failures} test(s) FAILED\n";
    exit(1);
}
echo "RESULT: all tests passed\n";

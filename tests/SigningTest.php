<?php

declare(strict_types=1);

/**
 * Signierte Vorab-Meldungen (plan/222 Ink. 4, SIL-1919).
 *
 * Run: php tests/SigningTest.php
 * Prints PASS/FAIL/SKIP per assertion; exits non-zero if any assertion fails.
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
        echo 'FAIL  ' . $label
            . '  (expected ' . var_export($expected, true)
            . ', got ' . var_export($actual, true) . ")\n";
    }
}

// Dieselbe Erwartung steht in sdks/testvectors/report_block_signature.json. Die
// Kopie haelt den Test im oeffentlichen Einzel-Repo lauffaehig (dort fehlt der
// Ordner); im Monorepo prueft der Abschnitt darunter, dass beide uebereinstimmen.
$embedded = [
    'secret'             => 'sss_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8',
    'method'             => 'POST',
    'path'               => '/api/v1/captcha/report-block',
    'body'               => '{"reason":"honeypot","page_url":"https://example.com/contact","form_key":"contact"}',
    'timestamp'          => 1764158400,
    'nonce'              => 'AbCdEfGhIjKlMnOpQrStUvWxYz01-_89',
    'expected_signature' => 'f826dc21ab6cd4ac7101d5664c8133dbc645f1f301b7889ce4433b183b7ba441',
];

$sign = static fn (array $v): string => Client::signRequest(
    $v['secret'],
    $v['method'],
    $v['path'],
    $v['body'],
    (int) $v['timestamp'],
    $v['nonce']
);

check('signRequest: eingebetteter Testvektor', $embedded['expected_signature'], $sign($embedded));

// Interop-Beweis: alle vier SDKs rechnen gegen dieselbe Datei.
$sharedPath = __DIR__ . '/../../testvectors/report_block_signature.json';
if (is_file($sharedPath)) {
    $shared = json_decode((string) file_get_contents($sharedPath), true);
    check('signRequest: gemeinsamer Testvektor', $shared['expected_signature'], $sign($shared));
    check('eingebetteter Vektor = gemeinsamer Vektor (Signatur)', $shared['expected_signature'], $embedded['expected_signature']);
    check('eingebetteter Vektor = gemeinsamer Vektor (Geheimnis)', $shared['secret'], $embedded['secret']);
} else {
    echo "SKIP  gemeinsamer Testvektor fehlt (oeffentliches Einzel-Repo)\n";
}

foreach ([
    '',
    'AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8',
    'sss_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=',
    'sss_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwd',
    'sss_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh+',
    'sss_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh9', // nicht-kanonisch (Restbits)
] as $bad) {
    $threw = false;
    try {
        Client::signRequest($bad, 'POST', '/x', '', 1, 'n');
    } catch (InvalidArgumentException $e) {
        $threw = true;
    }
    check('signRequest weist kaputtes Geheimnis ab: ' . var_export($bad, true), true, $threw);
}

// Die Kopfzeilen, die reportBlock() an curl gibt (der Ruf selbst ist ohne Netz
// nicht pruefbar). Empfaengersicht: aus Zeitstempel, Nonce, Pfad und Rumpf
// muss sich genau die gesendete Signatur ergeben.
$headersOf = static function (array $opts, string $path, string $body): ?array {
    $m = new ReflectionMethod(Client::class, 'signatureHeaders');
    $m->setAccessible(true);
    return $m->invoke(new Client('k', $opts), $path, $body);
};

$body = '{"reason":"honeypot"}';
$before = time();
$h = $headersOf(['signing_secret' => $embedded['secret']], '/api/v1/captcha/report-block', $body);
check('signatureHeaders: drei Kopfzeilen', 3, is_array($h) ? count($h) : null);
$parsed = [];
foreach ((array) $h as $line) {
    [$name, $value] = explode(': ', $line, 2);
    $parsed[$name] = $value;
}
$ts = (int) ($parsed['X-SS-Timestamp'] ?? 0);
check('X-SS-Timestamp ist jetzt', true, $ts >= $before - 1 && $ts <= time() + 1);
check('X-SS-Nonce: 32 Zeichen [A-Za-z0-9_-]', 1, preg_match('/^[A-Za-z0-9_-]{32}$/', $parsed['X-SS-Nonce'] ?? ''));
check(
    'X-SS-Signature rechnet der Empfaenger nach',
    Client::signRequest($embedded['secret'], 'POST', '/api/v1/captcha/report-block', $body, $ts, $parsed['X-SS-Nonce'] ?? ''),
    $parsed['X-SS-Signature'] ?? null
);

$h2 = $headersOf(['signing_secret' => $embedded['secret']], '/p', $body);
check('jede Meldung hat eine eigene Nonce', true, $h2 !== null && $h2[1] !== $h[1]);

check('kaputtes Geheimnis: keine Kopfzeilen (reportBlock sendet nichts)', null, $headersOf(['signing_secret' => 'sss_kaputt'], '/p', $body));

echo "\n";
if ($failures > 0) {
    echo "RESULT: {$failures} test(s) FAILED\n";
    exit(1);
}

echo "RESULT: all tests PASSED\n";
exit(0);

<?php

declare(strict_types=1);

/**
 * Zählerablage des PHP-Enforcers ohne APCu (SIL-2881) und Zähler an der
 * Regel-Identität statt am Index (SIL-2883).
 *
 * SIL-2881: Die Zählerdateien lagen mit vorhersagbaren Namen
 * (silentshield_vr_<md5>, silentshield_thr_<md5>) direkt im Cache-Verzeichnis,
 * standardmäßig dem gemeinsamen /tmp. Ein Nachbar auf demselben Shared Hosting
 * konnte dort einen Symlink auf eine Datei des Kunden ablegen, die dann auf eine
 * Zahl gekürzt wurde; die Dateizahl war unbegrenzt, und das Aufräumen globbte
 * jedes 100. Mal das ganze Verzeichnis.
 *
 * SIL-2883: Kam beim Bündelwechsel eine Regel vor der Drosselung hinzu, begann
 * ihr Zähler wieder bei null (wie SIL-2805 in goagent).
 *
 * Run: php tests/CounterStorageTest.php
 */

require __DIR__ . '/bootstrap.php';

use SilentShield\Enforcer;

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

if (!function_exists('sodium_crypto_sign_keypair')) {
    echo "SKIP: libsodium not available\n";
    exit(0);
}
if (function_exists('apcu_enabled') && apcu_enabled()) {
    echo "SKIP: APCu is enabled, the file storage is not used\n";
    exit(0);
}

function priv(Enforcer $enf, string $method, array $args)
{
    $m = new \ReflectionMethod(Enforcer::class, $method);
    $m->setAccessible(true);
    return $m->invokeArgs($enf, $args);
}

function prop(Enforcer $enf, string $name, $value = null, bool $set = false)
{
    $p = new \ReflectionProperty(Enforcer::class, $name);
    $p->setAccessible(true);
    if ($set) {
        $p->setValue($enf, $value);
    }
    return $p->getValue($enf);
}

function setClock(Enforcer $enf, callable $clock): void
{
    prop($enf, 'clock', $clock, true);
}

function writeBundle(string $dir, array $bundle): void
{
    file_put_contents($dir . '/silentshield_policy_bundle.json', json_encode($bundle));
}

function freshDir(): string
{
    $dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'ss_cnt_' . bin2hex(random_bytes(6));
    mkdir($dir);
    return $dir;
}

function removeTree(string $dir): void
{
    if (is_link($dir) || is_file($dir)) {
        @unlink($dir);
        return;
    }
    foreach (@scandir($dir) ?: [] as $e) {
        if ($e !== '.' && $e !== '..') {
            removeTree($dir . '/' . $e);
        }
    }
    @rmdir($dir);
}

/** Every file below $dir, relative, sorted. */
function listTree(string $dir, string $prefix = ''): array
{
    $out = [];
    foreach (@scandir($dir) ?: [] as $e) {
        if ($e === '.' || $e === '..') {
            continue;
        }
        $p = $dir . '/' . $e;
        if (is_dir($p) && !is_link($p)) {
            $out = array_merge($out, listTree($p, $prefix . $e . '/'));
        } else {
            $out[] = $prefix . $e;
        }
    }
    sort($out);
    return $out;
}

/** Can this process create symlinks (Windows needs developer mode)? */
function canSymlink(): bool
{
    $base = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'ss_lnk_' . bin2hex(random_bytes(4));
    file_put_contents($base, 'x');
    $ok = @symlink($base, $base . '.l');
    @unlink($base . '.l');
    @unlink($base);
    return $ok;
}

$loginRule = fn (int $requests = 3) => ['match' => ['type' => 'ip', 'value' => '0.0.0.0/0,::/0'], 'path_pattern' => '/wp-login.php',
    'methods' => ['POST'], 'action' => 'throttle', 'rate_limit' => ['requests' => $requests, 'window_sec' => 60, 'key' => 'ip']];
$bundleOf = fn (array $rules) => ['format_version' => 1, 'mode' => 'enforce', 'rules' => $rules, 'agents' => []];
$post = fn (Enforcer $e, string $ip) => $e->decide(['REMOTE_ADDR' => $ip, 'REQUEST_URI' => '/wp-login.php', 'REQUEST_METHOD' => 'POST']);
$status = fn ($d) => $d === null ? 200 : $d['status'];
$enforcerIn = function (string $dir) {
    $e = new Enforcer('test-key', ['direct_connection' => true, 'cache_dir' => $dir, 'disable_block_reports' => true]);
    setClock($e, fn () => 1000);
    return $e;
};

// --- Standardverzeichnis --------------------------------------------------
$def  = new Enforcer('test-key');
$path = prop($def, 'cacheDir');
check('default cache dir is not the shared temp dir itself', true, rtrim($path, '/\\') !== rtrim(sys_get_temp_dir(), '/\\'));
check('default cache dir is a silentshield-<user> directory under the temp dir', 1,
    preg_match('/^' . preg_quote(rtrim(sys_get_temp_dir(), '/\\'), '/') . '[\/\\\\]silentshield-[A-Za-z0-9_-]+$/', $path));
check('explicit cache_dir is kept', '/srv/cache', prop(new Enforcer('k', ['cache_dir' => '/srv/cache/']), 'cacheDir'));

// --- Ablage im privaten Unterverzeichnis je Fenster ----------------------
$dir = freshDir();
writeBundle($dir, $bundleOf([$loginRule()]));
$e = $enforcerIn($dir);
for ($i = 0; $i < 4; $i++) {
    $last = $post($e, '203.0.113.7');
}
check('4th login POST → 429 (file storage)', 429, $status($last));
$files = listTree($dir);
check('no counter file in the cache dir root', [], array_values(array_filter($files, fn ($f) => strpos($f, '/') === false && $f !== 'silentshield_policy_bundle.json')));
check('counter lives in silentshield_counters/w60_16/', 1, count(array_filter($files, fn ($f) => preg_match('#^silentshield_counters/w60_16/vr_[0-9a-f]{32}$#', $f) === 1)));
check('the window directory counts its files', '1', (string) @file_get_contents($dir . '/silentshield_counters/w60_16/.files'));
if (function_exists('posix_geteuid')) {
    check('counter root is 0700', 0700, fileperms($dir . '/silentshield_counters') & 0777);
}

// --- Aufräumen: ein beendetes Fenster verschwindet als Ganzes -------------
setClock($e, fn () => 1000 + 60);
$post($e, '203.0.113.7');
check('ended window directory is removed when the next one starts', false, is_dir($dir . '/silentshield_counters/w60_16'));
check('the new window directory exists', true, is_dir($dir . '/silentshield_counters/w60_17'));
removeTree($dir);

// --- Obergrenze je Fenster: neue Eimer zählen nicht mehr (fail-open) -----
$dir = freshDir();
writeBundle($dir, $bundleOf([$loginRule()]));
$e = $enforcerIn($dir);
$post($e, '203.0.113.7'); // legt Fenster und Zähler an
$cap = (new \ReflectionClassConstant(Enforcer::class, 'MAX_COUNTER_FILES_PER_WINDOW'))->getValue();
file_put_contents($dir . '/silentshield_counters/w60_16/.files', (string) $cap);
for ($i = 0; $i < 6; $i++) {
    $last = $post($e, '203.0.113.99');
}
check('at the file bound a new visitor is not counted', 200, $status($last));
check('at the file bound no new file is created', 1, count(glob($dir . '/silentshield_counters/w60_16/vr_*') ?: []));
for ($i = 0; $i < 3; $i++) {
    $last = $post($e, '203.0.113.7');
}
check('an existing counter keeps counting at the bound', 429, $status($last));
removeTree($dir);

// --- SIL-2956: ip_path-Flut einer IP füllt das Fenster nicht -------------------
// Vorher war jeder neue Pfad eine neue Datei: eine Adresse mit wechselnden
// Pfaden erreichte MAX_COUNTER_FILES_PER_WINDOW, danach zählte kein neuer Eimer
// mehr — auch nicht der Login eines anderen Besuchers oder des Angreifers selbst.
$dir = freshDir();
writeBundle($dir, $bundleOf([['match' => ['type' => 'ip', 'value' => '0.0.0.0/0,::/0'], 'path_pattern' => '/*',
    'action' => 'throttle', 'rate_limit' => ['requests' => 3, 'window_sec' => 60, 'key' => 'ip_path']]]));
$e      = $enforcerIn($dir);
$get    = fn (string $path, string $ip) => $status($e->decide(['REMOTE_ADDR' => $ip, 'REQUEST_URI' => $path, 'REQUEST_METHOD' => 'GET']));
$cap    = (new \ReflectionClassConstant(Enforcer::class, 'MAX_COUNTER_FILES_PER_WINDOW'))->getValue();
$budget = (new \ReflectionClassConstant(Enforcer::class, 'MAX_PATHS_PER_VISITOR'))->getValue();
$flood  = $cap + 5000;
for ($i = 0; $i < $flood; $i++) {
    $get('/x' . $i, '203.0.113.7');
}
$nFiles = count(glob($dir . '/silentshield_counters/w60_16/vr_*') ?: []);
echo "INFO  one IP, {$flood} unique paths → {$nFiles} counter files\n";
check('ip_path flood of one IP: counter files stay within the per-visitor budget', true, $nFiles <= $budget + 2);
for ($i = 0; $i < 4; $i++) {
    $other = $get('/login', '198.51.100.1');
}
check('ip_path flood: another visitor is still counted (4th → 429)', 429, $other);
check('ip_path flood: the flooder itself is throttled on a new path', 429, $get('/login', '203.0.113.7'));
check('ip_path flood: another visitor does not share the overflow', 200, $get('/new-path', '198.51.100.2'));
$within = 200;
for ($i = 0; $i < $budget && $within === 200; $i++) {
    $within = $get('/p' . $i, '192.0.2.9');
}
check('ip_path: paths within the budget keep their own counter', 200, $within);
removeTree($dir);

// --- Symlinks ----------------------------------------------------------------
if (!canSymlink()) {
    echo "SKIP  symlink checks: this system cannot create symlinks\n";
} else {
    // Ein Symlink anstelle der Zählerdatei wird nicht beschrieben.
    $dir    = freshDir();
    $victim = freshDir() . '/wp-config.php';
    file_put_contents($victim, '<?php // secret');
    writeBundle($dir, $bundleOf([$loginRule()]));
    $e = $enforcerIn($dir);
    $post($e, '198.51.100.1'); // legt das Fenster an
    $ids  = priv($e, 'visitorRuleIds', [[$loginRule()]]);
    $name = 'vr_' . md5($ids[0] . '|203.0.113.7');
    symlink($victim, $dir . '/silentshield_counters/w60_16/' . $name);
    $post($e, '203.0.113.7');
    check('counter symlink: target file untouched', '<?php // secret', file_get_contents($victim));
    removeTree($dir);
    removeTree(dirname($victim));

    // Ein Symlink anstelle des Zählerverzeichnisses: nicht zählen, nichts dahinter anlegen.
    $dir    = freshDir();
    $target = freshDir();
    writeBundle($dir, $bundleOf([$loginRule()]));
    symlink($target, $dir . '/silentshield_counters');
    $e = $enforcerIn($dir);
    for ($i = 0; $i < 5; $i++) {
        $last = $post($e, '203.0.113.7');
    }
    check('counter root symlink: nothing counted (fail-open)', 200, $status($last));
    check('counter root symlink: nothing written behind the link', [], listTree($target));
    removeTree($dir);
    removeTree($target);

    // Ein vom Nachbarn vorab angelegter Symlink anstelle des Standardverzeichnisses:
    // Durchsetzung pausiert, das Bündel dahinter wird nie gelesen.
    $planted = freshDir();
    writeBundle($planted, $bundleOf([['match' => ['type' => 'any'], 'action' => 'deny']]));
    $link = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'ss_def_' . bin2hex(random_bytes(4));
    symlink($planted, $link);
    $d = new Enforcer('test-key', ['disable_block_reports' => true]);
    prop($d, 'cacheDir', $link, true);
    $prev = ini_set('error_log', sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'ss_def_log_' . bin2hex(random_bytes(4)));
    check('planted default dir (symlink): bundle not used, request passes', null,
        $d->decide(['REMOTE_ADDR' => '203.0.113.7', 'REQUEST_URI' => '/', 'REQUEST_METHOD' => 'GET', 'HTTP_USER_AGENT' => 'x']));
    @unlink((string) ini_get('error_log'));
    ini_set('error_log', (string) $prev);
    @unlink($link);
    removeTree($planted);
}

// Ein Verzeichnis, das kein Verzeichnis ist, gilt nicht als privat.
$notDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'ss_nodir_' . bin2hex(random_bytes(4));
file_put_contents($notDir, 'x');
check('ensurePrivateDir: a file is not a directory', false, priv($def, 'ensurePrivateDir', [$notDir]));
@unlink($notDir);
$newDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'ss_newdir_' . bin2hex(random_bytes(4));
check('ensurePrivateDir: creates a missing directory', true, priv($def, 'ensurePrivateDir', [$newDir]) && is_dir($newDir));
if (function_exists('posix_geteuid')) {
    check('ensurePrivateDir: created with 0700', 0700, fileperms($newDir) & 0777);
}
@rmdir($newDir);

// --- SIL-2883: Zähler an der Regel-Identität ------------------------------
$dir = freshDir();
writeBundle($dir, $bundleOf([$loginRule()]));
$e = $enforcerIn($dir);
for ($i = 0; $i < 3; $i++) {
    $post($e, '203.0.113.7');
}
// Bündelwechsel: neue Regel VOR der Drosselung (trifft diese Anfrage nicht).
writeBundle($dir, $bundleOf([['match' => ['type' => 'user_agent', 'value' => 'EvilBot'], 'action' => 'deny'], $loginRule()]));
check('a rule added in front keeps the throttle counter (4th POST → 429)', 429, $status($post($e, '203.0.113.7')));
removeTree($dir);

// Eine neue Drosselung an der alten Stelle erbt keinen fremden Zählerstand.
$dir = freshDir();
writeBundle($dir, $bundleOf([$loginRule()]));
$e = $enforcerIn($dir);
for ($i = 0; $i < 3; $i++) {
    $post($e, '203.0.113.7');
}
$other = ['match' => ['type' => 'ip', 'value' => '0.0.0.0/0,::/0'], 'path_pattern' => '/wp-login.php', 'methods' => ['POST', 'PUT'],
    'action' => 'throttle', 'rate_limit' => ['requests' => 3, 'window_sec' => 60, 'key' => 'ip']];
writeBundle($dir, $bundleOf([$other]));
check('a different rule at the old index starts at zero', 200, $status($post($e, '203.0.113.7')));
removeTree($dir);

$ids = priv($def, 'visitorRuleIds', [[$loginRule(3), $loginRule(10), $other]]);
check('rule identity: limit is not part of it (tuning keeps the counter)', true, str_starts_with($ids[1], $ids[0]));
check('rule identity: identical rules get a running number', $ids[0] . '#2', $ids[1]);
check('rule identity: other methods are another identity', true, $ids[2] !== $ids[0]);
check('rule identity: 16 hex characters', 1, preg_match('/^[0-9a-f]{16}$/', $ids[0]));

echo "\n";
if ($failures > 0) {
    echo "RESULT: {$failures} test(s) FAILED\n";
    exit(1);
}
echo "RESULT: all tests passed\n";

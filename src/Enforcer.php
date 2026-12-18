<?php

declare(strict_types=1);

namespace SilentShield;

/**
 * SilentShield policy Enforcer — actually BLOCK disallowed AI bots (plan/64).
 *
 * The counterpart to Client::observe(): where observe only reports visits, the
 * enforcer decides whether to block. It fetches the signed policy bundle,
 * verifies its Ed25519 signature (libsodium) against the pinned keys, caches it
 * on disk, and decides per request — sending 403 for a denied bot, 429 for a
 * throttled one.
 *
 * Dependency-free: ext-curl + ext-sodium (both in PHP 8.1 core) + core PHP.
 *
 * Safety guarantees (mirror api/enforcers/goagent):
 *  - **Monitor mode never blocks.** Only mode == "enforce" can block.
 *  - **Fail-open everywhere.** Missing/expired/invalid bundle, no libsodium, any
 *    exception → the request passes. Enforcement must never take a site down.
 *
 * Usage (drop-in, at the very top of your front controller):
 *
 *     (new \SilentShield\Enforcer('YOUR_SITE_KEY'))->enforce();
 *
 * Or decide yourself:
 *
 *     $d = (new \SilentShield\Enforcer('YOUR_SITE_KEY'))->decide();
 *     if ($d !== null) { http_response_code($d['status']); exit; }
 */
final class Enforcer
{
    private const POLICY_URL    = 'https://api.silentshield.io/api/v1/agent/policy';
    private const KEYS_URL      = 'https://api.silentshield.io/.well-known/silentshield-agent-keys';
    private const TELEMETRY_URL = 'https://api.silentshield.io/api/v1/agent/telemetry';

    /** Re-fetch the bundle at most this often (seconds). */
    private const REFRESH_INTERVAL = 300;
    /** A cached bundle stays usable this long if refreshes fail (seconds). */
    private const BUNDLE_TTL = 3600;
    /** Pinned-keys cache lifetime (seconds). */
    private const KEYS_TTL = 3600;

    /**
     * What this enforcer tells the server on every bundle fetch (plan/79 Inc4,
     * plan/131 E35), as `X-SilentShield-Enforcer: sdk-php/<version> caps=…`.
     *
     * The capability list is a statement about what THIS code carries out, so it
     * changes in the same commit as the matching code: `behaviors` because
     * agent_category is matched against the behaviour set (matchApplies).
     * `spoof` is appended (policyHeaders) ONLY with trusted_proxies or
     * direct_connection — without a trustworthy visitor address no spoof
     * verdict is computed, and declaring it would let the dashboard report a
     * spoof rule as in force. Sorted like FormatEnforcerID in the server.
     *
     * `user_agent`, `header` (SIL-2799): the managed request conditions are
     * matched (matchApplies). `ip` is appended ONLY with trusted_proxies or
     * direct_connection (SIL-2891, like the Go/Node SDKs): without them
     * REMOTE_ADDR may be a proxy's, and an ip rule would hit every visitor
     * behind it. `visitor_rate` is appended ONLY while the
     * enforcer counts per visitor — with trusted_proxies or direct_connection
     * and without disable_visitor_rate (see visitorRateCapable).
     */
    private const ENFORCER_KIND = 'sdk-php';
    private const ENFORCER_CAPS = ['behaviors', 'header', 'user_agent'];

    /** IPv4 /24 and IPv6 /64 — agentpolicy.IPv4/IPv6VisitorPrefixBits. */
    private const IPV4_PREFIX_BITS = 24;
    private const IPV6_PREFIX_BITS = 64;
    /**
     * Counter files per window directory (SIL-2881). Without APCu every new
     * visitor bucket is one file; a flood of changing addresses (IPv6 /64
     * rotation, wildcard ip_path rules) would otherwise pile up files without
     * bound. At the limit a new bucket is not counted (fail-open, like
     * goagent's LRU that forgets the oldest counter, DefaultMaxVisitorCounters).
     */
    private const MAX_COUNTER_FILES_PER_WINDOW = 20000;
    /**
     * ip_path counters of ONE visitor (rule + ip identity) per window
     * (SIL-2956). Further new paths share one overflow counter of that visitor
     * with the same limit — otherwise one address with changing paths fills
     * MAX_COUNTER_FILES_PER_WINDOW (then nobody is counted any more) or the
     * APCu cache.
     */
    private const MAX_PATHS_PER_VISITOR = 256;
    /** Subdirectory of the cache dir that holds one directory per window. */
    private const COUNTER_DIR = 'silentshield_counters';

    private string $apiKey;
    private string $policyUrl;
    private string $keysUrl;
    private string $reportUrl;
    private bool $reportBlocks;
    private int $timeout;
    private bool $insecure;
    private string $cacheDir;
    /** cache_dir was left to the default (a private directory under the system temp dir). */
    private bool $defaultCacheDir;
    /** null = not checked yet; memoised per instance. */
    private ?bool $cacheDirUsable = null;
    /** null = not checked yet, '' = unusable, else the counter root directory. */
    private ?string $counterRoot = null;
    /** @var array<int,string> trusted_proxies as parsed CIDRs */
    private array $trustedProxies;
    private bool $directConnection;
    /** Per-visitor throttling switched off by the operator (disable_visitor_rate). */
    private bool $disableVisitorRate;
    /** @var (callable():int)|null unix-seconds clock; tests inject one, default time() */
    private $clock = null;
    /** Block reports carry path + query string (SIL-602, opt-in). */
    private bool $sendFullUri;
    /** Gleiche Obergrenze wie Client::FULL_URI_MAX (Begründung dort). */
    private const FULL_URI_MAX = 1024;

    /**
     * @param string               $apiKey Publishable, domain-bound site key.
     * @param array<string,mixed>  $opts   policy_url, keys_url, report_url, timeout,
     *                                     insecure, cache_dir, disable_block_reports,
     *                                     trusted_proxies, direct_connection,
     *                                     send_full_uri, disable_visitor_rate
     *
     * report_url (full URL of the telemetry endpoint): checked like the
     * Client's report_block_url — https, plain http only for localhost,
     * 127.0.0.1 and [::1]; anything else throws \InvalidArgumentException.
     * Empty or unset: the default endpoint.
     *
     * send_full_uri (bool): block reports carry the path WITH its query string.
     * Off by default (data minimisation); the service stores the query only if
     * the key's "query capture" opt-in is on as well.
     *
     * trusted_proxies (CIDRs or IPs of YOUR reverse proxies): when REMOTE_ADDR
     * is one of them, X-Forwarded-For is read from the right and the first
     * address that is not a trusted proxy is the visitor — as in the
     * SilentShield server. direct_connection (bool): REMOTE_ADDR IS the visitor.
     * Either switches on the `spoof` verdict; without them the enforcer cannot
     * tell a visitor's address from a proxy's and never calls a request spoof
     * (a spoof rule would otherwise block the genuine Googlebot behind every
     * proxy).
     *
     * Per-visitor throttling (SIL-2799, rules like "protect login": 10 POSTs per
     * minute and IP) needs the same trustworthy visitor address, so it runs —
     * and `visitor_rate` is declared to the server — only with trusted_proxies
     * or direct_connection. Behind a proxy without trusted_proxies every
     * visitor would share the proxy's counter and be throttled together.
     * disable_visitor_rate (bool) switches it off explicitly; the server then
     * does not serve such rules to this installation at all.
     */
    public function __construct(string $apiKey, array $opts = [])
    {
        $this->apiKey    = $apiKey;
        // SIL-2568: die Adressprüfung lebt einmal, in Client. Wer nur Enforcer.php
        // eingebunden hat, bekommt Client.php aus demselben Paketordner nachgeladen.
        if (!\class_exists(Client::class)) {
            require_once __DIR__ . '/Client.php';
        }
        $this->policyUrl = (string) ($opts['policy_url'] ?? Client::defaultEndpoint(self::POLICY_URL));
        $this->keysUrl   = (string) ($opts['keys_url']   ?? Client::defaultEndpoint(self::KEYS_URL));
        // SIL-2568: In der Sperrmeldung reist der Schlüssel mit — dieselbe Prüfung
        // wie report_block_url im Client (https, http nur localhost); leer heißt Standard.
        $this->reportUrl = Client::endpointOption($opts, 'report_url', self::TELEMETRY_URL);
        $this->timeout   = (int) ($opts['timeout']       ?? 5);
        $this->insecure  = (bool) ($opts['insecure']     ?? false);
        // SIL-2881: Standard ist ein eigenes Verzeichnis (0700, eigener Besitzer)
        // unter dem System-Temp, nicht mehr das gemeinsame /tmp selbst. Dort
        // konnte ein Nachbar auf demselben Shared Hosting Symlinks unter den
        // vorhersagbaren Dateinamen ablegen (das Schreiben folgte dem Link) oder
        // ein Bündel samt Schlüsseln unterschieben, das aus dem Cache gelesen wird.
        $explicitDir = (string) ($opts['cache_dir'] ?? '');
        $this->defaultCacheDir = $explicitDir === '';
        $this->cacheDir  = $this->defaultCacheDir ? self::defaultCacheDirPath() : rtrim($explicitDir, '/\\');
        // An all-garbage list counts as not configured: spoof stays off.
        $this->trustedProxies   = self::parseTrustedProxies($opts['trusted_proxies'] ?? []);
        $this->directConnection = !empty($opts['direct_connection']);
        $this->sendFullUri      = ($opts['send_full_uri'] ?? false) === true;
        $this->disableVisitorRate = !empty($opts['disable_visitor_rate']);
        // plan/65: report deny/throttle blocks to the telemetry endpoint so the
        // dashboard's "blocked bots" report has data. On by default (only blocks
        // are reported — a rare event); set disable_block_reports to silence it.
        $this->reportBlocks = $this->apiKey !== '' && empty($opts['disable_block_reports']);
    }

    /**
     * Drop-in enforcement: on a block, sends the response (403/429) and exits.
     * Otherwise returns and your app continues. Fail-open.
     *
     * @param array<string,mixed>|null $server Defaults to $_SERVER.
     */
    public function enforce(?array $server = null): void
    {
        try {
            $server ??= $_SERVER;
            $d = $this->decide($server);
            if ($d === null) {
                return;
            }
            if (!headers_sent()) {
                http_response_code($d['status']);
                header('Content-Type: text/plain; charset=utf-8');
                if (($d['retry_after'] ?? 0) > 0) {
                    header('Retry-After: ' . $d['retry_after']);
                }
            }
            echo $d['status'] === 429 ? 'Too Many Requests' : 'Forbidden';
            // plan/65: report the block AFTER flushing the response, so the
            // telemetry POST never delays the blocked request.
            if (\function_exists('fastcgi_finish_request')) {
                fastcgi_finish_request();
            }
            $this->reportBlock($server, (int) $d['status']);
            exit;
        } catch (\Throwable $e) {
            // Fail-open: never break the site.
        }
    }

    /**
     * Fire-and-forget a telemetry report that this request was blocked (plan/65),
     * feeding the dashboard's "blocked bots" report. Best-effort — swallows every
     * error. Public so standalone decide() users can report too.
     *
     * @param array<string,mixed> $server
     */
    public function reportBlock(array $server, int $status): void
    {
        if (!$this->reportBlocks) {
            return;
        }
        try {
            $sighting = $this->blockSighting($server, $status);
            $this->httpPost(
                $this->reportUrl,
                $this->reportHeaders(),
                (string) json_encode(['sightings' => [$sighting]]),
            );
        } catch (\Throwable $e) {
            // best-effort
        }
    }

    /**
     * The sighting a block report sends.
     *
     * SIL-1726: `ip` was always REMOTE_ADDR — behind nginx, Traefik or
     * Cloudflare the proxy's address, even with trusted_proxies set. The service
     * checks it against the agent's published ranges, so a genuine GPTBot you
     * blocked showed up as spoofed. Now only an address the enforcer can vouch
     * for (see reportedIp); without one the field is left out.
     *
     * @param array<string,mixed> $server
     * @return array<string,string>
     */
    private function blockSighting(array $server, int $status): array
    {
        $sighting = [
            'ua'      => isset($server['HTTP_USER_AGENT']) ? (string) $server['HTTP_USER_AGENT'] : '',
            'path'    => $this->reportPath($server),
            'method'  => isset($server['REQUEST_METHOD']) ? strtoupper((string) $server['REQUEST_METHOD']) : 'GET',
            'outcome' => $status === 429 ? 'throttle' : 'deny',
        ];
        $ip = $this->reportedIp($server);
        if ($ip !== '') {
            $sighting['ip'] = $ip;
        }
        return $sighting;
    }

    /**
     * The visitor address a block report carries, or ''. trusted_proxies →
     * X-Forwarded-For from the right behind a trusted peer; direct_connection →
     * REMOTE_ADDR; neither → none (REMOTE_ADDR may be a proxy). A chain of only
     * our own proxies is no visitor address either.
     *
     * @param array<string,mixed> $server
     */
    private function reportedIp(array $server): string
    {
        [$ip, $trustworthy] = $this->visitorIp($server);
        $ip = trim($ip);
        if (!$trustworthy || $ip === '' || @inet_pton($ip) === false || $this->isTrustedProxy($ip)) {
            return '';
        }
        return $ip;
    }

    /**
     * Decide without acting. Returns ['action','status','retry_after'] on a block,
     * or null to allow. Fail-open (returns null on any error).
     *
     * @param array<string,mixed>|null $server
     * @return array{action:string,status:int,retry_after:int}|null
     */
    public function decide(?array $server = null): ?array
    {
        try {
            if (!\function_exists('sodium_crypto_sign_verify_detached') || $this->apiKey === '') {
                return null;
            }
            $server ??= $_SERVER;

            $bundle = $this->loadBundle();
            if (!\is_array($bundle) || (($bundle['mode'] ?? 'monitor') !== 'enforce')) {
                return null;
            }

            $ua     = isset($server['HTTP_USER_AGENT']) ? (string) $server['HTTP_USER_AGENT'] : '';
            $method = isset($server['REQUEST_METHOD']) ? strtoupper((string) $server['REQUEST_METHOD']) : 'GET';
            $path   = $this->requestPath($server);

            [$slug, $category, $verified, $behaviors, $spoof] = $this->identify($ua, $bundle, $server);
            [$visitorIp, $trustworthy] = $this->visitorIp($server);
            // SIL-2891: only a trustworthy address feeds ip rules (and is
            // declared as `ip`) — without trusted_proxies/direct_connection
            // REMOTE_ADDR may be a proxy's.
            $facts = ['ip' => $trustworthy ? $visitorIp : '', 'ua' => $ua, 'server' => $server];
            $d = $this->evaluateDecision(\is_array($bundle['rules'] ?? null) ? $bundle['rules'] : [], $slug, $category, $verified, $path, $method, $behaviors, $spoof, $facts);
            $rule = $d['rule'];

            $action = $rule !== null ? (string) ($rule['action'] ?? 'allow') : 'allow';
            if ($action === 'deny') {
                return ['action' => 'deny', 'status' => 403, 'retry_after' => 0];
            }
            // SIL-2799 (wie goagent EnforceDecision): jede Drosselung je Besucher,
            // die VOR der entscheidenden Regel griff, wird gezählt — eine spätere
            // Sperre hat oben schon gewonnen. Nie im gemeinsamen Eimer, nicht an
            // quota_enabled gebunden (der Server liefert solche Regeln nur hinter
            // ihrem eigenen Flag und nur an Durchsetzer mit visitor_rate).
            [$over, $retry] = $this->countVisitorThrottles($d['throttles'], $server, $path, $d['throttles'] !== [] ? self::visitorRuleIds($bundle['rules']) : []);
            if ($over) {
                return ['action' => 'throttle', 'status' => 429, 'retry_after' => $retry];
            }
            // SIL-2808: dasselbe Muster für die Drosselung je Agent (ohne Key):
            // jede, die vor der entscheidenden Regel griff, zählt — an der
            // Regel-Identität plus Agenten-Eimer, weiter nur mit quota_enabled.
            if (!empty($bundle['quota_enabled']) && $d['agent_throttles'] !== []) {
                $agentKey = $slug !== '' ? $slug : ($category !== '' ? 'cat:' . $category : 'any');
                $ids      = self::visitorRuleIds($bundle['rules']);
                $over     = false;
                $maxRetry = 0;
                foreach ($d['agent_throttles'] as [$index, $rl]) {
                    if (!\is_array($rl) || (string) ($rl['key'] ?? '') !== '') {
                        continue;
                    }
                    [$ok, $retry] = $this->throttleOk(($ids[$index] ?? 'i' . $index) . '|' . $agentKey, $rl);
                    if (!$ok) {
                        $over     = true;
                        $maxRetry = max($maxRetry, $retry);
                    }
                }
                if ($over) {
                    return ['action' => 'throttle', 'status' => 429, 'retry_after' => $maxRetry];
                }
            }
            return null;
        } catch (\Throwable $e) {
            return null; // fail-open
        }
    }

    // --- bundle load / verify -----------------------------------------------

    /** @return array<string,mixed>|null */
    private function loadBundle(): ?array
    {
        if (!$this->cacheReady()) {
            return null; // fail-open: kein privates Cache-Verzeichnis
        }
        $bundleFile = $this->cacheDir . '/silentshield_policy_bundle.json';
        $cached     = $this->readCache($bundleFile, self::BUNDLE_TTL);

        // Fresh enough → no network on the request path.
        if ($cached !== null && (time() - @filemtime($bundleFile)) < self::REFRESH_INTERVAL) {
            return $cached;
        }

        // Claim the refresh slot so concurrent requests don't all fetch.
        $claim = $this->cacheDir . '/silentshield_policy_fresh';
        if (@filemtime($claim) !== false && (time() - (int) @filemtime($claim)) < self::REFRESH_INTERVAL) {
            return $cached; // someone refreshed recently; use what we have
        }
        @touch($claim);

        $keys = $this->signingKeys();
        if ($keys === []) {
            return $cached;
        }
        $body = $this->httpGet($this->policyUrl, $this->policyHeaders());
        if ($body === null) {
            return $cached;
        }
        $bundle = $this->verifyBundle($body, $keys);
        if ($bundle === null) {
            return $cached;
        }
        @file_put_contents($bundleFile, json_encode($bundle), LOCK_EX);
        return $bundle;
    }

    /**
     * Headers for GET /agent/policy. The version comes from Client::VERSION (the
     * one package version). Since SIL-2568 the constructor loads Client.php when
     * only Enforcer.php was required; the check below stays as a safeguard.
     *
     * @return array<int,string>
     */
    private function policyHeaders(): array
    {
        $version = \class_exists(Client::class) ? Client::VERSION : '';
        $caps    = self::ENFORCER_CAPS;
        if ($this->spoofCapable()) {
            $caps[] = 'ip';
            $caps[] = 'spoof';
        }
        if ($this->visitorRateCapable()) {
            $caps[] = 'visitor_rate';
        }
        sort($caps, SORT_STRING);
        $id      = self::ENFORCER_KIND . ($version !== '' ? '/' . $version : '') . ' caps=' . implode(',', $caps);
        return array_merge(['x-api-key: ' . $this->apiKey, 'X-SilentShield-Enforcer: ' . $id], $this->sdkHeader());
    }

    /**
     * Headers for the block report (POST /agent/telemetry).
     *
     * @return array<int,string>
     */
    private function reportHeaders(): array
    {
        return array_merge(['Content-Type: application/json', 'x-api-key: ' . $this->apiKey], $this->sdkHeader());
    }

    /**
     * plan/121 Ink. 7 (SIL-385): die eigene Fassung als `X-SS-SDK`, wie im
     * Client. Ohne sie bleibt ein reiner Enforcer-Kunde im Dashboard ohne
     * Einbindung, und der Hinweis „veraltet" erreicht ihn nie. Die API nimmt
     * nur „name/version" an — ohne Client::VERSION fällt die Zeile weg.
     *
     * @return array<int,string>
     */
    private function sdkHeader(): array
    {
        $version = \class_exists(Client::class) ? Client::VERSION : '';
        return $version !== '' ? ['X-SS-SDK: php/' . $version] : [];
    }

    /** The enforcer knows where the visitor's address comes from. */
    private function spoofCapable(): bool
    {
        return $this->trustedProxies !== [] || $this->directConnection;
    }

    /**
     * Per-visitor throttling runs (and is declared) only with a trustworthy
     * visitor address and not switched off — the same rule as goagent's
     * TrustedProxies / VisitorRateDirect.
     */
    private function visitorRateCapable(): bool
    {
        return !$this->disableVisitorRate && $this->spoofCapable();
    }

    /**
     * The address to judge a request by, and whether it is trustworthy enough
     * for a spoof verdict. trusted_proxies → clientIP in the server
     * (X-Forwarded-For from the right, only behind a trusted peer);
     * direct_connection → REMOTE_ADDR; neither → REMOTE_ADDR as before, not
     * trustworthy.
     *
     * @param array<string,mixed> $server
     * @return array{0:string,1:bool}
     */
    private function visitorIp(array $server): array
    {
        $peer = self::normalizeIp(isset($server['REMOTE_ADDR']) ? (string) $server['REMOTE_ADDR'] : '');
        if ($this->trustedProxies !== []) {
            $xff = isset($server['HTTP_X_FORWARDED_FOR']) ? (string) $server['HTTP_X_FORWARDED_FOR'] : '';
            return [$this->clientIp($peer, $xff), true];
        }
        return [$peer, $this->directConnection];
    }

    /**
     * Mirrors clientIP in the server's goagent enforcer. The rule is a security
     * boundary: an untrusted peer is the visitor and its X-Forwarded-For is
     * ignored; behind a trusted peer the chain is walked from the right (entries
     * our own proxies appended) and the first address that is not a trusted
     * proxy wins. Garbage stops the walk rather than stepping past it into
     * entries the sender fully controls.
     */
    private function clientIp(string $peer, string $xff): string
    {
        if ($this->trustedProxies === [] || !$this->isTrustedProxy($peer)) {
            return $peer;
        }
        $parts = explode(',', $xff);
        for ($i = \count($parts) - 1; $i >= 0; $i--) {
            $candidate = self::normalizeIp(trim($parts[$i]));
            if ($candidate === '') {
                continue;
            }
            if (@inet_pton($candidate) === false) {
                break;
            }
            if (!$this->isTrustedProxy($candidate)) {
                return $candidate;
            }
        }
        // Only trusted hops (or no header): the peer is the closest thing to a
        // client address we have.
        return $peer;
    }

    private function isTrustedProxy(string $ip): bool
    {
        foreach ($this->trustedProxies as $cidr) {
            if ($this->ipInCidr($ip, $cidr)) {
                return true;
            }
        }
        return false;
    }

    /**
     * An IPv4 address in IPv6 notation (::ffff:a.b.c.d, as dual-stack servers
     * deliver it) is IPv4 — as net.IP.To4 in the server treats it. Otherwise a
     * genuine bot would miss its IPv4 range and fall into the IPv6 family check.
     */
    private static function normalizeIp(string $ip): string
    {
        return (string) preg_replace('/^::ffff:(?=\d+\.\d+\.\d+\.\d+$)/i', '', $ip);
    }

    /**
     * trusted_proxies as CIDRs; bare IPs are widened to /32 or /128, entries
     * that do not parse are dropped (as TrustedProxies in the server).
     *
     * @param mixed $raw array of strings or a comma-separated string
     * @return array<int,string>
     */
    private static function parseTrustedProxies($raw): array
    {
        $entries = \is_array($raw) ? $raw : (\is_string($raw) ? explode(',', $raw) : []);
        $out = [];
        foreach ($entries as $entry) {
            $entry = trim((string) $entry);
            if ($entry === '') {
                continue;
            }
            if (!str_contains($entry, '/')) {
                $bin = @inet_pton($entry);
                if ($bin !== false) {
                    $out[] = $entry . '/' . (\strlen($bin) === 4 ? '32' : '128');
                }
                continue;
            }
            [$subnet, $bits] = explode('/', $entry, 2);
            $bin = @inet_pton($subnet);
            if ($bin !== false && ctype_digit($bits) && (int) $bits <= \strlen($bin) * 8) {
                $out[] = $entry;
            }
        }
        return $out;
    }

    /** @return array<string,string> kid => raw 32-byte public key */
    private function signingKeys(): array
    {
        $file   = $this->cacheDir . '/silentshield_policy_keys.json';
        $cached = $this->readCache($file, self::KEYS_TTL);
        if (\is_array($cached) && $cached !== []) {
            $out = [];
            foreach ($cached as $kid => $b64) {
                $raw = base64_decode((string) $b64, true);
                if ($raw !== false && \strlen($raw) === SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES) {
                    $out[(string) $kid] = $raw;
                }
            }
            if ($out !== []) {
                return $out;
            }
        }

        $body = $this->httpGet($this->keysUrl, []);
        if ($body === null) {
            return [];
        }
        $data = json_decode($body, true);
        if (!\is_array($data) || !\is_array($data['keys'] ?? null)) {
            return [];
        }
        $store = [];
        $out   = [];
        foreach ($data['keys'] as $k) {
            $kid = (string) ($k['kid'] ?? '');
            $b64 = (string) ($k['key'] ?? '');
            if ($kid === '' || $b64 === '') {
                continue;
            }
            $raw = base64_decode($b64, true);
            if ($raw !== false && \strlen($raw) === SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES) {
                $store[$kid] = $b64;
                $out[$kid]   = $raw;
            }
        }
        if ($store !== []) {
            @file_put_contents($file, json_encode($store), LOCK_EX);
        }
        return $out;
    }

    /**
     * Verify a signed-bundle envelope; return the decoded bundle or null.
     *
     * @param array<string,string> $keys kid => raw public key
     * @return array<string,mixed>|null
     */
    private function verifyBundle(string $body, array $keys): ?array
    {
        $env = json_decode($body, true);
        if (!\is_array($env) || ($env['alg'] ?? '') !== 'ed25519') {
            return null;
        }
        $kid = (string) ($env['kid'] ?? '');
        if ($kid === '' || !isset($keys[$kid])) {
            return null;
        }
        $payload = base64_decode((string) ($env['payload'] ?? ''), true);
        $sig     = base64_decode((string) ($env['sig'] ?? ''), true);
        if ($payload === false || $sig === false || \strlen($sig) !== SODIUM_CRYPTO_SIGN_BYTES) {
            return null;
        }
        if (!sodium_crypto_sign_verify_detached($sig, $payload, $keys[$kid])) {
            return null;
        }
        $bundle = json_decode($payload, true);
        if (!\is_array($bundle) || (int) ($bundle['format_version'] ?? 1) > 1) {
            return null;
        }
        return $bundle;
    }

    // --- decision -----------------------------------------------------------

    /**
     * @param array<string,mixed>      $bundle
     * @param array<string,mixed>      $server
     * @return array{0:string,1:string,2:bool,3:array<int,string>,4:bool} [slug, category, verified, behaviors, spoof]
     *
     * behaviors is the agent's multi-valued behaviour set from the bundle
     * (plan/79 Inc2). It travels with the category: a rule "block training"
     * must also catch a bot filed under another category that trains. The
     * server strips the field while its rollout gate is closed; then it is
     * simply empty and matching falls back to the category alone.
     */
    private function identify(string $ua, array $bundle, array $server): array
    {
        $uaLc = strtolower($ua);
        $slug = '';
        $cat  = '';
        $behaviors = [];
        $best = 0;
        $matchedCidrs = [];
        foreach (\is_array($bundle['agents'] ?? null) ? $bundle['agents'] : [] as $a) {
            foreach (\is_array($a['ua_tokens'] ?? null) ? $a['ua_tokens'] : [] as $tok) {
                $tl = strtolower((string) $tok);
                if ($tl !== '' && str_contains($uaLc, $tl) && \strlen($tl) > $best) {
                    $best         = \strlen($tl);
                    $slug         = (string) ($a['slug'] ?? '');
                    $cat          = (string) ($a['category'] ?? '');
                    $behaviors    = \is_array($a['behaviors'] ?? null) ? array_values(array_map('strval', $a['behaviors'])) : [];
                    $matchedCidrs = \is_array($a['cidrs'] ?? null) ? $a['cidrs'] : [];
                }
            }
        }
        $verified = false;
        $spoof    = false;
        if ($slug !== '' && $matchedCidrs !== []) {
            [$ip, $trustworthy] = $this->visitorIp($server);
            foreach ($matchedCidrs as $cidr) {
                if ($this->ipInCidr($ip, (string) $cidr)) {
                    $verified = true;
                    break;
                }
            }
            // Definitively refuted, not merely unconfirmed (as goagent in the
            // server): the operator publishes ranges FOR THIS ADDRESS FAMILY and
            // the source is outside all of them, so the UA is a lie. Without the
            // family check an IPv6 Googlebot would be accused because only its
            // IPv4 ranges are known. Anything we cannot check (no ranges, other
            // family, no parseable address) stays unsigned, never spoof — and an
            // address that may be a proxy's cannot be checked.
            $spoof = $trustworthy && !$verified && $this->hasSameFamily($matchedCidrs, $ip);
        }
        return [$slug, $cat, $verified, $behaviors, $spoof];
    }

    /**
     * The decisive rule (first match wins), or null for none. A per-visitor
     * throttle alone counts as the decision when nothing else matched — as
     * Evaluate in the server.
     *
     * @param array<int,array<string,mixed>> $rules
     * @param array<int,string>              $behaviors
     * @param array<string,mixed>            $facts ip, ua, server (request facts)
     * @return array<string,mixed>|null
     */
    private function evaluate(array $rules, string $slug, string $category, bool $verified, string $path, string $method, array $behaviors = [], bool $spoof = false, array $facts = []): ?array
    {
        return $this->evaluateDecision($rules, $slug, $category, $verified, $path, $method, $behaviors, $spoof, $facts)['rule'];
    }

    /**
     * Mirrors Evaluate in api/core/agentpolicy/policy.go. First match wins,
     * EXCEPT a throttle — with rate_limit.key (per visitor, SIL-2765) or
     * without (per agent, SIL-2808): it is not terminal but collected, and
     * evaluation continues — otherwise a throttle under its limit meant
     * "allow" and a later deny (a blocked User-Agent on POST /wp-login.php)
     * never fired. 'rule' is the first other matching rule, or the first
     * collected throttle when nothing else matched; 'index' its 0-based
     * position (-1 for none); 'throttles' every collected per-visitor throttle
     * and 'agent_throttles' every collected throttle without key, in order as
     * [rule index, rate_limit] (sdks/testvectors/agent_rate.json).
     *
     * @param array<int,mixed>    $rules
     * @param array<int,string>   $behaviors
     * @param array<string,mixed> $facts
     * @return array{rule:array<string,mixed>|null,index:int,throttles:array<int,array{0:int,1:array<string,mixed>}>,agent_throttles:array<int,array{0:int,1:mixed}>}
     */
    private function evaluateDecision(array $rules, string $slug, string $category, bool $verified, string $path, string $method, array $behaviors = [], bool $spoof = false, array $facts = []): array
    {
        $throttles = [];
        $agents    = [];
        $first     = null;
        $firstIdx  = -1;
        foreach (array_values($rules) as $i => $rule) {
            if (!\is_array($rule)) {
                continue;
            }
            if (!$this->matchApplies(\is_array($rule['match'] ?? null) ? $rule['match'] : [], $slug, $category, $verified, $behaviors, $spoof, $facts)) {
                continue;
            }
            if (!$this->pathMatches((string) ($rule['path_pattern'] ?? ''), $path)) {
                continue;
            }
            if (!$this->methodMatches(\is_array($rule['methods'] ?? null) ? $rule['methods'] : [], $method)) {
                continue;
            }
            if (($rule['action'] ?? '') === 'throttle') {
                if (self::hasVisitorRate($rule)) {
                    $throttles[] = [$i, $rule['rate_limit']];
                } else {
                    $agents[] = [$i, $rule['rate_limit'] ?? null];
                }
                if ($first === null) {
                    $first    = $rule;
                    $firstIdx = $i;
                }
                continue;
            }
            return ['rule' => $rule, 'index' => $i, 'throttles' => $throttles, 'agent_throttles' => $agents];
        }
        return ['rule' => $first, 'index' => $firstIdx, 'throttles' => $throttles, 'agent_throttles' => $agents];
    }

    /**
     * A throttle rule with a per-visitor key — HasVisitorRate in the server.
     *
     * @param array<string,mixed> $rule
     */
    private static function hasVisitorRate(array $rule): bool
    {
        return ($rule['action'] ?? '') === 'throttle'
            && \is_array($rule['rate_limit'] ?? null)
            && (string) ($rule['rate_limit']['key'] ?? '') !== '';
    }

    /**
     * Mirrors matchApplies in api/core/agentpolicy/policy.go: agent_category hits
     * the legacy category OR any behaviour of the agent, compared exactly
     * (case-sensitive, as the server does); spoof hits only a definitively
     * refuted identity (see identify).
     *
     * The managed request conditions ip, user_agent and header (SIL-552,
     * SIL-2799) read $facts: 'ip' the visitor address (as goagent's clientIP:
     * X-Forwarded-For only behind a trusted proxy), 'ua' the User-Agent,
     * 'server' the $_SERVER array for headers. Without a fact they never match.
     *
     * @param array<string,mixed> $match
     * @param array<int,string>   $behaviors
     * @param array<string,mixed> $facts
     */
    private function matchApplies(array $match, string $slug, string $category, bool $verified, array $behaviors = [], bool $spoof = false, array $facts = []): bool
    {
        return match ((string) ($match['type'] ?? '')) {
            'ip'             => $this->ipListMatches((string) ($match['value'] ?? ''), (string) ($facts['ip'] ?? '')),
            'user_agent'     => self::userAgentMatches((string) ($match['value'] ?? ''), (string) ($facts['ua'] ?? '')),
            'header'         => self::headerMatches((string) ($match['value'] ?? ''), \is_array($facts['server'] ?? null) ? $facts['server'] : null),
            'any'            => $slug !== '', // SIL-1455: any und unsigned meinen Agenten. Ohne Agentenidentität (Browser, unbekannter Client) greifen sie nicht, wie im Server.
            'agent_slug'     => $slug !== '' && $slug === (string) ($match['value'] ?? ''),
            'agent_category' => $this->categoryMatches((string) ($match['value'] ?? ''), $category, $behaviors),
            'unsigned'       => $slug !== '' && !$verified,
            'spoof'          => $spoof,
            default          => false,
        };
    }

    /** @param array<int,string> $behaviors */
    private function categoryMatches(string $value, string $category, array $behaviors): bool
    {
        if ($category !== '' && $category === $value) {
            return true;
        }
        foreach ($behaviors as $b) {
            if ($b !== '' && $b === $value) {
                return true;
            }
        }
        return false;
    }

    private function pathMatches(string $pattern, string $path): bool
    {
        if ($pattern === '' || $pattern === '*') {
            return true;
        }
        if (str_ends_with($pattern, '*')) {
            return str_starts_with($path, substr($pattern, 0, -1));
        }
        return $path === $pattern;
    }

    /** @param array<int,string> $methods */
    private function methodMatches(array $methods, string $method): bool
    {
        if ($methods === []) {
            return true;
        }
        $m = strtoupper(trim($method));
        foreach ($methods as $allowed) {
            if (strtoupper(trim((string) $allowed)) === $m) {
                return true;
            }
        }
        return false;
    }

    /**
     * Fixed-window throttle counter backed by cache files. Best-effort.
     *
     * @param array{requests?:int,window_sec?:int} $rl
     * @return array{0:bool,1:int} [allowed, retryAfterSeconds]
     */
    private function throttleOk(string $key, array $rl): array
    {
        $requests = (int) ($rl['requests'] ?? 0);
        $window   = (int) ($rl['window_sec'] ?? 0);
        if ($requests <= 0 || $window <= 0) {
            return [true, 0];
        }
        $now    = $this->now();
        $bucket = intdiv($now, $window);
        // SIL-2881: im privaten Zählerverzeichnis je Fenster (aufgeräumt), nicht
        // mehr als vorhersagbare Datei im Cache-Verzeichnis, die nie gelöscht wurde.
        $count  = $this->incrementWindowCounter('thr_' . md5($key), $window, $bucket, $now);
        if ($count !== null && $count > $requests) {
            $retry = (($bucket + 1) * $window) - $now;
            return [false, $retry < 1 ? 1 : $retry];
        }
        return [true, 0];
    }

    // --- managed request conditions (SIL-552, SIL-2799) -------------------

    /**
     * ipMatches in the server: the address lies in any IP or CIDR of the
     * comma-separated list. IPv4-mapped IPv6 counts as IPv4 on both sides.
     */
    private function ipListMatches(string $list, string $ip): bool
    {
        $bin = self::ipBytes($ip);
        if ($bin === null) {
            return false;
        }
        $addr = (string) inet_ntop($bin);
        foreach (explode(',', $list) as $part) {
            $part = trim($part);
            if ($part === '') {
                continue;
            }
            if (!str_contains($part, '/')) {
                $other = self::ipBytes($part);
                if ($other !== null && $other === $bin) {
                    return true;
                }
                continue;
            }
            [$subnet, $bits] = explode('/', $part, 2);
            $net = self::ipBytes($subnet);
            if ($net === null || !ctype_digit($bits)) {
                continue;
            }
            if ($this->ipInCidr($addr, inet_ntop($net) . '/' . $bits)) {
                return true;
            }
        }
        return false;
    }

    /** user_agent: case-insensitive substring, an empty value never matches. */
    private static function userAgentMatches(string $value, string $ua): bool
    {
        $v = trim($value);
        return $v !== '' && str_contains(strtolower($ua), strtolower($v));
    }

    /**
     * header: "Name" = present and non-empty, "Name=value" = equal ignoring
     * case and surrounding space (headerMatches in the server). Headers come
     * from $_SERVER (HTTP_X_FOO; Content-Type/-Length without prefix).
     *
     * @param array<string,mixed>|null $server
     */
    private static function headerMatches(string $value, ?array $server): bool
    {
        if ($server === null) {
            return false;
        }
        $parts = explode('=', $value, 2);
        $name  = trim($parts[0]);
        if ($name === '') {
            return false;
        }
        $key = strtoupper(str_replace('-', '_', $name));
        $raw = $server['HTTP_' . $key] ?? (\in_array($key, ['CONTENT_TYPE', 'CONTENT_LENGTH'], true) ? ($server[$key] ?? '') : '');
        $got = trim(\is_scalar($raw) ? (string) $raw : '');
        if (\count($parts) === 1) {
            return $got !== '';
        }
        return strcasecmp($got, trim($parts[1])) === 0;
    }

    // --- per-visitor throttling (plan/234 I3, SIL-2799) ---------------------

    /**
     * Counts the request against every collected per-visitor throttle and
     * reports whether any is over its limit, with the longest Retry-After —
     * countVisitorThrottles in goagent. Fail-open throughout: not capable (no
     * trustworthy visitor address, switched off), no valid address, an
     * address that is one of our own trusted proxies, an unknown key — never
     * a shared bucket.
     *
     * The counter belongs to the rule's identity ($ruleIds, visitorRuleIds),
     * not its position (SIL-2883, like goagent since SIL-2805).
     *
     * @param array<int,array{0:int,1:array<string,mixed>}> $throttles
     * @param array<string,mixed>                           $server
     * @param array<int,string>                             $ruleIds
     * @return array{0:bool,1:int} [over, retryAfterSeconds]
     */
    private function countVisitorThrottles(array $throttles, array $server, string $path, array $ruleIds = []): array
    {
        if ($throttles === [] || !$this->visitorRateCapable()) {
            return [false, 0];
        }
        [$ip, $trustworthy] = $this->visitorIp($server);
        $ip = trim($ip);
        if (!$trustworthy || self::ipBytes($ip) === null || $this->isTrustedProxy(self::normalizeIp($ip))) {
            return [false, 0];
        }
        $now   = $this->now();
        $over  = false;
        $retry = 0;
        foreach ($throttles as [$index, $rl]) {
            $bucket = self::visitorBucket((string) ($rl['key'] ?? ''), $ip, $path);
            if ($bucket === null) {
                continue;
            }
            $ruleId = $ruleIds[$index] ?? ('i' . $index);
            $key    = $ruleId . '|' . $bucket;
            if (($rl['key'] ?? '') === 'ip_path') {
                $key = $this->visitorPathKey($ruleId, (string) self::visitorBucket('ip', $ip, $path), $key, (int) ($rl['window_sec'] ?? 0), $now);
            }
            [$ok, $r] = $this->visitorAllow($key, (int) ($rl['requests'] ?? 0), (int) ($rl['window_sec'] ?? 0), $now);
            if (!$ok) {
                $over  = true;
                $retry = max($retry, $r);
            }
        }
        return [$over, $retry];
    }

    /**
     * The counter key of one ip_path request (SIL-2956). Bis dahin war jeder
     * neue Pfad eine neue Zählerdatei: EINE Adresse mit wechselnden Pfaden
     * (/x1, /x2, …) füllte die MAX_COUNTER_FILES_PER_WINDOW Dateien des
     * Fensters, danach wurde kein neuer Eimer mehr gezählt — auch nicht der
     * Login-Zähler anderer Besucher oder ihr eigener (fail-open für alle). Jetzt
     * bekommt ein Besucher (Regel + ip-Identität) je Fenster höchstens
     * MAX_PATHS_PER_VISITOR eigene Pfadzähler; jeder weitere neue Pfad zählt in
     * EINEN Überlauf-Zähler dieses Besuchers mit derselben Grenze.
     * "#paths"/"#overflow" an zweiter Stelle kann keine ip-Identität sein.
     */
    private function visitorPathKey(string $ruleId, string $visitor, string $pathKey, int $windowSec, int $now): string
    {
        if ($windowSec <= 0 || $visitor === '') {
            return $pathKey;
        }
        $window = intdiv($now, $windowSec);
        if ($this->windowCounterExists('vr_' . md5($pathKey), $windowSec, $window)) {
            return $pathKey;
        }
        $paths = $this->incrementWindowCounter('vr_' . md5($ruleId . '|#paths|' . $visitor), $windowSec, $window, $now);
        if ($paths !== null && $paths > self::MAX_PATHS_PER_VISITOR) {
            return $ruleId . '|#overflow|' . $visitor;
        }
        return $pathKey;
    }

    /** Whether the counter $name of this window exists (APCu or file), without counting. */
    private function windowCounterExists(string $name, int $windowSec, int $window): bool
    {
        if (\function_exists('apcu_enabled') && apcu_enabled()
            && apcu_exists('silentshield_' . $name . '_' . $windowSec . '_' . $window)) {
            return true;
        }
        $root = $this->counterRoot();
        if ($root === null) {
            return false;
        }
        $file = $root . '/w' . $windowSec . '_' . $window . '/' . $name;
        clearstatcache(true, $file);
        return is_file($file) && !is_link($file);
    }

    /**
     * The canonical per-visitor bucket — VisitorBucket in the server, fixed by
     * sdks/testvectors/visitor_rate.json:
     *   ip        → "203.0.113.7" / "2001:db8::/64" (IPv6 always per /64)
     *   ip_prefix → "203.0.113.0/24" / "2001:db8:1:2::/64"
     *   ip_path   → the ip identity + "|" + path
     * null = nothing to count by (invalid address, unknown key) → no throttle.
     */
    private static function visitorBucket(string $key, string $ip, string $path): ?string
    {
        $bin = self::ipBytes($ip);
        if ($bin === null) {
            return null;
        }
        $v4 = \strlen($bin) === 4;
        switch ($key) {
            case 'ip':
            case 'ip_path':
                $id = $v4 ? (string) inet_ntop($bin) : self::formatIpv6(self::maskBytes($bin, self::IPV6_PREFIX_BITS)) . '/' . self::IPV6_PREFIX_BITS;
                return $key === 'ip_path' ? $id . '|' . $path : $id;
            case 'ip_prefix':
                $bits = $v4 ? self::IPV4_PREFIX_BITS : self::IPV6_PREFIX_BITS;
                $net  = self::maskBytes($bin, $bits);
                return ($v4 ? (string) inet_ntop($net) : self::formatIpv6($net)) . '/' . $bits;
        }
        return null;
    }

    /**
     * Packed address bytes, IPv4-mapped IPv6 unmapped to 4 bytes and a zone
     * (%eth0) dropped; null when it does not parse.
     */
    private static function ipBytes(string $ip): ?string
    {
        $ip = trim($ip);
        if (($pct = strpos($ip, '%')) !== false) {
            $ip = substr($ip, 0, $pct);
        }
        if ($ip === '') {
            return null;
        }
        $bin = @inet_pton($ip);
        if ($bin === false) {
            return null;
        }
        if (\strlen($bin) === 16 && strncmp($bin, str_repeat("\0", 10) . "\xff\xff", 12) === 0) {
            return substr($bin, 12);
        }
        return $bin;
    }

    /** Zeroes every bit after the first $bits. */
    private static function maskBytes(string $bin, int $bits): string
    {
        $out = '';
        $len = \strlen($bin);
        for ($i = 0; $i < $len; $i++) {
            $keep = max(0, min(8, $bits - $i * 8));
            $out .= \chr(\ord($bin[$i]) & ((0xff << (8 - $keep)) & 0xff));
        }
        return $out;
    }

    /**
     * RFC 5952 text of a 16-byte address, exactly as Go's netip prints it
     * (lowercase, no leading zeros, the longest run of ≥ 2 zero groups — the
     * first on a tie — as "::", never dotted IPv4). inet_ntop is not used: its
     * output differs between platforms (e.g. "::a.b.c.d").
     */
    private static function formatIpv6(string $bin): string
    {
        $groups = array_values(unpack('n8', $bin));
        $bestStart = -1;
        $bestLen   = 0;
        for ($i = 0; $i < 8; $i++) {
            if ($groups[$i] !== 0) {
                continue;
            }
            $j = $i;
            while ($j < 8 && $groups[$j] === 0) {
                $j++;
            }
            if ($j - $i > $bestLen) {
                $bestStart = $i;
                $bestLen   = $j - $i;
            }
            $i = $j;
        }
        $hex = array_map(static fn (int $g): string => dechex($g), $groups);
        if ($bestLen < 2) {
            return implode(':', $hex);
        }
        $head = implode(':', \array_slice($hex, 0, $bestStart));
        $tail = implode(':', \array_slice($hex, $bestStart + $bestLen));
        return $head . '::' . $tail;
    }

    /**
     * Fixed-window counter for one bucket: window = floor(now / window_sec);
     * the (requests+1)-th request in the same window is over, Retry-After =
     * seconds to the window end (≥ 1). Invalid limits never throttle. APCu
     * when available (shared by all PHP-FPM workers, atomic), else a locked
     * file in the private counter directory. Best-effort: a storage error lets
     * the request pass.
     *
     * @return array{0:bool,1:int} [allowed, retryAfterSeconds]
     */
    private function visitorAllow(string $key, int $limit, int $windowSec, int $now): array
    {
        if ($limit <= 0 || $windowSec <= 0 || $key === '') {
            return [true, 0];
        }
        $window = intdiv($now, $windowSec);
        $ends   = ($window + 1) * $windowSec;
        $count  = $this->incrementWindowCounter('vr_' . md5($key), $windowSec, $window, $now);
        if ($count === null || $count <= $limit) {
            return [true, 0];
        }
        return [false, max(1, $ends - $now)];
    }

    /**
     * Rule identities for the per-visitor counters — visitorRuleIDs in goagent
     * (SIL-2805, here SIL-2883). Before, the counter hung on the rule index: a
     * bundle change that added a rule in front shifted every throttle by one,
     * it restarted at zero (one window too generous) and a new rule at the old
     * position inherited foreign counts. The identity is what defines the
     * bucket: condition, path, methods and the visitor key — deliberately NOT
     * limit and window, so tuning a number keeps the counter. Identical rules
     * get a running number, otherwise one request counted twice into one
     * counter.
     *
     * @param array<int|string,mixed> $rules
     * @return array<int,string> index => identity
     */
    private static function visitorRuleIds(array $rules): array
    {
        $ids  = [];
        $seen = [];
        foreach (array_values($rules) as $i => $rule) {
            $rule    = \is_array($rule) ? $rule : [];
            $match   = \is_array($rule['match'] ?? null) ? $rule['match'] : [];
            $methods = \is_array($rule['methods'] ?? null) ? array_map('strval', array_values($rule['methods'])) : [];
            $rl      = \is_array($rule['rate_limit'] ?? null) ? $rule['rate_limit'] : [];
            $raw     = json_encode([
                'm' => ['type' => (string) ($match['type'] ?? ''), 'value' => (string) ($match['value'] ?? '')],
                'p' => (string) ($rule['path_pattern'] ?? ''),
                'v' => $methods,
                'k' => (string) ($rl['key'] ?? ''),
            ]);
            $id = substr(hash('sha256', $raw === false ? 'i' . $i : $raw), 0, 16);
            $seen[$id] = ($seen[$id] ?? 0) + 1;
            if ($seen[$id] > 1) {
                $id .= '#' . $seen[$id];
            }
            $ids[$i] = $id;
        }
        return $ids;
    }

    /**
     * Increments the counter $name for one fixed window and returns it, or null
     * when no storage worked (the caller lets the request pass).
     *
     * Without APCu (SIL-2881) the counter is a file in
     * <cache_dir>/silentshield_counters/w<window_sec>_<window>/: the root is a
     * private directory (0700, own owner, no symlink), a symlink in place of a
     * counter file is refused (O_NOFOLLOW is not available in PHP, so the link
     * is checked and new files are created exclusively with 'x'), each window
     * directory holds at most MAX_COUNTER_FILES_PER_WINDOW files, and ended
     * windows are removed as whole directories when a new window starts —
     * no glob over every file on the request path any more.
     */
    private function incrementWindowCounter(string $name, int $windowSec, int $window, int $now): ?int
    {
        $ends = ($window + 1) * $windowSec;
        if (\function_exists('apcu_enabled') && apcu_enabled()) {
            $key = 'silentshield_' . $name . '_' . $windowSec . '_' . $window;
            $ttl = max(1, $ends - $now);
            apcu_add($key, 0, $ttl);
            $n = apcu_inc($key, 1, $ok, $ttl);
            if (\is_int($n) && $ok !== false) {
                return $n;
            }
        }
        $dir = $this->windowDir($windowSec, $window, $now);
        if ($dir === null) {
            return null;
        }
        $file = $dir . '/' . $name;
        clearstatcache(true, $file);
        if (is_link($file)) {
            return null;
        }
        $fh = false;
        if (!file_exists($file)) {
            if (!$this->reserveCounterFile($dir)) {
                return null; // Obergrenze erreicht → nicht zählen (fail-open)
            }
            // 'x' legt exklusiv an und folgt keinem Symlink (O_CREAT|O_EXCL).
            $fh = @fopen($file, 'x+');
        }
        if ($fh === false) {
            clearstatcache(true, $file);
            if (is_link($file)) {
                return null;
            }
            $fh = @fopen($file, 'r+');
        }
        if ($fh === false) {
            return null;
        }
        try {
            if (!flock($fh, LOCK_EX)) {
                return null;
            }
            $n = (int) stream_get_contents($fh) + 1;
            ftruncate($fh, 0);
            rewind($fh);
            fwrite($fh, (string) $n);
            fflush($fh);
            flock($fh, LOCK_UN);
        } finally {
            fclose($fh);
        }
        return $n;
    }

    /**
     * The directory of one window, created on first use. Creating it sweeps
     * every ended window — at most once per window, not per request.
     */
    private function windowDir(int $windowSec, int $window, int $now): ?string
    {
        $root = $this->counterRoot();
        if ($root === null) {
            return null;
        }
        $dir = $root . '/w' . $windowSec . '_' . $window;
        clearstatcache(true, $dir);
        if (is_link($dir)) {
            return null;
        }
        if (!is_dir($dir)) {
            if (@mkdir($dir, 0700)) {
                $this->sweepCounterWindows($root, $now);
            }
            clearstatcache(true, $dir);
            if (is_link($dir) || !is_dir($dir)) {
                return null;
            }
        }
        return $dir;
    }

    /** Counts one more file in the window directory; false at the bound. */
    private function reserveCounterFile(string $dir): bool
    {
        $file = $dir . '/.files';
        clearstatcache(true, $file);
        if (is_link($file)) {
            return false;
        }
        $fh = @fopen($file, 'c+');
        if ($fh === false) {
            return false;
        }
        try {
            if (!flock($fh, LOCK_EX)) {
                return false;
            }
            $n = (int) stream_get_contents($fh);
            if ($n >= self::MAX_COUNTER_FILES_PER_WINDOW) {
                flock($fh, LOCK_UN);
                return false;
            }
            ftruncate($fh, 0);
            rewind($fh);
            fwrite($fh, (string) ($n + 1));
            fflush($fh);
            flock($fh, LOCK_UN);
            return true;
        } finally {
            fclose($fh);
        }
    }

    /** Removes every window directory whose window has ended. */
    private function sweepCounterWindows(string $root, int $now): void
    {
        foreach (@scandir($root) ?: [] as $entry) {
            if (!preg_match('/^w(\d+)_(\d+)$/', $entry, $m)) {
                continue;
            }
            if (((int) $m[2] + 1) * (int) $m[1] > $now) {
                continue;
            }
            $dir = $root . '/' . $entry;
            if (is_link($dir)) {
                @unlink($dir);
                continue;
            }
            foreach (@scandir($dir) ?: [] as $f) {
                if ($f !== '.' && $f !== '..') {
                    @unlink($dir . '/' . $f);
                }
            }
            @rmdir($dir);
        }
    }

    /** The private counter root, or null when it cannot be made private. */
    private function counterRoot(): ?string
    {
        if ($this->counterRoot === null) {
            $root = $this->cacheDir . '/' . self::COUNTER_DIR;
            $this->counterRoot = $this->cacheReady() && self::ensurePrivateDir($root) ? $root : '';
        }
        return $this->counterRoot === '' ? null : $this->counterRoot;
    }

    /**
     * Whether the cache dir may be used. An explicit cache_dir is the
     * operator's choice and used as before; the default directory must be
     * private (ensurePrivateDir). If a neighbour planted it (symlink, foreign
     * owner), the enforcer pauses — fail-open, one log line per request — and
     * never reads a bundle from there.
     */
    private function cacheReady(): bool
    {
        if ($this->cacheDirUsable === null) {
            $this->cacheDirUsable = !$this->defaultCacheDir || self::ensurePrivateDir($this->cacheDir);
            if (!$this->cacheDirUsable) {
                error_log('SilentShield Enforcer: cache directory ' . $this->cacheDir
                    . ' is not private (symlink, foreign owner or open permissions); enforcement paused.'
                    . ' Set the cache_dir option to a directory only this site can write.');
            }
        }
        return $this->cacheDirUsable;
    }

    /**
     * <system temp>/silentshield-<user>: one directory per system user — the
     * same one the Client uses (SIL-2892), so both share one private place.
     */
    private static function defaultCacheDirPath(): string
    {
        return Client::privateCacheDirPath();
    }

    /** See Client::ensurePrivateDir (one implementation for both). */
    private static function ensurePrivateDir(string $dir): bool
    {
        return Client::ensurePrivateDir($dir);
    }

    private function now(): int
    {
        return $this->clock !== null ? (int) ($this->clock)() : time();
    }

    // --- helpers ------------------------------------------------------------

    /** @return array<mixed>|null */
    private function readCache(string $file, int $ttl): ?array
    {
        $mtime = @filemtime($file);
        if ($mtime === false || (time() - $mtime) >= $ttl) {
            return null;
        }
        $raw = @file_get_contents($file);
        if ($raw === false) {
            return null;
        }
        $data = json_decode($raw, true);
        return \is_array($data) ? $data : null;
    }

    /** @param array<int,string> $headers */
    private function httpGet(string $url, array $headers): ?string
    {
        $ch = curl_init($url);
        if ($ch === false) {
            return null;
        }
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT        => $this->timeout,
            CURLOPT_HTTPHEADER     => $headers,
            CURLOPT_SSL_VERIFYPEER => !$this->insecure,
            CURLOPT_SSL_VERIFYHOST => $this->insecure ? 0 : 2,
        ]);
        $body   = curl_exec($ch);
        $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        curl_close($ch);
        if (!\is_string($body) || $status !== 200) {
            return null;
        }
        return $body;
    }

    /**
     * Fire-and-forget POST for a block report. Best-effort — return value and any
     * error are ignored.
     *
     * @param array<int,string> $headers
     */
    private function httpPost(string $url, array $headers, string $body): void
    {
        $ch = curl_init($url);
        if ($ch === false) {
            return;
        }
        curl_setopt_array($ch, [
            CURLOPT_POST           => true,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT        => $this->timeout,
            CURLOPT_HTTPHEADER     => $headers,
            CURLOPT_POSTFIELDS     => $body,
            CURLOPT_SSL_VERIFYPEER => !$this->insecure,
            CURLOPT_SSL_VERIFYHOST => $this->insecure ? 0 : 2,
        ]);
        @curl_exec($ch);
        curl_close($ch);
    }

    /**
     * The path a block report carries (SIL-602): without the opt-in the bare
     * path, with send_full_uri path + query. The fragment is never sent.
     *
     * @param array<string,mixed> $server
     */
    private function reportPath(array $server): string
    {
        $path = $this->requestPath($server);
        if (!$this->sendFullUri) {
            return $path;
        }
        $query = parse_url(isset($server['REQUEST_URI']) ? (string) $server['REQUEST_URI'] : '/', PHP_URL_QUERY);
        if (!\is_string($query) || $query === '') {
            return $path;
        }
        return substr($path . '?' . $query, 0, self::FULL_URI_MAX);
    }

    /** @param array<string,mixed> $server */
    private function requestPath(array $server): string
    {
        $uri  = isset($server['REQUEST_URI']) ? (string) $server['REQUEST_URI'] : '/';
        $path = parse_url($uri, PHP_URL_PATH);
        return (\is_string($path) && $path !== '') ? $path : '/';
    }

    private function ipInCidr(string $ip, string $cidr): bool
    {
        if ($ip === '' || !str_contains($cidr, '/')) {
            return false;
        }
        [$subnet, $bitsStr] = explode('/', $cidr, 2);
        $bits    = (int) $bitsStr;
        $ipBin   = @inet_pton($ip);
        $netBin  = @inet_pton($subnet);
        if ($ipBin === false || $netBin === false || \strlen($ipBin) !== \strlen($netBin)) {
            return false;
        }
        $bytes = \strlen($ipBin);
        if ($bits < 0 || $bits > $bytes * 8) {
            return false;
        }
        $full = intdiv($bits, 8);
        if ($full > 0 && strncmp($ipBin, $netBin, $full) !== 0) {
            return false;
        }
        $rem = $bits % 8;
        if ($rem === 0) {
            return true;
        }
        $mask = \chr((0xff << (8 - $rem)) & 0xff);
        return (\ord($ipBin[$full]) & \ord($mask)) === (\ord($netBin[$full]) & \ord($mask));
    }

    /**
     * Whether any published range belongs to the source IP's address family
     * (IPv4 vs IPv6) — hasSameFamily in the server's goagent enforcer. Ranges
     * that do not parse count for neither family, as in the server.
     *
     * @param array<int,mixed> $cidrs
     */
    private function hasSameFamily(array $cidrs, string $ip): bool
    {
        $ipBin = @inet_pton($ip);
        if ($ipBin === false) {
            return false;
        }
        foreach ($cidrs as $cidr) {
            $cidr = (string) $cidr;
            if (!str_contains($cidr, '/')) {
                continue;
            }
            $netBin = @inet_pton(explode('/', $cidr, 2)[0]);
            if ($netBin !== false && \strlen($netBin) === \strlen($ipBin)) {
                return true;
            }
        }
        return false;
    }
}

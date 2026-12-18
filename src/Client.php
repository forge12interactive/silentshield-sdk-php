<?php

declare(strict_types=1);

namespace SilentShield;

/**
 * SilentShield PHP SDK client.
 *
 * One class, two jobs:
 *   1. verify()  — confirm a form submission came from a human (call on submit).
 *   2. observe() — fire-and-forget telemetry about AI-agent / bot traffic
 *                  (call once at bootstrap on every request).
 *
 * Dependency-free: uses only ext-curl and core PHP. No autoloader required —
 * you may `require` this file directly.
 *
 * @see https://silentshield.io
 */
final class Client
{
    /**
     * Base URL for the verify endpoint's host. The full paths are hard-coded
     * per the API contract (verify lives under /v1, telemetry under /api/v1).
     */
    // Die eigene Version, als Kopfzeile bei jedem Ruf mitgeschickt.
    //
    // 🔴 Sie ist die Voraussetzung dafuer, dass das Dashboard einem Kunden
    // sagen kann „Ihre Einbindung ist veraltet". Ohne sie sieht der Dienst nur
    // Anfragen, aber nie, WOMIT sie gestellt wurden.
    public const VERSION = '1.6.0';

    private const VERIFY_URL         = 'https://api.silentshield.io/v1/verify';
    private const REPORT_BLOCK_URL   = 'https://api.silentshield.io/api/v1/captcha/report-block';
    private const TELEMETRY_URL      = 'https://api.silentshield.io/api/v1/agent/telemetry';
    private const BOT_DIRECTORY_URL  = 'https://api.silentshield.io/api/v1/agent/bot-directory';

    /**
     * SIL-2569: Ist die Konstante SILENTSHIELD_SDK_OFFLINE_TESTS mit true
     * definiert (nur tests/bootstrap.php tut das), zeigen alle Standardadressen
     * auf diese nicht erreichbare Adresse statt auf api.silentshield.io. Ein Test,
     * der versehentlich ohne eigene Adresse sendet (etwa bei einer Gegenprobe),
     * geht damit nie ins Netz. Der Wert ist fest: die Konstante kann nichts
     * umleiten, nur abschalten.
     */
    private const OFFLINE_TEST_BASE  = 'https://127.0.0.1:9';

    /**
     * Minimum confidence required on top of a "human" verdict. Zero: the verdict
     * is trusted on its own.
     *
     * This was 0.7, and it quietly overrode the site owner's own setting. The
     * service decides human-or-not against the bot threshold configured in their
     * dashboard — 0.30 by default — and then reports the score as `confidence`.
     * A second threshold here rejected the whole band in between: measured on
     * production, a submission scored 0.345, came back ok with verdict "human",
     * was recorded by the service as a passed check, and this client still
     * answered "not human", so the site turned a real visitor away.
     */
    private const HUMAN_CONFIDENCE_THRESHOLD = 0.0;

    /**
     * Why the last verify() answered false. Read it with lastFailure().
     *
     * verify() returns a bool, and a bool cannot distinguish "the service
     * judged this a bot" from "we never got an answer". That difference is not
     * academic: when a site's monthly quota runs out the service answers 429,
     * this client fails secure, and every REAL visitor is turned away as if
     * they were a bot — on a site whose owner sees nothing but "bot check
     * failed" and reasonably blames the bot detection.
     *
     * verify() keeps its meaning (fail-secure). These constants only let you
     * see the reason and decide for yourself — see the README for the
     * recommended handling of FAILURE_QUOTA_EXCEEDED.
     */
    public const FAILURE_NONE           = '';                // verify() returned true
    public const FAILURE_BOT            = 'bot';             // answered, not human (also any non-2xx except 401/429 that carries a verdict) — the intended case
    public const FAILURE_QUOTA_EXCEEDED = 'quota_exceeded';  // 429, monthly quota used up
    public const FAILURE_RATE_LIMITED   = 'rate_limited';    // 429, short-lived
    public const FAILURE_AUTH           = 'auth';            // 401, or 403 from the key check: YOUR key was refused, not the visitor
    public const FAILURE_HTTP           = 'http';            // any 5xx, or any other non-2xx without a verdict
    public const FAILURE_TRANSPORT      = 'transport';       // no answer at all
    public const FAILURE_MALFORMED      = 'malformed';       // answer we could not read
    public const FAILURE_NO_NONCE       = 'no_nonce';        // verifyRequest(): the request carried no nonce — never fail-open

    /** The form field the widget fills with the nonce. */
    public const NONCE_FIELD = 'behavior_nonce';

    /** Largest JSON body verifyRequest() reads from php://input to find the nonce. */
    private const MAX_JSON_BODY = 1048576;

    /** @var string One of the FAILURE_* constants; set by every verify() call. */
    private string $lastFailure = self::FAILURE_NONE;

    /**
     * Error codes of the key check (api_key_guard) that a 403 can carry. Any
     * 401 counts as FAILURE_AUTH regardless of its body.
     */
    private const AUTH_ERROR_CODES = [
        'missing_api_key',
        'invalid_api_key',
        'api_key_inactive',
        'api_key_expired',
        'account_suspended',
    ];

    /** @var string[] FAILURE_* reasons on which verify() fails open. Empty by default. */
    private array $failOpenOn = [];

    /** @var bool True when the last verify() returned true only because of fail_open_on. */
    private bool $lastFailedOpen = false;

    /**
     * Why the last verify() returned true WITHOUT a check (SIL-2731). Read it
     * with lastUnprotected() / lastUnprotectedReason(). The same reason strings
     * as Result.Reason in the Go SDK and result.reason in the Node SDK.
     */
    public const UNPROTECTED_NONE              = '';
    public const UNPROTECTED_QUOTA_EXHAUSTED   = 'QUOTA_EXHAUSTED_UNCHECKED'; // account over its monthly quota, let through unchecked
    public const UNPROTECTED_PROTECTION_PAUSED = 'PROTECTION_PAUSED';         // protection paused (no plan after the trial): nothing is blocked
    public const UNPROTECTED_FAIL_OPEN         = 'UNVERIFIED_FAIL_OPEN';      // a failure waved through by fail_open_on

    /** Header and values the service sets on a verify answer it did not check. */
    private const PROTECTION_HEADER       = 'x-silentshield-protection';
    private const PROTECTION_QUOTA_VALUE  = 'suspended-quota';
    private const PROTECTION_PAUSED_VALUE = 'paused-plan';

    /** @var string One of the UNPROTECTED_* constants; set by every verify() call. */
    private string $lastUnprotectedReason = self::UNPROTECTED_NONE;

    /** @var int|null HTTP status of the last verify() answer; null without an answer. */
    private ?int $lastHttpStatus = null;

    /** @var int|null Seconds until the quota resets, from Retry-After. Null when unknown. */
    private ?int $lastRetryAfter = null;

    /** Bot-directory cache time-to-live in seconds (~24h). */
    private const DIRECTORY_CACHE_TTL = 86400;

    /**
     * Embedded fallback list of known AI-agent User-Agent tokens.
     * Used when the live bot-directory cannot be fetched/cached.
     *
     * @var string[]
     */
    private const FALLBACK_UA_TOKENS = [
        'GPTBot',
        'OAI-SearchBot',
        'ChatGPT-User',
        'ClaudeBot',
        'Claude-User',
        'PerplexityBot',
        'Perplexity-User',
        'Bingbot',
        'Applebot',
        'Amazonbot',
        'CCBot',
        'Bytespider',
        'meta-externalagent',
        'Google-Agent',
    ];

    /** @var string SilentShield API key. */
    private string $apiKey;

    /** @var int Total cURL timeout for the (blocking) verify call, seconds. */
    private int $verifyTimeout;

    /** @var int Total cURL timeout for the fire-and-forget observe call, seconds. */
    private int $observeTimeout;

    /** @var bool When true, verify() bypasses TLS peer verification (dev only). */
    private bool $insecure;

    /** @var string Directory used to cache the bot directory and the plan-notice marker. */
    private string $cacheDir;

    /** @var bool No cache_dir given: the private default directory (SIL-2892). */
    private bool $defaultCacheDir;

    /** @var bool|null Whether the cache dir may be used (checked once, lazily). */
    private ?bool $cacheDirUsable = null;

    /** @var string[]|null Lazily-resolved list of known agent UA tokens. */
    private ?array $agentTokens = null;

    /** Telemetry answer header and value for "plan lacks observation" (plan/140). */
    private const AGENT_STATUS_HEADER     = 'X-SilentShield-Agent-Status';
    private const AGENT_STATUS_NOT_IN_PLAN = 'not_in_plan';

    /** At most one plan notice per day and cache directory. */
    private const PLAN_NOTICE_INTERVAL = 86400;

    /** @var bool Plan notice already handled in this process. */
    private bool $planNoticeLogged = false;

    /** @var bool observe() reports path + query string (SIL-602, opt-in). */
    private bool $sendFullUri;

    /** @var array<int,string> trusted_proxies as parsed CIDRs (SIL-1726). */
    private array $trustedProxies;

    /** @var bool REMOTE_ADDR is the visitor (SIL-1726). */
    private bool $directConnection;

    /** @var string Signiergeheimnis fuer reportBlock (plan/222 Ink. 4); '' = unsigniert. */
    private string $signingSecret;

    /** @var string Verify-Adresse (SIL-2554): Standard VERIFY_URL, per `verify_url` ersetzbar. */
    private string $verifyUrl;

    /** @var string Adresse der Sperrmeldung: Standard REPORT_BLOCK_URL, per `report_block_url` ersetzbar. */
    private string $reportBlockUrl;

    /** @var string Telemetrie-Adresse fuer observe(): Standard TELEMETRY_URL, per `observe_url` ersetzbar. */
    private string $observeUrl;

    /** @var string Adresse des Bot-Verzeichnisses: Standard BOT_DIRECTORY_URL, per `directory_url` ersetzbar. */
    private string $directoryUrl;

    /** Kopfzeilen der signierten Vorab-Meldung (plan/222 Ink. 4, SIL-1919). */
    public const HEADER_TIMESTAMP = 'X-SS-Timestamp';
    public const HEADER_NONCE     = 'X-SS-Nonce';
    public const HEADER_SIGNATURE = 'X-SS-Signature';

    /**
     * Obergrenze fuer den gemeldeten Pfad samt Query (SIL-602). Der Dienst
     * schwaerzt E-Mail-Adressen im ganzen String und kuerzt erst danach auf 512
     * Byte. Liegt der Schnitt hier ueber 512 + 254 (laengste zulaessige
     * Adresse), kann keine angeschnittene Adresse der Schwaerzung entgehen.
     */
    private const FULL_URI_MAX = 1024;

    /**
     * @param string $apiKey SilentShield API key.
     * @param array{
     *     verify_timeout?: int,
     *     observe_timeout?: int,
     *     insecure?: bool,
     *     cache_dir?: string,
     *     fail_open_on?: string[],
     *     send_full_uri?: bool,
     *     trusted_proxies?: string[]|string,
     *     direct_connection?: bool,
     *     signing_secret?: string,
     *     verify_url?: string,
     *     report_block_url?: string,
     *     observe_url?: string,
     *     directory_url?: string
     * } $opts Optional configuration overrides. `fail_open_on` lists FAILURE_*
     *     reasons on which verify() returns true instead of false (fail-open).
     *     Default: none — every failure is fail-closed. FAILURE_BOT is ignored.
     *     `send_full_uri` makes observe() report the path WITH its query string
     *     ("/search?q=shoes"). Off by default (data minimisation); the service
     *     stores the query only if the key's "query capture" opt-in is on too.
     *     `trusted_proxies` (CIDRs or IPs of YOUR reverse proxies) and
     *     `direct_connection` say where observe() takes the visitor address
     *     from — as in Enforcer. Without either the sighting carries no address
     *     (REMOTE_ADDR may be your proxy; see observedIp()).
     *     `signing_secret` ("sss_…", from the dashboard) makes reportBlock()
     *     sign every request with HMAC-SHA256 (X-SS-Timestamp, X-SS-Nonce,
     *     X-SS-Signature). Unset: unsigned, as before. Malformed: reportBlock()
     *     sends nothing.
     *     `verify_url` replaces the verify endpoint (full URL, e.g.
     *     "https://api-eu.silentshield.io/v1/verify"), like WithVerifyURL in Go
     *     and verifyUrl in Node. Must be https; plain http is accepted only for
     *     localhost, 127.0.0.1 and [::1] (tests). Anything else throws
     *     \InvalidArgumentException. Empty or unset: the default endpoint.
     *     `report_block_url`, `observe_url` and `directory_url` do the same for
     *     reportBlock(), the observe() telemetry and the bot directory — like
     *     WithReportBlockURL, WithObserveURL and WithDirectoryURL in Go
     *     (reportBlockUrl, observeUrl, directoryUrl in Node). Same rule: https,
     *     http only for loopback; each falls back to its own default endpoint.
     */
    public function __construct(string $apiKey, array $opts = [])
    {
        $this->apiKey         = $apiKey;
        $this->verifyTimeout  = (int) ($opts['verify_timeout']  ?? 5);
        $this->observeTimeout = (int) ($opts['observe_timeout'] ?? 2);
        $this->insecure       = (bool) ($opts['insecure']       ?? false);
        // SIL-2892 (wie SIL-2881 im Enforcer): Standard ist das private
        // Verzeichnis silentshield-<Benutzer> unter dem System-Temp, nicht das
        // gemeinsame /tmp selbst. Dort lagen Bot-Verzeichnis und Planhinweis
        // unter vorhersagbaren Namen: ein Nachbar auf demselben Shared Hosting
        // konnte ein Bot-Verzeichnis unterschieben (welche Agenten erkannt
        // werden) oder per Symlink das Schreiben auf eine fremde Datei lenken.
        $explicitDir           = (string) ($opts['cache_dir'] ?? '');
        $this->defaultCacheDir = $explicitDir === '';
        $this->cacheDir        = $this->defaultCacheDir ? self::privateCacheDirPath() : $explicitDir;
        $this->sendFullUri    = ($opts['send_full_uri'] ?? false) === true;
        // An all-garbage list counts as not configured.
        $this->trustedProxies   = self::parseTrustedProxies($opts['trusted_proxies'] ?? []);
        $this->directConnection = !empty($opts['direct_connection']);
        $this->signingSecret    = (string) ($opts['signing_secret'] ?? '');
        // SIL-2554: eigene Verify-Adresse (EU-Endpunkt, Tests). Eine ungueltige
        // Adresse bricht beim Erzeugen ab, nicht erst still bei der ersten Absendung.
        $verifyUrl       = (string) ($opts['verify_url'] ?? '');
        $this->verifyUrl = $verifyUrl === '' ? self::defaultEndpoint(self::VERIFY_URL) :self::validateEndpointUrl($verifyUrl, 'verify_url');
        // SIL-2554 (Z2): die uebrigen Adressen ebenso — der EU-Endpunkt galt bisher nur
        // fuer verify. Jede faellt einzeln auf ihren Standard zurueck, wie im Go-SDK.
        $this->reportBlockUrl = self::endpointOption($opts, 'report_block_url', self::REPORT_BLOCK_URL);
        $this->observeUrl     = self::endpointOption($opts, 'observe_url', self::TELEMETRY_URL);
        $this->directoryUrl   = self::endpointOption($opts, 'directory_url', self::BOT_DIRECTORY_URL);
        // Ein Bot-Urteil ist kein Fehler und laesst sich nie durchwinken.
        $this->failOpenOn     = array_values(array_filter(
            array_map('strval', (array) ($opts['fail_open_on'] ?? [])),
            static fn (string $r): bool => $r !== self::FAILURE_BOT && $r !== self::FAILURE_NONE
                && $r !== self::FAILURE_NO_NONCE
        ));
    }

    // ---------------------------------------------------------------------
    // VERIFY  (blocking, fail-secure)
    // ---------------------------------------------------------------------

    /**
     * Verify a form submission via its SilentShield nonce.
     *
     * Fail-secure: any transport error, non-2xx status, malformed body, or a
     * verdict that is not a confident "human" returns false.
     *
     * @param string      $nonce   The nonce collected from the submitted form.
     * @param string|null $pageUrl The page the form sits on. Optional; when
     *        omitted it is auto-detected from $_SERVER. Sent so the dashboard
     *        can name a form the server checks but no scan ever found — a
     *        server-to-server verify carries no Referer, so this is the only
     *        way that page reaches the service. Never affects the verdict.
     * @param string|null $formKey The form_key of the form YOUR server is
     *        checking (SIL-2722). Optional. When set, the service binds the
     *        verdict to that form instead of the form the browser named
     *        (where form binding is switched on for your key). Omitted or
     *        empty: the request body is exactly as before, no `form_key`.
     * @return bool True only when the service judged the submitter human — or,
     *     if you opted in with `fail_open_on`, when a listed failure occurred
     *     (then lastFailedOpen() is true and lastFailure() names it).
     */
    public function verify(string $nonce, ?string $pageUrl = null, ?string $formKey = null): bool
    {
        return $this->applyFailOpen($this->verifyStrict($nonce, $pageUrl, $formKey));
    }

    /**
     * The form_key the widget computes for a form marked
     * `data-ss-form="$marker"` (SIL-2867): "f" + cyrb53("m:" + marker),
     * hexadecimal, at most 64 characters — hashKey/identifyForm in
     * api/frontend/src/behavior-captcha/utils/form.js, cyrb53 in
     * api/repositories/detected_form_repository.go. Pass the result to
     * verify() as $formKey; the marker comes from YOUR template, never from
     * the POST. The marker is trimmed; empty or not valid UTF-8 → ''.
     *
     * Until now the Shopware, TYPO3 and Joomla extensions each carried their
     * own copy of this calculation (FormKey::forMarker).
     */
    public static function formKeyForMarker(string $marker): string
    {
        $marker = trim($marker);
        if ($marker === '' || preg_match('//u', $marker) !== 1) {
            return '';
        }
        return substr('f' . self::cyrb53('m:' . $marker), 0, 64);
    }

    /**
     * cyrb53 over the UTF-16 code units of $value (like String.charCodeAt in
     * the widget), hexadecimal without leading zeros like Number.toString(16).
     */
    private static function cyrb53(string $value): string
    {
        $h1 = 0xdeadbeef;
        $h2 = 0x41c6ce57;
        foreach (self::utf16Units($value) as $unit) {
            $h1 = self::imul32($h1 ^ $unit, 2654435761);
            $h2 = self::imul32($h2 ^ $unit, 1597334677);
        }
        $h1 = self::imul32($h1 ^ ($h1 >> 16), 2246822507) ^ self::imul32($h2 ^ ($h2 >> 13), 3266489909);
        $h2 = self::imul32($h2 ^ ($h2 >> 16), 2246822507) ^ self::imul32($h1 ^ ($h1 >> 13), 3266489909);
        return dechex((($h2 & 0x1fffff) << 32) | $h1);
    }

    /** 32-bit multiplication with overflow (Math.imul), unsigned 0 … 2^32-1. */
    private static function imul32(int $a, int $b): int
    {
        $a &= 0xffffffff;
        $b &= 0xffffffff;
        $low  = ($a & 0xffff) * $b;
        $high = (($a >> 16) * $b) & 0xffff;
        return ($low + ($high << 16)) & 0xffffffff;
    }

    /**
     * UTF-16 code units of a valid UTF-8 string (surrogate pairs outside the
     * BMP). Decoded by hand: the SDK does not require ext-mbstring.
     *
     * @return array<int,int>
     */
    private static function utf16Units(string $value): array
    {
        $units = [];
        $len   = \strlen($value);
        for ($i = 0; $i < $len;) {
            $b = \ord($value[$i]);
            if ($b < 0x80) {
                $code = $b;
                $n    = 1;
            } elseif ($b < 0xe0) {
                $code = (($b & 0x1f) << 6) | (\ord($value[$i + 1]) & 0x3f);
                $n    = 2;
            } elseif ($b < 0xf0) {
                $code = (($b & 0x0f) << 12) | ((\ord($value[$i + 1]) & 0x3f) << 6) | (\ord($value[$i + 2]) & 0x3f);
                $n    = 3;
            } else {
                $code = (($b & 0x07) << 18) | ((\ord($value[$i + 1]) & 0x3f) << 12)
                    | ((\ord($value[$i + 2]) & 0x3f) << 6) | (\ord($value[$i + 3]) & 0x3f);
                $n    = 4;
            }
            $i += $n;
            if ($code > 0xffff) {
                $code   -= 0x10000;
                $units[] = 0xd800 | ($code >> 10);
                $units[] = 0xdc00 | ($code & 0x3ff);
            } else {
                $units[] = $code;
            }
        }
        return $units;
    }

    /**
     * True when the last verify() returned true WITHOUT the visitor being
     * checked (SIL-2731): the account is over its monthly quota, protection is
     * paused (no plan after the trial — the service blocks nothing), or a
     * failure was waved through by `fail_open_on`. A bot can be among these
     * submissions; lastUnprotectedReason() says which case it was.
     *
     * ```php
     * if ($client->verify($nonce)) {
     *     if ($client->lastUnprotected()) {
     *         error_log('SilentShield did not check this submission: ' . $client->lastUnprotectedReason());
     *     }
     * }
     * ```
     */
    public function lastUnprotected(): bool
    {
        return $this->lastUnprotectedReason !== self::UNPROTECTED_NONE;
    }

    /** One of the UNPROTECTED_* constants; UNPROTECTED_NONE when the last verify() was checked (or false). */
    public function lastUnprotectedReason(): string
    {
        return $this->lastUnprotectedReason;
    }

    /**
     * HTTP status of the last verify() answer, or null when none arrived
     * (FAILURE_TRANSPORT). SIL-2793: FAILURE_HTTP covers a 5xx outage at the
     * service AND a 4xx without a verdict (e.g. a proxy's 404 or an unexpected
     * guard) — only the status tells them apart:
     *
     * ```php
     * if ($client->lastFailure() === Client::FAILURE_HTTP && ($client->lastHttpStatus() ?? 0) >= 500) {
     *     // outage at the service
     * }
     * ```
     */
    public function lastHttpStatus(): ?int
    {
        return $this->lastHttpStatus;
    }

    /**
     * The fail-open policy, apart from the network so it can be tested: turns a
     * false into true only when lastFailure is listed in `fail_open_on`.
     */
    private function applyFailOpen(bool $human): bool
    {
        $this->lastFailedOpen = false;
        if (!$human && in_array($this->lastFailure, $this->failOpenOn, true)) {
            $this->lastFailedOpen        = true;
            $this->lastUnprotectedReason = self::UNPROTECTED_FAIL_OPEN;
            // Q16 / SIL-2528: fail-open sichtbar machen — lastFailedOpen() und
            // eine Zeile im error_log je durchgelassener Absendung (nur der Grund).
            error_log('SilentShield: verify failed (' . $this->lastFailure . '), submission let through UNVERIFIED (fail-open)');
            return true;
        }
        return $human;
    }

    /**
     * True when the last verify() returned true only because its failure was
     * listed in `fail_open_on`. lastFailure() still names the failure.
     */
    public function lastFailedOpen(): bool
    {
        return $this->lastFailedOpen;
    }

    /**
     * Verify the current form submission: reads the nonce from the request
     * body and calls verify(). Treat the submission as human only if this
     * returns true.
     *
     * K2 (02.12.2026): jede Einbindung schrieb dieselbe Klebeschicht und prüfte
     * dabei oft nur auf "bot" statt auf Bestehen. Hier gilt: true nur bei
     * ausdrücklichem "human" — oder bei einem Fehler, den Sie per
     * `fail_open_on` selbst freigegeben haben (dann lastFailedOpen() true).
     * Fehlt die Nonce, wird der Dienst nicht gefragt: false, lastFailure()
     * ist FAILURE_NO_NONCE, nie fail-open.
     *
     * @param array<string,mixed>|null $post    The submitted fields. Default
     *        $_POST; when that lacks the field and the request is JSON, the
     *        JSON body (php://input, up to 1 MiB). The query string is never read.
     * @param string|null $pageUrl As in verify(); default auto-detected.
     * @param string|null $formKey The form_key of the form YOUR server is
     *        checking (as in verify()). Never read from the request: a form_key
     *        the browser sends would let a measurement from a lenient form pass
     *        a strict one.
     * @param string      $field   The field holding the nonce.
     */
    public function verifyRequest(
        ?array $post = null,
        ?string $pageUrl = null,
        ?string $formKey = null,
        string $field = self::NONCE_FIELD
    ): bool {
        $nonce = self::nonceFrom($post ?? self::requestFields($field), $field);
        if ($nonce === '') {
            $this->lastFailure           = self::FAILURE_NO_NONCE;
            $this->lastFailedOpen        = false;
            $this->lastRetryAfter        = null;
            // r667: dieselben Zustände wie verifyStrict() zurücksetzen (SIL-2731/SIL-2793 kamen nach K2 dazu).
            $this->lastUnprotectedReason = self::UNPROTECTED_NONE;
            $this->lastHttpStatus        = null;
            return false;
        }
        return $this->verify($nonce, $pageUrl, $formKey);
    }

    /** @param array<string,mixed> $fields */
    private static function nonceFrom(array $fields, string $field): string
    {
        $value = $fields[$field] ?? null;
        return is_string($value) ? trim($value) : '';
    }

    /**
     * $_POST, oder — bei JSON-Anfragen ohne das Feld in $_POST — der JSON-Rumpf.
     *
     * @return array<string,mixed>
     */
    private static function requestFields(string $field): array
    {
        $post = is_array($_POST ?? null) ? $_POST : [];
        if (isset($post[$field])) {
            return $post;
        }
        $type = strtolower((string) ($_SERVER['CONTENT_TYPE'] ?? $_SERVER['HTTP_CONTENT_TYPE'] ?? ''));
        if (!str_contains($type, 'json')) {
            return $post;
        }
        $raw = @file_get_contents('php://input', false, null, 0, self::MAX_JSON_BODY + 1);
        if (!is_string($raw) || strlen($raw) > self::MAX_JSON_BODY) {
            return [];
        }
        $decoded = json_decode($raw, true);
        return is_array($decoded) ? $decoded : [];
    }

    /** verify() without the fail-open policy: fail-secure on every failure. */
    private function verifyStrict(string $nonce, ?string $pageUrl, ?string $formKey = null): bool
    {
        $body = ['nonce' => $nonce];
        $page = $pageUrl ?? $this->currentPageUrl();
        if ($page !== '') {
            $body['page_url'] = $page;
        }
        // SIL-2722: nur senden, wenn der Kundenserver ein Formular nennt — ohne Angabe bleibt der Body wie vorher.
        if ($formKey !== null && $formKey !== '') {
            $body['form_key'] = $formKey;
        }
        $payload = json_encode($body, JSON_UNESCAPED_SLASHES);
        if ($payload === false) {
            return false; // encoding failed — fail secure
        }

        $this->lastFailure           = self::FAILURE_NONE;
        $this->lastRetryAfter        = null;
        $this->lastUnprotectedReason = self::UNPROTECTED_NONE;
        $this->lastHttpStatus        = null;

        $ch = curl_init($this->verifyUrl);
        if ($ch === false) {
            $this->lastFailure = self::FAILURE_TRANSPORT;
            return false;
        }

        curl_setopt_array($ch, [
            CURLOPT_POST           => true,
            CURLOPT_POSTFIELDS     => $payload,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT        => $this->verifyTimeout,
            CURLOPT_HTTPHEADER     => [
                'Content-Type: application/json',
                'Accept: application/json',
                'api-key: ' . $this->apiKey,
                // Auch HIER, nicht nur bei reportBlock: verify ist der Ruf, den jede
                // Formularabsendung macht — wer ihn allein nutzt, meldete sonst nie,
                // womit er arbeitet.
                'X-SS-SDK: php/' . self::VERSION,
            ],
            CURLOPT_SSL_VERIFYPEER => !$this->insecure,
            CURLOPT_SSL_VERIFYHOST => $this->insecure ? 0 : 2,
        ]);

        // SIL-2731: die Kopfzeile X-SilentShield-Protection sagt auch dann, dass
        // nicht geprüft wurde, wenn ein Proxy den Körper umschreibt.
        $protection = '';
        curl_setopt($ch, CURLOPT_HEADERFUNCTION, static function ($curl, string $line) use (&$protection): int {
            $parts = explode(':', $line, 2);
            if (\count($parts) === 2 && strtolower(trim($parts[0])) === self::PROTECTION_HEADER) {
                $protection = strtolower(trim($parts[1]));
            }
            return \strlen($line);
        });

        $body   = curl_exec($ch);
        $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        curl_close($ch);

        if (!is_string($body)) {
            $this->lastFailure = self::FAILURE_TRANSPORT;
            return false; // no answer at all — fail secure
        }
        $this->lastHttpStatus = $status > 0 ? $status : null;

        if ($status < 200 || $status >= 300) {
            // Read the reason BEFORE failing. A 429 has two very different
            // meanings and the body is what tells them apart.
            $this->lastFailure = self::classifyErrorBody($status, $body);
            if ($this->lastFailure === self::FAILURE_QUOTA_EXCEEDED) {
                $decoded = json_decode($body, true);
                if (is_array($decoded) && isset($decoded['month']['ResetSecs'])) {
                    $this->lastRetryAfter = (int) $decoded['month']['ResetSecs'];
                }
            }
            return false; // HTTP error — fail secure
        }

        $data = json_decode($body, true);
        if (!is_array($data)) {
            $this->lastFailure = self::FAILURE_MALFORMED;
            return false; // malformed body — fail secure
        }

        // Human iff: ok === true && verdict === "human" (the verdict already
        // carries the owner's threshold; see HUMAN_CONFIDENCE_THRESHOLD).
        $ok         = ($data['ok'] ?? null) === true;
        $verdict    = ($data['verdict'] ?? null) === 'human';
        $confidence = (float) ($data['confidence'] ?? 0.0);

        $human = $ok && $verdict && $confidence >= self::HUMAN_CONFIDENCE_THRESHOLD;
        if (!$human) {
            // The service answered and said no. This is the ONLY case in which
            // turning the submission away is what the site owner asked for.
            $this->lastFailure = self::FAILURE_BOT;
        } else {
            $this->lastUnprotectedReason = self::unprotectedReasonOf($data, $protection);
        }

        return $human;
    }

    /**
     * Why a "human" answer was NOT a check, or UNPROTECTED_NONE (SIL-2731).
     * Over the quota the service says `unprotected: true`, reason
     * QUOTA_EXHAUSTED_UNCHECKED and `X-SilentShield-Protection:
     * suspended-quota`; with paused protection `protection: "paused"`,
     * `score_source: "paused_plan"` and `X-SilentShield-Protection:
     * paused-plan` — while paused nothing is blocked, so even a measured
     * "human" is no protection. Any one sign counts. Pure, for tests.
     *
     * @param array<string,mixed> $data the decoded answer
     */
    private static function unprotectedReasonOf(array $data, string $protectionHeader): string
    {
        if (($data['protection'] ?? null) === 'paused'
            || ($data['score_source'] ?? null) === 'paused_plan'
            || $protectionHeader === self::PROTECTION_PAUSED_VALUE) {
            return self::UNPROTECTED_PROTECTION_PAUSED;
        }
        if (($data['unprotected'] ?? null) === true
            || ($data['reason'] ?? null) === self::UNPROTECTED_QUOTA_EXHAUSTED
            || $protectionHeader === self::PROTECTION_QUOTA_VALUE) {
            return self::UNPROTECTED_QUOTA_EXHAUSTED;
        }
        return self::UNPROTECTED_NONE;
    }

    /**
     * Reads an endpoint override from $opts: empty or unset gives $default,
     * anything else must pass validateEndpointUrl().
     *
     * @internal Shared with Enforcer (SIL-2568); not part of the public API.
     * @param array<string,mixed> $opts
     * @throws \InvalidArgumentException on an invalid URL.
     */
    public static function endpointOption(array $opts, string $name, string $default): string
    {
        $url = (string) ($opts[$name] ?? '');
        return $url === '' ? self::defaultEndpoint($default) : self::validateEndpointUrl($url, $name);
    }

    /**
     * <system temp>/silentshield-<user>: the default cache directory, one per
     * system user (SIL-2881 Enforcer, SIL-2892 Client).
     *
     * @internal Shared with Enforcer; not part of the public API.
     */
    public static function privateCacheDirPath(): string
    {
        if (\function_exists('posix_geteuid')) {
            $user = (string) posix_geteuid();
        } else {
            $user = (string) preg_replace('/[^A-Za-z0-9_-]/', '', (string) get_current_user());
        }
        return rtrim(sys_get_temp_dir(), '/\\') . '/silentshield-' . ($user !== '' ? $user : 'php');
    }

    /**
     * Creates $dir with 0700 if missing and reports whether it is private: a
     * real directory (no symlink), owned by this process and not open to group
     * or others. Owner and mode are checked where POSIX exists; on Windows only
     * the symlink.
     *
     * @internal Shared with Enforcer; not part of the public API.
     */
    public static function ensurePrivateDir(string $dir): bool
    {
        clearstatcache(true, $dir);
        if (is_link($dir)) {
            return false;
        }
        if (!is_dir($dir)) {
            @mkdir($dir, 0700);
            clearstatcache(true, $dir);
            if (is_link($dir) || !is_dir($dir)) {
                return false;
            }
        }
        if (\function_exists('posix_geteuid')) {
            if (@fileowner($dir) !== posix_geteuid()) {
                return false;
            }
            if ((@fileperms($dir) & 0077) !== 0) {
                @chmod($dir, 0700);
                clearstatcache(true, $dir);
                if ((@fileperms($dir) & 0077) !== 0) {
                    return false;
                }
            }
        }
        return true;
    }

    /**
     * Whether the cache dir may be used. An explicit cache_dir is the
     * operator's choice and used as before; the default directory must be
     * private (ensurePrivateDir) — otherwise the bot directory is neither read
     * from nor written there (the embedded list applies) and the plan notice
     * is not logged. One error_log line per Client instance.
     */
    private function cacheReady(): bool
    {
        if ($this->cacheDirUsable === null) {
            $this->cacheDirUsable = !$this->defaultCacheDir || self::ensurePrivateDir($this->cacheDir);
            if (!$this->cacheDirUsable) {
                error_log('SilentShield Client: cache directory ' . $this->cacheDir
                    . ' is not private (symlink, foreign owner or open permissions); bot directory cache off.'
                    . ' Set the cache_dir option to a directory only this site can write.');
            }
        }
        return $this->cacheDirUsable;
    }

    /**
     * The default endpoint $url — or, when the test suite defined
     * SILENTSHIELD_SDK_OFFLINE_TESTS (SIL-2569), the same path on the
     * unreachable OFFLINE_TEST_BASE, so a test without its own URL never
     * reaches the production service.
     *
     * @internal Shared with Enforcer; not part of the public API.
     */
    public static function defaultEndpoint(string $url): string
    {
        if (!defined('SILENTSHIELD_SDK_OFFLINE_TESTS') || constant('SILENTSHIELD_SDK_OFFLINE_TESTS') !== true) {
            return $url;
        }
        return self::OFFLINE_TEST_BASE . (string) parse_url($url, PHP_URL_PATH);
    }

    /**
     * Checks an endpoint override (`verify_url`, SIL-2554; `report_block_url`,
     * `observe_url`, `directory_url`). The secret key travels in these
     * requests, so it must be https. Plain http only for the loopback hosts
     * localhost, 127.0.0.1 and [::1] — for tests against a local server. No
     * user info, no fragment.
     *
     * Enforcer checks `report_url` with it as well (SIL-2568).
     *
     * @internal Shared with Enforcer; not part of the public API.
     * @throws \InvalidArgumentException on any other URL.
     */
    public static function validateEndpointUrl(string $url, string $name): string
    {
        $parts  = parse_url($url);
        $scheme = is_array($parts) ? strtolower((string) ($parts['scheme'] ?? '')) : '';
        $host   = is_array($parts) ? strtolower((string) ($parts['host'] ?? '')) : '';
        $valid  = $host !== ''
            && !isset($parts['user'])
            && !isset($parts['pass'])
            && !isset($parts['fragment'])
            && ($scheme === 'https'
                || ($scheme === 'http' && in_array($host, ['localhost', '127.0.0.1', '[::1]'], true)));
        if (!$valid) {
            throw new \InvalidArgumentException('SilentShield: invalid ' . $name . ' (expected https://…; http only for localhost)');
        }
        return $url;
    }

    /**
     * Why the last verify() returned false — one of the FAILURE_* constants.
     *
     * Returns FAILURE_NONE after a successful verify. The case worth handling
     * is FAILURE_QUOTA_EXCEEDED: the service never assessed this visitor at
     * all, so rejecting them says nothing about whether they were human.
     *
     * ```php
     * if (!$client->verify($nonce)) {
     *     if ($client->lastFailure() === Client::FAILURE_QUOTA_EXCEEDED) {
     *         // Our quota is used up — this is OUR billing state, not the
     *         // visitor's fault. Fall back to your own checks (honeypot,
     *         // timing) instead of turning real people away for weeks.
     *         error_log('SilentShield quota exhausted, resets in '
     *             . ($client->lastRetryAfter() ?? 0) . 's');
     *     } else {
     *         reject();
     *     }
     * }
     * ```
     */
    public function lastFailure(): string
    {
        return $this->lastFailure;
    }

    /**
     * Seconds until the quota resets, when the last failure was
     * FAILURE_QUOTA_EXCEEDED. Null otherwise. A monthly quota resets on the
     * 1st, so expect a value in days — that alone tells it apart from a rate
     * limit, which is over in seconds.
     */
    public function lastRetryAfter(): ?int
    {
        return $this->lastRetryAfter;
    }

    /**
     * Maps a non-2xx answer to a FAILURE_* constant.
     *
     * A 429 is the whole reason this exists: the quota middleware, the API-key
     * guard and the rate limiter all answer 429, and only the body says which
     * one it was. Static and pure so it can be tested without a network.
     */
    private static function classifyErrorBody(int $status, string $body): string
    {
        // A 403 that carries a VERDICT is the service answering "no", not an HTTP
        // failure. /v1/verify answers a rejected visitor with 403 and a body like
        // {"ok":false,"verdict":"suspicious","confidence":0.445,"reason_codes":[...]}
        // (also {"verdict":"bot","error":"nonce not found"} when it never saw the
        // submission). Reporting that as FAILURE_HTTP sent an integration looking
        // for a transport problem instead of at the visitor (an OpenCart shop,
        // 2026-10-07: "lastFailure() reports http"). The guards answer 403 too
        // (domain_mismatch, api_key_inactive, ...) — those carry an "error" and NO
        // verdict.
        //
        // 🔴 SIL-1326: ein 401 und ein 403 der Schluesselpruefung (Schluessel
        // deaktiviert/abgelaufen, Konto nicht aktiv) blieben FAILURE_HTTP — nicht
        // von einer Stoerung zu unterscheiden, obwohl der Fehler in der Einbindung
        // liegt und jeden echten Besucher abweist. Sie sind jetzt FAILURE_AUTH.
        if ($status === 401) {
            return self::FAILURE_AUTH;
        }
        if ($status === 403) {
            $decoded = json_decode($body, true);
            if (is_array($decoded) && isset($decoded['verdict']) && is_string($decoded['verdict'])) {
                return self::FAILURE_BOT;
            }
            $code = '';
            if (is_array($decoded)) {
                $code = (string) ($decoded['code'] ?? ($decoded['error'] ?? ''));
            }
            if (in_array($code, self::AUTH_ERROR_CODES, true)) {
                return self::FAILURE_AUTH;
            }
        }

        // 🔴 Q16 / SIL-2528 (Entscheidung 01.12.2026): jede 5xx ist eine
        // Stoerung beim Dienst, kein Urteil — auch wenn ein aelterer Server
        // noch verdict "bot" mitschickt. FAILURE_HTTP, per fail_open_on
        // waehlbar; die Vorgabe bleibt fail-closed.
        if ($status >= 500) {
            return self::FAILURE_HTTP;
        }

        if ($status !== 429) {
            // 🔴 SIL-2528: jede uebrige Nicht-2xx-Antwort MIT Urteil ist ein
            // Urteil, kein Transportfehler — etwa 400 "missing nonce" mit
            // verdict "bot". Vorher FAILURE_HTTP:
            // mit fail_open_on ['http'] kam ein Bot ohne Nonce als Mensch durch.
            // 401 und 429 bleiben am Status eingeordnet (dort setzt der Dienst
            // verdict "bot" nur als ausdrueckliches Nein); nur Antworten OHNE
            // Urteil (Proxy-502, Text) sind FAILURE_HTTP.
            $decoded = json_decode($body, true);
            if (is_array($decoded) && isset($decoded['verdict']) && is_string($decoded['verdict']) && $decoded['verdict'] !== '') {
                return self::FAILURE_BOT;
            }
            return self::FAILURE_HTTP;
        }

        $decoded = json_decode($body, true);
        $error   = is_array($decoded) ? ($decoded['error'] ?? '') : '';

        if ($error === 'quota_exceeded') {
            return self::FAILURE_QUOTA_EXCEEDED;
        }

        // "rate_limited" (api key guard) and "too many requests" (rate limiter)
        // are the same thing to the caller: wait a moment and it passes.
        return self::FAILURE_RATE_LIMITED;
    }

    // ---------------------------------------------------------------------
    // OBSERVE  (deferred, fire-and-forget, fail-open)
    // ---------------------------------------------------------------------

    /**
     * Observe the current request. If (and only if) the request looks like a
     * bot candidate, schedule a fire-and-forget telemetry beacon to run AFTER
     * the response has been delivered to the client.
     *
     * Never throws: observation must never affect the served request.
     *
     * @param array<string,mixed>|null $server Server vars (defaults to $_SERVER).
     */
    public function observe(?array $server = null): void
    {
        try {
            $sighting = $this->observeSighting($server ?? $_SERVER);
            if ($sighting === null) {
                return;
            }

            $payload = json_encode(['sightings' => [$sighting]], JSON_UNESCAPED_SLASHES);
            if ($payload === false) {
                return; // fail-open
            }

            // Defer the beacon until after the response is flushed.
            $send = function () use ($payload): void {
                // Flush the response to the client first if we can (PHP-FPM).
                if (function_exists('fastcgi_finish_request')) {
                    @fastcgi_finish_request();
                }
                $this->sendTelemetry($payload);
            };

            register_shutdown_function($send);
        } catch (\Throwable $e) {
            // Fail-open: observation must never break the request.
        }
    }

    /**
     * The sighting observe() sends for this request, or null when the request
     * is no bot candidate.
     *
     * @param array<string,mixed> $server
     * @return array<string,string>|null
     */
    private function observeSighting(array $server): ?array
    {
        $ua = (string) ($server['HTTP_USER_AGENT'] ?? '');

        // Any of the HTTP Message Signature headers marks a signed agent.
        $signature      = (string) ($server['HTTP_SIGNATURE'] ?? '');
        $signatureInput = (string) ($server['HTTP_SIGNATURE_INPUT'] ?? '');
        $signatureAgent = (string) ($server['HTTP_SIGNATURE_AGENT'] ?? '');

        // Only beacon for bot candidates — never for human traffic.
        if (!$this->isBotCandidate($ua, $signature . $signatureInput . $signatureAgent)) {
            return null;
        }

        $sighting = [
            'ua'     => $ua,
            'path'   => $this->sightingPath($server),
            'method' => (string) ($server['REQUEST_METHOD'] ?? ''),
        ];
        // SIL-1726: only an address we can vouch for (see observedIp).
        $ip = $this->observedIp($server);
        if ($ip !== '') {
            $sighting['ip'] = $ip;
        }

        // Optional HTTP Message Signature fields — only when present.
        if ($signature !== '') {
            $sighting['signature'] = $signature;
        }
        if ($signatureInput !== '') {
            $sighting['signature_input'] = $signatureInput;
        }
        if ($signatureAgent !== '') {
            $sighting['signature_agent'] = $signatureAgent;
        }
        // authority + scheme give the signed request's target origin.
        $authority = (string) ($server['HTTP_HOST'] ?? '');
        if ($authority !== '') {
            $sighting['authority'] = $authority;
        }
        $scheme = $this->detectScheme($server);
        if ($scheme !== '') {
            $sighting['scheme'] = $scheme;
        }

        return $sighting;
    }

    /**
     * Decide whether a request is a bot candidate worth reporting.
     *
     * A request is a candidate when either:
     *   - its User-Agent contains a known AI-agent token, OR
     *   - it carries any HTTP Message Signature material.
     *
     * @param string $ua        The request User-Agent.
     * @param string $signature Combined signature header material ('' if none).
     * @return bool True if the request is a bot candidate.
     */
    public function isBotCandidate(string $ua, string $signature): bool
    {
        // A signed request is always a candidate, regardless of UA.
        if (trim($signature) !== '') {
            return true;
        }

        if ($ua === '') {
            return false;
        }

        foreach ($this->getAgentTokens() as $token) {
            if ($token !== '' && stripos($ua, $token) !== false) {
                return true;
            }
        }

        return false;
    }

    // ---------------------------------------------------------------------
    // Internals
    // ---------------------------------------------------------------------

    /**
     * The visitor address a sighting carries, or ''.
     *
     * SIL-1726: Bis 1.4.1 stand hier immer REMOTE_ADDR. Hinter nginx, Traefik
     * oder Cloudflare ist das der Proxy; der Dienst prueft die Adresse gegen die
     * veroeffentlichten Bereiche des Agenten und fuehrte jeden echten Agenten als
     * gefaelscht. Jetzt dieselbe Regel wie Enforcer und die Go-/Node-SDKs:
     * trusted_proxies → X-Forwarded-For von rechts, nur hinter einer vertrauten
     * Gegenstelle, der erste nicht vertraute Eintrag (Unbrauchbares stoppt);
     * direct_connection → REMOTE_ADDR; ohne beides keine Adresse. Ergibt die
     * Kette nur eigene Proxys, ebenfalls keine. Den linken Eintrag schreibt der
     * Absender selbst — er zaehlt nie.
     *
     * @param array<string,mixed> $server
     */
    private function observedIp(array $server): string
    {
        if ($this->trustedProxies === [] && !$this->directConnection) {
            return '';
        }
        $ip = self::normalizeIp(trim((string) ($server['REMOTE_ADDR'] ?? '')));
        if ($this->trustedProxies !== [] && $this->isTrustedProxy($ip)) {
            $parts = explode(',', (string) ($server['HTTP_X_FORWARDED_FOR'] ?? ''));
            for ($i = \count($parts) - 1; $i >= 0; $i--) {
                $candidate = self::normalizeIp(trim($parts[$i]));
                if ($candidate === '') {
                    continue;
                }
                if (@inet_pton($candidate) === false) {
                    break;
                }
                if (!$this->isTrustedProxy($candidate)) {
                    $ip = $candidate;
                    break;
                }
            }
        }
        if ($ip === '' || @inet_pton($ip) === false || $this->isTrustedProxy($ip)) {
            return '';
        }
        return $ip;
    }

    private function isTrustedProxy(string $ip): bool
    {
        foreach ($this->trustedProxies as $cidr) {
            if (self::ipInCidr($ip, $cidr)) {
                return true;
            }
        }
        return false;
    }

    /** ::ffff:a.b.c.d (dual-stack servers) is IPv4 — as in Enforcer. */
    private static function normalizeIp(string $ip): string
    {
        return (string) preg_replace('/^::ffff:(?=\d+\.\d+\.\d+\.\d+$)/i', '', $ip);
    }

    /**
     * trusted_proxies as CIDRs; bare IPs are widened to /32 or /128, entries
     * that do not parse are dropped (same rule as Enforcer — Client.php stays
     * usable on its own, hence the copy).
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

    private static function ipInCidr(string $ip, string $cidr): bool
    {
        if ($ip === '' || !str_contains($cidr, '/')) {
            return false;
        }
        [$subnet, $bitsStr] = explode('/', $cidr, 2);
        $bits   = (int) $bitsStr;
        $ipBin  = @inet_pton($ip);
        $netBin = @inet_pton($subnet);
        if ($ipBin === false || $netBin === false || \strlen($ipBin) !== \strlen($netBin)) {
            return false;
        }
        if ($bits < 0 || $bits > \strlen($ipBin) * 8) {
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
        $mask = \ord(\chr((0xff << (8 - $rem)) & 0xff));
        return (\ord($ipBin[$full]) & $mask) === (\ord($netBin[$full]) & $mask);
    }

    /**
     * Fire-and-forget POST of the telemetry payload. Best-effort only.
     *
     * @param string $payload JSON request body.
     */
    private function sendTelemetry(string $payload): void
    {
        try {
            $ch = curl_init($this->observeUrl);
            if ($ch === false) {
                return;
            }

            curl_setopt_array($ch, [
                CURLOPT_POST           => true,
                CURLOPT_POSTFIELDS     => $payload,
                CURLOPT_RETURNTRANSFER => true,
                CURLOPT_TIMEOUT        => $this->observeTimeout,
                CURLOPT_CONNECTTIMEOUT => $this->observeTimeout,
                CURLOPT_HTTPHEADER     => [
                    'Content-Type: application/json',
                    'x-api-key: ' . $this->apiKey,
                    'X-SS-SDK: php/' . self::VERSION,
                ],
                CURLOPT_SSL_VERIFYPEER => !$this->insecure,
                CURLOPT_SSL_VERIFYHOST => $this->insecure ? 0 : 2,
            ]);

            $agentStatus = '';
            curl_setopt($ch, CURLOPT_HEADERFUNCTION, static function ($handle, string $line) use (&$agentStatus): int {
                $parts = explode(':', $line, 2);
                if (\count($parts) === 2 && strcasecmp(trim($parts[0]), self::AGENT_STATUS_HEADER) === 0) {
                    $agentStatus = trim($parts[1]);
                }
                return \strlen($line);
            });

            $body = curl_exec($ch);
            curl_close($ch);
            $this->notePlanNotice($agentStatus, \is_string($body) ? $body : '');
        } catch (\Throwable $e) {
            // Swallow everything — telemetry is best-effort.
        }
    }

    /**
     * plan/140 Ink. 4 (SIL-300): verweigert der Tarif das Beobachten, antwortet
     * /agent/telemetry weiter mit 202, aber mit `X-SilentShield-Agent-Status:
     * not_in_plan` und `{"status":"not_in_plan",…,"upgrade_url":…}`. Vorher ging
     * das stumm verloren. Jetzt steht es im PHP-Fehlerprotokoll — höchstens
     * einmal je Tag und Cache-Verzeichnis, weil PHP je Anfrage neu startet und
     * sonst jede Agentenanfrage eine Zeile schriebe.
     *
     * @return bool true when the notice was written now.
     */
    private function notePlanNotice(string $agentStatus, string $body): bool
    {
        if ($this->planNoticeLogged || strcasecmp(trim($agentStatus), self::AGENT_STATUS_NOT_IN_PLAN) !== 0) {
            return false;
        }
        $this->planNoticeLogged = true;
        if (!$this->cacheReady()) {
            // Ohne privates Verzeichnis keine Merkdatei — und ohne sie schriebe
            // jede Agentenanfrage eine Zeile. Der Hinweis ist nur Information.
            return false;
        }

        $marker =rtrim($this->cacheDir, "/\\") . DIRECTORY_SEPARATOR . 'silentshield_plan_notice';
        $last   = @filemtime($marker);
        if ($last !== false && (time() - (int) $last) < self::PLAN_NOTICE_INTERVAL) {
            return false;
        }
        @touch($marker);

        $upgradeUrl = '';
        $data       = json_decode($body, true);
        if (\is_array($data) && isset($data['upgrade_url']) && \is_string($data['upgrade_url'])) {
            // Nur druckbare Zeichen ins Protokoll (keine Zeilenumbrüche).
            $upgradeUrl = (string) preg_replace('/[^\x21-\x7e]/', '', $data['upgrade_url']);
        }
        error_log('silentshield: your plan does not include AI-agent observation data; sightings are counted but not stored'
            . ($upgradeUrl !== '' ? ' (upgrade: ' . $upgradeUrl . ')' : ''));
        return true;
    }

    /**
     * Resolve the list of known AI-agent UA tokens, preferring a freshly
     * cached copy of the live bot directory and falling back to the embedded
     * constant list.
     *
     * @return string[]
     */
    private function getAgentTokens(): array
    {
        if ($this->agentTokens !== null) {
            return $this->agentTokens;
        }

        $tokens = $this->loadDirectoryTokens();
        if (empty($tokens)) {
            $tokens = self::FALLBACK_UA_TOKENS;
        }

        return $this->agentTokens = array_values(array_unique($tokens));
    }

    /**
     * Load agent UA tokens from a ~24h temp-file cache, refreshing from the
     * live bot-directory endpoint when the cache is missing or stale.
     *
     * @return string[] Empty array on any failure (caller falls back).
     */
    private function loadDirectoryTokens(): array
    {
        if (!$this->cacheReady()) {
            // Nicht privat (SIL-2892): nichts von dort lesen, nichts dorthin
            // schreiben. Kein Abruf je Anfrage — die eingebaute Liste gilt.
            return [];
        }
        $cacheFile =rtrim($this->cacheDir, "/\\")
            . DIRECTORY_SEPARATOR . 'silentshield_bot_directory.json';

        // Fresh cache hit?
        if (is_readable($cacheFile)
            && (time() - (int) @filemtime($cacheFile)) < self::DIRECTORY_CACHE_TTL
        ) {
            $cached = @file_get_contents($cacheFile);
            if (is_string($cached) && $cached !== '') {
                $tokens = $this->parseDirectoryTokens($cached);
                if (!empty($tokens)) {
                    return $tokens;
                }
            }
        }

        // Refresh from the live directory (best-effort).
        $body = $this->fetchBotDirectory();
        if ($body === null) {
            return [];
        }

        $tokens = $this->parseDirectoryTokens($body);
        if (!empty($tokens)) {
            @file_put_contents($cacheFile, $body, LOCK_EX);
        }

        return $tokens;
    }

    /**
     * Extract the flat list of ua_tokens from a bot-directory JSON body.
     *
     * @param string $body Raw JSON from the bot-directory endpoint/cache.
     * @return string[]
     */
    private function parseDirectoryTokens(string $body): array
    {
        $data = json_decode($body, true);
        if (!is_array($data) || !isset($data['agents']) || !is_array($data['agents'])) {
            return [];
        }

        $tokens = [];
        foreach ($data['agents'] as $agent) {
            if (!is_array($agent) || !isset($agent['ua_tokens']) || !is_array($agent['ua_tokens'])) {
                continue;
            }
            foreach ($agent['ua_tokens'] as $token) {
                if (is_string($token) && $token !== '') {
                    $tokens[] = $token;
                }
            }
        }

        return $tokens;
    }

    /**
     * Fetch the raw bot-directory JSON. Best-effort; returns null on failure.
     */
    private function fetchBotDirectory(): ?string
    {
        $ch = curl_init($this->directoryUrl);
        if ($ch === false) {
            return null;
        }

        curl_setopt_array($ch, [
            CURLOPT_HTTPGET        => true,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT        => $this->observeTimeout,
            CURLOPT_CONNECTTIMEOUT => $this->observeTimeout,
            CURLOPT_HTTPHEADER     => ['Accept: application/json'],
            CURLOPT_SSL_VERIFYPEER => !$this->insecure,
            CURLOPT_SSL_VERIFYHOST => $this->insecure ? 0 : 2,
        ]);

        $body   = curl_exec($ch);
        $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        curl_close($ch);

        if (!is_string($body) || $status < 200 || $status >= 300) {
            return null;
        }

        return $body;
    }

    /**
     * The path a telemetry sighting carries (SIL-602): without the opt-in only
     * the bare path — no query string leaves your server —, with send_full_uri
     * path + query. The fragment is never sent.
     *
     * @param array<string,mixed> $server
     */
    private function sightingPath(array $server): string
    {
        $rawUri = (string) ($server['REQUEST_URI'] ?? '');
        if ($rawUri === '') {
            return '';
        }
        $path = parse_url($rawUri, PHP_URL_PATH);
        $path = \is_string($path) ? $path : '';
        if (!$this->sendFullUri) {
            return $path;
        }
        $query = parse_url($rawUri, PHP_URL_QUERY);
        if (!\is_string($query) || $query === '') {
            return $path;
        }
        return substr($path . '?' . $query, 0, self::FULL_URI_MAX);
    }

    /**
     * Best-effort detection of the request scheme (http/https).
     *
     * @param array<string,mixed> $server
     */
    private function detectScheme(array $server): string
    {
        $https = (string) ($server['HTTPS'] ?? '');
        if ($https !== '' && strtolower($https) !== 'off') {
            return 'https';
        }
        $forwarded = strtolower((string) ($server['HTTP_X_FORWARDED_PROTO'] ?? ''));
        if ($forwarded !== '') {
            return $forwarded;
        }
        if ((int) ($server['SERVER_PORT'] ?? 0) === 443) {
            return 'https';
        }
        return '';
    }

    /**
     * Best-effort URL of the page verify() is being called for, from $_SERVER.
     * Returns '' when it cannot be built (e.g. CLI) — the caller then simply
     * sends no page. Capped so a crafted request cannot bloat the payload; the
     * service caps again on its side.
     */
    // ── Vorab abgewehrt: was IHR Code blockt, bevor wir gefragt werden ──────
    //
    // 🔴 Diese Sperren sind fuer SilentShield sonst UNSICHTBAR. Ein Bot ohne
    // JavaScript laedt das Widget nie, sendet nie Telemetrie und taucht in
    // keiner Statistik auf — obwohl er abgewehrt wurde. `reportBlock()` macht
    // ihn sichtbar: er zaehlt in „Bots geblockt", verbraucht aber KEIN
    // Kontingent.
    //
    // Gemessen auf einer echten Kundenseite (08.09.2026): 6.079 solcher
    // Sperren in sieben Tagen gegen 2 Absendungen, die uns ueberhaupt
    // erreichten. Wer sie nicht meldet, verschenkt den Nachweis seines
    // eigenen Schutzes.
    public const BLOCK_NO_NONCE           = 'no_nonce';
    public const BLOCK_JAVASCRIPT_MISSING = 'javascript_missing';
    public const BLOCK_TOO_FAST           = 'too_fast';
    public const BLOCK_TOKEN_MISSING      = 'token_missing';
    public const BLOCK_TOKEN_UNKNOWN      = 'token_unknown';
    public const BLOCK_TOKEN_REUSED       = 'token_reused';
    public const BLOCK_GIBBERISH          = 'gibberish';
    public const BLOCK_IP_BLACKLISTED     = 'ip_blacklisted';
    public const BLOCK_BROWSER_CHECK      = 'browser_check';
    public const BLOCK_CAPTCHA_FAILED     = 'captcha_failed';
    public const BLOCK_HONEYPOT           = 'honeypot';
    public const BLOCK_RATE_LIMITED       = 'rate_limited';
    public const BLOCK_CUSTOM_RULE        = 'custom_rule';
    public const BLOCK_SCRIPT_NOT_ALLOWED = 'script_not_allowed';

    /**
     * Meldet eine Absendung, die IHR Code selbst abgewiesen hat.
     *
     * 🔴 NUR fuer Sperren, die unseren Server NIE erreicht haben.
     *
     * Wenn Sie `verify()` gefragt haben und die Antwort „nicht menschlich"
     * lautete, ist die Absendung bei uns bereits verzeichnet — eine Meldung
     * darueber wuerde dieselbe Absendung ein ZWEITES Mal zaehlen. Dasselbe
     * gilt, wenn `verify()` nur wegen eines Transportfehlers scheiterte: die
     * Telemetrie kann uns trotzdem erreicht haben.
     *
     * Faustregel: melden, was gar nicht erst zu uns gelangt ist.
     *
     * Der Aufruf ist ohne Rueckmeldung und ohne Wirkung auf Ihren Ablauf:
     * die Sperre ist bei Ihnen bereits erfolgt, und ein Fehler hier darf
     * daran nichts aendern. Deshalb gibt es keinen Rueckgabewert.
     *
     * @param string $reason  Einer der BLOCK_*-Werte. Unbekanntes nimmt der
     *                        Dienst an, verbucht es aber als „EXTERNAL_BLOCK"
     *                        und verliert damit die Aussage.
     * @param string $formKey Optionale Kennung des Formulars, damit der Kunde
     *                        sieht, WELCHES angegriffen wird.
     * @param string|null $pageUrl Ueberschreibt die selbst ermittelte Adresse.
     */
    public function reportBlock(string $reason, string $formKey = '', ?string $pageUrl = null): void
    {
        $body = ['reason' => $reason];

        $page = $pageUrl ?? $this->currentPageUrl();
        if ($page !== '') {
            $body['page_url'] = substr($page, 0, 1024);
        }
        if ($formKey !== '') {
            $body['form_key'] = substr($formKey, 0, 64);
        }

        $payload = json_encode($body, JSON_UNESCAPED_SLASHES);
        if ($payload === false) {
            return; // Encoding gescheitert — die Sperre steht trotzdem.
        }

        $headers = [
            'Content-Type: application/json',
            'api-key: ' . $this->apiKey,
            'X-SS-SDK: php/' . self::VERSION,
        ];
        if ($this->signingSecret !== '') {
            $signed = $this->signatureHeaders((string) parse_url($this->reportBlockUrl, PHP_URL_PATH), $payload);
            if ($signed === null) {
                // Kaputtes Geheimnis: NICHTS senden — unsigniert wuerde „nur
                // signiert" ohnehin abweisen, und der Fehler soll auffallen.
                error_log('SilentShield: invalid signing_secret (expected sss_ + base64url of 32 bytes); block report not sent');
                return;
            }
            $headers = array_merge($headers, $signed);
        }

        $ch = curl_init($this->reportBlockUrl);
        if ($ch === false) {
            return;
        }

        // ⚠️ Kurzes Zeitlimit. Diese Meldung darf die Antwort an den Besucher
        // niemals verzoegern; sie ist Beiwerk, die Sperre ist die Zusage.
        curl_setopt_array($ch, [
            CURLOPT_POST           => true,
            CURLOPT_POSTFIELDS     => $payload,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT        => 2,
            CURLOPT_CONNECTTIMEOUT => 1,
            CURLOPT_HTTPHEADER     => $headers,
        ]);

        curl_exec($ch);
        curl_close($ch);
    }

    // ── Signierte Vorab-Meldungen (plan/222 Ink. 4, SIL-1919) ─────────────
    //
    // Vertrag wie in allen SDKs und der API (gemeinsamer Testvektor
    // sdks/testvectors/report_block_signature.json):
    //   canonical = METHOD\nPATH\nhex(sha256(body))\nTIMESTAMP\nNONCE
    //   signature = hex(HMAC-SHA256(base64url-dekodierte Bytes nach "sss_", canonical))

    /**
     * HMAC-Schluesselbytes zum Geheimnis, oder null bei falscher Form
     * ("sss_" + base64url ohne Padding von genau 32 Byte, kanonisch kodiert).
     */
    private static function decodeSigningSecret(string $secret): ?string
    {
        if (!preg_match('/^sss_[A-Za-z0-9_-]{43}$/', $secret)) {
            return null;
        }
        $encoded = substr($secret, 4);
        $key = base64_decode(strtr($encoded, '-_', '+/') . '=', true);
        if ($key === false || strlen($key) !== 32) {
            return null;
        }
        // Rueckweg schliesst nicht-kanonische Kodierungen aus (wie Go strikt).
        if (rtrim(strtr(base64_encode($key), '+/', '-_'), '=') !== $encoded) {
            return null;
        }
        return $key;
    }

    /**
     * X-SS-Signature for one request: lower-case hex HMAC-SHA256. `$path` is
     * the request path without query string, exactly as sent; `$body` the raw
     * request body. Throws \InvalidArgumentException on a malformed secret.
     * Public so callers that post to report-block themselves can sign too.
     */
    public static function signRequest(
        string $secret,
        string $method,
        string $path,
        string $body,
        int $timestamp,
        string $nonce
    ): string {
        $key = self::decodeSigningSecret($secret);
        if ($key === null) {
            throw new \InvalidArgumentException('SilentShield: invalid signing secret (expected sss_ + base64url of 32 bytes)');
        }
        $canonical = $method . "\n" . $path . "\n" . hash('sha256', $body) . "\n" . $timestamp . "\n" . $nonce;
        return hash_hmac('sha256', $canonical, $key);
    }

    /**
     * Die drei Signatur-Kopfzeilen (curl-Form "Name: Wert") fuer einen POST
     * auf $path mit Rumpf $body, oder null bei kaputtem Geheimnis.
     *
     * @return string[]|null
     */
    private function signatureHeaders(string $path, string $body): ?array
    {
        if (self::decodeSigningSecret($this->signingSecret) === null) {
            return null;
        }
        $timestamp = time();
        // 24 Zufallsbytes base64url = 32 Zeichen [A-Za-z0-9_-].
        $nonce = rtrim(strtr(base64_encode(random_bytes(24)), '+/', '-_'), '=');
        $signature = self::signRequest($this->signingSecret, 'POST', $path, $body, $timestamp, $nonce);
        return [
            self::HEADER_TIMESTAMP . ': ' . $timestamp,
            self::HEADER_NONCE . ': ' . $nonce,
            self::HEADER_SIGNATURE . ': ' . $signature,
        ];
    }

    private function currentPageUrl(): string
    {
        $server = $_SERVER ?? [];
        $host = (string) ($server['HTTP_HOST'] ?? '');
        $uri  = (string) ($server['REQUEST_URI'] ?? '');
        if ($host === '' || $uri === '') {
            return '';
        }
        $scheme = $this->detectScheme($server);
        if ($scheme === '') {
            $scheme = 'https';
        }
        return substr($scheme . '://' . $host . $uri, 0, 1024);
    }
}

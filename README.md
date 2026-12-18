# SilentShield PHP SDK

One dependency-free PHP package that bundles SilentShield's request-time capabilities:

1. **Verify** — confirm a form submission came from a real human (call on submit).
2. **Observe** — fire-and-forget telemetry about AI-agent / bot traffic (call once at bootstrap on every request).
3. **Enforce** — actually block disallowed AI bots per your dashboard policy (403/429).

Requires **PHP 8.1+**, `ext-curl` and `ext-sodium` (the last two ship with PHP core). No third-party dependencies.

## Install

The package is distributed from its GitHub repo (not Packagist). Add the repo as
a Composer source once, then require it by name:

```bash
composer config repositories.silentshield vcs https://github.com/forge12interactive/silentshield-sdk-php
composer require forge12interactive/silentshield-sdk
```

Or add it to your `composer.json` directly:

```json
{
  "repositories": [
    { "type": "vcs", "url": "https://github.com/forge12interactive/silentshield-sdk-php" }
  ],
  "require": {
    "forge12interactive/silentshield-sdk": "^1.0"
  }
}
```

Or, if you prefer no autoloader, just `require` the single source file(s):

```php
require '/path/to/silentshield-sdk-php/src/Client.php';
require '/path/to/silentshield-sdk-php/src/Enforcer.php';
```

## Usage — one package, both jobs

Create the client once with your API key:

```php
use SilentShield\Client;

$client = new Client('YOUR_SILENTSHIELD_API_KEY');
```

### 1. Observe every request (bootstrap)

Call `observe()` as early as possible in your front controller / bootstrap. It
inspects the current request and, **only if it looks like a bot candidate**
(known AI-agent User-Agent token, or an HTTP Message Signature header),
schedules a beacon that runs **after** the response is delivered to the client
(via `fastcgi_finish_request()` when available). It never sends telemetry for
ordinary human traffic, and never throws.

```php
// index.php / bootstrap
$client->observe(); // reads from $_SERVER; safe to call on every request
```

**Where the visitor's address comes from.** SilentShield confirms an agent by
its address (published ranges). Behind nginx, Traefik or Cloudflare
`REMOTE_ADDR` is your proxy, and every genuine agent would look spoofed. So
`observe()` sends an address only when you say where it comes from — otherwise
the sighting carries none (visits are still counted; signed agents are still
confirmed):

```php
// Behind your own reverse proxies (CIDRs or IPs): X-Forwarded-For is read from
// the right, only when REMOTE_ADDR is one of them.
$client = new Client('YOUR_KEY', ['trusted_proxies' => ['10.0.0.0/8']]);
// …or: nothing in front of PHP, REMOTE_ADDR is the visitor.
$client = new Client('YOUR_KEY', ['direct_connection' => true]);
```

The `Enforcer`'s block report follows the same rule with its own
`trusted_proxies` / `direct_connection`.

### 2. Verify on form submit

Collect the SilentShield nonce from your form and verify it when the form is
submitted. `verify()` returns `true` **only** for a human verdict
(`ok === true && verdict === "human"`) — the verdict already reflects the bot
threshold you configured in your dashboard. It is **fail-secure**: any
API/transport error returns `false`.

The field is named **`behavior_nonce`** — that is what the widget injects into
your form. (Earlier versions of this README said `silentshield_nonce`; that
field is never set, so following it meant verifying an empty string and
rejecting every submission.)

```php
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $nonce = $_POST['behavior_nonce'] ?? '';

    if ($client->verify($nonce)) {
        // Human — process the submission.
    } else {
        // Bot or verification failed — reject / challenge.
        http_response_code(403);
        exit('Verification failed.');
    }
}
```

#### Binding the verdict to your form (`$formKey`)

```php
$client->verify($nonce, null, 'f1a2b3c4d5e6f7');   // $pageUrl null = auto-detected, as before
```

Optional third argument: the `form_key` of the form **your server** is
checking. The service then judges the nonce against that form instead of the
form the browser named, so a measurement taken on a lenient form of the same
key does not pass a strict one. Omitted, `null` or `''`: the request body is
exactly as before, without `form_key`.

Whether the service acts on the field is a rollout stage resolved per
account — the account that owns the API key —, not a setting of the key.
Off, the field changes nothing. In the observe stage the response stays
exactly the same, but a request whose form differs from the measured one is
counted and logged. In the enforce stage, when the forms differ, the
measurement's own verdict applies together with the action set for the form
you named; a rejection carries the code `FORM_MISMATCH`. A human stays human.

**Where the `form_key` comes from.** It is not part of the submitted form data:
the widget computes it in the browser and sends it only with its own telemetry.
A value read from `$_POST` would be the visitor's to choose, so it would bind
nothing. Your server has to know the key of each form in advance and pass it
exactly as the widget computes it — a different spelling counts as a different
form. Give the form a `data-ss-form="…"` attribute so its key depends only on
that name, not on its fields or the page it sits on. Then the SDK computes the
key exactly as the widget does:

```php
// Template: <form method="post" data-ss-form="contact"> … </form>
$ok = $client->verify($nonce, null, \SilentShield\Client::formKeyForMarker('contact'));
```

The marker comes from your template, never from `$_POST`.
The full key is shown in the dashboard: API Keys → your key → Forms → open the
form's details, field "Form key" (the form list shortens it to 12 characters).

#### Why `false` is not always "bot"

> **Update (plan/162, 14.10.2026): above the quota the service no longer checks.** Once an account has used up its
> monthly quota, `/verify` does not assess the visitor any more: it answers `ok: true`, `verdict: "human"`,
> `confidence: 1.0` and adds `unprotected: true` (reason `QUOTA_EXHAUSTED_UNCHECKED`, header
> `X-SilentShield-Protection: suspended-quota`). The SDK therefore reports a human — **and the form is not protected**.
> Watch the `X-Quota-Exhausted` header or the dashboard; switching plans restores checking immediately. The `429`
> described below only occurs when the operator switches on the emergency mode.

#### `true` without a check: `lastUnprotected()`

`verify()` can return `true` although nobody checked the visitor. `lastUnprotected()` says so after every call, and
`lastUnprotectedReason()` names the case:

| `lastUnprotectedReason()` | Meaning |
|---|---|
| `UNPROTECTED_QUOTA_EXHAUSTED` (`QUOTA_EXHAUSTED_UNCHECKED`) | Account over its monthly quota, let through unchecked (see above) |
| `UNPROTECTED_PROTECTION_PAUSED` (`PROTECTION_PAUSED`) | Protection is paused (no plan after the trial): the service blocks nothing, even a measured "human" is no protection |
| `UNPROTECTED_FAIL_OPEN` (`UNVERIFIED_FAIL_OPEN`) | A failure waved through by `fail_open_on` (see below) |

```php
if ($client->verify($nonce) && $client->lastUnprotected()) {
    error_log('SilentShield did not check this submission: ' . $client->lastUnprotectedReason());
}
```

`verify()` is fail-secure, so it also returns `false` when we could not answer
at all. One of those cases deserves its own handling: **your monthly quota is
used up.** The service then answers `429 quota_exceeded`, and until the 1st of
next month every real visitor would be turned away as a bot — on a site whose
owner sees nothing but "verification failed" and reasonably blames the bot
detection.

`lastFailure()` tells you which case you are in:

```php
if (!$client->verify($nonce)) {
    if ($client->lastFailure() === Client::FAILURE_QUOTA_EXCEEDED) {
        // OUR billing state, not this visitor's fault. Fall back to your own
        // checks (honeypot, timing, rate limit) instead of rejecting humans
        // for the rest of the month — and top up the plan.
        error_log('SilentShield quota exhausted; resets in '
            . ($client->lastRetryAfter() ?? 0) . 's');
        // …your own decision here…
    } else {
        http_response_code(403);
        exit('Verification failed.');
    }
}
```

| `lastFailure()` | Meaning | Suggested handling |
|---|---|---|
| `FAILURE_BOT` | The service assessed the visitor and said no | Reject — this is the case you configured |
| `FAILURE_QUOTA_EXCEEDED` | Monthly quota used up (429). Lasts until the 1st | Fall back to your own checks; upgrade |
| `FAILURE_RATE_LIMITED` | Too many requests right now (429). Over in seconds | Reject or retry |
| `FAILURE_AUTH` | The service refused **your key**, not the visitor: 401 (missing or unknown key) or 403 from the key check (key deactivated or expired, account not active) | Your integration is broken — every visitor gets this. Alert yourself; see `fail_open_on` |
| `FAILURE_TRANSPORT` | No answer at all (network, timeout) | Your call — reject is the safe default |
| `FAILURE_HTTP` / `FAILURE_MALFORMED` | Any 5xx (an outage at SilentShield, even with a verdict in the body), or any other non-2xx without a verdict / unreadable answer | Reject is the default; `fail_open_on` can let `http` through (your choice) |

Any 4xx that carries a verdict (a `403`, or a `400` "missing nonce") is the service saying no and reports `FAILURE_BOT`; only `401` and `429` keep their own reasons. A 5xx is never a verdict: it reports `FAILURE_HTTP`, even if an older server still sends `"verdict": "bot"`.

`lastHttpStatus()` returns the HTTP status of the last answer (`null` when none arrived). With `FAILURE_HTTP` it separates
an outage at SilentShield (`>= 500`) from a 4xx without a verdict (e.g. a proxy's `404`), so an integration can treat only
the former as downtime.

### Checking a form in one line: `verifyRequest()`

The widget puts the nonce into the hidden field `behavior_nonce`. `verifyRequest()` reads it from the submitted form
and calls `verify()`:

```php
$client = new SilentShield\Client(getenv('SILENTSHIELD_API_KEY'));

if (!$client->verifyRequest()) {
    // lastFailure() says why: 'no_nonce', 'bot', 'transport', …
    http_response_code(403);
    exit;
}
// passed
```

- Signature: `verifyRequest(?array $post = null, ?string $pageUrl = null, ?string $formKey = null, string $field = 'behavior_nonce'): bool`.
  Without `$post` it reads `$_POST`, and for a JSON request (`Content-Type: …json`) the JSON body. Never the query string.
- `$formKey`: the form YOUR server checks (see `verify()`); never read from the request.
- `true` only for an explicit `"human"`. A `"suspicious"` verdict returns `false` — also when it comes as `ok: false`.
- No nonce: `false`, no call to the service, `lastFailure()` is `Client::FAILURE_NO_NONCE`. Not waved through, not even
  with `fail_open_on`.
- Network failures and outages follow your `fail_open_on` exactly as `verify()` does — default fail-closed
  (`lastFailedOpen()` tells a waved-through submission). A `"bot"` verdict is never waved through.
- Unchecked answers pass: when the service answers `"human"` without checking — account over its monthly quota, or
  protection paused for the account — `verifyRequest()` returns `true`. That is the existing server behaviour, the
  helper does not change it. This SDK does not expose the `unprotected` flag yet, so you cannot tell such a submission
  apart here; watch the `X-SilentShield-Protection` / `X-Quota-Exhausted` headers or the dashboard (see below).

### Fail-open or fail-closed: `fail_open_on`

By default every failure is **fail-closed**: `verify()` returns `false`. That
has not changed. If you would rather let visitors through when SilentShield could
not judge them — say, while your key is misconfigured — name those failures:

```php
$client = new Client('YOUR_KEY', [
    'fail_open_on' => [Client::FAILURE_AUTH, Client::FAILURE_TRANSPORT], // default: []
]);

$human = $client->verify($nonce);
if ($client->lastFailedOpen()) {
    error_log('SilentShield not consulted (' . $client->lastFailure() . ') — submission let through');
}
if (!$human) {
    http_response_code(403);
    exit('Verification failed.');
}
```

Allowed values: `FAILURE_AUTH`, `FAILURE_QUOTA_EXCEEDED`, `FAILURE_RATE_LIMITED`,
`FAILURE_HTTP`, `FAILURE_MALFORMED`, `FAILURE_TRANSPORT`. `FAILURE_BOT` is ignored —
a verdict is never waved through. While a listed failure lasts, your form is **not
protected**; `lastFailure()` and `lastFailedOpen()` tell you so on every call, and the
SDK writes one `error_log` line per submission let through (reason only — no key, no
visitor data).

### Options

```php
$client = new Client('YOUR_KEY', [
    'verify_timeout'  => 5,        // seconds, blocking verify call
    'observe_timeout' => 2,        // seconds, fire-and-forget beacon
    'cache_dir'       => '',       // bot-directory cache; default: private <sys temp>/silentshield-<user> (0700)
    'insecure'        => false,    // dev only: skip TLS verification
    'fail_open_on'    => [],       // FAILURE_* reasons to let through (see above); default none
    'trusted_proxies' => [],       // your reverse proxies; observe() then reports the visitor address
    'direct_connection' => false,  // or: REMOTE_ADDR is the visitor (no proxy in front)
    'signing_secret'  => '',       // sss_… from the dashboard: sign reportBlock() (see below)
    'verify_url'      => '',       // override the verify endpoint (see below); default https://api.silentshield.io/v1/verify
    'report_block_url' => '',      // override the reportBlock() endpoint; default https://api.silentshield.io/api/v1/captcha/report-block
    'observe_url'     => '',       // override the observe() telemetry endpoint; default https://api.silentshield.io/api/v1/agent/telemetry
    'directory_url'   => '',       // override the bot-directory endpoint; default https://api.silentshield.io/api/v1/agent/bot-directory
]);
```

### Own verify endpoint (`verify_url`)

Like `WithVerifyURL` (Go) and `verifyUrl` (Node), `verify_url` replaces the full verify URL, e.g. for the EU endpoint:

```php
$client = new Client(getenv('SILENTSHIELD_SECRET_KEY'), [
    'verify_url' => 'https://api-eu.silentshield.io/v1/verify',
]);
```

The nonce and your secret key travel in this request, so the URL must use `https`. Plain `http` is accepted only for
`localhost`, `127.0.0.1` and `[::1]` (tests against a local server). Any other URL makes the constructor throw an
`InvalidArgumentException` — at startup, not silently on the first submission.

The other endpoints can be replaced the same way — like `WithReportBlockURL`, `WithObserveURL` and `WithDirectoryURL`
(Go) and `reportBlockUrl`, `observeUrl`, `directoryUrl` (Node). Each takes the full URL, follows the same https rule and
falls back to its own default when empty. Set all of them if you use the EU endpoint:

```php
$client = new Client(getenv('SILENTSHIELD_SECRET_KEY'), [
    'verify_url'       => 'https://api-eu.silentshield.io/v1/verify',
    'report_block_url' => 'https://api-eu.silentshield.io/api/v1/captcha/report-block',
    'observe_url'      => 'https://api-eu.silentshield.io/api/v1/agent/telemetry',
    'directory_url'    => 'https://api-eu.silentshield.io/api/v1/agent/bot-directory',
]);
```

A signed `reportBlock()` signs the path of `report_block_url`, exactly as sent.

### Signed block reports (`signing_secret`)

`reportBlock()` (a submission your own code rejected before asking SilentShield) can be signed:

```php
$client = new Client(getenv('SILENTSHIELD_SECRET_KEY'), [
    'signing_secret' => getenv('SILENTSHIELD_SIGNING_SECRET'),
]);
$client->reportBlock(Client::BLOCK_HONEYPOT, 'contact');
```

The secret comes from the dashboard (key page) and has the form `sss_<base64url>`. Keep it on your server, like the secret key. Each request then carries `X-SS-Timestamp` (Unix seconds), `X-SS-Nonce` (32 random characters) and `X-SS-Signature`: lower-case hex HMAC-SHA256, keyed with the base64url-decoded bytes after `sss_`, over

```text
METHOD + "\n" + PATH + "\n" + hex(sha256(raw body)) + "\n" + TIMESTAMP + "\n" + NONCE
```

where PATH is the request path without query string. The service can then reject forged and replayed reports. Without a secret nothing changes: reports are sent unsigned, exactly as before. A malformed secret sends nothing (and logs it via `error_log`).

`Client::signRequest($secret, $method, $path, $body, $timestamp, $nonce)` is public if you post to the endpoint yourself.

## How bot detection works

`observe()` treats a request as a bot candidate when the User-Agent matches a
known AI-agent token **or** any `Signature*` request header is present. The
known-token list is refreshed (and cached ~24h to a temp file) from the live
bot directory at `https://api.silentshield.io/api/v1/agent/bot-directory`, with
an embedded fallback list (GPTBot, ClaudeBot, PerplexityBot, Bingbot, Applebot,
Amazonbot, CCBot, Bytespider, meta-externalagent, and more).

## GDPR / privacy note

The **observe** feature sends minimal telemetry about **bot** requests only —
User-Agent, IP, request path (query string stripped), HTTP method, and any HTTP
Message Signature metadata. It is **never** triggered for human visitors, so no
telemetry about your human users is transmitted. Because the IP address of an
automated agent may in some jurisdictions be treated as personal data, disclose
this processing in your privacy policy and ensure you have a lawful basis (e.g.
legitimate interest in security and abuse prevention). Verification only
transmits the opaque nonce you collected — no form field contents are sent.

**Query strings.** By default no query string leaves your server. If you enabled
query-string capture for this key in the SilentShield dashboard, pass
`'send_full_uri' => true` to `Client` (for `observe()`) and to `Enforcer` (for
block reports, since 1.6.0): the path is then sent with its query
(`/search?q=shoes`), never the fragment, at most 1024 bytes. Without capture
enabled on the key, the service strips the query on arrival.

## Testing

A dependency-free test runner is included:

```bash
C:\xampp\php\php.exe tests\ClientTest.php
```

## Enforcement — actually block AI bots (`Enforcer`)

`Client::observe()` only records visits. To **block** disallowed bots per the
policy you set in the SilentShield dashboard, use the `Enforcer`. It fetches the
signed policy bundle, verifies its Ed25519 signature (libsodium) against the
pinned keys, caches it on disk, and decides per request — a **403** for a denied
bot, **429** for a throttled one. **Fail-open:** any error, an unverifiable
bundle, or monitor mode lets the request through.

Drop it in at the very top of your front controller:

```php
require __DIR__ . '/vendor/autoload.php';

// Blocks + exits on a denied bot; otherwise returns and your app continues.
(new \SilentShield\Enforcer('YOUR_SITE_KEY'))->enforce();
```

Or decide yourself:

```php
$decision = (new \SilentShield\Enforcer('YOUR_SITE_KEY'))->decide();
if ($decision !== null) {
    http_response_code($decision['status']);          // 403 or 429
    if ($decision['retry_after'] > 0) header('Retry-After: ' . $decision['retry_after']);
    exit;
}
```

Requirements: `ext-sodium` + `ext-curl` (both in PHP 8.1 core). For a real block,
`agent_gateway_enforce` must be enabled and a Block rule set on the key (otherwise
the bundle is `monitor` → nothing blocks). Bots are *verified* only when their
source IP is in the operator's published range; behind a reverse proxy, restore
the real client IP into `$_SERVER['REMOTE_ADDR']` or set `trusted_proxies`
(below).

### Spoofed agents (`spoof` rules)

A `spoof` rule blocks requests whose User-Agent claims an agent (e.g. Googlebot)
while the source IP lies outside every range the operator publishes for that
address family. It needs the **visitor's** address — behind a reverse proxy
`REMOTE_ADDR` is the proxy, and a spoof rule would block the genuine Googlebot.
So the verdict is **off** until you say where the address comes from:

```php
// Behind your own reverse proxies (CIDRs or IPs): X-Forwarded-For is read from
// the right, only when REMOTE_ADDR is one of them.
$enf = new \SilentShield\Enforcer('YOUR_SITE_KEY', ['trusted_proxies' => ['10.0.0.0/8']]);
// …or: nothing in front of PHP, REMOTE_ADDR is the visitor.
$enf = new \SilentShield\Enforcer('YOUR_SITE_KEY', ['direct_connection' => true]);
```

With either option the same address also decides *verified*, and the enforcer
tells the dashboard it supports spoof and ip rules (`caps=…,ip,spoof,…`). Without
one it never calls a request spoof, never matches an `ip` rule (REMOTE_ADDR may
be your proxy — a rule blocking it would hit every visitor) and declares
`caps=behaviors,header,user_agent` — the dashboard
then shows spoof and ip rules as not supported by this installation.

### Per-visitor throttling ("Protect login", `visitor_rate`)

Throttle rules with a per-visitor key (for example the template "Protect login":
at most 10 `POST`s per minute and IP on `/wp-login.php`) are counted **per
visitor**: key `ip` (IPv6 always per `/64`), `ip_prefix` (IPv4 `/24`, IPv6 `/64`)
or `ip_path` (IP plus exact path). Over the limit the enforcer answers `429` with
`Retry-After` (seconds until the window ends). Fixed window, the same as every
other SilentShield enforcer (`sdks/testvectors/visitor_rate.json`).

It needs the visitor's address, so it runs **only with `trusted_proxies` or
`direct_connection`** (see above). Behind a proxy without these, `REMOTE_ADDR` is
the proxy: all visitors would share one counter and be locked out together.
Then the enforcer neither counts nor declares `visitor_rate`, and the server does
not send such rules to this installation. `disable_visitor_rate => true` turns it
off explicitly. An address that is itself one of your `trusted_proxies` is never
counted.

Counters live in APCu when available (shared by all PHP-FPM workers), otherwise
in small locked files in `<cache_dir>/silentshield_counters/` (a `0700`
directory, one subdirectory per time window, removed as a whole once the window
has ended; at most 20 000 counters per window — beyond that new visitors are not
counted). A symlink in place of a counter file or directory is refused. Any
storage error lets the request pass (fail-open). The managed request conditions
`user_agent` and `header` are understood as well, `ip` only with either option. A counter belongs to the
rule's content (condition, path, methods, key), not its position: a rule added
in front of it in the dashboard does not reset it.

#### Cache directory

The enforcer caches the signed policy bundle, the signing keys and the counters
on disk. By default it uses its own directory `silentshield-<user>` under the
system temp directory, created with `0700`. If that path is not a private
directory of the PHP user (a symlink, another owner, open permissions — e.g.
planted by another account on shared hosting), the enforcer does not use it,
lets every request pass and writes one `error_log` line per request. On shared
hosting set `cache_dir` to a directory inside your own account:

```php
$enf = new \SilentShield\Enforcer('YOUR_SITE_KEY', [
    'cache_dir' => __DIR__ . '/../var/silentshield', // writable only by your PHP user
]);
```

> Using **WordPress**? The SilentShield plugin ships this enforcer built-in from
> v2.9.0 — enable it under Advanced → "Block AI crawlers (enforce)". No code.

## License

MIT

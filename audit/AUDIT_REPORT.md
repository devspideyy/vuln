# Security audit: Simple Cloudflare Turnstile 1.44.7

> Publication status (2026-11-29): this is a preliminary static review. The PowerShell source scanner has run, but the PHP harnesses and a localhost WordPress integration test have not run. All severity estimates are provisional. Source observations are not proof of practical exploitation. See `VALIDATION_STATUS.md` in the published repository for qualifications, including intentional login caching, service-level concurrency behavior, and context hardening.

## Audit metadata

| Field | Value |
|---|---|
| Project | `ElliotSowersby/simple-cloudflare-turnstile` |
| WordPress slug | `simple-cloudflare-turnstile` |
| Version | `1.44.7` |
| Commit | `bb94b3e69b1e8b49b311d7204cce170ac8b5f3e9` |
| Audit date | 2026-11-26 |
| Review type | Focused defensive static review |
| Primary focus | Turnstile token lifecycle, WordPress nonces, login verification, replay and verification bypasses |

## Executive summary

No code path was found that directly creates an authenticated WordPress session without valid credentials. The ordinary `wp-login.php` path renders a Turnstile widget, hooks WordPress authentication, and sends the submitted token to Cloudflare Siteverify.

Five review observations require validation; the following are the original provisional severity estimates:

1. **High, configuration-dependent:** IP whitelisting can be bypassed by spoofing untrusted proxy headers.
2. **Medium:** successful verification state can be replayed across HTTP requests, including a five-minute WordPress-login window for the same account.
3. **Medium:** the plugin does not enforce local atomic token consumption, while Cloudflare documents that near-concurrent duplicate validations may succeed during redemption-state convergence.
4. **Medium:** the Siteverify `action` and `hostname` fields are not validated, permitting cross-form or cross-host token substitution within a shared widget configuration.
5. **Low:** the state-changing administrator API test form has no WordPress CSRF nonce.

The first four findings weaken the Turnstile gate. They do not remove WordPress password verification.

## Scope

The review covered:

- `inc/turnstile.php`
- `inc/verification.php`
- `inc/whitelist.php`
- `inc/failsafe.php`
- `inc/wordpress.php`
- WordPress, WooCommerce, Easy Digital Downloads, Ultimate Member, MemberPress, Simple Membership, Sunshine Photo Cart, FluentAuth, Wordfence, and Clean Login authentication paths
- Administrator POST/AJAX handlers and WordPress nonce usage
- Token reuse and verification context behavior

The review did not attempt a live login, send network traffic to a WordPress site, or test third-party plugin versions dynamically.

## Normal WordPress login flow

For a regular `wp-login.php` submission with WordPress login protection enabled:

1. `cfturnstile_field_login()` renders the widget with action `wordpress-login`.
2. `cfturnstile_wp_login_check()` runs on WordPress's `authenticate` filter at priority 21.
3. Unless a skip, whitelist, failsafe, or cached-verification branch applies, it calls `cfturnstile_check()`.
4. `cfturnstile_check()` posts the secret, token, and resolved client IP to Cloudflare Siteverify.
5. The login continues only when the returned body contains `success: true`.

Important ordering detail: WordPress's normal username/password authentication filters run before priority 21. Turnstile therefore acts as a post-credential gate, not as a pre-authentication request filter.

## Finding SCT-01: spoofable forwarding headers bypass IP whitelisting

**Severity:** High, configuration-dependent  
**Affected file:** `inc/whitelist.php:76-134`  
**Security property:** Turnstile must only be skipped for the actual whitelisted client address.

### Evidence

`cfturnstile_get_ip()` returns `HTTP_CF_CONNECTING_IP` whenever it contains a syntactically valid IP. It then considers several other client-controllable headers, including `HTTP_X_FORWARDED_FOR` and `HTTP_X_REAL_IP`. It never proves that `REMOTE_ADDR` is a trusted reverse proxy or Cloudflare edge.

`cfturnstile_whitelisted()` compares this resolved value to the administrator's IP allowlist. A match causes `cfturnstile_check()` to return success without contacting Cloudflare.

### Exploitation prerequisites

- The administrator enabled IP whitelisting.
- The attacker knows or guesses a whitelisted address.
- The web server, CDN, or reverse proxy permits a client-supplied forwarding header to reach PHP, or the origin is directly reachable.

### Impact

An unauthenticated request can impersonate the whitelisted address and skip Turnstile on every integration that uses `cfturnstile_whitelisted()`, including login and registration forms.

### Safe local validation

Run `scripts/test-ip-whitelist-spoof.php` against the checkout. It sets only local `$_SERVER` values, loads the plugin's real whitelist functions, and makes no network requests.

### Remediation

- Use `REMOTE_ADDR` by default.
- Add an explicit trusted-proxy configuration or filter.
- Read `CF-Connecting-IP` only if `REMOTE_ADDR` is within Cloudflare's published address ranges and the origin rejects direct public traffic.
- For `X-Forwarded-For`, walk from right to left and discard only known trusted proxy hops. Never accept the leftmost value merely because it is public.
- Use the same trusted resolver both for IP whitelisting and the optional Siteverify `remoteip` field.

## Finding SCT-02: verification transients permit cross-request replay

**Severity:** Medium  
**Affected files:** `inc/verification.php:13-67`, `inc/wordpress.php:84-102`  
**Security property:** a successful Turnstile token must not authorize unrelated later requests.

### Evidence

`cfturnstile_set_verified()` stores a WordPress transient keyed by a truncated MD5 of a logical key and the submitted Turnstile token. `cfturnstile_get_verified()` reads the transient but does not consume it.

The WordPress login integration stores `cfturnstile_login_checked_<user ID>` for 300 seconds. A later request containing the same token and authenticating the same user returns early without Siteverify. `cfturnstile_field_login()` clears only the old generic key `cfturnstile_login_checked`, not the per-user key actually written by the login check.

Other integrations use the same helper with shorter lifetimes. Some consume the state on a later hook, while others permit multiple reads during the TTL.

### Impact

- One already-verified token can cover repeated logins to the same account for five minutes when the correct credentials are supplied.
- Registration, password-reset, or form integrations can accept additional submissions during shorter replay windows.
- A token validated near the end of its Cloudflare lifetime may remain accepted locally beyond Cloudflare's original expiration.

This is a CAPTCHA replay issue, not a password bypass.

### Safe local validation

Run `scripts/test-transient-replay.php`. It loads the real helper functions with in-memory WordPress transient stubs and verifies that two successive reads both return true.

### Remediation

- Use request-local static memoization when the same PHP request invokes validation hooks twice.
- For multi-request 2FA or payment flows, create a random server-side flow identifier bound to the browser session, intended user, expected action, and expiry.
- Consume the flow state when final authentication or order creation completes.
- Do not treat possession of the original Turnstile token alone as authorization to reuse a cached pass.

## Finding SCT-03: no atomic local protection against concurrent token reuse

**Severity:** Medium  
**Affected files:** `inc/turnstile.php:305-370`, `inc/wordpress.php:63-105`  
**Security property:** one solved token should cover at most one security-sensitive attempt, aside from an explicitly bound idempotent flow.

### Evidence

The core verification path sends a token to Siteverify and accepts any `success: true` response. It does not atomically claim or mark the token locally before allowing the protected operation.

Cloudflare documents that token redemption is eventually consistent: multiple validations submitted close together may succeed before redemption state propagates. It targets rejection of at least 99% of repeats received five seconds or more after the first successful validation, but closely timed requests are explicitly a convergence case.

For a wrong-password WordPress login, the per-user verification transient is not written because the authentication result has no user ID. Parallel requests can therefore present the same solved token with different credential guesses and each independently reach Siteverify.

### Impact

A bot can fan out a burst of concurrent credential guesses or form submissions using one solved token. The practical amplification depends on Cloudflare timing and network convergence.

### Remediation

- Store a cryptographic hash of the token in an atomic one-time-claim store before accepting the operation.
- WordPress transients alone are not an atomic lock. Use an atomic cache `add` operation where supported or a database row/option with unique-insert semantics.
- Release or expire the claim on transport failure according to a clearly defined retry policy.
- Keep explicit multi-step flows separate and bind them to a server-generated flow identifier.

## Finding SCT-04: Siteverify action and hostname are not enforced

**Severity:** Medium  
**Affected file:** `inc/turnstile.php:61-75`, `inc/turnstile.php:320-370`  
**Security property:** a token must be valid for the specific protected action and expected site.

### Evidence

The widget renders a `data-action` value, and callers pass the intended form action to `cfturnstile_check()`. After Siteverify, the plugin checks only `$response->success`. The returned `$response->action` and `$response->hostname` are used for analytics or ignored; they are never compared with expected values.

### Impact

- A token obtained from another protected form action can be substituted into a login request.
- If the same Turnstile widget is configured for multiple domains, or for any hostname, a token issued on one host can be submitted to another host sharing the secret.
- Per-action analytics continue to show the token's original action, but they do not prevent the protected operation.

### Remediation

- When `$form_action` is non-empty, require an exact constant-time-safe comparison with the returned action.
- Validate the returned hostname against a filtered allowlist derived from the site's canonical host and legitimate aliases.
- Account for WordPress Multisite and mapped domains explicitly.
- Return a distinct local error code such as `action-mismatch` or `hostname-mismatch` and fail closed.

Cloudflare reference: <https://developers.cloudflare.com/turnstile/get-started/server-side-validation/>

## Finding SCT-05: administrator API test lacks a CSRF nonce

**Severity:** Low  
**Affected file:** `inc/admin/admin-options.php:175-202`  
**Security property:** state-changing administrator POSTs must require a WordPress nonce and capability check.

### Evidence

The test form posts to the current page without `wp_nonce_field()`. A successful Turnstile response changes `cfturnstile_tested`, removes invalid-secret notices, and deletes a throttle transient. Access to the settings page is gated by `manage_options`, which limits impact, but the POST itself has no request-intent check.

### Impact

Under conditions where an attacker can obtain a token accepted by the target widget, the attacker can attempt a cross-site request that changes test status or suppresses an administrator warning. Modern browser cookie policies reduce but do not replace WordPress nonce protection.

### Remediation

- Add `wp_nonce_field( 'cfturnstile_admin_test' )` to the form.
- Require `check_admin_referer( 'cfturnstile_admin_test' )` before Siteverify or option changes.
- Check `current_user_can( 'manage_options' )` inside the processing branch as defense in depth.
- Process only an explicit POST action field rather than treating any posted Turnstile field as the test submission.

## Login-protection coverage gaps

These are important operational boundaries, not direct password bypasses:

- `XMLRPC_REQUEST` and `REST_REQUEST` return before the WordPress login Turnstile check. The plugin protects browser forms, not every authentication API.
- The `cfturnstile_wp_login_checks` filter intentionally allows integrations to suppress the global check after their own verification. Every callback returning true must remain bound to an in-process, already-verified flow; public nonces alone are not sufficient authorization.
- “Allow submissions” failsafe mode deliberately fails open when the Cloudflare health check or Siteverify request indicates an outage.
- User-agent whitelist entries are client-controlled by design and should not be treated as a security boundary.

## Nonce review notes

- Administrator export/import, analytics reset, log reset, and invalid-secret dismissal handlers combine capability checks with WordPress nonce validation.
- The administrator API test is the identified exception.
- Public WooCommerce and EDD nonces identify form flows but are not proof of humanity. The latest source generally combines them with handler-context checks; future integrations should follow that pattern.
- `inc/integrations/membership/wpuf.php` creates a `cfturnstile_login_check` nonce in two success branches but never returns, stores, or verifies it. This is dead code rather than an active protection.

## Recommended remediation order

1. Replace the client-controlled IP resolver or gate it behind trusted proxies.
2. Enforce expected action and hostname in the central verification function.
3. Add atomic replay protection and redesign reusable transients around explicit session-bound flows.
4. Add the administrator-test nonce and capability check.
5. Document REST/XML-RPC, fail-open mode, and spoofable user-agent whitelist limitations prominently.

## Regression-test plan

- A direct request with `REMOTE_ADDR=A` and `CF-Connecting-IP=B` must resolve to A unless A is a configured trusted Cloudflare edge.
- A leftmost attacker-controlled X-Forwarded-For value must not override the client address derived through trusted proxy hops.
- A token for `wordpress-comment` must be rejected by the `wordpress-login` check.
- A token returned for an unexpected hostname must be rejected.
- Two parallel claims for the same token must produce exactly one winner.
- Replaying a successful login token in a new browser/session must fail.
- The same PHP request may safely traverse duplicate validation hooks without a second Siteverify call.
- A valid 2FA flow may finish once, after which its verification state must be consumed.
- The administrator API test must fail without a valid WordPress nonce.
- XML-RPC and REST behavior must match the documented security policy.

## Verification performed

- Source tracing and targeted searches against commit `bb94b3e69b1e8b49b311d7204cce170ac8b5f3e9`.
- Review of current Cloudflare Siteverify guidance for action/hostname validation and token-reuse convergence.
- Clean Git worktree confirmation before packaging.

PHP, PHPUnit, Composer, and a WordPress integration environment were not available in the audit workspace, so the PHP harnesses are supplied for maintainer-side execution but were not executed here.

## Responsible handling

Before public disclosure, report confirmed vulnerabilities privately through the plugin's published security-reporting channel. Share the smallest necessary proof, affected version and commit, prerequisites, impact, and proposed regression tests. Do not test these conditions against WordPress installations without explicit authorization.


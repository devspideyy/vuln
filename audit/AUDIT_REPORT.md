# Security audit: Simple Cloudflare Turnstile 1.44.7

> Recheck status (2026-11-29): 15 controlled localhost checks passed using WordPress 6.8.3, PHP 8.3.36, and SQLite through WordPress Playground. WordPress functions and plugin code were real; Cloudflare Siteverify responses were mocked. The IP-header whitelist bypass was reproduced in the authentication chain. Same-user cache reuse was confirmed, but wrong passwords and different users were rejected. Several initial vulnerability labels were overstated and have been corrected below. See the repository's `RECHECK_REPORT.md` and `validation/runtime-results.json` for evidence and limits.

## Audit metadata

| Field | Value |
|---|---|
| Project | `ElliotSowersby/simple-cloudflare-turnstile` |
| WordPress slug | `simple-cloudflare-turnstile` |
| Version | `1.44.7` |
| Commit | `bb94b3e69b1e8b49b311d7204cce170ac8b5f3e9` |
| Audit date | 2026-11-26 |
| Recheck date | 2026-11-29 |
| Review type | Focused static review plus controlled localhost authentication-chain tests |
| Primary focus | Turnstile token lifecycle, WordPress nonces, login verification, replay and verification bypasses |

## Executive summary

No password bypass was established. The localhost tests exercised `wp_authenticate()` over an HTTP fixture; they did not test the complete browser form or session-cookie lifecycle. Source inspection shows that the ordinary `wp-login.php` path renders a Turnstile widget, hooks WordPress authentication, and sends the submitted token to Cloudflare Siteverify.

The initial review contained five observations. Rechecking supports the following narrower classifications:

1. **Conditional CAPTCHA-gate bypass, reproduced; provisional Medium:** IP whitelisting trusts client-controlled forwarding headers where the deployment does not sanitize them. The initial blanket High rating was not justified.
2. **Confirmed caching behavior; standalone vulnerability not established:** a verified token is reused for the same user. Wrong passwords, different users, and missing tokens fail. This cache supports multi-step authentication.
3. **Hardening hypothesis; exploit not demonstrated:** local atomic token consumption is absent. Cloudflare documents short-window concurrency as a service characteristic; this review did not measure it.
4. **Confirmed context-validation gap; exploit impact unproven:** controlled Siteverify success responses with mismatched action/hostname were accepted. A real valid token is still required outside the mock.
5. **Confirmed missing CSRF nonce; cross-site exploit unproven:** the authorized administrator-test function changed status without a submitted WordPress nonce when given a mocked CAPTCHA success.

Only the conditional IP-whitelist test established a route around the CAPTCHA gate in the tested configuration. None of the observations established authentication without a valid password. The tests do not establish five independently exploitable vulnerabilities.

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

The recheck sent local HTTP requests to a disposable WordPress Playground instance on `127.0.0.1`. It used WordPress's actual authentication, option, transient, nonce-related, and capability functions. The original PHP stub harnesses were not run. No public WordPress site or third-party integration was dynamically tested, and Cloudflare was not contacted by the test fixture.

## Normal WordPress login flow

For a regular `wp-login.php` submission with WordPress login protection enabled:

1. `cfturnstile_field_login()` renders the widget with action `wordpress-login`.
2. `cfturnstile_wp_login_check()` runs on WordPress's `authenticate` filter at priority 21.
3. Unless a skip, whitelist, failsafe, or cached-verification branch applies, it calls `cfturnstile_check()`.
4. `cfturnstile_check()` posts the secret, token, and resolved client IP to Cloudflare Siteverify.
5. The login continues only when the returned body contains `success: true`.

Important ordering detail: WordPress's normal username/password authentication filters run before priority 21. Turnstile therefore acts as a post-credential gate, not as a pre-authentication request filter.

## Finding SCT-01: spoofable forwarding headers bypass IP whitelisting

**Classification:** reproduced conditional CAPTCHA bypass; provisional Medium  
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

An unauthenticated request can impersonate the whitelisted address and skip Turnstile on paths using `cfturnstile_whitelisted()`. In localhost tests, correct credentials with no token were accepted with zero Siteverify calls after a spoofed CF-Connecting-IP or X-Forwarded-For value matched the whitelist. Wrong credentials still failed. The settings UI already warns about IP spoofing, so this should not be described as an unknown or novel issue solely from this review.

### Safe local validation

The original `scripts/test-ip-whitelist-spoof.php` uses WordPress stubs and remains unexecuted. The stronger recheck used real WordPress functions and real local HTTP headers; see `validation/run-local-tests.mjs` and `validation/runtime-results.json` in the repository.

### Remediation

- Use `REMOTE_ADDR` by default.
- Add an explicit trusted-proxy configuration or filter.
- Read `CF-Connecting-IP` only if `REMOTE_ADDR` is within Cloudflare's published address ranges and the origin rejects direct public traffic.
- For `X-Forwarded-For`, walk from right to left and discard only known trusted proxy hops. Never accept the leftmost value merely because it is public.
- Use the same trusted resolver both for IP whitelisting and the optional Siteverify `remoteip` field.

## Finding SCT-02: verification transients permit cross-request replay

**Classification:** confirmed cache behavior; standalone vulnerability not established  
**Affected files:** `inc/verification.php:13-67`, `inc/wordpress.php:84-102`  
**Security property:** a successful Turnstile token must not authorize unrelated later requests.

### Evidence

`cfturnstile_set_verified()` stores a WordPress transient keyed by a truncated MD5 of a logical key and the submitted Turnstile token. `cfturnstile_get_verified()` reads the transient but does not consume it.

The WordPress login integration stores `cfturnstile_login_checked_<user ID>` for 300 seconds. A later request containing the same token and authenticating the same user returns early without Siteverify. `cfturnstile_field_login()` clears only the old generic key `cfturnstile_login_checked`, not the per-user key actually written by the login check.

Other integrations use the same helper with shorter lifetimes. Some consume the state on a later hook, while others permit multiple reads during the TTL.

### Impact and correction

The local tests confirmed reuse in a new HTTP request for the same account and correct password. They also confirmed rejection of a wrong password, another account, a missing token, and a token whose cache entry was explicitly cleared. Thus the cached pass did not enable password guessing or cross-account authentication in the tested chain.

Cloudflare explicitly permits caching results when a flow requires it, and this plugin uses the cache for multi-step authentication. The initial Medium vulnerability classification was not established by the evidence. Other integrations and token-age edge cases remain source observations requiring separate tests.

### Safe local validation

The original `scripts/test-transient-replay.php` uses an in-memory transient stub and remains unexecuted. The recheck instead exercised the actual WordPress transient store and `wp_authenticate()` across separate HTTP requests.

### Remediation

- Use request-local static memoization when the same PHP request invokes validation hooks twice.
- For multi-request 2FA or payment flows, create a random server-side flow identifier bound to the browser session, intended user, expected action, and expiry.
- Consume the flow state when final authentication or order creation completes.
- Do not treat possession of the original Turnstile token alone as authorization to reuse a cached pass.

## Finding SCT-03: no atomic local protection against concurrent token reuse

**Classification:** concurrency-hardening hypothesis; no exploit demonstrated  
**Affected files:** `inc/turnstile.php:305-370`, `inc/wordpress.php:63-105`  
**Security property:** one solved token should cover at most one security-sensitive attempt, aside from an explicitly bound idempotent flow.

### Evidence

The core verification path sends a token to Siteverify and accepts any `success: true` response. It does not atomically claim or mark the token locally before allowing the protected operation.

Cloudflare documents that token redemption is eventually consistent: multiple validations submitted close together may succeed before redemption state propagates. It targets rejection of at least 99% of repeats received five seconds or more after the first successful validation, but closely timed requests are explicitly a convergence case.

For a wrong-password WordPress login, the per-user verification transient is not written because the authentication result has no user ID. Parallel requests can therefore present the same solved token with different credential guesses and each independently reach Siteverify.

### Impact

A burst amplification scenario is a hypothesis, not a measured result. No real token-concurrency experiment was conducted. The documentation describes a Cloudflare service characteristic, and the absence of a local lock alone does not establish a plugin vulnerability. The initial Medium vulnerability label was too strong.

### Remediation

- Store a cryptographic hash of the token in an atomic one-time-claim store before accepting the operation.
- WordPress transients alone are not an atomic lock. Use an atomic cache `add` operation where supported or a database row/option with unique-insert semantics.
- Release or expire the claim on transport failure according to a clearly defined retry policy.
- Keep explicit multi-step flows separate and bind them to a server-generated flow identifier.

## Finding SCT-04: Siteverify action and hostname are not enforced

**Classification:** confirmed context-hardening gap; practical exploit impact unproven  
**Affected file:** `inc/turnstile.php:61-75`, `inc/turnstile.php:320-370`  
**Security property:** a token must be valid for the specific protected action and expected site.

### Evidence

The widget renders a `data-action` value, and callers pass the intended form action to `cfturnstile_check()`. After Siteverify, the plugin checks only `$response->success`. The returned `$response->action` and `$response->hostname` are used for analytics or ignored; they are never compared with expected values.

### Impact

- A local controlled success response with action `wordpress-comment` and hostname `different.example.invalid` was accepted by the login verifier. This proves the missing comparisons.
- No real cross-form or cross-host token was obtained or redeemed. Practical impact depends on widget sharing and Cloudflare hostname restrictions.
- The action is a client-selected identifier; comparing it alone is not proof of form provenance. The original Medium exploit classification was not established.

### Remediation

- When `$form_action` is non-empty, require an exact comparison with the returned action if the integration's policy requires action isolation.
- Validate the returned hostname against a filtered allowlist derived from the site's canonical host and legitimate aliases.
- Account for WordPress Multisite and mapped domains explicitly.
- Return a distinct local error code such as `action-mismatch` or `hostname-mismatch` and fail closed.

Cloudflare reference: <https://developers.cloudflare.com/turnstile/get-started/server-side-validation/>

## Finding SCT-05: administrator API test lacks a CSRF nonce

**Classification:** missing nonce confirmed; practical cross-site exploit not established  
**Affected file:** `inc/admin/admin-options.php:175-202`  
**Security property:** state-changing administrator POSTs must require a WordPress nonce and capability check.

### Evidence

The test form posts to the current page without `wp_nonce_field()`. A successful Turnstile response changes `cfturnstile_tested`, removes invalid-secret notices, and deletes a throttle transient. Access to the settings page is gated by `manage_options`, which limits impact, but the POST itself has no request-intent check.

### Impact

The local fixture set an administrator as the current user and called `cfturnstile_admin_test()` without a submitted WordPress nonce; a mocked CAPTCHA success changed `cfturnstile_tested` from `no` to `yes`. This confirms the missing intent check in the function. It is not an end-to-end CSRF proof: no cross-origin browser request, real token, or administrator cookie delivery was tested. The initial Low label should be treated as a code-hardening observation until those conditions and meaningful impact are demonstrated.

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

The initial review had no native PHP executable. The recheck installed WordPress Playground 3.1.66 locally and ran 15 checks with PHP 8.3.36, WordPress 6.8.3, and SQLite. All 15 expectations passed. The primary authentication filters were measured at priority 20 for WordPress username/email-password checks and 21 for the plugin. The fixture intercepted every external HTTP request; Siteverify was mocked, so real token validity, expiration, concurrency, and cross-host issuance remain untested. The local server was disposed after the run. The original two PHP stub harnesses were not executed.

## Responsible handling

Before public disclosure, report confirmed vulnerabilities privately through the plugin's published security-reporting channel. Share the smallest necessary proof, affected version and commit, prerequisites, impact, and proposed regression tests. Do not test these conditions against WordPress installations without explicit authorization.


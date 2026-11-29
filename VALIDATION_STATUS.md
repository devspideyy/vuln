# Validation status and qualifications

Published: 2026-11-29. Audited plugin version: 1.44.7. Commit: `bb94b3e69b1e8b49b311d7204cce170ac8b5f3e9`.

## What has actually run

- Targeted source searches and manual tracing of verifier, whitelist, authentication, and administrator handlers.
- The PowerShell static scanner against the original source checkout.
- Integrity verification of the supplied audit package.

The PHP scripts have not run. PHP and a WordPress database runtime were not available in the working environment. No WordPress installation was started on localhost. No credentials were submitted, and no Cloudflare token-redemption experiment was performed. This repository does not contain runtime evidence of a successful login bypass.

## Interpretation of the review observations

| ID | Established source observation | What remains unverified |
|---|---|---|
| SCT-01 | The IP resolver accepts forwarding headers without checking whether the immediate peer is a trusted proxy. | Actual bypass depends on a populated IP whitelist and whether the deployment forwards attacker-controlled headers. Requires an HTTP test against an isolated WordPress server. |
| SCT-02 | The verifier caches a pass keyed to the token and user for up to 300 seconds; reads do not consume it. | The login cache supports multi-step authentication. Same-user replay with correct credentials is not a password bypass. Demonstrate an unintended security effect and distinguish it from legitimate 2FA reuse. |
| SCT-03 | There is no local atomic one-time token claim in the central verification function. | Cloudflare's documented convergence behavior is a service characteristic. It has not been measured here or shown to produce a practical plugin-specific exploit. Treat this as a concurrency-hardening hypothesis. |
| SCT-04 | The central verifier does not compare the returned action or hostname with expected values. | This is a context-hardening gap. A valid token is still required; practical impact depends on widget sharing, hostname restrictions, and the intended action policy. |
| SCT-05 | The administrator API-test form has no WordPress nonce and can change test-status options. | A useful cross-site attack still needs an accepted CAPTCHA token and an authenticated administrator request. Cookie policies, origin conditions, and meaningful state impact need a full integration test. |

The severity labels in `audit/AUDIT_REPORT.md` were the initial static-review estimates. They are provisional and are not validated CVSS scores or confirmed vulnerability classifications.

## Next integration tests

Use a disposable localhost WordPress installation and the exact included plugin source. Record the WordPress version, PHP version, database backend, enabled integrations, configuration options, requests, responses, and verifier call counts.

1. Confirm that invalid credentials never produce an authenticated session, including when CAPTCHA verification is skipped.
2. For SCT-01, enable a whitelist entry; compare an ordinary request with a request carrying that address in a forwarding header. Check both verifier invocation and login outcome.
3. For SCT-02, exercise actual `wp_authenticate()` and transient functions in separate HTTP requests. Include same-user replay, different users, different browsers, wrong credentials, and a legitimate 2FA continuation.
4. For SCT-03, isolate local handler behavior from Cloudflare behavior. A mocked Siteverify response can prove local branching but cannot prove Cloudflare accepts concurrent reuse.
5. For SCT-04, return a controlled Siteverify result using WordPress's HTTP interception hooks to test the plugin's field comparisons. Separately use authorized widget configuration to assess the significance of cross-context tokens.
6. For SCT-05, test authenticated same-site and cross-site requests with and without a valid nonce and token, then document exactly which options change.

Clearly identify mocked HTTP responses in all results. Passing a mock result through a verifier is a branch test, not evidence that Cloudflare issued or accepted a token.

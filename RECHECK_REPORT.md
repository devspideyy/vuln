# Recheck and corrections

Rechecked on 2026-11-29 against plugin 1.44.7 at `bb94b3e69b1e8b49b311d7204cce170ac8b5f3e9`.

## Conclusion

Several earlier statements were too strong. This review does **not** establish five independently exploitable vulnerabilities or a login that succeeds without a valid password. The strongest reproduced result is a conditional bypass of the CAPTCHA gate through an IP whitelist and untrusted forwarding headers.

## Runtime evidence

The test used WordPress Playground CLI 3.1.66, actual WordPress 6.8.3, PHP 8.3.36, and SQLite. A temporary HTTP fixture called the real `wp_authenticate()`, plugin verifier, WordPress option and transient functions, and administrator-test function. It ran 15 checks, all of whose expected results were observed. The listener was bound to `127.0.0.1` and disposed after the test.

Cloudflare responses were deliberately mocked through WordPress's `pre_http_request` filter. No real Cloudflare token was obtained or redeemed. The fixture tested the authentication filter chain, not the complete browser login form, redirects, 2FA flow, or session-cookie lifecycle. The administrator test set the current administrator in-process; it did not demonstrate cross-site delivery of administrator cookies.

Raw observations are in [runtime-results.json](validation/runtime-results.json). The reproducible runner and PHP fixture are in [validation/](validation/).

| Original item | Rechecked result | Correct interpretation |
|---|---|---|
| IP-header whitelist bypass | CF-Connecting-IP and X-Forwarded-For matching a whitelist entry each caused correct credentials with no CAPTCHA token to be accepted with zero Siteverify calls. The baseline was rejected; wrong credentials remained rejected. | Reproduced conditional CAPTCHA bypass. Requires a known whitelist entry and a deployment forwarding client-controlled headers. The original blanket High rating was not justified. The UI already warns of spoofing. |
| Five-minute login-cache replay | Same user, same token, and correct password were accepted in a later HTTP request without another Siteverify call. Wrong password, another user, missing token, and an explicitly cleared entry were rejected. | Confirmed cache behavior supporting multi-step authentication. No password-guessing or cross-user bypass established. A standalone Medium vulnerability was not demonstrated. |
| Concurrent token reuse | Source has no local atomic token claim. Real Cloudflare concurrency was not tested. | Hardening hypothesis. Cloudflare documents eventual consistency as a service characteristic; that fact alone is not a plugin-specific vulnerability. |
| Missing action/hostname comparisons | A controlled success response with an unrelated action and hostname was accepted. | Missing comparisons confirmed. Real-world token substitution and resulting security impact remain unproven. Action is client-selected and equality alone does not prove form provenance. |
| Admin-test CSRF nonce | With an authorized administrator set in the fixture and a mocked CAPTCHA success, no WordPress nonce was needed to change the tested flag to yes. | Missing intent check confirmed. A practical cross-site attack was not demonstrated. |

## Other claims checked

- WordPress username/password and email/password filters ran at priority 20; the plugin filter ran at 21. The stated ordering is correct for this configuration.
- Ordinary requests with no token were rejected through the primary verifier.
- A transport error failed closed with failsafe disabled and allowed the correct-password request when the configured failsafe was `allow`.
- XML-RPC/REST skips are explicit source branches. This does not imply every REST endpoint accepts ordinary username/password authentication or that an attacker can set the PHP constants through a submitted field.
- The original two PHP scripts use stubs and were not executed. The new real-WordPress fixture is separate evidence.
- Third-party integrations received source review only; their complete workflows were not run.

## Documentation basis

Cloudflare's [current server-side validation documentation](https://developers.cloudflare.com/turnstile/get-started/server-side-validation/) describes token reuse convergence, recommends checking expected action/hostname, and permits caching the result for a flow that requires it. These qualifications narrow the earlier findings rather than confirming every original severity label.

The report and ZIP have been updated to reflect these corrections. Neither the source observations nor passing fixture expectations are a CVE assignment, an upstream confirmation, or proof of a production compromise.

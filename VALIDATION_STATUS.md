# Validation status and qualifications

Updated: 2026-11-29. Plugin 1.44.7 at `bb94b3e69b1e8b49b311d7204cce170ac8b5f3e9`.

## Executed

- Focused source review and the read-only PowerShell source scanner.
- 15 localhost expectations, all passed, through WordPress Playground CLI 3.1.66 with WordPress 6.8.3, PHP 8.3.36, and SQLite.
- Actual WordPress authentication, option, transient, and capability functions plus the real plugin code.
- Publication integrity verification: the initial package's 76 files and 75 manifest entries matched a fresh GitHub clone. The later correction commit adds this runtime evidence.

## What the test proves

See [the recheck report](RECHECK_REPORT.md) and [raw results](validation/runtime-results.json).

| Item | Observation | Qualification |
|---|---|---|
| IP whitelist | CF-Connecting-IP and X-Forwarded-For values matching an enabled whitelist skipped Siteverify in the real authentication chain. | Conditional CAPTCHA bypass; the password remains necessary, and a properly sanitizing proxy prevents this path. No blanket High severity is established. |
| Login cache | Same-user token reuse passed in another request. Wrong passwords, another user, missing tokens, and cleared entries failed. | Confirmed behavior supporting multi-step flows, not a demonstrated standalone authentication vulnerability. |
| Concurrency | No local token lock exists in the source. | Real Cloudflare concurrency was not measured. This remains a hardening hypothesis. |
| Context fields | A mocked success with different action/hostname was accepted. | Comparisons are absent; real cross-context token issuance and practical impact were not tested. |
| Admin nonce | In-process authorized-admin function invocation changed test status with no WordPress nonce and mocked CAPTCHA success. | Missing nonce confirmed; cross-site attack and browser cookie delivery were not demonstrated. |

The initial Medium labels for cache replay, concurrency, and context substitution were too strong as vulnerability conclusions. Treat them as observations with the qualifications above. The initial Low CSRF label similarly lacks an end-to-end cross-site proof. No validated CVSS scores are assigned.

## Remaining limits

- Siteverify was intercepted with WordPress's HTTP filter; no real Cloudflare token was issued or redeemed.
- HTTP requests reached a temporary local fixture calling `wp_authenticate()`. The complete `wp-login.php` browser form, session-cookie lifecycle, 2FA, and external plugins were not dynamically exercised.
- The administrator test set the current administrator in-process and called the function directly; it was not a cross-origin browser exploit.
- The two original PHP scripts use stubs and were not run. They remain included as review aids.
- XML-RPC and REST skip conditions are source observations, not proof that every API route accepts an ordinary password.

The local server was bound to loopback and disposed after the completed run. No public WordPress installation was tested.

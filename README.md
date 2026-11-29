# Turnstile plugin security review

Detailed source review of the WordPress plugin **Simple CAPTCHA with Cloudflare Turnstile 1.44.7**.

Audited upstream commit: [`bb94b3e69b1e8b49b311d7204cce170ac8b5f3e9`](https://github.com/ElliotSowersby/simple-cloudflare-turnstile/commit/bb94b3e69b1e8b49b311d7204cce170ac8b5f3e9).

## Review status

This is a **preliminary static review**. The read-only PowerShell scanner was executed. The two PHP harnesses use WordPress stubs and **have not been executed**. A localhost WordPress environment was not created, so no end-to-end login bypass has been demonstrated. No direct password or session authentication bypass was established.

Severity estimates in the original report are provisional. Read [validation status and qualifications](VALIDATION_STATUS.md) before interpreting the findings as confirmed vulnerabilities.

## Contents

- [Full audit report](audit/AUDIT_REPORT.md): source locations, prerequisites, impact hypotheses, remediation, and regression-test plan.
- [Review-script instructions](audit/README.md).
- [Read-only static scanner](audit/scripts/static-audit.ps1).
- [Offline IP-whitelist harness](audit/scripts/test-ip-whitelist-spoof.php).
- [Offline transient-replay harness](audit/scripts/test-transient-replay.php).
- [Original plugin source snapshot](source/simple-cloudflare-turnstile/).
- [Downloadable audit ZIP](artifacts/simple-cloudflare-turnstile-security-audit-1.44.7.zip).
- [Upstream Git history](artifacts/upstream-history.bundle), preserving the history and refs available in the audited checkout.
- [SHA-256 manifest](SHA256SUMS.txt).
- [Source provenance and attribution](PROVENANCE.md).

## Run the source scanner

From the repository root in PowerShell:

```powershell
& .\audit\scripts\static-audit.ps1 -RepoPath .\source\simple-cloudflare-turnstile
```

With PHP installed, the original offline harnesses can be run as follows:

```powershell
php .\audit\scripts\test-ip-whitelist-spoof.php .\source\simple-cloudflare-turnstile
php .\audit\scripts\test-transient-replay.php .\source\simple-cloudflare-turnstile
```

These scripts make no HTTP requests. The PHP harnesses exercise the plugin helpers using small WordPress stubs, so their output alone cannot establish full WordPress integration behavior. See the validation status document for the work still needed.

## Restore the upstream history

```powershell
git clone .\artifacts\upstream-history.bundle upstream-review
git -C .\upstream-review checkout bb94b3e69b1e8b49b311d7204cce170ac8b5f3e9
```

The `main` branch here stores the review package and source snapshot. Upstream commit history is supplied as a portable Git bundle. The original checkout and its remote were not changed.

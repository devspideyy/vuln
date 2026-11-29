# Simple Cloudflare Turnstile security-review package

This package documents a focused defensive audit of the WordPress plugin **Simple CAPTCHA with Cloudflare Turnstile**, version 1.44.7, commit `bb94b3e69b1e8b49b311d7204cce170ac8b5f3e9`.

Contents:

- `AUDIT_REPORT.md` — complete findings, evidence, prerequisites, impact, and remediation guidance.
- `VALIDATION_STATUS.md` — qualifications and the distinction between static observations and unverified practical impact.
- `scripts/static-audit.ps1` — read-only source scanner that prints the relevant code locations.
- `scripts/test-ip-whitelist-spoof.php` — offline harness that loads the real whitelist functions with WordPress stubs and demonstrates untrusted forwarding-header behavior.
- `scripts/test-transient-replay.php` — offline harness that loads the real verification helpers and demonstrates that a stored verification remains readable more than once.
- `SHA256SUMS.txt` — integrity hashes for the packaged files.

## Safety and scope

The scripts are intentionally local and non-destructive. They do not make HTTP requests, submit credentials, contact Cloudflare, or target a WordPress installation. Run them only against a source checkout you are authorized to review.

## Usage

Run the static scanner from PowerShell:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\scripts\static-audit.ps1 -RepoPath 'C:\path\to\simple-cloudflare-turnstile'
```

If PHP is installed, run the two offline behavioral checks:

```powershell
php .\scripts\test-ip-whitelist-spoof.php 'C:\path\to\simple-cloudflare-turnstile'
php .\scripts\test-transient-replay.php 'C:\path\to\simple-cloudflare-turnstile'
```

Each PHP script exits with:

- `0` when the tested risky behavior is no longer present.
- `2` when the current risky behavior is reproduced.
- `1` for an invalid path, missing dependency, or harness error.

The `2` status is intentional: it allows the scripts to act as regression checks after a fix.


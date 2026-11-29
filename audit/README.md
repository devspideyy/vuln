# Simple Cloudflare Turnstile security-review package

This package documents a focused defensive audit of the WordPress plugin **Simple CAPTCHA with Cloudflare Turnstile**, version 1.44.7, commit `bb94b3e69b1e8b49b311d7204cce170ac8b5f3e9`.

Contents:

- `AUDIT_REPORT.md` — complete findings, evidence, prerequisites, impact, and remediation guidance.
- `VALIDATION_STATUS.md` — qualifications and the distinction between static observations and unverified practical impact.
- `RECHECK_REPORT.md` and `validation/` — subsequent real-WordPress localhost checks, controlled Siteverify mocks, and raw results (15 expectations passed).
- `scripts/static-audit.ps1` — read-only source scanner that prints the relevant code locations.
- `scripts/test-ip-whitelist-spoof.php` — offline harness that loads the real whitelist functions with WordPress stubs and demonstrates untrusted forwarding-header behavior.
- `scripts/test-transient-replay.php` — offline harness that loads the real verification helpers and demonstrates that a stored verification remains readable more than once.
- `SHA256SUMS.txt` — integrity hashes for the packaged files.

## Safety and scope

The original scanner and two CLI PHP harnesses only inspect local source and make no HTTP requests. The later `validation/` suite starts a disposable localhost WordPress instance and submits dummy test credentials to its own HTTP fixture. Its Siteverify calls are mocked. Run the suite against the included source snapshot, never a deployed WordPress installation.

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

The later real-WordPress test suite uses Node.js and the pinned WordPress Playground runtime instead of native PHP. From the extracted package, install its runtime and provide the source path:

```powershell
Set-Location .\validation
npm install --ignore-scripts
node .\run-local-tests.mjs 'C:\path\to\simple-cloudflare-turnstile'
```

The recorded localhost run used actual WordPress authentication and transient functions, with controlled Siteverify responses. It did not test Cloudflare's live service or browser login cookies. The two original stub-based PHP harnesses remain unexecuted.

Each original CLI PHP harness exits with:

- `0` when the tested risky behavior is no longer present.
- `2` when the current risky behavior is reproduced.
- `1` for an invalid path, missing dependency, or harness error.

The `2` status is intentional: it allows the scripts to act as regression checks after a fix.


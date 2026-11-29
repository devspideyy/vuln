# Controlled localhost WordPress checks

Recorded result: **15/15 expectations passed** on 2026-11-29 using WordPress 6.8.3, PHP 8.3.36 (WASM), SQLite, Node.js 24.22.3, and WordPress Playground CLI 3.1.66.

Install the pinned runtime locally, then run from this directory:

```powershell
npm install --ignore-scripts
node .\run-local-tests.mjs
```

The original run used pnpm 11.25.0. Its optional native build for `fs-ext-extra-prebuilt` was skipped; the WASM runtime still completed all tests. The included `pnpm-lock.yaml` records the dependency resolution used by that run.

The runner downloads the pinned WordPress/PHP resources, mounts the included plugin source, starts a disposable server on loopback port 9438, creates two test subscriber accounts, submits local HTTP requests, writes `runtime-results.json`, and disposes the server. Use a free port or adjust the runner if 9438 is occupied. Do not mount a production installation.

`local-fixture.php` is injected into the disposable PHP filesystem with a random per-run request key. Do not copy it into a deployed site. It intentionally lets the local runner alter test options and call authentication functions.

Every external HTTP request made by the fixture is intercepted. Siteverify success, failure, context mismatch, and transport-error results are controlled mocks. Actual WordPress functions are used without stubbing. No real token issuance/redemption or Cloudflare concurrency was tested.

The recorded cases cover the baseline verifier gate, both proxy-header whitelist paths, correct and wrong credentials, same-user cache reuse across requests, rejection for another user or a missing token, cache clearing, context comparisons, failsafe behavior, the administrator-test nonce omission, and actual authentication-hook priorities.

Passing means the listed behavior was observed. It does not mean every behavior is an exploitable vulnerability. Read [the recheck report](../RECHECK_REPORT.md) for interpretation.

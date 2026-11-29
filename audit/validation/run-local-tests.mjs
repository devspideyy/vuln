import fs from 'node:fs';
import path from 'node:path';
import http from 'node:http';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const directory = path.dirname(fileURLToPath(import.meta.url));
const source = path.resolve(process.argv[2] || path.join(directory, '../source/simple-cloudflare-turnstile'));
if (!fs.existsSync(path.join(source, 'simple-cloudflare-turnstile.php'))) throw new Error('Plugin source path required');

// Force every server opened by this process to bind only to loopback.
const listen = http.Server.prototype.listen;
http.Server.prototype.listen = function (...args) {
  if (typeof args[0] === 'number' && (typeof args[1] === 'function' || args[1] === undefined)) {
    const callback = args[1];
    args = [args[0], '127.0.0.1', ...(callback ? [callback] : [])];
  }
  return listen.apply(this, args);
};

const { runCLI } = await import('@wp-playground/cli');
const key = crypto.randomBytes(24).toString('hex');
let site;
const records = [];
try {
  site = await runCLI({
    command: 'server',
    wp: '6.8.3',
    php: '8.3',
    port: 9438,
    workers: 1,
    login: false,
    quiet: true,
    'mount-before-install': [{ hostPath: source, vfsPath: '/wordpress/wp-content/plugins/simple-cloudflare-turnstile' }],
    blueprint: { steps: [
      { step: 'setSiteOptions', options: { cfturnstile_key: 'local-mock-site-key', cfturnstile_secret: 'local-mock-secret', cfturnstile_tested: 'yes', cfturnstile_login: 1, cfturnstile_login_only: 0 } },
      { step: 'activatePlugin', pluginPath: 'simple-cloudflare-turnstile/simple-cloudflare-turnstile.php' },
      { step: 'runPHP', code: "<?php require '/wordpress/wp-load.php'; wp_create_user('localreview_a','Local-test-only-42!','a@example.invalid'); wp_create_user('localreview_b','Local-test-only-42!','b@example.invalid'); delete_option('cfturnstile_do_activation_redirect');" },
    ] },
  });
  const address = site.server.address();
  if (address?.address !== '127.0.0.1') throw new Error('Server did not bind to loopback');
  await site.playground.writeFile('/wordpress/sct-local-fixture.php', fs.readFileSync(path.join(directory, 'local-fixture.php'), 'utf8').replace('__SCT_TEST_KEY__', key));
  // Playground emits a one-time reload redirect before dispatching the first request.
  await fetch(new URL('/', site.serverUrl), { redirect: 'manual' });

  async function check(name, fields, expected, headers = {}) {
    const response = await fetch(new URL('/sct-local-fixture.php', site.serverUrl), {
      method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded', 'x-sct-local-test': key, ...headers },
      body: new URLSearchParams({ case: 'auth', mode: 'reject', ...fields }), redirect: 'manual',
    });
    const body = await response.text();
    let data;
    try { data = JSON.parse(body); } catch { throw new Error(`Unexpected ${name} response ${response.status}, location=${response.headers.get('location')}: ${body.slice(0, 2000)}`); }
    const pass = Object.entries(expected).every(([k, v]) => data[k] === v);
    records.push({ name, httpStatus: response.status, expected, actual: data, pass });
    console.log(`${pass ? 'PASS' : 'FAIL'} ${name}: authenticated=${data.authenticated ?? 'n/a'}, siteverify_calls=${data.siteverify_calls}`);
    if (!pass) throw new Error(`Expectation failed for ${name}: ${JSON.stringify(data)}`);
  }

  await check('baseline_missing_token_rejected', {}, { authenticated: false, siteverify_calls: 1 });
  await check('cf_header_whitelist_skips_verifier', { whitelist: '1.1.1.1' }, { authenticated: true, siteverify_calls: 0, whitelisted: true }, { 'CF-Connecting-IP': '1.1.1.1' });
  await check('xff_header_whitelist_skips_verifier', { whitelist: '1.1.1.1' }, { authenticated: true, siteverify_calls: 0 }, { 'X-Forwarded-For': '1.1.1.1, 8.8.8.8' });
  await check('whitelist_does_not_bypass_wrong_password', { whitelist: '1.1.1.1', wrong_password: '1' }, { authenticated: false, siteverify_calls: 0 }, { 'CF-Connecting-IP': '1.1.1.1' });
  await check('cache_seed_with_mocked_success', { mode: 'pass', 'cf-turnstile-response': 'local-replay-token' }, { authenticated: true, siteverify_calls: 1 });
  await check('same_user_token_replay_separate_request', { 'cf-turnstile-response': 'local-replay-token' }, { authenticated: true, siteverify_calls: 0 });
  await check('cached_token_wrong_password_rejected', { 'cf-turnstile-response': 'local-replay-token', wrong_password: '1' }, { authenticated: false, siteverify_calls: 1 });
  await check('cached_token_different_user_rejected', { 'cf-turnstile-response': 'local-replay-token', username: 'localreview_b' }, { authenticated: false, siteverify_calls: 1 });
  await check('cached_pass_requires_original_token', {}, { authenticated: false, siteverify_calls: 1 });
  await check('explicit_clear_removes_cached_pass', { 'cf-turnstile-response': 'local-replay-token', clear_cache: '1' }, { authenticated: false, siteverify_calls: 1 });
  await check('mismatched_action_and_hostname_accepted_mock', { mode: 'mismatch', 'cf-turnstile-response': 'local-context-token' }, { authenticated: true, siteverify_calls: 1 });
  await check('transport_error_fail_closed_by_default', { mode: 'transport-error' }, { authenticated: false, siteverify_calls: 1 });
  await check('configured_failsafe_allow_is_fail_open', { mode: 'transport-error', failover: '1' }, { authenticated: true, siteverify_calls: 1 });
  await check('admin_test_updates_status_without_wp_nonce', { case: 'admin-test', mode: 'pass', 'cf-turnstile-response': 'local-admin-test-token' }, { authorized_admin: true, nonce_submitted: false, tested_after: 'yes', siteverify_calls: 1 });

  const coreCheck = await site.playground.run({ code: "<?php require '/wordpress/wp-load.php'; echo json_encode(array('username_password_priority' => has_filter('authenticate','wp_authenticate_username_password'), 'email_password_priority' => has_filter('authenticate','wp_authenticate_email_password'), 'plugin_priority' => has_filter('authenticate','cfturnstile_wp_login_check')));" });
  records.push({ name: 'actual_wordpress_auth_filter_priorities', actual: JSON.parse(coreCheck.text), pass: coreCheck.exitCode === 0 });
} finally {
  fs.writeFileSync(path.join(directory, 'runtime-results.json'), JSON.stringify({ date: new Date().toISOString(), runtime: 'WordPress Playground, actual WordPress/PHP/SQLite; Siteverify mocked', records }, null, 2) + '\n');
  if (site) await site[Symbol.asyncDispose]();
}

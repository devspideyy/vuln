<?php
/**
 * Offline regression harness for inc/whitelist.php.
 *
 * No HTTP requests are made. The script loads the plugin source with small
 * WordPress stubs, then supplies local $_SERVER values.
 */

if (PHP_SAPI !== 'cli') {
    fwrite(STDERR, "Run this script from the PHP CLI.\n");
    exit(1);
}

$repo = $argv[1] ?? '';
$source = rtrim($repo, "/\\") . DIRECTORY_SEPARATOR . 'inc' . DIRECTORY_SEPARATOR . 'whitelist.php';
if ($repo === '' || !is_file($source)) {
    fwrite(STDERR, "Usage: php test-ip-whitelist-spoof.php <plugin-repository>\n");
    exit(1);
}

define('ABSPATH', __DIR__);

$GLOBALS['sct_options'] = [
    'cfturnstile_whitelist_users'  => false,
    'cfturnstile_whitelist_ips'    => "1.1.1.1",
    'cfturnstile_whitelist_agents' => false,
];

function get_option($name, $default = false) {
    return array_key_exists($name, $GLOBALS['sct_options'])
        ? $GLOBALS['sct_options'][$name]
        : $default;
}

function apply_filters($tag, $value) {
    return $value;
}

function is_user_logged_in() {
    return false;
}

function wp_validate_auth_cookie($cookie = '', $scheme = '') {
    return false;
}

function wp_unslash($value) {
    if (is_array($value)) {
        return array_map('wp_unslash', $value);
    }
    return stripslashes((string) $value);
}

function sanitize_text_field($value) {
    return trim(strip_tags((string) $value));
}

require $source;

$_GET = [];
$_COOKIE = [];
$_SERVER = [
    'REMOTE_ADDR' => '8.8.8.8',
];

$baseline = cfturnstile_whitelisted();
if ($baseline) {
    fwrite(STDERR, "HARNESS ERROR: baseline request was unexpectedly whitelisted.\n");
    exit(1);
}

$_SERVER['HTTP_CF_CONNECTING_IP'] = '1.1.1.1';
$cfHeaderBypass = cfturnstile_whitelisted();

unset($_SERVER['HTTP_CF_CONNECTING_IP']);
$_SERVER['HTTP_X_FORWARDED_FOR'] = '1.1.1.1, 8.8.8.8';
$xffBypass = cfturnstile_whitelisted();

echo "Baseline with REMOTE_ADDR=8.8.8.8: " . ($baseline ? 'WHITELISTED' : 'not whitelisted') . PHP_EOL;
echo "With client CF-Connecting-IP=1.1.1.1: " . ($cfHeaderBypass ? 'WHITELISTED' : 'not whitelisted') . PHP_EOL;
echo "With client X-Forwarded-For starting 1.1.1.1: " . ($xffBypass ? 'WHITELISTED' : 'not whitelisted') . PHP_EOL;

if ($cfHeaderBypass || $xffBypass) {
    echo "RISK CONFIRMED: an untrusted forwarding header controls the whitelist address.\n";
    exit(2);
}

echo "PASS: untrusted forwarding headers did not control the whitelist address.\n";
exit(0);


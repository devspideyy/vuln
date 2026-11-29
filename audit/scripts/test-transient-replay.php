<?php
/**
 * Offline regression harness for inc/verification.php.
 *
 * No HTTP requests are made. WordPress transients are represented by an
 * in-memory array, and the plugin's real verification helpers are loaded.
 */

if (PHP_SAPI !== 'cli') {
    fwrite(STDERR, "Run this script from the PHP CLI.\n");
    exit(1);
}

$repo = $argv[1] ?? '';
$source = rtrim($repo, "/\\") . DIRECTORY_SEPARATOR . 'inc' . DIRECTORY_SEPARATOR . 'verification.php';
if ($repo === '' || !is_file($source)) {
    fwrite(STDERR, "Usage: php test-transient-replay.php <plugin-repository>\n");
    exit(1);
}

define('ABSPATH', __DIR__);

$GLOBALS['sct_transients'] = [];

function sanitize_text_field($value) {
    return trim(strip_tags((string) $value));
}

function set_transient($key, $value, $expiration) {
    $GLOBALS['sct_transients'][$key] = [
        'value' => $value,
        'expires' => time() + (int) $expiration,
    ];
    return true;
}

function get_transient($key) {
    if (!isset($GLOBALS['sct_transients'][$key])) {
        return false;
    }
    if ($GLOBALS['sct_transients'][$key]['expires'] < time()) {
        unset($GLOBALS['sct_transients'][$key]);
        return false;
    }
    return $GLOBALS['sct_transients'][$key]['value'];
}

function delete_transient($key) {
    unset($GLOBALS['sct_transients'][$key]);
    return true;
}

require $source;

$_POST = [
    'cf-turnstile-response' => 'offline-example-token',
];

$logicalKey = 'cfturnstile_login_checked_42';
cfturnstile_set_verified($logicalKey, '', 300);

$firstRead = cfturnstile_get_verified($logicalKey);
$secondRead = cfturnstile_get_verified($logicalKey);

echo "First read:  " . ($firstRead ? 'accepted' : 'rejected') . PHP_EOL;
echo "Second read: " . ($secondRead ? 'accepted' : 'rejected') . PHP_EOL;

cfturnstile_clear_verified($logicalKey);
$afterClear = cfturnstile_get_verified($logicalKey);
echo "After explicit clear: " . ($afterClear ? 'accepted' : 'rejected') . PHP_EOL;

if ($firstRead && $secondRead && !$afterClear) {
    echo "RISK CONFIRMED: the stored verification is reusable until explicitly cleared or expired.\n";
    exit(2);
}

echo "PASS: the verification state was consumed after its first read.\n";
exit(0);


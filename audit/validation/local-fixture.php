<?php
// Temporary localhost fixture. The runner replaces this sentinel in memory.
if (!isset($_SERVER['HTTP_X_SCT_LOCAL_TEST']) || !hash_equals('__SCT_TEST_KEY__', $_SERVER['HTTP_X_SCT_LOCAL_TEST'])) {
    http_response_code(403);
    exit;
}
require __DIR__ . '/wp-load.php';

// Every outbound request is intercepted. No CAPTCHA service is contacted.
$mode = isset($_POST['mode']) ? (string) $_POST['mode'] : 'reject';
$calls = 0;
add_filter('pre_http_request', function ($preempt, $args, $url) use (&$calls, $mode) {
    if (strpos($url, 'challenges.cloudflare.com/turnstile/v0/siteverify') === false) {
        return new WP_Error('local_network_blocked', 'External traffic disabled by local fixture');
    }
    $calls++;
    if ($mode === 'transport-error') {
        return new WP_Error('local_mock_transport_error', 'Controlled local transport error');
    }
    $body = array('success' => false, 'error-codes' => array('invalid-input-response'));
    if ($mode === 'pass' || $mode === 'mismatch') {
        $body = array(
            'success' => true,
            'action' => $mode === 'mismatch' ? 'wordpress-comment' : 'wordpress-login',
            'hostname' => $mode === 'mismatch' ? 'different.example.invalid' : '127.0.0.1',
            'challenge_ts' => gmdate('c'),
        );
    }
    return array('headers' => array(), 'body' => wp_json_encode($body), 'response' => array('code' => 200, 'message' => 'OK'), 'cookies' => array());
}, 10, 3);

update_option('cfturnstile_whitelist_users', 0);
update_option('cfturnstile_whitelist_agents', '');
update_option('cfturnstile_whitelist_ips', isset($_POST['whitelist']) ? (string) $_POST['whitelist'] : '');
update_option('cfturnstile_failover', !empty($_POST['failover']) ? 1 : 0);
update_option('cfturnstile_failsafe_type', 'allow');

$out = array('php' => PHP_VERSION, 'wordpress' => get_bloginfo('version'), 'real_wordpress_functions' => true, 'cloudflare_http_mocked' => true);

if (($_POST['case'] ?? '') === 'admin-test') {
    wp_set_current_user(1);
    update_option('cfturnstile_tested', 'no');
    ob_start();
    cfturnstile_admin_test();
    ob_end_clean();
    $out['authorized_admin'] = current_user_can('manage_options');
    $out['nonce_submitted'] = isset($_POST['_wpnonce']);
    $out['tested_after'] = get_option('cfturnstile_tested');
    update_option('cfturnstile_tested', 'yes');
} else {
    $username = isset($_POST['username']) ? (string) $_POST['username'] : 'localreview_a';
    $password = !empty($_POST['wrong_password']) ? 'incorrect-local-test-password' : 'Local-test-only-42!';
    if (!empty($_POST['clear_cache'])) {
        $target = get_user_by('login', $username);
        cfturnstile_clear_verified('cfturnstile_login_checked_' . $target->ID);
    }
    $result = wp_authenticate($username, $password);
    $out['authenticated'] = $result instanceof WP_User;
    $out['user_id'] = $result instanceof WP_User ? $result->ID : null;
    $out['error_codes'] = is_wp_error($result) ? $result->get_error_codes() : array();
    $out['resolved_ip'] = cfturnstile_get_ip();
    $out['whitelisted'] = cfturnstile_whitelisted();
    $out['primary_auth_filter_priority'] = has_filter('authenticate', 'cfturnstile_wp_login_check');
}
$out['siteverify_calls'] = $calls;
header('Content-Type: application/json');
echo wp_json_encode($out);

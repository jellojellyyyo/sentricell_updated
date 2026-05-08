<?php
/**
 * Send log digest email when new security_events exist and interval elapsed.
 *
 * CLI: php alert_digest_cron.php
 * Web: https://your-host/sentricell/alert_digest_cron.php?key=SENTRICELL_CRON_SECRET (or legacy MAKASECURECELL_CRON_SECRET)
 */
require __DIR__ . '/config.php';
require_once __DIR__ . '/auth_setup.php';
require_once __DIR__ . '/includes/sentricell_gmail.php';

if (PHP_SAPI !== 'cli') {
    $sec = defined('MAKASECURECELL_CRON_SECRET') ? (string) MAKASECURECELL_CRON_SECRET : '';
    $key = (string) ($_GET['key'] ?? '');
    if ($sec === '' || !hash_equals($sec, $key)) {
        http_response_code(403);
        header('Content-Type: text/plain; charset=utf-8');
        echo 'Forbidden';
        exit;
    }
    header('Content-Type: text/plain; charset=utf-8');
}

$pdo = get_db();
create_security_events_table($pdo);
ensure_sentricell_mail_digest_table($pdo);

$msg = sentricell_mail_digest_run($pdo);
if (PHP_SAPI === 'cli') {
    echo $msg . PHP_EOL;
} else {
    echo $msg;
}

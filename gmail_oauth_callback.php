<?php
/**
 * Gmail OAuth callback — stores refresh token for digest mailer.
 */
require 'config.php';
require_once __DIR__ . '/includes/session_secure.php';
require 'auth_setup.php';
require_once __DIR__ . '/includes/sentricell_gmail.php';

$pdo = get_db();
ensure_sentricell_mail_digest_table($pdo);

if (!isset($_SESSION['user']['id'])) {
    header('Location: login.php');
    exit;
}

$stmt = $pdo->prepare('SELECT role, status FROM dashboard_users WHERE id = ? LIMIT 1');
$stmt->execute([(int) $_SESSION['user']['id']]);
$row = $stmt->fetch(PDO::FETCH_ASSOC);
if (!$row || ($row['status'] ?? '') === 'rejected' || !sentricell_role_is_superadmin((string) ($row['role'] ?? ''))) {
    header('Location: dashboard.php');
    exit;
}

$expect = (string) ($_SESSION['gmail_oauth_state'] ?? '');
unset($_SESSION['gmail_oauth_state']);
$state = (string) ($_GET['state'] ?? '');
if ($expect === '' || !hash_equals($expect, $state)) {
    header('Location: email_alerts.php?gmail_err=' . rawurlencode('Invalid OAuth state. Try again.'));
    exit;
}

$err = (string) ($_GET['error'] ?? '');
if ($err !== '') {
    header('Location: email_alerts.php?gmail_err=' . rawurlencode('Google: ' . $err));
    exit;
}

$code = (string) ($_GET['code'] ?? '');
$redirect = sentricell_gmail_redirect_uri();
if ($code === '' || $redirect === '') {
    header('Location: email_alerts.php?gmail_err=' . rawurlencode('Missing authorization code.'));
    exit;
}

$token = sentricell_gmail_exchange_code($code, $redirect);
if ($token === null) {
    header('Location: email_alerts.php?gmail_err=' . rawurlencode('Token exchange failed.'));
    exit;
}
if (!empty($token['error'])) {
    $msg = (string) ($token['error_description'] ?? $token['error']);
    header('Location: email_alerts.php?gmail_err=' . rawurlencode($msg));
    exit;
}

$refresh = (string) ($token['refresh_token'] ?? '');
$access = (string) ($token['access_token'] ?? '');
if ($refresh === '' || $access === '') {
    header('Location: email_alerts.php?gmail_err=' . rawurlencode('No refresh token received. Disconnect any existing SentriCell access in your Google Account → Security → Third-party access, then try Connect again.'));
    exit;
}

$email = sentricell_gmail_fetch_sender_email($access);
if ($email === null || $email === '') {
    header('Location: email_alerts.php?gmail_err=' . rawurlencode('Could not read your Google account email. In Google Cloud → OAuth consent screen, add scope userinfo.email (or reconnect after updating the app).'));
    exit;
}

$enc = sentricell_encrypt($refresh);
if ($enc === null) {
    $enc = $refresh;
}

sentricell_mail_digest_update($pdo, [
    'gmail_refresh_token_enc' => $enc,
    'gmail_sender_email' => $email,
]);

$maxId = (int) $pdo->query('SELECT COALESCE(MAX(id), 0) FROM security_events')->fetchColumn();
sentricell_mail_digest_update($pdo, ['last_event_id_cursor' => $maxId]);

header('Location: email_alerts.php?gmail_ok=1');
exit;

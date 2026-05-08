<?php
/**
 * Begin Google OAuth (Gmail send scope) — superadmin only.
 */
require 'config.php';
require_once __DIR__ . '/includes/session_secure.php';
require 'auth_setup.php';
require_once __DIR__ . '/includes/sentricell_gmail.php';

$pdo = get_db();
create_dashboard_users_table($pdo);
ensure_main_admin($pdo);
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

if (trim((string) ($GOOGLE_CLIENT_ID ?? '')) === '' || trim((string) ($GOOGLE_CLIENT_SECRET ?? '')) === '') {
    header('Location: email_alerts.php?gmail_err=' . rawurlencode('Set GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET in config.php.'));
    exit;
}

$redirect = sentricell_gmail_redirect_uri();
if ($redirect === '') {
    header('Location: email_alerts.php?gmail_err=' . rawurlencode('Could not build redirect URL. Set SENTRICELL_BASE_URL or MAKASECURECELL_BASE_URL in config/env (e.g. https://localhost/sentricell).'));
    exit;
}

$state = bin2hex(random_bytes(16));
$_SESSION['gmail_oauth_state'] = $state;

$params = [
    'client_id' => (string) ($GOOGLE_CLIENT_ID ?? ''),
    'redirect_uri' => $redirect,
    'response_type' => 'code',
    'scope' => SENTRICELL_GMAIL_OAUTH_SCOPES,
    'access_type' => 'offline',
    'prompt' => 'consent',
    'state' => $state,
];

header('Location: https://accounts.google.com/o/oauth2/v2/auth?' . http_build_query($params, '', '&', PHP_QUERY_RFC3986));
exit;

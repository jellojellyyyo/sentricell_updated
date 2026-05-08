<?php
require 'config.php';
require_once __DIR__ . '/includes/session_secure.php';
require 'auth_setup.php';
require_once __DIR__ . '/includes/sentricell_consent.php';

$pdo = get_db();
create_dashboard_users_table($pdo);

if (!isset($_SESSION['user']['id'])) {
    header('Location: login.php');
    exit;
}

if ($_SERVER['REQUEST_METHOD'] !== 'POST' || ($_POST['action'] ?? '') !== 'accept') {
    header('Location: dashboard.php');
    exit;
}

if (!sentricell_consent_verify((string) ($_POST['csrf'] ?? ''))) {
    header('Location: dashboard.php?consent_csrf=1');
    exit;
}

$kind = strtolower(trim((string) ($_POST['kind'] ?? '')));
$uid = (int) $_SESSION['user']['id'];

$stmt = $pdo->prepare('SELECT id, role, status, eula_accepted_at, privacy_accepted_at, terms_accepted_at FROM dashboard_users WHERE id = ? LIMIT 1');
$stmt->execute([$uid]);
$row = $stmt->fetch(PDO::FETCH_ASSOC);
if (!$row || ($row['status'] ?? '') !== 'approved') {
    header('Location: dashboard.php');
    exit;
}

$expected = sentricell_consent_current_kind($row);
if ($expected === null || $kind !== $expected) {
    header('Location: dashboard.php?consent_error=1');
    exit;
}

$role = (string) ($row['role'] ?? '');

if ($kind === 'privacy') {
    $pdo->prepare("UPDATE dashboard_users SET privacy_accepted_at = NOW() WHERE id = ? AND status = 'approved'")->execute([$uid]);
} elseif ($kind === 'terms') {
    if ($role !== 'superadmin' && $role !== 'admin') {
        header('Location: dashboard.php?consent_error=1');
        exit;
    }
    $pdo->prepare("UPDATE dashboard_users SET terms_accepted_at = NOW() WHERE id = ? AND status = 'approved'")->execute([$uid]);
} elseif ($kind === 'eula') {
    if ($role !== 'admin' && $role !== 'user') {
        header('Location: dashboard.php?consent_error=1');
        exit;
    }
    $pdo->prepare("UPDATE dashboard_users SET eula_accepted_at = NOW() WHERE id = ? AND status = 'approved'")->execute([$uid]);
} else {
    header('Location: dashboard.php?consent_error=1');
    exit;
}

$target = sentricell_consent_redirect_target((string) ($_POST['redirect'] ?? 'dashboard.php'));
if (preg_match('/[\r\n]/', $target)) {
    $target = 'dashboard.php';
}
header('Location: ' . $target);
exit;

<?php
// AJAX: new security_events since last_timestamp (session required; scope matches dashboard).
require 'config.php';
require_once __DIR__ . '/includes/session_secure.php';
require_once __DIR__ . '/auth_setup.php';

header('Content-Type: application/json; charset=utf-8');

if (!isset($_SESSION['user']['id'])) {
    echo json_encode(['success' => false, 'error' => 'Unauthorized']);
    exit;
}

$pdo = get_db();
$stmt = $pdo->prepare('SELECT role, status FROM dashboard_users WHERE id = ? LIMIT 1');
$stmt->execute([(int) $_SESSION['user']['id']]);
$row = $stmt->fetch(PDO::FETCH_ASSOC);
if (!$row || ($row['status'] ?? '') === 'rejected') {
    echo json_encode(['success' => false, 'error' => 'Unauthorized']);
    exit;
}

$role = (string) ($row['role'] ?? 'user');
$is_staff = sentricell_role_is_staff($role);
$is_approved = ($row['status'] ?? '') === 'approved';
if (!$is_staff && !$is_approved) {
    echo json_encode(['success' => false, 'error' => 'Forbidden']);
    exit;
}

[$history_scope_sql, $history_scope_params] = sentricell_security_events_history_scope($role);
$last_timestamp = $_GET['last_timestamp'] ?? date('Y-m-d H:i:s', strtotime('-1 hour'));

try {
    $sql = 'SELECT * FROM security_events WHERE timestamp > ?' . $history_scope_sql . ' ORDER BY timestamp DESC LIMIT 50';
    $stmt = $pdo->prepare($sql);
    $stmt->execute(array_merge([$last_timestamp], $history_scope_params));
    $new_events = $stmt->fetchAll(PDO::FETCH_ASSOC);
    $new_events = array_map('sentricell_decrypt_security_event_row', $new_events);

    $latest_timestamp = $last_timestamp;
    if (!empty($new_events)) {
        $latest_timestamp = $new_events[0]['timestamp'];
    } else {
        $st2 = $pdo->prepare('SELECT timestamp FROM security_events WHERE 1=1' . $history_scope_sql . ' ORDER BY timestamp DESC LIMIT 1');
        $st2->execute($history_scope_params);
        $result = $st2->fetch(PDO::FETCH_ASSOC);
        if ($result) {
            $latest_timestamp = $result['timestamp'];
        }
    }

    echo json_encode([
        'success' => true,
        'new_events' => $new_events,
        'latest_timestamp' => $latest_timestamp,
        'count' => count($new_events),
    ], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
} catch (Exception $e) {
    echo json_encode([
        'success' => false,
        'error' => $e->getMessage(),
    ]);
}

<?php
// motion_receive.php - Receives motion detection from motion sensors (e.g., PIR)
require 'config.php';
require_once __DIR__ . '/auth_setup.php';

// simple secret to avoid random posts (change it)
$EXPECTED_KEY = 'MY_SECRET_KEY_123';

$input = $_POST; // form-data
if (!isset($input['key']) || $input['key'] !== $EXPECTED_KEY) {
    http_response_code(401);
    echo json_encode(['status'=>'error','msg'=>'Unauthorized']);
    exit;
}

$sensor_id = substr($input['sensor_id'] ?? '', 0, 64);
$distance = floatval($input['distance'] ?? 0);
$detection_type = substr($input['detection_type'] ?? 'Motion', 0, 32);

try {
    $pdo = get_db();

    create_security_events_table($pdo);
    ensure_sentricell_device_last_seen_table($pdo);

    $within_hours = sentricell_is_within_visiting_hours();
    if ($within_hours) {
        $event_type = 'Unauthorized';
        $message = 'UNAUTHORIZED: Motion detected without RFID card (' . ($detection_type ?: 'Unknown') . ') at ' . ($sensor_id ?: 'Unknown location');
    } else {
        $event_type = SENTRICELL_EVENT_TYPE_ANOMALY;
        $message = 'ANOMALY (outside visiting hours 8am–5pm): Motion without RFID card (' . ($detection_type ?: 'Unknown') . ') at ' . ($sensor_id ?: 'Unknown location');
    }
    if ($distance > 0) {
        $message .= ' (Distance: ' . number_format($distance, 1) . ' cm)';
    }

    $name = 'Unknown';
    $badge_number = null;
    $authorization_level = null;
    $uid = null;
    $in_out = 'In';
    if (isset($input['in_out'])) {
        $io = strtolower(trim((string) $input['in_out']));
        $in_out = ($io === 'out') ? 'Out' : 'In';
    }

    $message = sentricell_encrypt($message);

    $stmt = $pdo->prepare('INSERT INTO security_events (uid, event_type, authorization_level, name, badge_number, message, in_out, timestamp) VALUES (?, ?, ?, ?, ?, ?, ?, NOW())');
    $stmt->execute([$uid, $event_type, $authorization_level, $name, $badge_number, $message, $in_out]);

    $sid = trim((string) $sensor_id);
    if ($sid === 'PIR_TURNSTILE_IN') {
        sentricell_device_touch($pdo, 'pir_approach');
    } elseif ($sid === 'PIR_TURNSTILE_OUT') {
        sentricell_device_touch($pdo, 'pir_exit');
    } else {
        sentricell_device_touch($pdo, 'pir_other', $sid !== '' ? $sid : null);
    }

    echo json_encode([
        'status'=>'ok',
        'event_type'=>$event_type,
        'message'=>'Motion detection logged',
        'sensor_id'=>$sensor_id
    ]);
} catch (Exception $e) {
    http_response_code(500);
    echo json_encode(['status'=>'error','msg'=>$e->getMessage()]);
}

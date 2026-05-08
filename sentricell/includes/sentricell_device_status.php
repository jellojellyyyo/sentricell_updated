<?php

/**
 * Dashboard “device components” copy + classification from sentricell_device_last_seen.
 */

declare(strict_types=1);

function sentricell_device_online_threshold_seconds(): int
{
    if (defined('SENTRICELL_DEVICE_ONLINE_SEC')) {
        return max(120, (int) SENTRICELL_DEVICE_ONLINE_SEC);
    }

    return 900;
}

function sentricell_device_active_threshold_seconds(): int
{
    return 3600;
}

function sentricell_device_idle_threshold_seconds(): int
{
    return 86400;
}

/**
 * @return array{label: string, badge_class: string, last_seen: ?string, age_hint: string}
 */
function sentricell_device_classify_last_seen(?string $mysqlDatetime): array
{
    if ($mysqlDatetime === null || trim($mysqlDatetime) === '') {
        return [
            'label' => 'No recent signal',
            'badge_class' => 'badge-alert',
            'last_seen' => null,
            'age_hint' => 'Waiting for the field device to report (scan, motion, or firmware update).',
        ];
    }
    $ts = strtotime($mysqlDatetime);
    if ($ts === false) {
        return [
            'label' => 'Unknown',
            'badge_class' => 'badge-warning',
            'last_seen' => $mysqlDatetime,
            'age_hint' => '',
        ];
    }
    $age = time() - $ts;
    $online = sentricell_device_online_threshold_seconds();
    $active = sentricell_device_active_threshold_seconds();
    $idle = sentricell_device_idle_threshold_seconds();

    if ($age <= $online) {
        $label = 'Connected';
        $cls = 'badge-success';
    } elseif ($age <= $active) {
        $label = 'Active';
        $cls = 'badge-info';
    } elseif ($age <= $idle) {
        $label = 'Idle';
        $cls = 'badge-warning';
    } else {
        $label = 'No recent signal';
        $cls = 'badge-alert';
    }

    $mins = (int) round($age / 60);
    $hours = (int) round($age / 3600);
    if ($age < 120) {
        $hint = 'Last report just now.';
    } elseif ($age < 3600) {
        $hint = 'Last report about ' . max(1, $mins) . ' min ago.';
    } elseif ($age < 86400) {
        $hint = 'Last report about ' . max(1, $hours) . ' h ago.';
    } else {
        $hint = 'Last report ' . max(1, (int) round($age / 86400)) . ' day(s) ago.';
    }

    return [
        'label' => $label,
        'badge_class' => $cls,
        'last_seen' => $mysqlDatetime,
        'age_hint' => $hint,
    ];
}

/**
 * @return list<array{name: string, detail: string, status_label: string, badge_class: string, meta: string}>
 */
function sentricell_device_components_for_dashboard(PDO $pdo): array
{
    $seen = [];
    try {
        $st = $pdo->query('SELECT channel, last_seen_at, last_note FROM sentricell_device_last_seen');
        while ($r = $st->fetch(PDO::FETCH_ASSOC)) {
            $ch = (string) ($r['channel'] ?? '');
            if ($ch !== '') {
                $seen[$ch] = [
                    'at' => $r['last_seen_at'] !== null ? (string) $r['last_seen_at'] : null,
                    'note' => $r['last_note'] !== null && (string) $r['last_note'] !== '' ? (string) $r['last_note'] : null,
                ];
            }
        }
    } catch (PDOException $e) {
        $seen = [];
    }

    $telemetry = static function (string $channel, string $name, string $detail) use ($seen): array {
        $row = $seen[$channel] ?? null;
        $at = $row['at'] ?? null;
        $c = sentricell_device_classify_last_seen($at);
        $meta = $c['age_hint'];
        if (!empty($row['note'])) {
            $meta = trim($meta . ' Last id/note: ' . $row['note']);
        }

        return [
            'name' => $name,
            'detail' => $detail,
            'status_label' => $c['label'],
            'badge_class' => $c['badge_class'],
            'meta' => trim($meta),
        ];
    };

    $dbOk = false;
    try {
        $pdo->query('SELECT 1')->fetchColumn();
        $dbOk = true;
    } catch (PDOException $e) {
        $dbOk = false;
    }

    $out = [];

    $out[] = [
        'name' => 'Web application',
        'detail' => 'SentriCell PHP dashboard and API (this server).',
        'status_label' => 'Running',
        'badge_class' => 'badge-success',
        'meta' => 'You are viewing this page.',
    ];

    $out[] = [
        'name' => 'MySQL database',
        'detail' => 'Stores monitoring log, accounts, RFID whitelist, and device timestamps.',
        'status_label' => $dbOk ? 'Connected' : 'Error',
        'badge_class' => $dbOk ? 'badge-success' : 'badge-alert',
        'meta' => $dbOk ? 'Responded to a live query.' : 'Could not run a simple query.',
    ];

    $out[] = $telemetry(
        'rfid_uhf_reader',
        'UHF RFID reader',
        'UART reader at the gate; ESP32 posts scans to rfid_receive.php (see arduinoIDE/ESP32_RFID_Reader).'
    );

    $out[] = $telemetry(
        'pir_approach',
        'PIR sensor (approach / In zone)',
        'Matches firmware id PIR_TURNSTILE_IN (GPIO 27 in the stock sketch).'
    );

    $out[] = $telemetry(
        'pir_exit',
        'PIR sensor (exit / Out zone)',
        'Matches firmware id PIR_TURNSTILE_OUT (GPIO 32 in the stock sketch).'
    );

    $out[] = $telemetry(
        'pir_other',
        'PIR / motion (other channel)',
        'Any motion_receive sensor_id other than the two turnstile PIR names above.'
    );

    $out[] = [
        'name' => 'Turnstile servo motor',
        'detail' => 'High-torque servo on SERVO_PIN; opened by the ESP32 after an authorized UHF read.',
        'status_label' => 'Local control',
        'badge_class' => 'badge-info',
        'meta' => 'No separate telemetry to this server. If the reader is Connected, the MCU is likely running the gate logic.',
    ];

    $out[] = [
        'name' => 'Status LED & buzzer',
        'detail' => 'GPIO 2 (LED) and GPIO 4 (buzzer) on the reference ESP32 wiring.',
        'status_label' => 'Local only',
        'badge_class' => 'badge-info',
        'meta' => 'Not reported remotely.',
    ];

    $out[] = [
        'name' => 'ESP32 Wi-Fi bridge',
        'detail' => 'Same edge node as the RFID reader; uses HTTP to this app.',
        'status_label' => '—',
        'badge_class' => 'badge-info',
        'meta' => 'Use “UHF RFID reader” last seen as a proxy for Wi-Fi reachability to the server.',
    ];

    return $out;
}

<?php
// rfid_receive.php - Updated for new security_events structure
require 'config.php';
require_once __DIR__ . '/auth_setup.php';

// simple secret to avoid random posts (change it)
$EXPECTED_KEY = 'MY_SECRET_KEY_123';

$input = $_POST; // form-data
$headers = getallheaders();
if (!isset($input['key']) || $input['key'] !== $EXPECTED_KEY) {
    http_response_code(401);
    echo json_encode(['status'=>'error','msg'=>'Unauthorized']);
    exit;
}

/* Must match dashboard `sentricell_normalize_rfid_uid()` so pending_security_registration.uid matches */
$rawUid = substr($input['tag_uid'] ?? '', 0, 64);
$tag_uid = sentricell_normalize_rfid_uid($rawUid);
$reader_id = substr($input['reader_id'] ?? '', 0, 64);
$tag_type = substr($input['tag_type'] ?? '', 0, 32);

try {
    $pdo = get_db();

    // Ensure tables exist (includes encryption-capable columns)
    create_security_events_table($pdo);
    ensure_authorized_rfid_cards_table($pdo);
    ensure_rfid_tag_registry_tables($pdo);
    ensure_pending_security_registration_table($pdo);
    ensure_sentricell_device_last_seen_table($pdo);

    // In/Out alternates on Authorized scans only. Unauthorized rows are shown as HOLD in the UI but must not
    // advance the toggle — otherwise a stray scan after card return makes the next real visit start as Out.
    $in_out = 'In';
    if (strlen($tag_uid) >= 4) {
        $stmt = $pdo->prepare(
            "SELECT in_out FROM security_events WHERE uid = ? AND event_type = 'Authorized' ORDER BY timestamp DESC LIMIT 1"
        );
        $stmt->execute([$tag_uid]);
        $last_event = $stmt->fetch(PDO::FETCH_ASSOC);
        if ($last_event && $last_event['in_out'] === 'In') {
            $in_out = 'Out';
        }
    }

    // 1) Desk pre-registration: first physical scan creates the full monitoring log row
    if (strlen($tag_uid) >= 4) {
        $stPen = $pdo->prepare('SELECT * FROM pending_security_registration WHERE uid = ? LIMIT 1');
        $stPen->execute([$tag_uid]);
        $pending = $stPen->fetch(PDO::FETCH_ASSOC);
        if ($pending) {
            $ins_type = (string) ($pending['event_type'] ?? 'Authorized');
            $ins_msg = (string) ($pending['message'] ?? '');
            if (!sentricell_is_within_visiting_hours()) {
                $ins_type = SENTRICELL_EVENT_TYPE_ANOMALY;
                $ins_msg = 'ANOMALY (outside visiting hours 8am–5pm): ' . $ins_msg;
            }
            $stmt = $pdo->prepare(
                "INSERT INTO security_events
                (uid, event_type, authorization_level, name, badge_number, message, in_out, timestamp,
                 visitor_contact_no, visitor_date_of_birth, visitor_address, visitor_email, visitor_visiting_to, visitor_relationship, visitor_proof_id_path)
                VALUES (?, ?, ?, ?, ?, ?, ?, NOW(), ?, ?, ?, ?, ?, ?, ?)"
            );
            $authP = trim((string) ($pending['authorization_level'] ?? ''));
            $badgeIns = strcasecmp($authP, 'Visitor') === 0 ? null : ($pending['badge_number'] ?? null);
            $stmt->execute([
                $tag_uid,
                $ins_type,
                $pending['authorization_level'],
                $pending['name'],
                $badgeIns,
                $ins_msg,
                $in_out,
                $pending['visitor_contact_no'],
                $pending['visitor_date_of_birth'],
                $pending['visitor_address'],
                $pending['visitor_email'],
                $pending['visitor_visiting_to'],
                $pending['visitor_relationship'],
                $pending['visitor_proof_id_path'],
            ]);
            $pdo->prepare('DELETE FROM pending_security_registration WHERE uid = ?')->execute([$tag_uid]);

            $dispName = trim((string) ($pending['name'] ?? ''));
            sentricell_device_touch($pdo, 'rfid_uhf_reader', $reader_id !== '' ? $reader_id : null);
            echo json_encode([
                'status'=>'ok',
                'event_type'=>$ins_type,
                'in_out'=>$in_out,
                'name'=>$dispName !== '' ? $dispName : 'Unknown',
                'source'=>'pending_registration',
            ]);
            exit;
        }
    }

    // Gate whitelist (ESP32) — same UIDs as dashboard saves when sync_authorized_rfid_whitelist_from_dashboard runs
    $stmt = $pdo->prepare("SELECT name, badge_number, authorization_level FROM authorized_rfid_cards WHERE uid = ? AND is_active = 1 LIMIT 1");
    $stmt->execute([$tag_uid]);
    $card_info = $stmt->fetch(PDO::FETCH_ASSOC);

    // Row exists but deactivated on RFID Personnel/Staff page — do not fall back to log history (would bypass gate lock)
    $whitelist_inactive = false;
    if (!$card_info && strlen($tag_uid) >= 4) {
        $stWl = $pdo->prepare('SELECT 1 FROM authorized_rfid_cards WHERE uid = ? AND is_active = 0 LIMIT 1');
        $stWl->execute([$tag_uid]);
        $whitelist_inactive = (bool) $stWl->fetchColumn();
    }

    // Fallback if whitelist row missing: PER tags may use latest Authorized log row. VIS (visitor) tags must not —
    // otherwise after desk "Card Returned" (whitelist off) old scans would still authorize from history.
    // Skip fallback when UID is explicitly deactivated (is_active = 0) in authorized_rfid_cards.
    if (!$card_info && !$whitelist_inactive && strlen($tag_uid) >= 4) {
        $st = $pdo->prepare('SELECT tag_code, tag_kind FROM rfid_tag_slots WHERE uid_hex = ? LIMIT 1');
        $st->execute([$tag_uid]);
        $slot = $st->fetch(PDO::FETCH_ASSOC);
        if ($slot && ($slot['tag_kind'] ?? '') !== 'visitor') {
            $st2 = $pdo->prepare('SELECT name, badge_number, authorization_level, event_type FROM security_events WHERE uid = ? ORDER BY timestamp DESC LIMIT 1');
            $st2->execute([$tag_uid]);
            $last = $st2->fetch(PDO::FETCH_ASSOC);
            if ($last && strcasecmp((string) ($last['event_type'] ?? ''), 'Authorized') === 0) {
                $nm = trim((string) ($last['name'] ?? ''));
                if ($nm === '') {
                    $nm = 'Staff';
                }
                $al = trim((string) ($last['authorization_level'] ?? ''));
                if ($al === '') {
                    $al = 'Patrolman';
                }
                $bd = trim((string) ($last['badge_number'] ?? ''));
                if ($bd === '') {
                    $bd = $slot['tag_code'];
                }
                $card_info = [
                    'name' => $nm,
                    'badge_number' => $bd,
                    'authorization_level' => $al,
                ];
            }
        }
    }

    // Determine event type and details
    if ($card_info) {
        // Authorized card
        $event_type = 'Authorized';
        $name = $card_info['name'];
        $badge_number = $card_info['badge_number'];
        $authorization_level = $card_info['authorization_level'];
        $message = "RFID scan - " . ($authorization_level ?: 'Authorized') . " access at " . ($reader_id ?: 'Unknown location');
    } else {
        // Unauthorized card — still record registry slot kind (VIS vs PER) when UID is mapped, so monitoring log Auth Level matches the tag column
        $event_type = 'Unauthorized';
        $name = 'Unknown';
        $badge_number = null;
        $authorization_level = null;
        $message = "UNAUTHORIZED: RFID scan detected - Unknown card at " . ($reader_id ?: 'Unknown location');
        if (strlen($tag_uid) >= 4) {
            $stSlot = $pdo->prepare('SELECT tag_kind FROM rfid_tag_slots WHERE uid_hex = ? LIMIT 1');
            $stSlot->execute([$tag_uid]);
            $slotRow = $stSlot->fetch(PDO::FETCH_ASSOC);
            if ($slotRow) {
                $tk = (string) ($slotRow['tag_kind'] ?? '');
                if ($tk === 'visitor') {
                    $authorization_level = 'Visitor';
                } elseif ($tk === 'personnel') {
                    $authorization_level = 'Personnel';
                }
            } else {
                $stPrev = $pdo->prepare("SELECT authorization_level FROM security_events WHERE uid = ? AND event_type = 'Authorized' AND authorization_level IS NOT NULL AND TRIM(authorization_level) != '' ORDER BY timestamp DESC LIMIT 1");
                $stPrev->execute([$tag_uid]);
                $prevRow = $stPrev->fetch(PDO::FETCH_ASSOC);
                if ($prevRow) {
                    $al = trim((string) ($prevRow['authorization_level'] ?? ''));
                    if ($al !== '') {
                        $authorization_level = $al;
                    }
                }
            }
        }
    }

    if (!sentricell_is_within_visiting_hours()) {
        $event_type = SENTRICELL_EVENT_TYPE_ANOMALY;
        $message = 'ANOMALY (outside visiting hours 8am–5pm): ' . $message;
    }

    $message = sentricell_encrypt($message);

    /* Visitor: slot code is not a “badge” in the UI; keep column null for log details */
    if (strcasecmp(trim((string) $authorization_level), 'Visitor') === 0) {
        $badge_number = null;
    }

    /* Re-use encrypted visitor PII from the previous log row for this UID (pre-reg first scan or earlier copy) */
    $visitor_contact_no = $visitor_date_of_birth = $visitor_address = null;
    $visitor_email = $visitor_visiting_to = $visitor_relationship = $visitor_proof_id_path = null;
    $copy_visitor_pii = strlen($tag_uid) >= 4 && $card_info && (
        strcasecmp($event_type, 'Authorized') === 0 || sentricell_event_type_is_anomaly($event_type)
    );
    if ($copy_visitor_pii) {
        $stLast = $pdo->prepare('SELECT visitor_contact_no, visitor_date_of_birth, visitor_address, visitor_email, visitor_visiting_to, visitor_relationship, visitor_proof_id_path FROM security_events WHERE uid = ? ORDER BY id DESC LIMIT 1');
        $stLast->execute([$tag_uid]);
        $lr = $stLast->fetch(PDO::FETCH_ASSOC);
        if ($lr) {
            foreach (['visitor_contact_no', 'visitor_date_of_birth', 'visitor_address', 'visitor_email', 'visitor_visiting_to', 'visitor_relationship', 'visitor_proof_id_path'] as $col) {
                $v = $lr[$col] ?? null;
                if ($v !== null && $v !== '') {
                    $$col = $v;
                }
            }
        }
    }

    $stmt = $pdo->prepare(
        'INSERT INTO security_events (uid, event_type, authorization_level, name, badge_number, message, in_out, timestamp, ' .
        'visitor_contact_no, visitor_date_of_birth, visitor_address, visitor_email, visitor_visiting_to, visitor_relationship, visitor_proof_id_path) ' .
        'VALUES (?, ?, ?, ?, ?, ?, ?, NOW(), ?, ?, ?, ?, ?, ?, ?)'
    );
    $stmt->execute([
        $tag_uid,
        $event_type,
        $authorization_level,
        $name,
        $badge_number,
        $message,
        $in_out,
        $visitor_contact_no,
        $visitor_date_of_birth,
        $visitor_address,
        $visitor_email,
        $visitor_visiting_to,
        $visitor_relationship,
        $visitor_proof_id_path,
    ]);

    sentricell_device_touch($pdo, 'rfid_uhf_reader', $reader_id !== '' ? $reader_id : null);
    echo json_encode([
        'status'=>'ok',
        'event_type'=>$event_type,
        'in_out'=>$in_out,
        'name'=>$name
    ]);
} catch (Exception $e) {
    http_response_code(500);
    echo json_encode(['status'=>'error','msg'=>$e->getMessage()]);
}

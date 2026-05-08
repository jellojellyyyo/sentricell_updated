<?php
require 'config.php';
require_once __DIR__ . '/includes/session_secure.php';
require 'auth_setup.php';
require_once __DIR__ . '/includes/sentricell_eula.php';
require_once __DIR__ . '/includes/sentricell_device_status.php';
$pdo = get_db();

$error = '';
if (!empty($_SESSION['flash_visitor_card_error'])) {
    $error = (string) $_SESSION['flash_visitor_card_error'];
    unset($_SESSION['flash_visitor_card_error']);
}

create_security_events_table($pdo);
create_dashboard_users_table($pdo);
ensure_main_admin($pdo);
ensure_rfid_tag_registry_tables($pdo);
ensure_pending_security_registration_table($pdo);
ensure_sentricell_device_last_seen_table($pdo);

if (isset($_GET['logout'])) {
    session_destroy();
    header('Location: login.php?logged_out=1');
    exit;
}

$is_logged_in = isset($_SESSION['user']);
if (!$is_logged_in) {
    header('Location: login.php');
    exit;
}

$stmt = $pdo->prepare('SELECT id, role, status, name, position, badge_number, email, auth_provider, eula_accepted_at, privacy_accepted_at, terms_accepted_at FROM dashboard_users WHERE id = ? LIMIT 1');
$stmt->execute([(int) $_SESSION['user']['id']]);
$fresh_user = $stmt->fetch(PDO::FETCH_ASSOC);
if (!$fresh_user) {
    session_destroy();
    header('Location: login.php');
    exit;
}
if ($fresh_user['status'] === 'rejected') {
    session_destroy();
    header('Location: login.php?rejected=1');
    exit;
}

$_SESSION['user'] = [
    'id' => (int) $fresh_user['id'],
    'name' => $fresh_user['name'],
    'position' => $fresh_user['position'],
    'badge_number' => $fresh_user['badge_number'],
    'role' => $fresh_user['role']
];

$is_staff = sentricell_role_is_staff((string) $fresh_user['role']);
$is_superadmin = sentricell_role_is_superadmin((string) $fresh_user['role']);
[$history_scope_sql, $history_scope_params] = sentricell_security_events_history_scope((string) $fresh_user['role']);
$staff_history_retention_days = sentricell_staff_history_retention_days();
$monitoring_history_limited = ($history_scope_sql !== '');
$is_locked = !$is_staff && $fresh_user['status'] !== 'approved';
$can_mutate_logs = $is_staff && !$is_locked;
$needs_consent = sentricell_user_needs_any_consent($fresh_user);
sentricell_eula_block_post_if_needed($needs_consent);

if ($is_logged_in && $can_mutate_logs && $_SERVER['REQUEST_METHOD'] === 'POST' && ($_POST['action'] ?? '') === 'visitor_card_return') {
    $uid_raw = trim($_POST['uid'] ?? '');
    $event_id = (int) ($_POST['event_id'] ?? 0);
    $return_after = trim((string) ($_POST['return_after_card_return'] ?? 'dashboard'));
    try {
        sentricell_visitor_card_returned($pdo, $uid_raw, $event_id, (string) $fresh_user['role']);
        if ($return_after === 'recent_events') {
            header('Location: recent_events.php?card_returned=1#log-table');
        } else {
            header('Location: dashboard.php?card_returned=1#recent-events');
        }
        exit;
    } catch (RuntimeException $e) {
        $_SESSION['flash_visitor_card_error'] = $e->getMessage();
        if ($return_after === 'recent_events') {
            header('Location: recent_events.php#log-table');
        } else {
            header('Location: dashboard.php#recent-events');
        }
        exit;
    }
}

if ($is_logged_in && $can_mutate_logs && $_SERVER['REQUEST_METHOD'] === 'POST' && ($_POST['action'] ?? '') === 'log_event') {
    $event_type = $_POST['event_type'] ?? '';
    $name = trim($_POST['name'] ?? '');
    $badge_number = trim($_POST['badge_number'] ?? '');
    $message = trim($_POST['message'] ?? '');
    $authorization_level = trim((string) ($_POST['authorization_level'] ?? ''));
    $uid_raw = trim($_POST['uid'] ?? '');
    $uid_norm = sentricell_normalize_rfid_uid($uid_raw);
    $uid = $uid_norm === '' ? null : $uid_norm;
    $badge_number = $badge_number === '' ? null : $badge_number;

    $is_visitor = strcasecmp($authorization_level, 'Visitor') === 0;

    $registry_slot = null;
    if ($uid === null || strlen($uid) < 4) {
        $error = 'RFID tag is required. Select a PER or VIS tag from the registry, or ask an admin to complete RFID Registry.';
    } else {
        $stmt = $pdo->prepare('SELECT tag_code, tag_kind FROM rfid_tag_slots WHERE uid_hex = ? LIMIT 1');
        $stmt->execute([$uid]);
        $registry_slot = $stmt->fetch(PDO::FETCH_ASSOC);
        if (!$registry_slot) {
            $error = 'This RFID UID is not assigned in RFID Registry. Open RFID registry and map it to a PER-xxx or VIS-xxx slot.';
        } elseif ($is_visitor && $registry_slot['tag_kind'] !== 'visitor') {
            $error = 'Visitor logs must use a visitor tag (VIS-001 … VIS-005).';
        } elseif (!$is_visitor && $registry_slot['tag_kind'] !== 'personnel') {
            $error = 'Personnel logs must use a personnel tag (PER-001 … PER-005).';
        }
    }
    if ($registry_slot && $error === '') {
        if ($is_visitor) {
            /* VIS slot is shown as RFID tag — not a police badge number in logs / details */
            $badge_number = null;
        } elseif ($badge_number === null || $badge_number === '') {
            $badge_number = $registry_slot['tag_code'];
        }
    }
    $visitor_contact_no = null;
    $visitor_date_of_birth = null;
    $visitor_address = null;
    $visitor_email = null;
    $visitor_visiting_to = null;
    $visitor_relationship = null;
    $visitor_proof_id_path = null;

    if ($is_visitor) {
        $name = trim($_POST['visitor_full_name'] ?? $name);
        $visitor_contact_no = trim($_POST['visitor_contact_no'] ?? '');
        $visitor_date_of_birth = trim($_POST['visitor_date_of_birth'] ?? '');
        $visitor_address = trim($_POST['visitor_address'] ?? '');
        $visitor_email = trim($_POST['visitor_email'] ?? '');
        $visitor_visiting_to = trim($_POST['visitor_visiting_to'] ?? '');
        $visitor_relationship = trim($_POST['visitor_relationship'] ?? '');

        if (
            $error === '' && (
            $name === '' ||
            $visitor_contact_no === '' ||
            $visitor_date_of_birth === '' ||
            $visitor_address === '' ||
            $visitor_visiting_to === '' ||
            $visitor_relationship === ''
            )
        ) {
            $error = 'Please complete all required visitor fields.';
        }

        $visitor_email = $visitor_email === '' ? null : $visitor_email;
        if ($message === '') {
            $message = 'Visitor log';
        }

        if ($error === '') {
            if (!isset($_FILES['visitor_proof_id']) || ($_FILES['visitor_proof_id']['error'] ?? UPLOAD_ERR_NO_FILE) === UPLOAD_ERR_NO_FILE) {
                $error = 'Proof of Identity (ID) is required for visitors.';
            } elseif (($_FILES['visitor_proof_id']['error'] ?? UPLOAD_ERR_OK) !== UPLOAD_ERR_OK) {
                $error = 'Unable to upload proof of identity.';
            } else {
                $tmp = $_FILES['visitor_proof_id']['tmp_name'] ?? '';
                $orig = $_FILES['visitor_proof_id']['name'] ?? '';
                $ext = strtolower(pathinfo($orig, PATHINFO_EXTENSION));
                $allowed = ['pdf', 'jpg', 'jpeg', 'png', 'webp'];
                if (!in_array($ext, $allowed, true)) {
                    $error = 'Proof of identity must be PDF or an image (jpg, png, webp).';
                } else {
                    $dir = __DIR__ . DIRECTORY_SEPARATOR . 'uploads' . DIRECTORY_SEPARATOR . 'visitor_ids';
                    if (!is_dir($dir)) {
                        @mkdir($dir, 0755, true);
                    }
                    $safeBase = preg_replace('/[^a-zA-Z0-9_-]+/', '-', strtolower($name));
                    $safeBase = trim($safeBase, '-');
                    if ($safeBase === '') $safeBase = 'visitor';
                    $filename = $safeBase . '-' . date('Ymd-His') . '-' . bin2hex(random_bytes(4)) . '.' . $ext;
                    $dest = $dir . DIRECTORY_SEPARATOR . $filename;
                    if (!@move_uploaded_file($tmp, $dest)) {
                        $error = 'Unable to save uploaded proof of identity.';
                    } else {
                        $visitor_proof_id_path = 'uploads/visitor_ids/' . $filename;
                    }
                }
            }
        }
    }

    try {
        if ($error !== '') {
            throw new RuntimeException('validation_error');
        }
        if (!isset($_POST['rfid_privacy_consent']) || $_POST['rfid_privacy_consent'] !== '1') {
            $error = 'Confirm the Privacy Notice (RA 10173) before saving personnel or visitor registration data.';
            throw new RuntimeException('validation_error');
        }

        $enc = sentricell_encrypt_security_event_fields([
            'message' => $message,
            'visitor_contact_no' => $visitor_contact_no,
            'visitor_date_of_birth' => $visitor_date_of_birth ?: null,
            'visitor_address' => $visitor_address,
            'visitor_email' => $visitor_email,
            'visitor_visiting_to' => $visitor_visiting_to,
            'visitor_relationship' => $visitor_relationship,
            'visitor_proof_id_path' => $visitor_proof_id_path,
        ]);

        $stmt = $pdo->prepare(
            "INSERT INTO pending_security_registration
            (uid, event_type, authorization_level, name, badge_number, message,
             visitor_contact_no, visitor_date_of_birth, visitor_address, visitor_email, visitor_visiting_to, visitor_relationship, visitor_proof_id_path, privacy_consent_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NOW())
            ON DUPLICATE KEY UPDATE
            event_type = VALUES(event_type),
            authorization_level = VALUES(authorization_level),
            name = VALUES(name),
            badge_number = VALUES(badge_number),
            message = VALUES(message),
            visitor_contact_no = VALUES(visitor_contact_no),
            visitor_date_of_birth = VALUES(visitor_date_of_birth),
            visitor_address = VALUES(visitor_address),
            visitor_email = VALUES(visitor_email),
            visitor_visiting_to = VALUES(visitor_visiting_to),
            visitor_relationship = VALUES(visitor_relationship),
            visitor_proof_id_path = VALUES(visitor_proof_id_path),
            privacy_consent_at = COALESCE(privacy_consent_at, VALUES(privacy_consent_at))"
        );
        $stmt->execute([
            $uid,
            $event_type,
            $authorization_level,
            $name,
            $badge_number,
            $enc['message'],
            $enc['visitor_contact_no'],
            $enc['visitor_date_of_birth'],
            $enc['visitor_address'],
            $enc['visitor_email'],
            $enc['visitor_visiting_to'],
            $enc['visitor_relationship'],
            $enc['visitor_proof_id_path'],
        ]);

        sync_authorized_rfid_whitelist_from_dashboard(
            $pdo,
            $event_type,
            $uid,
            $name,
            $badge_number,
            $authorization_level,
            $is_visitor,
            true
        );

        header('Location: dashboard.php?success=1&prereg=1');
        exit;
    } catch (PDOException $e) {
        $error = 'Unable to log event.';
    } catch (RuntimeException $e) {
        // keep $error from validation
    }
}

if ($is_logged_in && $can_mutate_logs && $_SERVER['REQUEST_METHOD'] === 'POST' && ($_POST['action'] ?? '') === 'update_event') {
    $id = (int) ($_POST['id'] ?? 0);
    $event_type = $_POST['event_type'] ?? '';
    $authorization_level = $_POST['authorization_level'] ?? '';
    // Edit form had two name="name" fields; PHP kept the wrong one — use one field per mode.
    $is_visitor_post = ($authorization_level === 'Visitor');
    $name = $is_visitor_post
        ? trim($_POST['visitor_full_name'] ?? $_POST['name'] ?? '')
        : trim($_POST['name'] ?? '');
    $badge_number = trim($_POST['badge_number'] ?? '');
    $uid_raw = trim($_POST['uid'] ?? '');
    $uid = $uid_raw === '' ? null : sentricell_normalize_rfid_uid($uid_raw);
    $message = trim($_POST['message'] ?? '');

    $badge_number = $badge_number === '' ? null : $badge_number;

    $visitor_contact_no = trim($_POST['visitor_contact_no'] ?? '');
    $visitor_date_of_birth = trim($_POST['visitor_date_of_birth'] ?? '');
    $visitor_address = trim($_POST['visitor_address'] ?? '');
    $visitor_email = trim($_POST['visitor_email'] ?? '');
    $visitor_visiting_to = trim($_POST['visitor_visiting_to'] ?? '');
    $visitor_relationship = trim($_POST['visitor_relationship'] ?? '');

    $visitor_email = $visitor_email === '' ? null : $visitor_email;

    if ($id <= 0) {
        $error = 'Invalid log ID.';
    } else {
        $stmt = $pdo->prepare('SELECT * FROM security_events WHERE id = ?' . $history_scope_sql . ' LIMIT 1');
        $stmt->execute(array_merge([$id], $history_scope_params));
        $existing = $stmt->fetch(PDO::FETCH_ASSOC);
        if (!$existing) {
            $error = 'Log entry not found or outside your access period.';
        } else {
            $existing = sentricell_decrypt_security_event_row($existing);
            $existing_auth_level = trim((string) ($existing['authorization_level'] ?? ''));
            if (strcasecmp($existing_auth_level, 'Visitor') !== 0) {
                $error = 'Personnel log entries cannot be edited from the monitoring log. Only visitor logs can be edited.';
            }
            $is_visitor = $authorization_level === 'Visitor';
            $visitor_proof_id_path = $existing['visitor_proof_id_path'] ?? null;
            $existing_uid_norm = sentricell_normalize_rfid_uid((string) ($existing['uid'] ?? ''));

            $registry_slot_edit = null;
            if ($uid === null || strlen($uid) < 4) {
                if ($error === '') {
                    $error = 'RFID tag is required. Select a PER or VIS tag from the registry.';
                }
            } else {
                $stmt = $pdo->prepare('SELECT tag_code, tag_kind FROM rfid_tag_slots WHERE uid_hex = ? LIMIT 1');
                $stmt->execute([$uid]);
                $registry_slot_edit = $stmt->fetch(PDO::FETCH_ASSOC);
                if (!$registry_slot_edit && $error === '' && $existing_uid_norm !== '' && $uid === $existing_uid_norm) {
                    // UID no longer in registry (e.g. VIS slot cleared after checkout) — allow saving this row using stored badge / level
                    $eb = trim((string) ($existing['badge_number'] ?? ''));
                    $eb = strtoupper(preg_replace('/[^A-Z0-9\-]/', '', $eb));
                    $kind_from_badge = null;
                    if (preg_match('/^VIS-/i', $eb)) {
                        $kind_from_badge = 'visitor';
                    } elseif (preg_match('/^PER-/i', $eb)) {
                        $kind_from_badge = 'personnel';
                    } else {
                        $kind_from_badge = $is_visitor ? 'visitor' : 'personnel';
                    }
                    if (($is_visitor && $kind_from_badge === 'visitor') || (!$is_visitor && $kind_from_badge === 'personnel')) {
                        $tag_code_hist = $eb;
                        if ($tag_code_hist === '' || !preg_match('/^(VIS|PER)-\d+/i', $tag_code_hist)) {
                            $tag_code_hist = $is_visitor ? 'VIS-001' : 'PER-001';
                        }
                        $registry_slot_edit = ['tag_code' => $tag_code_hist, 'tag_kind' => $kind_from_badge];
                    }
                }
                if (!$registry_slot_edit && $error === '') {
                    $error = 'RFID UID is not assigned in RFID Registry.';
                } elseif ($registry_slot_edit && $error === '') {
                    if ($is_visitor && $registry_slot_edit['tag_kind'] !== 'visitor') {
                        $error = 'Visitor logs must use a visitor tag (VIS-001 … VIS-005).';
                    } elseif (!$is_visitor && $registry_slot_edit['tag_kind'] !== 'personnel') {
                        $error = 'Personnel logs must use a personnel tag (PER-001 … PER-005).';
                    }
                }
            }
            if ($registry_slot_edit && $error === '') {
                if ($is_visitor) {
                    $badge_number = $registry_slot_edit['tag_code'];
                } elseif ($badge_number === null || $badge_number === '') {
                    $badge_number = $registry_slot_edit['tag_code'];
                }
            }

            if ($is_visitor) {
                if ($error === '' && ($name === '' || $visitor_contact_no === '' || $visitor_date_of_birth === '' || $visitor_address === '' || $visitor_visiting_to === '' || $visitor_relationship === '')) {
                    $error = 'Please complete all required visitor fields.';
                }
                if ($message === '') {
                    $message = 'Visitor log';
                }

                // Optional replace proof ID
                if ($error === '' && isset($_FILES['visitor_proof_id']) && ($_FILES['visitor_proof_id']['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_NO_FILE) {
                    if (($_FILES['visitor_proof_id']['error'] ?? UPLOAD_ERR_OK) !== UPLOAD_ERR_OK) {
                        $error = 'Unable to upload proof of identity.';
                    } else {
                        $tmp = $_FILES['visitor_proof_id']['tmp_name'] ?? '';
                        $orig = $_FILES['visitor_proof_id']['name'] ?? '';
                        $ext = strtolower(pathinfo($orig, PATHINFO_EXTENSION));
                        $allowed = ['pdf', 'jpg', 'jpeg', 'png', 'webp'];
                        if (!in_array($ext, $allowed, true)) {
                            $error = 'Proof of identity must be PDF or an image (jpg, png, webp).';
                        } else {
                            $dir = __DIR__ . DIRECTORY_SEPARATOR . 'uploads' . DIRECTORY_SEPARATOR . 'visitor_ids';
                            if (!is_dir($dir)) {
                                @mkdir($dir, 0755, true);
                            }
                            $safeBase = preg_replace('/[^a-zA-Z0-9_-]+/', '-', strtolower($name));
                            $safeBase = trim($safeBase, '-');
                            if ($safeBase === '') $safeBase = 'visitor';
                            $filename = $safeBase . '-' . date('Ymd-His') . '-' . bin2hex(random_bytes(4)) . '.' . $ext;
                            $dest = $dir . DIRECTORY_SEPARATOR . $filename;
                            if (!@move_uploaded_file($tmp, $dest)) {
                                $error = 'Unable to save uploaded proof of identity.';
                            } else {
                                // delete old file if in uploads/visitor_ids
                                if ($visitor_proof_id_path && str_starts_with($visitor_proof_id_path, 'uploads/visitor_ids/')) {
                                    $oldAbs = __DIR__ . DIRECTORY_SEPARATOR . str_replace('/', DIRECTORY_SEPARATOR, $visitor_proof_id_path);
                                    if (is_file($oldAbs)) {
                                        @unlink($oldAbs);
                                    }
                                }
                                $visitor_proof_id_path = 'uploads/visitor_ids/' . $filename;
                            }
                        }
                    }
                }
            } else {
                // Non-visitor: clear visitor fields and optionally remove existing proof file
                $visitor_contact_no = null;
                $visitor_date_of_birth = null;
                $visitor_address = null;
                $visitor_email = null;
                $visitor_visiting_to = null;
                $visitor_relationship = null;
                if ($visitor_proof_id_path && str_starts_with($visitor_proof_id_path, 'uploads/visitor_ids/')) {
                    $oldAbs = __DIR__ . DIRECTORY_SEPARATOR . str_replace('/', DIRECTORY_SEPARATOR, $visitor_proof_id_path);
                    if (is_file($oldAbs)) {
                        @unlink($oldAbs);
                    }
                }
                $visitor_proof_id_path = null;
            }

            if ($error === '') {
                try {
                    $enc = sentricell_encrypt_security_event_fields([
                        'message' => $message,
                        'visitor_contact_no' => $visitor_contact_no ?: null,
                        'visitor_date_of_birth' => $visitor_date_of_birth ?: null,
                        'visitor_address' => $visitor_address ?: null,
                        'visitor_email' => $visitor_email,
                        'visitor_visiting_to' => $visitor_visiting_to ?: null,
                        'visitor_relationship' => $visitor_relationship ?: null,
                        'visitor_proof_id_path' => $visitor_proof_id_path,
                    ]);
                    $stmt = $pdo->prepare(
                        "UPDATE security_events SET
                        uid=?, event_type=?, authorization_level=?, name=?, badge_number=?, message=?,
                        visitor_contact_no=?, visitor_date_of_birth=?, visitor_address=?, visitor_email=?, visitor_visiting_to=?, visitor_relationship=?, visitor_proof_id_path=?
                        WHERE id=?" . $history_scope_sql
                    );
                    $stmt->execute(array_merge([
                        $uid,
                        $event_type,
                        $authorization_level,
                        $name,
                        $badge_number,
                        $enc['message'],
                        $enc['visitor_contact_no'],
                        $enc['visitor_date_of_birth'],
                        $enc['visitor_address'],
                        $enc['visitor_email'],
                        $enc['visitor_visiting_to'],
                        $enc['visitor_relationship'],
                        $enc['visitor_proof_id_path'],
                        $id,
                    ], $history_scope_params));
                    /* Same RFID + same person (name + contact for visitors, name + badge for personnel) — not after tag reuse with a different visitor */
                    if ($uid !== null && strlen($uid) >= 4) {
                        $stmtSibling = $pdo->prepare(
                            'UPDATE security_events SET
                                uid = ?,
                                authorization_level = ?,
                                name = ?,
                                badge_number = ?,
                                message = ?,
                                visitor_contact_no = ?,
                                visitor_date_of_birth = ?,
                                visitor_address = ?,
                                visitor_email = ?,
                                visitor_visiting_to = ?,
                                visitor_relationship = ?,
                                visitor_proof_id_path = ?
                             WHERE id = ?' . $history_scope_sql
                        );
                        $stOids = $pdo->prepare('SELECT id FROM security_events WHERE uid = ? AND id <> ?');
                        $stOids->execute([$uid, $id]);
                        while ($oidRaw = $stOids->fetchColumn()) {
                            $oid = (int) $oidRaw;
                            $stmtO = $pdo->prepare('SELECT * FROM security_events WHERE id = ? LIMIT 1');
                            $stmtO->execute([$oid]);
                            $otherRow = $stmtO->fetch(PDO::FETCH_ASSOC);
                            if (!$otherRow) {
                                continue;
                            }
                            $otherRow = sentricell_decrypt_security_event_row($otherRow);
                            if (!sentricell_log_rows_same_identity_for_sync($existing, $otherRow, $is_visitor)) {
                                continue;
                            }
                            if (!sentricell_security_event_accessible_by_role($pdo, $oid, (string) $fresh_user['role'])) {
                                continue;
                            }
                            $stmtSibling->execute(array_merge([
                                $uid,
                                $authorization_level,
                                $name,
                                $badge_number,
                                $enc['message'],
                                $enc['visitor_contact_no'],
                                $enc['visitor_date_of_birth'],
                                $enc['visitor_address'],
                                $enc['visitor_email'],
                                $enc['visitor_visiting_to'],
                                $enc['visitor_relationship'],
                                $enc['visitor_proof_id_path'],
                                $oid,
                            ], $history_scope_params));
                        }
                    }
                    sync_authorized_rfid_whitelist_from_dashboard(
                        $pdo,
                        $event_type,
                        $uid,
                        $name,
                        $badge_number,
                        $authorization_level,
                        $is_visitor
                    );
                    $return_after = trim((string) ($_POST['return_after_edit'] ?? 'dashboard'));
                    header('Location: ' . ($return_after === 'recent_events' ? 'recent_events.php?updated=1' : 'dashboard.php?updated=1'));
                    exit;
                } catch (PDOException $e) {
                    error_log('update_event PDO: ' . $e->getMessage());
                    $error = 'Unable to update log entry. If this persists, check required visitor fields and date format.';
                }
            }
        }
    }
}

if ($needs_consent && isset($_GET['delete_event'])) {
    header('Location: dashboard.php');
    exit;
}

if ($is_logged_in && $can_mutate_logs && isset($_GET['delete_event']) && is_numeric($_GET['delete_event'])) {
    $id = (int) $_GET['delete_event'];
    if ($id > 0) {
        try {
            if (!sentricell_security_event_accessible_by_role($pdo, $id, (string) $fresh_user['role'])) {
                $error = 'That log entry is outside your access period.';
            } else {
                $stmt = $pdo->prepare("SELECT visitor_proof_id_path FROM security_events WHERE id=? LIMIT 1");
                $stmt->execute([$id]);
                $row = $stmt->fetch(PDO::FETCH_ASSOC);
                if ($row) {
                    $row = sentricell_decrypt_security_event_row($row);
                }
                if ($row && !empty($row['visitor_proof_id_path']) && str_starts_with($row['visitor_proof_id_path'], 'uploads/visitor_ids/')) {
                    $oldAbs = __DIR__ . DIRECTORY_SEPARATOR . str_replace('/', DIRECTORY_SEPARATOR, $row['visitor_proof_id_path']);
                    if (is_file($oldAbs)) {
                        @unlink($oldAbs);
                    }
                }
                $stmt = $pdo->prepare('DELETE FROM security_events WHERE id=?' . $history_scope_sql);
                $stmt->execute(array_merge([$id], $history_scope_params));
                header('Location: dashboard.php?deleted=1');
                exit;
            }
        } catch (PDOException $e) {
            $error = 'Unable to delete log entry.';
        }
    }
}

if ($is_logged_in && $can_mutate_logs && $_SERVER['REQUEST_METHOD'] === 'POST' && ($_POST['action'] ?? '') === 'bulk_delete_events') {
    $raw = $_POST['event_ids'] ?? [];
    if (!is_array($raw)) {
        $raw = [];
    }
    $ids = array_values(array_unique(array_filter(array_map('intval', $raw), static fn ($id) => $id > 0)));
    if ($ids === []) {
        $emptyGo = (($_POST['redirect_after_bulk'] ?? '') === 'recent_events') ? 'recent_events.php' : 'dashboard.php';
        $emptyHash = (($_POST['redirect_after_bulk'] ?? '') === 'recent_events') ? '#log-table' : '#recent-events';
        header('Location: ' . $emptyGo . $emptyHash);
        exit;
    }
    try {
        $placeholders = implode(',', array_fill(0, count($ids), '?'));
        $stmt = $pdo->prepare("SELECT id, visitor_proof_id_path FROM security_events WHERE id IN ($placeholders)" . $history_scope_sql);
        $stmt->execute(array_merge($ids, $history_scope_params));
        $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
        foreach ($rows as $row) {
            $row = sentricell_decrypt_security_event_row($row);
            if (!empty($row['visitor_proof_id_path']) && str_starts_with($row['visitor_proof_id_path'], 'uploads/visitor_ids/')) {
                $oldAbs = __DIR__ . DIRECTORY_SEPARATOR . str_replace('/', DIRECTORY_SEPARATOR, $row['visitor_proof_id_path']);
                if (is_file($oldAbs)) {
                    @unlink($oldAbs);
                }
            }
        }
        $allowedIds = array_column($rows, 'id');
        if ($allowedIds === []) {
            $emptyGo = (($_POST['redirect_after_bulk'] ?? '') === 'recent_events') ? 'recent_events.php' : 'dashboard.php';
            $emptyHash = (($_POST['redirect_after_bulk'] ?? '') === 'recent_events') ? '#log-table' : '#recent-events';
            header('Location: ' . $emptyGo . $emptyHash);
            exit;
        }
        $placeholders2 = implode(',', array_fill(0, count($allowedIds), '?'));
        $stmt = $pdo->prepare("DELETE FROM security_events WHERE id IN ($placeholders2)" . $history_scope_sql);
        $stmt->execute(array_merge($allowedIds, $history_scope_params));
        $n = count($allowedIds);
        $back = [
            'bulk_deleted' => $n,
            'page' => max(1, (int) ($_POST['return_page'] ?? 1)),
            'search' => trim((string) ($_POST['return_search'] ?? '')),
            'filter_event_type' => trim((string) ($_POST['return_filter_event_type'] ?? '')),
            'filter_auth_level' => trim((string) ($_POST['return_filter_auth_level'] ?? '')),
        ];
        $back = array_filter($back, static fn ($v) => $v !== '' && $v !== null);
        $qs = http_build_query($back);
        $bulkDest = (($_POST['redirect_after_bulk'] ?? '') === 'recent_events') ? 'recent_events.php' : 'dashboard.php';
        header('Location: ' . $bulkDest . ($qs !== '' ? '?' . $qs : '') . (($bulkDest === 'recent_events.php') ? '#log-table' : '#recent-events'));
        exit;
    } catch (PDOException $e) {
        $error = 'Unable to delete selected log entries.';
    }
}

$search = $_GET['search'] ?? '';
$filter_event_type = $_GET['filter_event_type'] ?? '';
$filter_auth_level = $_GET['filter_auth_level'] ?? '';
$events = [];
$dashboard_log_per_page = 15;
$page = max(1, (int) ($_GET['page'] ?? 1));
$total_events_filtered = 0;
$total_pages = 1;
$poll_baseline_timestamp = date('Y-m-d H:i:s');
$analytics = [
    'total' => 0,
    'authorized' => 0,
    'unauthorized' => 0,
    'anomaly' => 0,
    'visitor' => 0,
    'personnel' => 0,
    'today' => 0
];
$auth_breakdown = [];
$rfid_tags_personnel = [];
$rfid_tags_visitor = [];
$rfid_tags_personnel_all = [];
$rfid_tags_visitor_all = [];
$rfid_uid_to_tag_code = [];
$rfid_slots_assigned_personnel = 0;
$rfid_slots_assigned_visitor = 0;
$visitor_card_hold_active = [];
$visitor_card_hold_pending = [];
$visitor_card_peer_stamps = [];
$device_components = [];

if ($is_logged_in && !$is_locked) {
    if ($is_staff) {
        $device_components = sentricell_device_components_for_dashboard($pdo);
    }
    $stBaseline = $pdo->prepare('SELECT COALESCE(MAX(timestamp), NOW()) FROM security_events WHERE 1=1' . $history_scope_sql);
    $stBaseline->execute($history_scope_params);
    $poll_baseline_timestamp = $stBaseline->fetchColumn();

    $where = ' FROM security_events WHERE 1=1' . $history_scope_sql;
    $params = array_merge([], $history_scope_params);

    if ($search !== '') {
        // message is encrypted at rest — search name, uid, badge only
        $where .= " AND (name LIKE ? OR uid LIKE ? OR badge_number LIKE ?)";
        $search_param = '%' . $search . '%';
        array_push($params, $search_param, $search_param, $search_param);
    }
    if ($filter_event_type !== '') {
        $where .= " AND event_type = ?";
        $params[] = $filter_event_type;
    }
    if ($filter_auth_level !== '') {
        $where .= " AND authorization_level = ?";
        $params[] = $filter_auth_level;
    }

    $count_stmt = $pdo->prepare("SELECT COUNT(*)" . $where);
    $count_stmt->execute($params);
    $total_events_filtered = (int) $count_stmt->fetchColumn();
    $total_pages = max(1, (int) ceil($total_events_filtered / $dashboard_log_per_page));
    if ($page > $total_pages) {
        $page = $total_pages;
    }
    $offset = ($page - 1) * $dashboard_log_per_page;

    $query = "SELECT *" . $where . " ORDER BY timestamp DESC LIMIT " . (int) $dashboard_log_per_page . " OFFSET " . (int) $offset;
    $stmt = $pdo->prepare($query);
    $stmt->execute($params);
    $events = $stmt->fetchAll(PDO::FETCH_ASSOC);
    $events = array_map('sentricell_decrypt_security_event_row', $events);
    foreach ($events as $i => $ev) {
        if (isset($ev['uid']) && $ev['uid'] !== null && (string) $ev['uid'] !== '') {
            $events[$i]['uid'] = sentricell_normalize_rfid_uid((string) $ev['uid']);
        }
    }

    $evBase = ' FROM security_events WHERE 1=1' . $history_scope_sql;
    $stAn = $pdo->prepare('SELECT COUNT(*)' . $evBase);
    $stAn->execute($history_scope_params);
    $analytics['total'] = (int) $stAn->fetchColumn();
    $stAn = $pdo->prepare("SELECT COUNT(*)" . $evBase . " AND event_type='Authorized'");
    $stAn->execute($history_scope_params);
    $analytics['authorized'] = (int) $stAn->fetchColumn();
    $stAn = $pdo->prepare("SELECT COUNT(*)" . $evBase . " AND event_type='Unauthorized'");
    $stAn->execute($history_scope_params);
    $analytics['unauthorized'] = (int) $stAn->fetchColumn();
    $stAn = $pdo->prepare("SELECT COUNT(*)" . $evBase . " AND event_type='Anomaly Detected'");
    $stAn->execute($history_scope_params);
    $analytics['anomaly'] = (int) $stAn->fetchColumn();
    $stAn = $pdo->prepare("SELECT COUNT(*)" . $evBase . " AND authorization_level='Visitor'");
    $stAn->execute($history_scope_params);
    $analytics['visitor'] = (int) $stAn->fetchColumn();
    $analytics['personnel'] = max(0, $analytics['total'] - $analytics['visitor']);
    $stAn = $pdo->prepare("SELECT COUNT(*)" . $evBase . ' AND DATE(timestamp)=CURDATE()');
    $stAn->execute($history_scope_params);
    $analytics['today'] = (int) $stAn->fetchColumn();

    $stmt = $pdo->prepare(
        "SELECT COALESCE(NULLIF(authorization_level,''), 'N/A') AS level_name, COUNT(*) AS total" . $evBase
        . ' GROUP BY level_name ORDER BY total DESC LIMIT 6'
    );
    $stmt->execute($history_scope_params);
    $auth_breakdown = $stmt->fetchAll(PDO::FETCH_ASSOC);

    $rfid_tags_personnel_all = $pdo->query("SELECT tag_code, uid_hex FROM rfid_tag_slots WHERE tag_kind = 'personnel' AND uid_hex IS NOT NULL AND uid_hex != '' ORDER BY tag_code ASC")->fetchAll(PDO::FETCH_ASSOC);
    $rfid_tags_visitor_all = $pdo->query("SELECT tag_code, uid_hex FROM rfid_tag_slots WHERE tag_kind = 'visitor' AND uid_hex IS NOT NULL AND uid_hex != '' ORDER BY tag_code ASC")->fetchAll(PDO::FETCH_ASSOC);
    $rfid_slots_assigned_personnel = count($rfid_tags_personnel_all);
    $rfid_slots_assigned_visitor = count($rfid_tags_visitor_all);
    foreach (array_merge($rfid_tags_personnel_all, $rfid_tags_visitor_all) as $rfid_slot_row) {
        $hk = sentricell_normalize_rfid_uid((string) ($rfid_slot_row['uid_hex'] ?? ''));
        if ($hk !== '') {
            $rfid_uid_to_tag_code[$hk] = $rfid_slot_row['tag_code'];
        }
    }
    // Chips + RFID dropdown: tags not already authorized / not reserved by pending preregistration.
    $rfid_tags_personnel = sentricell_filter_rfid_tags_available_for_log($pdo, $rfid_tags_personnel_all);
    $rfid_tags_visitor = sentricell_filter_rfid_tags_available_for_log($pdo, $rfid_tags_visitor_all);

    if (!empty($events)) {
        $vis_uid_collect = [];
        foreach ($events as $ev) {
            $ev_uid = $ev['uid'] ?? '';
            $uk = '';
            if ($ev_uid !== null && $ev_uid !== '') {
                $uk = sentricell_normalize_rfid_uid((string) $ev_uid);
            }
            $ad = sentricell_infer_auth_level_for_display($ev['authorization_level'] ?? null, $ev_uid !== null ? (string) $ev_uid : null, $rfid_uid_to_tag_code);
            if (strcasecmp($ad, 'Visitor') === 0 && $uk !== '' && strlen($uk) >= 4) {
                $vis_uid_collect[] = $uk;
            }
        }
        $maps = sentricell_visitor_uid_hold_maps($pdo, $vis_uid_collect);
        $visitor_card_hold_active = $maps['active'];
        $visitor_card_hold_pending = $maps['pending'];

        $uids_on_page = [];
        foreach ($events as $ev) {
            $eu = $ev['uid'] ?? '';
            if ($eu !== null && $eu !== '') {
                $uids_on_page[] = sentricell_normalize_rfid_uid((string) $eu);
            }
        }
        $visitor_card_peer_stamps = sentricell_visitor_peer_return_stamp_rows($pdo, $uids_on_page);
    }

    if (($_GET['monitoring_fragment'] ?? '') === '1') {
        header('Content-Type: application/json; charset=utf-8');
        ob_start();
        require __DIR__ . '/includes/dashboard_monitoring_tbody.php';
        $tbody_html = trim(ob_get_clean());
        ob_start();
        require __DIR__ . '/includes/dashboard_monitoring_pagination.php';
        $pagination_html = trim(ob_get_clean());
        $meta_text = (int) $total_events_filtered . ' matching entr' . ($total_events_filtered === 1 ? 'y' : 'ies') . ' · ' . (int) $dashboard_log_per_page . ' per page';
        echo json_encode([
            'success' => true,
            'latest_timestamp' => (string) $poll_baseline_timestamp,
            'tbody' => $tbody_html,
            'meta' => $meta_text,
            'pagination_html' => $pagination_html,
        ], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        exit;
    }

}
?>
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SentriCell Command Center</title>
<link rel="icon" href="logos/4.png" type="image/png">
<link rel="stylesheet" href="css/style.css">
</head>
<body>
<div class="app-layout">
<?php if ($is_logged_in): ?>
    <aside class="sidebar">
        <div class="sidebar-header">
            <div class="brand">
                <img class="brand-logo brand-logo--full" src="logos/logo.png" alt="SentriCell" onerror="this.style.display='none'; var b=this.closest('.brand'); if(b){var fb=b.querySelector('.brand-fallback'); if(fb) fb.style.display='flex'; var ic=b.querySelector('.brand-logo--icon'); if(ic) ic.style.display='none';}">
                <img class="brand-logo brand-logo--icon" src="logos/4.png" alt="" width="40" height="40" aria-hidden="true">
                <div class="brand-fallback">SC</div>
            </div>
        </div>
        <button type="button" class="sidebar-toggle" aria-expanded="true" aria-controls="sidebar-nav" title="Collapse sidebar">
            <svg class="sidebar-toggle__ico" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="15 18 9 12 15 6"/></svg>
        </button>
        <nav class="sidebar-nav" id="sidebar-nav">
            <a href="dashboard.php" class="active" onclick="if ((window.location.pathname || '').indexOf('dashboard.php') !== -1) { window.scrollTo(0, 0); return false; }"><svg class="sidebar-nav__ico" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="3" width="7" height="7"/><rect x="14" y="3" width="7" height="7"/><rect x="14" y="14" width="7" height="7"/><rect x="3" y="14" width="7" height="7"/></svg><span class="sidebar-nav__text">Dashboard</span></a>
            <a href="recent_events.php"><svg class="sidebar-nav__ico" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><line x1="8" y1="6" x2="21" y2="6"/><line x1="8" y1="12" x2="21" y2="12"/><line x1="8" y1="18" x2="21" y2="18"/><line x1="3" y1="6" x2="3.01" y2="6"/><line x1="3" y1="12" x2="3.01" y2="12"/><line x1="3" y1="18" x2="3.01" y2="18"/></svg><span class="sidebar-nav__text">Monitoring Log</span></a>
            <?php if ($is_superadmin): ?><a href="account_approval.php"><svg class="sidebar-nav__ico" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M19 21v-2a4 4 0 0 0-4-4H9a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/></svg><span class="sidebar-nav__text">Account Approval</span></a><a href="email_alerts.php"><svg class="sidebar-nav__ico" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 4h16c1.1 0 2 .9 2 2v12c0 1.1-.9 2-2 2H4c-1.1 0-2-.9-2-2V6c0-1.1.9-2 2-2z"/><polyline points="22,6 12,13 2,6"/></svg><span class="sidebar-nav__text">Email alerts</span></a><a href="backup_restore.php"><svg class="sidebar-nav__ico" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg><span class="sidebar-nav__text">Backup &amp; recovery</span></a><?php endif; ?><?php if ($is_staff): ?><a href="authorized_cards.php"><svg class="sidebar-nav__ico" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg><span class="sidebar-nav__text">RFID Personnel/Staff</span></a><a href="rfid_registry.php"><svg class="sidebar-nav__ico" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M21 12c0 1.66-4 3-9 3s-9-1.34-9-3"/><path d="M3 5v14c0 1.66 4 3 9 3s9-1.34 9-3V5"/></svg><span class="sidebar-nav__text">RFID registry</span></a><?php endif; ?>
        </nav>
        <div class="sidebar-footer">
            <p>Facility Mode</p>
            <strong>Police Detention Security</strong>
        </div>
    </aside>

    <main class="main">
        <header class="topbar">
            <div>
                <h1>Dashboard</h1>
                <p>Security events and visitor logs</p>
            </div>
            <div class="topbar-right">
                <div class="profile-chip">
                    <strong><?= htmlspecialchars($_SESSION['user']['name']) ?></strong>
                    <span><?= htmlspecialchars($_SESSION['user']['position']) ?> | <?= htmlspecialchars(strtoupper($_SESSION['user']['role'])) ?></span>
                </div>
                <a href="dashboard.php?logout=1" class="btn btn-outline">Logout</a>
            </div>
        </header>

        <?php if (isset($_GET['success'])): ?>
            <?php if (isset($_GET['prereg'])): ?>
            <div class="flash success">Registration saved. Details will appear in the monitoring log when this RFID is scanned at the turnstile (first scan records the visit; further scans toggle In/Out).</div>
            <?php else: ?>
            <div class="flash success">Security event logged successfully.</div>
            <?php endif; ?>
            <?php if (isset($_GET['rfid_reclaimed'])): ?>
            <div class="flash success"><strong>RFID reclaimed.</strong> The visitor card was returned to the scan pool for reuse. The visitor log row was kept — only the live slot assignment was cleared.</div>
            <?php endif; ?>
        <?php endif; ?>
        <?php if (isset($_GET['updated'])): ?><div class="flash success">Log entry updated successfully.</div><?php endif; ?>
        <?php if (isset($_GET['deleted'])): ?><div class="flash success">Log entry deleted successfully.</div><?php endif; ?>
        <?php if (isset($_GET['bulk_deleted'])): ?><div class="flash success"><?= (int) $_GET['bulk_deleted'] ?> log entr<?= (int) $_GET['bulk_deleted'] === 1 ? 'y' : 'ies' ?> deleted.</div><?php endif; ?>
        <?php if (isset($_GET['account_updated'])): ?><div class="flash success">Account request updated.</div><?php endif; ?>
        <?php if (isset($_GET['card_returned'])): ?><div class="flash success">Visitor card returned. This holder's log lines are marked returned; the tag is available for pre-registration again.</div><?php endif; ?>
        <?php if ($error !== ''): ?><div class="flash error"><?= htmlspecialchars($error) ?></div><?php endif; ?>
        <?php if (isset($_GET['eula_csrf']) || isset($_GET['consent_csrf'])): ?><div class="flash error">Could not confirm consent (session expired). Please try again.</div><?php endif; ?>
        <?php if (isset($_GET['consent_error'])): ?><div class="flash error">Could not record that consent step. Please try again or sign out.</div><?php endif; ?>
        <?php if ($is_logged_in && !$is_locked && $monitoring_history_limited): ?>
        <p class="muted" style="margin:0 0 12px;padding:10px 12px;border:1px solid var(--border);border-radius:8px;background:var(--surface-2);">Operational monitoring view: only the last <strong><?= (int) $staff_history_retention_days ?></strong> days of log entries are shown and searchable. Superadmin accounts have the full history.</p>
        <?php endif; ?>

        <?php if ($is_locked): ?>
        <section class="panel lock-panel">
            <h2>Access Restricted: Awaiting Approval</h2>
            <p>Your account is authenticated but data is locked until an administrator approves your request.</p>
            <p class="muted">Signed in as <?= htmlspecialchars($fresh_user['name']) ?><?php if (!empty($fresh_user['email'])): ?> (<?= htmlspecialchars($fresh_user['email']) ?>)<?php endif; ?></p>
        </section>
        <?php endif; ?>

        <?php if (!$is_locked): ?>
        <div class="dashboard-shell">
            <div class="dashboard-two-col">
                <div class="dashboard-col dashboard-col--main">
                <section class="panel dashboard-analytics-panel" id="dashboard-analytics">
                    <div class="panel-head">
                        <h2>Analytics Overview</h2>
                    </div>
                    <div class="analytics">
                        <div class="analytics-item">
                            <span>Total Logs</span>
                            <strong><?= (int) $analytics['total'] ?></strong>
                        </div>
                        <div class="analytics-item">
                            <span>Authorized</span>
                            <strong><?= (int) $analytics['authorized'] ?></strong>
                        </div>
                        <div class="analytics-item">
                            <span>Unauthorized</span>
                            <strong><?= (int) $analytics['unauthorized'] ?></strong>
                        </div>
                        <div class="analytics-item">
                            <span>Anomaly</span>
                            <strong><?= (int) $analytics['anomaly'] ?></strong>
                        </div>
                        <div class="analytics-item">
                            <span>Visitors</span>
                            <strong><?= (int) $analytics['visitor'] ?></strong>
                        </div>
                        <div class="analytics-item">
                            <span>Personnel</span>
                            <strong><?= (int) $analytics['personnel'] ?></strong>
                        </div>
                        <div class="analytics-item">
                            <span>Today</span>
                            <strong><?= (int) $analytics['today'] ?></strong>
                        </div>
                    </div>

                    <div class="panel-head">
                        <h2>Top Authorization Levels</h2>
                    </div>
                    <ul class="health-list">
                        <?php if (empty($auth_breakdown)): ?>
                            <li><span class="muted">No log data yet.</span></li>
                        <?php else: foreach ($auth_breakdown as $row): ?>
                            <li style="display:flex; justify-content:space-between; align-items:center;">
                                <strong><?= htmlspecialchars($row['level_name']) ?></strong>
                                <span class="badge badge-info"><?= (int) $row['total'] ?></span>
                            </li>
                        <?php endforeach; endif; ?>
                    </ul>
                </section>

                <?php if ($is_staff): ?>
                <section class="panel device-components-panel" id="device-components">
                    <div class="panel-head panel-head--stack">
                        <h2>Device components</h2>
                        <p class="muted" style="font-size:12px;margin:0;font-weight:normal;line-height:1.5;">Gate hardware and services used by this project. RFID and PIR rows update when the ESP32 calls <code>rfid_receive.php</code> / <code>motion_receive.php</code>. “Connected” means a report within the last <?= (int) round(sentricell_device_online_threshold_seconds() / 60) ?> minutes (override with <code>SENTRICELL_DEVICE_ONLINE_SEC</code> in config).</p>
                    </div>
                    <ul class="device-component-list">
                        <?php foreach ($device_components as $dc): ?>
                        <li class="device-component-list__item">
                            <div class="device-component-list__main">
                                <strong class="device-component-list__name"><?= htmlspecialchars((string) $dc['name']) ?></strong>
                                <span class="badge <?= htmlspecialchars((string) $dc['badge_class']) ?>"><?= htmlspecialchars((string) $dc['status_label']) ?></span>
                            </div>
                            <p class="muted device-component-list__detail"><?= htmlspecialchars((string) $dc['detail']) ?></p>
                            <?php if (trim((string) $dc['meta']) !== ''): ?>
                            <p class="device-component-list__meta"><?= htmlspecialchars((string) $dc['meta']) ?></p>
                            <?php endif; ?>
                        </li>
                        <?php endforeach; ?>
                    </ul>
                </section>
                <?php endif; ?>

                </div>
                <div class="dashboard-col dashboard-col--monitoring">
                <section class="panel" id="recent-events">
                    <div class="panel-head panel-head--log-table">
                        <h2>Monitoring Log Table</h2>
                        <p class="muted" id="monitoringLogMeta" style="font-size:12px;margin:4px 0 0;font-weight:normal;"><?= (int) $total_events_filtered ?> matching entr<?= $total_events_filtered === 1 ? 'y' : 'ies' ?> · <?= (int) $dashboard_log_per_page ?> per page</p>
                    </div>
                    <form method="GET" action="dashboard.php" class="filters">
                        <input type="text" name="search" placeholder="Search by name, UID, badge (message text is encrypted in DB)" value="<?= htmlspecialchars($search) ?>">
                        <select name="filter_event_type">
                            <option value="">All Event Types</option>
                            <option value="Authorized" <?= $filter_event_type === 'Authorized' ? 'selected' : '' ?>>Authorized</option>
                            <option value="Unauthorized" <?= $filter_event_type === 'Unauthorized' ? 'selected' : '' ?>>Unauthorized</option>
                            <option value="Anomaly Detected" <?= $filter_event_type === 'Anomaly Detected' ? 'selected' : '' ?>>Anomaly Detected</option>
                        </select>
                        <select name="filter_auth_level">
                            <option value="">All Authorization Levels</option>
                            <option value="Patrolman" <?= $filter_auth_level === 'Patrolman' ? 'selected' : '' ?>>Patrolman</option>
                            <option value="Staff Sergeant" <?= $filter_auth_level === 'Staff Sergeant' ? 'selected' : '' ?>>Staff Sergeant</option>
                            <option value="Police Corporal" <?= $filter_auth_level === 'Police Corporal' ? 'selected' : '' ?>>Police Corporal</option>
                            <option value="Police Lieutenant" <?= $filter_auth_level === 'Police Lieutenant' ? 'selected' : '' ?>>Police Lieutenant</option>
                            <option value="IT Police" <?= $filter_auth_level === 'IT Police' ? 'selected' : '' ?>>IT Police</option>
                            <option value="Visitor" <?= $filter_auth_level === 'Visitor' ? 'selected' : '' ?>>Visitor</option>
                            <option value="Personnel" <?= $filter_auth_level === 'Personnel' ? 'selected' : '' ?>>Personnel</option>
                        </select>
                    </form>
                    <div class="table-wrap">
                        <table class="dark-table dashboard-monitoring-table" id="monitoringLogTable">
                            <colgroup>
                                <col class="dash-col-rfid" />
                                <col class="dash-col-ts" />
                                <col class="dash-col-io" />
                                <col class="dash-col-type" />
                                <col class="dash-col-auth" />
                                <col class="dash-col-card" />
                                <col class="dash-col-name" />
                            </colgroup>
                            <thead>
                                <tr>
                                    <th>RFID tag</th>
                                    <th>Timestamp</th>
                                    <th>IN/OUT/HOLD</th>
                                    <th>Type</th>
                                    <th>Auth Level</th>
                                    <th>Card status</th>
                                    <th>Name</th>
                                </tr>
                            </thead>
                            <tbody>
                            <?php require __DIR__ . '/includes/dashboard_monitoring_tbody.php'; ?>
                            </tbody>
                        </table>
                    </div>
                    <div id="monitoringLogPaginationWrap"><?php require __DIR__ . '/includes/dashboard_monitoring_pagination.php'; ?></div>
                </section>

                <?php if ($is_staff): ?>
                <section class="panel" id="log-event">
                        <div class="panel-head panel-head--stack">
                            <h2>Log Security Event</h2>
                            <p class="muted" style="font-size:12px;margin:0;font-weight:normal;line-height:1.45;">Save registers the person and RFID for the gate. The monitoring log records the visit when the tag is read at the turnstile.</p>
                        </div>
                        <form method="POST" action="dashboard.php" class="form-grid" enctype="multipart/form-data">
                            <input type="hidden" name="action" value="log_event">
                            <div class="form-row">
                                <div class="form-group">
                                    <label for="event_type">Event Type</label>
                                    <select name="event_type" id="event_type" required>
                                        <option value="">Select event type</option>
                                        <option value="Authorized">Authorized</option>
                                        <option value="Unauthorized">Unauthorized</option>
                                        <option value="Anomaly Detected">Anomaly Detected</option>
                                    </select>
                                </div>
                                <div class="form-group">
                                    <label for="authorization_level">Authorization Level</label>
                                    <select name="authorization_level" id="authorization_level" required>
                                        <option value="">Select level</option>
                                        <option value="Patrolman">Patrolman</option>
                                        <option value="Staff Sergeant">Staff Sergeant</option>
                                        <option value="Police Corporal">Police Corporal</option>
                                        <option value="Police Lieutenant">Police Lieutenant</option>
                                        <option value="IT Police">IT Police</option>
                                        <option value="Visitor">Visitor</option>
                                    </select>
                                </div>
                            </div>
                            <div class="form-row" id="personnelIdentityRow">
                                <div class="form-group"><label for="name">Name</label><input type="text" name="name" id="name" required></div>
                                <div class="form-group" id="badge_number_group"><label for="badge_number">Badge Number</label><input type="text" name="badge_number" id="badge_number"></div>
                            </div>
                            <div class="form-group" id="rfidTagGroup">
                                <label for="log_uid_select">RFID tag *</label>
                                <select name="uid" id="log_uid_select" required>
                                    <option value="">— Select a registry tag —</option>
                                    <?php foreach ($rfid_tags_personnel as $t): ?>
                                    <option value="<?= htmlspecialchars($t['uid_hex']) ?>" data-kind="personnel"><?= htmlspecialchars($t['tag_code']) ?> — <?= htmlspecialchars($t['uid_hex']) ?></option>
                                    <?php endforeach; ?>
                                    <?php foreach ($rfid_tags_visitor as $t): ?>
                                    <option value="<?= htmlspecialchars($t['uid_hex']) ?>" data-kind="visitor"><?= htmlspecialchars($t['tag_code']) ?> — <?= htmlspecialchars($t['uid_hex']) ?></option>
                                    <?php endforeach; ?>
                                </select>
                                <?php if ($rfid_slots_assigned_personnel === 0 && $rfid_slots_assigned_visitor === 0): ?>
                                <p class="flash error" style="margin-top:8px;padding:8px;">No RFID tags are assigned yet. An admin must map scanned UIDs to PER-001… and VIS-001… in <a href="rfid_registry.php">RFID registry</a> before you can log events.</p>
                                <?php else: ?>
                                <?php if ($rfid_tags_personnel === [] && $rfid_tags_visitor === []): ?>
                                <p class="muted" style="font-size:12px;margin:6px 0 0;">Every assigned tag is already <strong>in use</strong> (authorized on file or saved and waiting for turnstile). Free a tag in <a href="rfid_registry.php">RFID registry</a> with <strong>Remove &amp; return to pool</strong> when eligible (latest log <strong>Authorized</strong> + <strong>Out</strong>).</p>
                                <?php else: ?>
                                <p class="muted" style="font-size:12px;margin:6px 0 0;">Personnel events use <strong>PER-xxx</strong> tags; visitors use <strong>VIS-xxx</strong>. Tags already in use are hidden from the list and chips.<?php if ($is_staff): ?> Manage slots and pool return in <a href="rfid_registry.php">RFID registry</a>.<?php endif; ?> Click a chip or use the list above.</p>
                                <?php endif; ?>
                                <div class="rfid-log-pool">
                                    <div id="chips-personnel-wrap" class="rfid-chip-strip-wrap">
                                        <div id="chips-p" class="rfid-chip-strip">
                                            <?php foreach ($rfid_tags_personnel as $t): ?>
                                            <span class="rfid-drag-chip" data-uid="<?= htmlspecialchars($t['uid_hex']) ?>" data-kind="personnel" title="Click to select"><?= htmlspecialchars($t['tag_code']) ?></span>
                                            <?php endforeach; ?>
                                        </div>
                                    </div>
                                    <div id="chips-visitor-wrap" class="rfid-chip-strip-wrap" style="display:none;margin-top:4px;">
                                        <div id="chips-v" class="rfid-chip-strip">
                                            <?php foreach ($rfid_tags_visitor as $t): ?>
                                            <span class="rfid-drag-chip" data-uid="<?= htmlspecialchars($t['uid_hex']) ?>" data-kind="visitor" title="Click to select"><?= htmlspecialchars($t['tag_code']) ?></span>
                                            <?php endforeach; ?>
                                        </div>
                                    </div>
                                </div>
                                <?php endif; ?>
                            </div>
                            <div class="form-group" id="personnelMessageGroup"><label for="message">Message</label><textarea name="message" id="message" required></textarea></div>
                            <div id="visitorFields" style="display:none;">
                                <div class="panel-head log-event-visitor-subhead">
                                    <h2 style="font-size: 14px;">Visitor Details</h2>
                                </div>
                                <div class="visitor-details-grid">
                                <div class="form-group visitor-field-span-3">
                                    <label for="visitor_full_name">Full Name</label>
                                    <input type="text" id="visitor_full_name" name="visitor_full_name">
                                </div>
                                <div class="form-group">
                                    <label for="visitor_contact_no">Contact No.</label>
                                    <input type="text" id="visitor_contact_no" name="visitor_contact_no">
                                </div>
                                <div class="form-group">
                                    <label for="visitor_date_of_birth">Date of Birth</label>
                                    <input type="date" id="visitor_date_of_birth" name="visitor_date_of_birth">
                                </div>
                                <div class="form-group">
                                    <label for="visitor_email">Email (Optional)</label>
                                    <input type="email" id="visitor_email" name="visitor_email">
                                </div>
                                <div class="form-group visitor-field-span-3">
                                    <label for="visitor_address">Address</label>
                                    <input type="text" id="visitor_address" name="visitor_address">
                                </div>
                                <div class="form-group">
                                    <label for="visitor_visiting_to">Who's visiting to (Detainee Name)</label>
                                    <input type="text" id="visitor_visiting_to" name="visitor_visiting_to">
                                </div>
                                <div class="form-group">
                                    <label for="visitor_relationship">Relationship to Detainee</label>
                                    <select id="visitor_relationship" name="visitor_relationship">
                                        <option value="">Select relationship</option>
                                        <option value="Family">Family</option>
                                        <option value="Friend">Friend</option>
                                        <option value="Attorney">Attorney</option>
                                        <option value="Guardian">Guardian</option>
                                        <option value="Clergy">Clergy</option>
                                        <option value="Other">Other</option>
                                    </select>
                                </div>
                                <div class="form-group">
                                    <label for="visitor_id_doc_type">ID document type</label>
                                    <select id="visitor_id_doc_type">
                                        <option value="">Select ID type…</option>
                                        <option value="drivers_license">Driver's License (Philippines)</option>
                                        <option value="passport">Passport</option>
                                        <option value="national_id">National ID / PhilSys</option>
                                        <option value="philhealth">PhilHealth ID</option>
                                        <option value="sss">SSS ID</option>
                                        <option value="hdmf">HDMF (Pag-IBIG) ID</option>
                                        <option value="tin">TIN ID</option>
                                        <option value="umid">UMID</option>
                                        <option value="other_ph">Other Philippine ID</option>
                                    </select>
                                </div>
                                <div class="form-group visitor-field-span-3">
                                    <label for="visitor_proof_id">Proof of Identity (ID)</label>
                                    <div style="display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:6px;">
                                        <input type="file" id="visitor_proof_id" name="visitor_proof_id" accept=".pdf,image/*" style="flex:1;min-width:180px;">
                                        <button type="button" class="btn btn-outline btn-sm" id="visitorIdCameraBtn" title="Take a photo with your camera">Use camera</button>
                                    </div>
                                    <span id="visitorCameraAttachStatus" class="muted" style="font-size:12px;display:block;margin-bottom:6px;"></span>
                                    <p class="muted" style="font-size:12px;margin-top:4px;line-height:1.5;">
                                        <button type="button" class="btn btn-outline btn-sm" id="visitorIdOcrBtn">Fill fields from ID (OCR)</button>
                                        <span id="visitorIdOcrStatus" style="display:block;margin-top:8px;"></span>
                                        Pick the <strong>ID document type</strong> above, then upload a file or use <strong>Use camera</strong>. For OCR use a clear photo (JPG/PNG/WEBP); PDF is not read in the browser. Always verify fields before submit.
                                    </p>
                                </div>
                                </div>
                            </div>
                            <div class="log-event-privacy-consent" role="group" aria-labelledby="rfid_privacy_consent_label">
                                <input type="checkbox" name="rfid_privacy_consent" value="1" required class="log-event-privacy-consent__input" id="rfid_privacy_consent">
                                <label for="rfid_privacy_consent" class="log-event-privacy-consent__label" id="rfid_privacy_consent_label">I confirm that the data subject (personnel or visitor) has been informed of the <strong>Privacy Notice</strong> under <strong>RA 10173</strong>, or that consent is obtained as required, <em>before</em> this registration is saved (not at gate scan).</label>
                            </div>
                            <button type="submit" class="btn btn-primary log-event-privacy-consent__submit"><svg class="btn-ico" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.25" stroke-linecap="round" aria-hidden="true"><path d="M12 5v14M5 12h14"/></svg> Save registration</button>
                        </form>
                </section>
                <?php else: ?>
                <section class="panel" id="log-event-viewonly">
                    <div class="panel-head panel-head--stack">
                        <h2>Log Security Event</h2>
                    </div>
                    <p class="muted" style="font-size:14px;line-height:1.5;margin:0;">Your account has <strong>view-only</strong> access. IT or an administrator registers personnel and visitors here; you can review the dashboard and monitoring log only.</p>
                </section>
                <?php endif; ?>
                </div>
            </div>
        </div>

            <!-- Right-side Visitor Log panels removed (visitors are logged via Authorization Level = Visitor). -->
        <?php endif; ?>
    </main>
<?php endif; ?>
</div>

<div id="personnelModal" class="modal">
    <div class="modal-content">
        <div class="modal-header">
            <h3>Log Details</h3>
            <span class="close" id="closePersonnelModal">&times;</span>
        </div>
        <div id="personnelModalBody" class="muted" style="font-size:13px; white-space:normal;"></div>
        <div id="personnelModalFooter" class="personnel-modal-footer">
            <div class="personnel-modal-footer__left">
                <button type="button" class="btn btn-edit" id="editPersonnelBtn"><svg class="btn-ico" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7"/><path d="M18.5 2.5a2.121 2.121 0 0 1 3 3L12 15l-4 1 1-4 9.5-9.5z"/></svg> Edit</button>
                <a href="#" class="btn btn-danger" id="deletePersonnelLink" onclick="return confirm('Delete this log entry?');"><svg class="btn-ico" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="3 6 5 6 21 6"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/><line x1="10" y1="11" x2="10" y2="17"/><line x1="14" y1="11" x2="14" y2="17"/></svg> Delete</a>
            </div>
            <button type="button" class="btn btn-success" id="cardReturnedBtn" style="display:none;"><svg class="btn-ico" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="2" y="4" width="20" height="16" rx="2"/><line x1="2" y1="10" x2="22" y2="10"/><path d="m9 16 2 2 4-4"/></svg> Card Returned</button>
        </div>
    </div>
</div>

<div id="visitorCameraModal" class="modal">
    <div class="modal-content" style="max-width:520px;">
        <div class="modal-header">
            <h3>Capture ID photo</h3>
            <span class="close" id="closeVisitorCamera" aria-label="Close">&times;</span>
        </div>
        <p id="visitorCameraDocHint" class="muted" style="font-size:12px;margin:0 0 10px 0;line-height:1.45;"></p>
        <video id="visitorCameraVideo" autoplay playsinline muted style="width:100%;max-height:56vh;border-radius:10px;background:#0f172a;object-fit:contain;"></video>
        <canvas id="visitorCameraCanvas" hidden></canvas>
        <p id="visitorCameraLiveHint" class="muted" style="font-size:12px;margin-top:10px;line-height:1.45;">Hold the ID flat, steady, and well lit. Allow camera access if prompted.</p>
        <div id="visitorCameraControls" style="display:flex;gap:8px;margin-top:12px;flex-wrap:wrap;">
            <button type="button" class="btn btn-primary" id="visitorCameraCaptureBtn">Capture photo</button>
            <button type="button" class="btn btn-outline" id="visitorCameraCancelBtn">Cancel</button>
        </div>
        <div id="visitorCameraQualityWrap" style="display:none;margin-top:12px;padding:12px;border-radius:10px;border:1px solid var(--border);background:var(--surface-2);">
            <p id="visitorCameraQualityTitle" style="font-size:13px;font-weight:600;margin:0 0 6px 0;color:var(--text);">Quality check</p>
            <p id="visitorCameraQualityText" style="font-size:12px;margin:0 0 10px 0;line-height:1.5;color:var(--text-2);"></p>
            <div style="display:flex;gap:8px;flex-wrap:wrap;">
                <button type="button" class="btn btn-primary btn-sm" id="visitorCameraRetakeBtn">Retake</button>
                <button type="button" class="btn btn-outline btn-sm" id="visitorCameraUseAnywayBtn">Use this photo anyway</button>
            </div>
        </div>
    </div>
</div>

<script>
window.LOG_PAGE_BASE = 'dashboard.php';
window.SENTRICELL_STAFF = <?= $is_staff ? 'true' : 'false' ?>;
window.RFID_TAGS_PERSONNEL = <?= json_encode($rfid_tags_personnel_all, JSON_HEX_TAG | JSON_HEX_APOS | JSON_HEX_AMP) ?>;
window.RFID_TAGS_VISITOR = <?= json_encode($rfid_tags_visitor_all, JSON_HEX_TAG | JSON_HEX_APOS | JSON_HEX_AMP) ?>;
window.RFID_UID_TO_TAG = <?= json_encode($rfid_uid_to_tag_code, JSON_HEX_TAG | JSON_HEX_APOS | JSON_HEX_AMP) ?>;

const policeRanks = ['Patrolman', 'Staff Sergeant', 'Police Corporal', 'Police Lieutenant', 'IT Police'];
const authLevel = document.getElementById('authorization_level');
const badgeGroup = document.getElementById('badge_number_group');
const badgeInput = document.getElementById('badge_number');
const nameInput = document.getElementById('name');
const logUidSelect = document.getElementById('log_uid_select');
const messageInput = document.getElementById('message');
const personnelIdentityRow = document.getElementById('personnelIdentityRow');
const rfidTagGroup = document.getElementById('rfidTagGroup');
const personnelMessageGroup = document.getElementById('personnelMessageGroup');
const visitorFields = document.getElementById('visitorFields');
const visitorFullName = document.getElementById('visitor_full_name');
const visitorContact = document.getElementById('visitor_contact_no');
const visitorDob = document.getElementById('visitor_date_of_birth');
const visitorAddress = document.getElementById('visitor_address');
const visitorEmail = document.getElementById('visitor_email');
const visitorVisitingTo = document.getElementById('visitor_visiting_to');
const visitorRelationship = document.getElementById('visitor_relationship');
const visitorProof = document.getElementById('visitor_proof_id');

function syncLogRfidOptions() {
    if (!authLevel || !logUidSelect) return;
    const isVisitor = authLevel.value === 'Visitor';
    const chipsP = document.getElementById('chips-personnel-wrap');
    const chipsV = document.getElementById('chips-visitor-wrap');
    if (chipsP) chipsP.style.display = isVisitor ? 'none' : '';
    if (chipsV) chipsV.style.display = isVisitor ? '' : 'none';
    for (let i = 0; i < logUidSelect.options.length; i++) {
        const o = logUidSelect.options[i];
        if (!o.value) {
            o.hidden = false;
            o.disabled = false;
            continue;
        }
        const k = o.getAttribute('data-kind');
        const ok = isVisitor ? (k === 'visitor') : (k === 'personnel');
        o.hidden = !ok;
        o.disabled = !ok;
    }
    const sel = logUidSelect.selectedOptions[0];
    if (sel && sel.disabled) logUidSelect.value = '';
}

function toggleBadgeField() {
    if (!authLevel || !badgeGroup || !badgeInput) return;
    const isVisitor = authLevel.value === 'Visitor';

    if (personnelIdentityRow) personnelIdentityRow.style.display = isVisitor ? 'none' : '';
    if (rfidTagGroup) rfidTagGroup.style.display = '';
    if (personnelMessageGroup) personnelMessageGroup.style.display = isVisitor ? 'none' : '';
    if (visitorFields) visitorFields.style.display = isVisitor ? 'block' : 'none';

    if (policeRanks.includes(authLevel.value)) {
        badgeInput.required = true;
    } else {
        badgeInput.required = false;
    }

    if (nameInput) nameInput.required = !isVisitor;
    if (badgeInput) badgeInput.disabled = isVisitor;
    if (messageInput) messageInput.required = !isVisitor;

    if (visitorFullName) visitorFullName.required = isVisitor;
    if (visitorContact) visitorContact.required = isVisitor;
    if (visitorDob) visitorDob.required = isVisitor;
    if (visitorAddress) visitorAddress.required = isVisitor;
    if (visitorVisitingTo) visitorVisitingTo.required = isVisitor;
    if (visitorRelationship) visitorRelationship.required = isVisitor;
    if (visitorProof) visitorProof.required = isVisitor;

    if (isVisitor) {
        if (nameInput) nameInput.value = '';
        if (badgeInput) badgeInput.value = '';
        if (logUidSelect) logUidSelect.value = '';
        if (messageInput) messageInput.value = '';
    } else {
        if (badgeInput) badgeInput.disabled = false;
    }
    syncLogRfidOptions();
}

(function initLogRfidChips() {
    if (!logUidSelect) return;
    document.querySelectorAll('.rfid-drag-chip').forEach(function (chip) {
        chip.addEventListener('click', function () {
            const uid = chip.getAttribute('data-uid');
            const kind = chip.getAttribute('data-kind');
            const isVisitor = authLevel && authLevel.value === 'Visitor';
            if (isVisitor && kind !== 'visitor') return;
            if (!isVisitor && kind !== 'personnel') return;
            if (uid) logUidSelect.value = uid;
        });
    });
})();

function escapeHtml(str) {
        return String(str ?? '')
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#039;');
}

/** input[type=date] only accepts YYYY-MM-DD; DB may return other strings */
function normalizeDateInputValue(v) {
        if (v == null || v === '') return '';
        var s = String(v).trim();
        if (/^\d{4}-\d{2}-\d{2}$/.test(s)) return s;
        var d = new Date(s);
        if (!isNaN(d.getTime())) {
            return d.getFullYear() + '-' + String(d.getMonth() + 1).padStart(2, '0') + '-' + String(d.getDate()).padStart(2, '0');
        }
        return '';
}

function rfidUidToDisplayLabel(uid, badgeNumber) {
        const map = window.RFID_UID_TO_TAG || {};
        const fromBadge = function () {
            const b = String(badgeNumber || '').trim();
            if (/^(VIS|PER)-/i.test(b)) {
                return b.toUpperCase().replace(/[^A-Z0-9\-]/g, '');
            }
            return '';
        };
        if (uid === null || uid === undefined || uid === '') {
            return fromBadge() || 'N/A';
        }
        const k = String(uid).toUpperCase().replace(/[^0-9A-F]/g, '');
        if (k && map[k]) return map[k];
        return fromBadge() || String(uid);
}

function monitoringTypeIsHold(eventType) {
        var t = String(eventType || '').toLowerCase();
        return t === 'unauthorized' || t === 'anomaly detected';
}

function formatMonitoringIoHold(data) {
        if (monitoringTypeIsHold(data.event_type)) return 'HOLD';
        var io = String(data.in_out || '').trim();
        if (io.toLowerCase() === 'in') return 'IN';
        if (io.toLowerCase() === 'out') return 'OUT';
        return io.toUpperCase();
}

/** Visitor PII in DB only when authorization_level was saved as Visitor — not when UI only infers Visitor from VIS tag */
function isVisitorDetailsRow(data) {
        if (data && Object.prototype.hasOwnProperty.call(data, '_auth_level_stored')) {
            var s = String(data._auth_level_stored == null ? '' : data._auth_level_stored).trim();
            if (s !== '') {
                return s.toLowerCase() === 'visitor';
            }
            return false;
        }
        return String(data.authorization_level || '').trim().toLowerCase() === 'visitor';
}

/** Monitoring log: only visitor logs are editable; personnel/staff rows are read-only. */
function canEditMonitoringLogEntry(data) {
        if (monitoringTypeIsHold(data.event_type)) {
            return false;
        }
        if (isVisitorDetailsRow(data)) {
            return true;
        }
        if (String(data.authorization_level || '').trim().toLowerCase() === 'visitor') {
            return true;
        }
        return false;
}

function openPersonnelModal(data) {
        const modal = document.getElementById('personnelModal');
        const body = document.getElementById('personnelModalBody');
        const footer = document.getElementById('personnelModalFooter');
        if (!modal || !body) return;
        const editBtn = document.getElementById('editPersonnelBtn');
        const deleteLink = document.getElementById('deletePersonnelLink');
        if (footer) footer.style.display = '';

        const etLc = String(data.event_type || '').toLowerCase();
        const isUnauthorized = etLc === 'unauthorized';
        const isAnomaly = etLc === 'anomaly detected';
        const nameTrim = String(data.name == null ? '' : data.name).trim();
        const anomalyMinimal = isAnomaly && (nameTrim === '' || nameTrim.toLowerCase() === 'unknown');
        const isVisitor = (data.authorization_level || '').toLowerCase() === 'visitor';
        const showVisitorPii = isVisitorDetailsRow(data);
        let rows;
        if (isUnauthorized || anomalyMinimal) {
            const alUnauth = String(data.authorization_level || '').trim();
            rows = [
                ['Timestamp', data.timestamp],
                ['IN/OUT/HOLD', 'HOLD'],
                ['Event Type', data.event_type]
            ];
            if (alUnauth !== '') {
                rows.push(['Authorization Level (registry)', alUnauth]);
            }
            rows.push(['RFID tag', rfidUidToDisplayLabel(data.uid, data.badge_number)], ['Message', data.message]);
        } else {
            rows = [
                ['Timestamp', data.timestamp],
                ['IN/OUT/HOLD', formatMonitoringIoHold(data)],
                ['Event Type', data.event_type],
                ['Authorization Level', data.authorization_level],
                ['Name', data.name]
            ];
            if (!isVisitor) {
                rows.push(['Badge Number', data.badge_number]);
            }
            rows.push(
                ['RFID tag', rfidUidToDisplayLabel(data.uid, data.badge_number)],
                ['Message', data.message]
            );

            if (showVisitorPii) {
                rows = rows.concat([
                    ['Visitor Contact No.', data.visitor_contact_no],
                    ['Visitor Date of Birth', data.visitor_date_of_birth],
                    ['Visitor Address', data.visitor_address],
                    ['Visitor Email', data.visitor_email],
                    ['Visiting To', data.visitor_visiting_to],
                    ['Relationship', data.visitor_relationship],
                    ['Proof of Identity', data.visitor_proof_id_path ? ('View: ' + data.visitor_proof_id_path) : null]
                ]);
            }
        }

        body.innerHTML = rows
            .map(function (r) {
                const label = escapeHtml(r[0]);
                let raw;
                if (r[0] === 'Name') {
                    const n = (r[1] === null || r[1] === undefined) ? '' : String(r[1]).trim();
                    raw = (n === '' || n.toLowerCase() === 'unknown') ? '--' : String(r[1]);
                } else {
                    raw = (r[1] === null || r[1] === undefined || r[1] === '') ? '--' : String(r[1]);
                }
                const value = escapeHtml(raw);
                return '<div style="display:grid; grid-template-columns: 160px 1fr; gap:10px; padding:6px 0; border-bottom:1px solid rgba(214,226,240,0.8);">' +
                    '<strong style="color: var(--text); font-weight:700;">' + label + '</strong>' +
                    '<div style="color: var(--text-2); white-space: normal;">' + value + '</div>' +
                '</div>';
            })
            .join('');

        if (deleteLink && data.id) {
            const logBase = window.LOG_PAGE_BASE || 'dashboard.php';
            deleteLink.href = logBase + '?delete_event=' + encodeURIComponent(data.id) + (logBase.indexOf('recent_events') !== -1 ? '#log-table' : '#recent-events');
        }

        const cardReturnedBtn = document.getElementById('cardReturnedBtn');
        if (cardReturnedBtn) {
            const etOk = (data.event_type || '').toLowerCase() === 'authorized';
            const ioOk = String(data.in_out || '').trim().toLowerCase() === 'out';
            const uidNorm = String(data.uid || '').replace(/[^0-9A-Fa-f]/g, '');
            const alreadyReturned = !!(data.visitor_card_returned_at && String(data.visitor_card_returned_at).trim() !== '');
            const showCardReturn = !monitoringTypeIsHold(data.event_type) && isVisitorDetailsRow(data) && etOk && ioOk && uidNorm.length >= 4 && !alreadyReturned;
            cardReturnedBtn.style.display = showCardReturn ? '' : 'none';
            cardReturnedBtn.onclick = showCardReturn ? function () {
                if (!confirm('Mark this visitor card as returned? The tag will be available for pre-registration again. The log row will not be changed.')) return;
                const form = document.createElement('form');
                form.method = 'POST';
                form.action = 'dashboard.php';
                const page = (window.LOG_PAGE_BASE || '').indexOf('recent_events') !== -1 ? 'recent_events' : 'dashboard';
                const uidEsc = escapeHtml(String(data.uid || ''));
                const idEsc = escapeHtml(String(data.id || ''));
                form.innerHTML = '<input type="hidden" name="action" value="visitor_card_return">' +
                    '<input type="hidden" name="event_id" value="' + idEsc + '">' +
                    '<input type="hidden" name="uid" value="' + uidEsc + '">' +
                    '<input type="hidden" name="return_after_card_return" value="' + page + '">';
                document.body.appendChild(form);
                form.submit();
            } : null;
        }

        if (editBtn) {
            var canEdit = canEditMonitoringLogEntry(data);
            editBtn.style.display = canEdit ? '' : 'none';
            editBtn.setAttribute('aria-hidden', canEdit ? 'false' : 'true');
            editBtn.title = canEdit ? '' : 'Personnel log entries cannot be edited from the monitoring log.';
            editBtn.onclick = function () {
                if (!canEditMonitoringLogEntry(data)) {
                    return;
                }
                if (footer) footer.style.display = 'none';
                const isVisitor = String(data.authorization_level || '').toLowerCase() === 'visitor';
                const relOptions = ['Family','Friend','Attorney','Guardian','Clergy','Other'];
                const vrStored = String(data.visitor_relationship || '').trim();
                if (vrStored && relOptions.indexOf(vrStored) === -1) {
                    relOptions.push(vrStored);
                }
                const relHtml = relOptions.map(function (r) {
                    const sel = (data.visitor_relationship || '') === r ? ' selected' : '';
                    return '<option value="' + escapeHtml(r) + '"' + sel + '>' + escapeHtml(r) + '</option>';
                }).join('');

                const curUidNorm = String(data.uid || '').toUpperCase().replace(/[^0-9A-F]/g, '');
                let uidMatchedInRegistry = false;
                let uidEditBlock = '<div class="form-group" id="editPersonnelUidGroup"><label>RFID tag *</label><select name="uid" id="edit_uid_select" required><option value="">— Select registry tag —</option>';
                (window.RFID_TAGS_PERSONNEL || []).forEach(function (t) {
                    const u = String(t.uid_hex || '').toUpperCase().replace(/[^0-9A-F]/g, '');
                    const sel = curUidNorm && u === curUidNorm ? ' selected' : '';
                    if (sel) uidMatchedInRegistry = true;
                    uidEditBlock += '<option value="' + escapeHtml(t.uid_hex) + '" data-kind="personnel"' + sel + '>' + escapeHtml(t.tag_code) + ' — ' + escapeHtml(t.uid_hex) + '</option>';
                });
                (window.RFID_TAGS_VISITOR || []).forEach(function (t) {
                    const u = String(t.uid_hex || '').toUpperCase().replace(/[^0-9A-F]/g, '');
                    const sel = curUidNorm && u === curUidNorm ? ' selected' : '';
                    if (sel) uidMatchedInRegistry = true;
                    uidEditBlock += '<option value="' + escapeHtml(t.uid_hex) + '" data-kind="visitor"' + sel + '>' + escapeHtml(t.tag_code) + ' — ' + escapeHtml(t.uid_hex) + '</option>';
                });
                if (curUidNorm && !uidMatchedInRegistry && data.uid) {
                    const isVis = String(data.authorization_level || '').toLowerCase() === 'visitor';
                    const hk = isVis ? 'visitor' : 'personnel';
                    const b = String(data.badge_number || '');
                    const lbl = (/^(VIS|PER)-/i.test(b) ? b.toUpperCase() + ' (historical UID — card may be back in pool)' : ('Stored UID — ' + curUidNorm.substring(0, Math.min(16, curUidNorm.length)) + '…'));
                    uidEditBlock += '<option value="' + escapeHtml(data.uid) + '" data-kind="' + hk + '" data-historical="1" selected>' + escapeHtml(lbl) + '</option>';
                }
                uidEditBlock += '</select></div>';

                var dobVal = normalizeDateInputValue(data.visitor_date_of_birth);
                body.innerHTML =
                    '<form id="editLogEventForm" method="POST" action="dashboard.php" enctype="multipart/form-data" class="form-grid" style="white-space:normal;" novalidate>' +
                        '<input type="hidden" name="action" value="update_event">' +
                        '<input type="hidden" name="return_after_edit" value="' + (((window.LOG_PAGE_BASE || '').indexOf('recent_events') !== -1) ? 'recent_events' : 'dashboard') + '">' +
                        '<input type="hidden" name="id" value="' + escapeHtml(data.id || '') + '">' +

                        '<div class="form-row">' +
                            '<div class="form-group">' +
                                '<label>Event Type</label>' +
                                '<select name="event_type" required>' +
                                    '<option value="Authorized"' + ((data.event_type||'')==='Authorized'?' selected':'') + '>Authorized</option>' +
                                    '<option value="Unauthorized"' + ((data.event_type||'')==='Unauthorized'?' selected':'') + '>Unauthorized</option>' +
                                    '<option value="Anomaly Detected"' + ((data.event_type||'')==='Anomaly Detected'?' selected':'') + '>Anomaly Detected</option>' +
                                '</select>' +
                            '</div>' +
                            '<div class="form-group">' +
                                '<label>Authorization Level</label>' +
                                '<select name="authorization_level" id="edit_authorization_level" required>' +
                                    '<option value="Patrolman"' + ((data.authorization_level||'')==='Patrolman'?' selected':'') + '>Patrolman</option>' +
                                    '<option value="Staff Sergeant"' + ((data.authorization_level||'')==='Staff Sergeant'?' selected':'') + '>Staff Sergeant</option>' +
                                    '<option value="Police Corporal"' + ((data.authorization_level||'')==='Police Corporal'?' selected':'') + '>Police Corporal</option>' +
                                    '<option value="Police Lieutenant"' + ((data.authorization_level||'')==='Police Lieutenant'?' selected':'') + '>Police Lieutenant</option>' +
                                    '<option value="IT Police"' + ((data.authorization_level||'')==='IT Police'?' selected':'') + '>IT Police</option>' +
                                    '<option value="Visitor"' + ((data.authorization_level||'')==='Visitor'?' selected':'') + '>Visitor</option>' +
                                '</select>' +
                            '</div>' +
                        '</div>' +

                        '<div class="form-row" id="editPersonnelIdentityRow">' +
                            '<div class="form-group">' +
                                '<label>Name</label>' +
                                '<input type="text" name="name" id="edit_personnel_name" value="' + escapeHtml(data.name||'') + '">' +
                            '</div>' +
                            '<div class="form-group">' +
                                '<label>Badge Number</label>' +
                                '<input type="text" name="badge_number" value="' + escapeHtml(data.badge_number||'') + '">' +
                            '</div>' +
                        '</div>' +

                        uidEditBlock +

                        '<div class="form-group" id="editPersonnelMessageGroup">' +
                            '<label>Message</label>' +
                            '<textarea name="message" id="edit_log_message">' + escapeHtml(data.message||'') + '</textarea>' +
                        '</div>' +

                        '<div id="editVisitorBlock" style="display:' + (isVisitor ? 'block' : 'none') + ';">' +
                            '<div class="panel-head" style="margin: 8px 0 10px;"><h2 style="font-size: 14px;">Visitor Details</h2></div>' +
                            '<div class="form-group"><label>Full Name</label><input type="text" id="edit_visitor_full_name" name="visitor_full_name" value="' + escapeHtml(data.name||'') + '"></div>' +
                            '<div class="form-row">' +
                                '<div class="form-group"><label>Contact No.</label><input type="text" id="edit_visitor_contact_no" name="visitor_contact_no" value="' + escapeHtml(data.visitor_contact_no||'') + '"></div>' +
                                '<div class="form-group"><label>Date of Birth</label><input type="date" id="edit_visitor_date_of_birth" name="visitor_date_of_birth" value="' + escapeHtml(dobVal) + '"></div>' +
                            '</div>' +
                            '<div class="form-group"><label>Address</label><input type="text" id="edit_visitor_address" name="visitor_address" value="' + escapeHtml(data.visitor_address||'') + '"></div>' +
                            '<div class="form-group"><label>Email (Optional)</label><input type="email" id="edit_visitor_email" name="visitor_email" value="' + escapeHtml(data.visitor_email||'') + '"></div>' +
                            '<div class="form-group"><label>Who is visiting to</label><input type="text" name="visitor_visiting_to" value="' + escapeHtml(data.visitor_visiting_to||'') + '"></div>' +
                            '<div class="form-group"><label>Relationship</label><select name="visitor_relationship"><option value="">Select relationship</option>' + relHtml + '</select></div>' +
                            '<div class="form-group"><label for="edit_visitor_id_doc_type">ID document type</label>' +
                                '<select id="edit_visitor_id_doc_type">' +
                                    '<option value="">Select ID type…</option>' +
                                    '<option value="drivers_license">Driver\'s License (Philippines)</option>' +
                                    '<option value="passport">Passport</option>' +
                                    '<option value="national_id">National ID / PhilSys</option>' +
                                    '<option value="philhealth">PhilHealth ID</option>' +
                                    '<option value="sss">SSS ID</option>' +
                                    '<option value="hdmf">HDMF (Pag-IBIG) ID</option>' +
                                    '<option value="tin">TIN ID</option>' +
                                    '<option value="umid">UMID</option>' +
                                    '<option value="other_ph">Other Philippine ID</option>' +
                                '</select></div>' +
                            '<div class="form-group"><label for="edit_visitor_proof_id">Replace Proof of Identity (Optional)</label>' +
                                '<div style="display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:6px;">' +
                                    '<input type="file" id="edit_visitor_proof_id" name="visitor_proof_id" accept=".pdf,image/*" style="flex:1;min-width:180px;">' +
                                    '<button type="button" class="btn btn-outline btn-sm" id="editVisitorIdCameraBtn">Use camera</button>' +
                                '</div>' +
                                '<span id="editVisitorCameraAttachStatus" class="muted" style="font-size:12px;display:block;margin-bottom:6px;"></span>' +
                                '<p class="muted" style="font-size:12px;margin-top:4px;line-height:1.5;">' +
                                    '<button type="button" class="btn btn-outline btn-sm" id="editVisitorIdOcrBtn">Fill fields from ID (OCR)</button>' +
                                    '<span id="editVisitorIdOcrStatus" style="display:block;margin-top:8px;"></span>' +
                                    'Select ID type, then attach or capture a photo. PDF is not read for OCR in the browser.' +
                                '</p>' +
                            '</div>' +
                        '</div>' +

                        '<div style="display:flex; gap:8px; margin-top:12px; flex-wrap:wrap;">' +
                            '<button type="submit" class="btn btn-primary"><svg class="btn-ico" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="20 6 9 17 4 12"/></svg> Save Changes</button>' +
                            '<button type="button" class="btn btn-outline" id="cancelEditBtn">Cancel</button>' +
                        '</div>' +
                    '</form>';

                const cancelBtn = document.getElementById('cancelEditBtn');
                if (cancelBtn) cancelBtn.onclick = function () { openPersonnelModal(data); };

                const level = document.getElementById('edit_authorization_level');
                const visitorBlock = document.getElementById('editVisitorBlock');
                const editPersonnelIdentityRow = document.getElementById('editPersonnelIdentityRow');
                const editPersonnelUidGroup = document.getElementById('editPersonnelUidGroup');
                const editPersonnelMessageGroup = document.getElementById('editPersonnelMessageGroup');
                const editPersonnelNameInput = body.querySelector('#editPersonnelIdentityRow input[name="name"]');
                const editPersonnelBadgeInput = body.querySelector('#editPersonnelIdentityRow input[name="badge_number"]');
                const editUidSelect = body.querySelector('#edit_uid_select');
                const editVisitorFullNameInput = document.getElementById('edit_visitor_full_name');
                const editMessageInput = document.getElementById('edit_log_message');
                const editVisitorRelSelect = body.querySelector('select[name="visitor_relationship"]');
                if (level && visitorBlock) {
                    const syncEditView = function () {
                        const isVisitorLevel = level.value === 'Visitor';
                        visitorBlock.style.display = isVisitorLevel ? 'block' : 'none';
                        if (editPersonnelIdentityRow) editPersonnelIdentityRow.style.display = isVisitorLevel ? 'none' : '';
                        if (editPersonnelUidGroup) editPersonnelUidGroup.style.display = '';
                        if (editPersonnelMessageGroup) editPersonnelMessageGroup.style.display = isVisitorLevel ? 'none' : '';
                        if (editPersonnelNameInput) {
                            editPersonnelNameInput.disabled = isVisitorLevel;
                            editPersonnelNameInput.required = !isVisitorLevel;
                        }
                        if (editPersonnelBadgeInput) editPersonnelBadgeInput.disabled = isVisitorLevel;
                        if (editMessageInput) {
                            editMessageInput.required = !isVisitorLevel;
                        }
                        if (editVisitorRelSelect) {
                            editVisitorRelSelect.required = isVisitorLevel;
                        }
                        if (editUidSelect) {
                            for (let i = 0; i < editUidSelect.options.length; i++) {
                                const o = editUidSelect.options[i];
                                if (!o.value) {
                                    o.hidden = false;
                                    o.disabled = false;
                                    continue;
                                }
                                const k = o.getAttribute('data-kind');
                                const ok = isVisitorLevel ? (k === 'visitor') : (k === 'personnel');
                                o.hidden = !ok;
                                o.disabled = !ok;
                            }
                            const sel = editUidSelect.selectedOptions[0];
                            if (sel && sel.disabled) editUidSelect.value = '';
                        }
                        if (editVisitorFullNameInput) editVisitorFullNameInput.required = isVisitorLevel;
                    };
                    level.onchange = syncEditView;
                    syncEditView();
                }
            };
        }

        var sentricellStaff = window.SENTRICELL_STAFF === true || window.SENTRICELL_STAFF === 'true';
        if (!sentricellStaff) {
            var eb2 = document.getElementById('editPersonnelBtn');
            var dl2 = document.getElementById('deletePersonnelLink');
            var cr2 = document.getElementById('cardReturnedBtn');
            if (eb2) eb2.style.display = 'none';
            if (dl2) dl2.style.display = 'none';
            if (cr2) cr2.style.display = 'none';
        }

        modal.style.display = 'block';
}

function closePersonnelModal() {
        const modal = document.getElementById('personnelModal');
        if (modal) modal.style.display = 'none';
}

function decodePersonnelRow(tr) {
    const b64 = tr.getAttribute('data-personnel-b64') || '';
    if (!b64) return null;
    const json = (window.atob ? window.atob(b64) : b64);
    return JSON.parse(json);
}

function bindPersonnelRowClicks() {
    document.querySelectorAll('tr.row-click[data-personnel-b64]').forEach(function (tr) {
        if (tr.dataset.boundClick === '1') return;
        tr.dataset.boundClick = '1';
        tr.addEventListener('click', function () {
            try {
                const data = decodePersonnelRow(tr);
                if (data) openPersonnelModal(data);
            } catch (e) {
                // If something goes wrong, don't fail silently.
                console.error('Unable to open log details', e);
            }
        });
    });
}

// Init (script is after table, so DOM is ready)
toggleBadgeField();
if (authLevel) authLevel.addEventListener('change', toggleBadgeField);

document.querySelectorAll('.filters select').forEach(function (select) {
    select.addEventListener('change', function () { this.form.submit(); });
});

bindPersonnelRowClicks();

const closeX = document.getElementById('closePersonnelModal');
if (closeX) closeX.addEventListener('click', closePersonnelModal);
(function () {
    const m = document.getElementById('personnelModal');
    if (!m) return;
    m.addEventListener('click', function (e) {
        if (e.target === m) closePersonnelModal();
    });
})();

// Move flash alerts to right-side auto-dismiss toasts.
(function initToastFlashes() {
    const flashes = Array.from(document.querySelectorAll('.flash'));
    if (!flashes.length) return;

    const stack = document.createElement('div');
    stack.className = 'toast-stack';
    document.body.appendChild(stack);

    flashes.forEach(function (flash, idx) {
        stack.appendChild(flash);
        const removeAfter = 5000 + (idx * 120);
        window.setTimeout(function () {
            flash.remove();
            if (!stack.querySelector('.flash')) {
                stack.remove();
            }
        }, removeAfter);
    });
})();

function fetchDashboardMonitoringFragment() {
        const params = new URLSearchParams(window.location.search);
        params.set('monitoring_fragment', '1');
        return fetch('dashboard.php?' + params.toString(), { credentials: 'same-origin' })
            .then(function (r) { return r.json(); })
            .then(function (payload) {
                if (!payload || !payload.success) return;
                const tb = document.querySelector('#monitoringLogTable tbody');
                if (tb && typeof payload.tbody === 'string') tb.innerHTML = payload.tbody;
                const meta = document.getElementById('monitoringLogMeta');
                if (meta && payload.meta !== undefined) meta.textContent = payload.meta;
                const wrap = document.getElementById('monitoringLogPaginationWrap');
                if (wrap) wrap.innerHTML = payload.pagination_html || '';
                if (payload.latest_timestamp) lastTimestamp = payload.latest_timestamp;
                bindPersonnelRowClicks();
            })
            .catch(function () { /* ignore */ });
}

let lastTimestamp = <?= json_encode($is_locked ? null : (string) $poll_baseline_timestamp) ?>;
let isRefreshing = false;
setInterval(function () {
    if (isRefreshing || !lastTimestamp) return;
    isRefreshing = true;
    fetch('check_new_events.php?last_timestamp=' + encodeURIComponent(lastTimestamp))
        .then(function (response) { return response.json(); })
        .then(function (data) {
            isRefreshing = false;
            if (!data.success) return;
            const hasNew = data.count > 0;
            if (data.latest_timestamp) {
                lastTimestamp = data.latest_timestamp;
            }
            if (hasNew) {
                fetchDashboardMonitoringFragment();
            }
        })
        .catch(function () { isRefreshing = false; });
}, 3000);
</script>
<script src="js/sidebar-toggle.js"></script>
<script src="js/visitor_id_camera.js"></script>
<script src="js/visitor_id_ocr.js"></script>
<?php sentricell_render_eula_modal_if_needed($fresh_user); ?>
</body>
</html>

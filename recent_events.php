<?php
/**
 * Full monitoring log with pagination and Message column (dashboard block uses same per-page size).
 */
require 'config.php';
require_once __DIR__ . '/includes/session_secure.php';
require 'auth_setup.php';
require_once __DIR__ . '/includes/sentricell_eula.php';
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
if ($needs_consent && isset($_GET['delete_event'])) {
    header('Location: recent_events.php');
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
                header('Location: recent_events.php?deleted=1');
                exit;
            }
        } catch (PDOException $e) {
            $error = 'Unable to delete log entry.';
        }
    }
}

$search = $_GET['search'] ?? '';
$filter_event_type = $_GET['filter_event_type'] ?? '';
$filter_auth_level = $_GET['filter_auth_level'] ?? '';
$events = [];
$page = max(1, (int) ($_GET['page'] ?? 1));
$per_page = 15;
$total_events_filtered = 0;
$total_pages = 1;
$poll_baseline_timestamp = date('Y-m-d H:i:s');
$rfid_uid_to_tag_code = [];
$rfid_tags_personnel_all = [];
$rfid_tags_visitor_all = [];
$visitor_card_hold_active = [];
$visitor_card_hold_pending = [];
$visitor_card_peer_stamps = [];

if ($is_logged_in && !$is_locked) {
    $stBaseline = $pdo->prepare('SELECT COALESCE(MAX(timestamp), NOW()) FROM security_events WHERE 1=1' . $history_scope_sql);
    $stBaseline->execute($history_scope_params);
    $poll_baseline_timestamp = $stBaseline->fetchColumn();

    $where = ' FROM security_events WHERE 1=1' . $history_scope_sql;
    $params = array_merge([], $history_scope_params);

    if ($search !== '') {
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
    $total_pages = max(1, (int) ceil($total_events_filtered / $per_page));
    if ($page > $total_pages) {
        $page = $total_pages;
    }
    $offset = ($page - 1) * $per_page;

    $query = "SELECT *" . $where . " ORDER BY timestamp DESC LIMIT " . (int) $per_page . " OFFSET " . (int) $offset;
    $stmt = $pdo->prepare($query);
    $stmt->execute($params);
    $events = $stmt->fetchAll(PDO::FETCH_ASSOC);
    $events = array_map('sentricell_decrypt_security_event_row', $events);
    foreach ($events as $i => $ev) {
        if (isset($ev['uid']) && $ev['uid'] !== null && (string) $ev['uid'] !== '') {
            $events[$i]['uid'] = sentricell_normalize_rfid_uid((string) $ev['uid']);
        }
    }

    $rfid_tags_personnel_all = $pdo->query("SELECT tag_code, uid_hex FROM rfid_tag_slots WHERE tag_kind = 'personnel' AND uid_hex IS NOT NULL AND uid_hex != '' ORDER BY tag_code ASC")->fetchAll(PDO::FETCH_ASSOC);
    $rfid_tags_visitor_all = $pdo->query("SELECT tag_code, uid_hex FROM rfid_tag_slots WHERE tag_kind = 'visitor' AND uid_hex IS NOT NULL AND uid_hex != '' ORDER BY tag_code ASC")->fetchAll(PDO::FETCH_ASSOC);
    foreach (array_merge($rfid_tags_personnel_all, $rfid_tags_visitor_all) as $rfid_slot_row) {
        $hk = sentricell_normalize_rfid_uid((string) ($rfid_slot_row['uid_hex'] ?? ''));
        if ($hk !== '') {
            $rfid_uid_to_tag_code[$hk] = $rfid_slot_row['tag_code'];
        }
    }

    if (!empty($events)) {
        $vis_uid_collect = [];
        foreach ($events as $ev) {
            $ev_uid = $ev['uid'] ?? '';
            $ukc = '';
            if ($ev_uid !== null && $ev_uid !== '') {
                $ukc = sentricell_normalize_rfid_uid((string) $ev_uid);
            }
            $ad = sentricell_infer_auth_level_for_display($ev['authorization_level'] ?? null, $ev_uid !== null ? (string) $ev_uid : null, $rfid_uid_to_tag_code);
            if (strcasecmp($ad, 'Visitor') === 0 && $ukc !== '' && strlen($ukc) >= 4) {
                $vis_uid_collect[] = $ukc;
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
}
?>
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Monitoring Log — SentriCell</title>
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
            <a href="dashboard.php"><svg class="sidebar-nav__ico" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="3" width="7" height="7"/><rect x="14" y="3" width="7" height="7"/><rect x="14" y="14" width="7" height="7"/><rect x="3" y="14" width="7" height="7"/></svg><span class="sidebar-nav__text">Dashboard</span></a>
            <a href="recent_events.php" class="active"><svg class="sidebar-nav__ico" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><line x1="8" y1="6" x2="21" y2="6"/><line x1="8" y1="12" x2="21" y2="12"/><line x1="8" y1="18" x2="21" y2="18"/><line x1="3" y1="6" x2="3.01" y2="6"/><line x1="3" y1="12" x2="3.01" y2="12"/><line x1="3" y1="18" x2="3.01" y2="18"/></svg><span class="sidebar-nav__text">Monitoring Log</span></a>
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
                <h1>Monitoring Log</h1>
                <p>Full log and message column<?= $is_staff ? '; IT can bulk-delete entries' : ' (view only)' ?>.</p>
                <?php if ($monitoring_history_limited): ?><p class="muted" style="margin:6px 0 0;font-size:13px;">Operational view: last <strong><?= (int) $staff_history_retention_days ?></strong> days only. Superadmin has full history.</p><?php endif; ?>
            </div>
            <div class="topbar-right">
                <div class="profile-chip">
                    <strong><?= htmlspecialchars($_SESSION['user']['name']) ?></strong>
                    <span><?= htmlspecialchars($_SESSION['user']['position']) ?> | <?= htmlspecialchars(strtoupper($_SESSION['user']['role'])) ?></span>
                </div>
                <a href="dashboard.php?logout=1" class="btn btn-outline">Logout</a>
            </div>
        </header>

        <?php if (isset($_GET['deleted'])): ?><div class="flash success">Log entry deleted.</div><?php endif; ?>
        <?php if (isset($_GET['updated'])): ?><div class="flash success">Log entry updated successfully.</div><?php endif; ?>
        <?php if (isset($_GET['bulk_deleted'])): ?><div class="flash success"><?= (int) $_GET['bulk_deleted'] ?> log entr<?= (int) $_GET['bulk_deleted'] === 1 ? 'y' : 'ies' ?> deleted.</div><?php endif; ?>
        <?php if (isset($_GET['card_returned'])): ?><div class="flash success">Visitor card returned. This holder's log lines are marked returned; the tag is available for pre-registration again.</div><?php endif; ?>
        <?php if ($error !== ''): ?><div class="flash error"><?= htmlspecialchars($error) ?></div><?php endif; ?>

        <?php if ($is_locked): ?>
        <section class="panel lock-panel">
            <h2>Access Restricted: Awaiting Approval</h2>
            <p>Your account is authenticated but data is locked until an administrator approves your request.</p>
            <p class="muted">Signed in as <?= htmlspecialchars($fresh_user['name']) ?><?php if (!empty($fresh_user['email'])): ?> (<?= htmlspecialchars($fresh_user['email']) ?>)<?php endif; ?></p>
        </section>
        <?php else: ?>

        <section class="panel" id="log-table">
            <div class="panel-head panel-head--log-table">
                <h2>All entries</h2>
                <p class="muted" style="font-size:12px;margin:4px 0 0;font-weight:normal;"><?= (int) $total_events_filtered ?> matching entr<?= $total_events_filtered === 1 ? 'y' : 'ies' ?> · <?= (int) $per_page ?> per page</p>
                <?php if ($is_staff): ?>
                <div id="logBulkToolbar" class="bulk-toolbar bulk-toolbar--inline" hidden>
                    <span id="logBulkCount" class="bulk-toolbar-count">0 selected</span>
                    <button type="submit" class="btn btn-danger" id="logBulkDeleteBtn" form="bulkLogForm" onclick="return confirm('Delete selected log entries? This cannot be undone.');"><svg class="btn-ico" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="3 6 5 6 21 6"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/><line x1="10" y1="11" x2="10" y2="17"/><line x1="14" y1="11" x2="14" y2="17"/></svg> Delete</button>
                </div>
                <?php endif; ?>
            </div>
            <form method="GET" action="recent_events.php" class="filters">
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
            <?php if ($is_staff): ?>
            <form id="bulkLogForm" method="POST" action="dashboard.php">
                <input type="hidden" name="action" value="bulk_delete_events">
                <input type="hidden" name="redirect_after_bulk" value="recent_events">
                <input type="hidden" name="return_page" value="<?= (int) $page ?>">
                <input type="hidden" name="return_search" value="<?= htmlspecialchars($search, ENT_QUOTES, 'UTF-8') ?>">
                <input type="hidden" name="return_filter_event_type" value="<?= htmlspecialchars($filter_event_type, ENT_QUOTES, 'UTF-8') ?>">
                <input type="hidden" name="return_filter_auth_level" value="<?= htmlspecialchars($filter_auth_level, ENT_QUOTES, 'UTF-8') ?>">
            <?php endif; ?>
            <div class="table-wrap">
                <table class="dark-table monitoring-log-table" id="monitoringLogTable">
                    <colgroup>
                        <?php if ($is_staff): ?><col class="col-check"><?php endif; ?>
                        <col class="col-rfid">
                        <col class="col-ts">
                        <col class="col-io">
                        <col class="col-type">
                        <col class="col-auth">
                        <col class="col-card">
                        <col class="col-name">
                        <col class="col-msg">
                        <col class="col-details">
                    </colgroup>
                    <thead>
                        <tr>
                            <?php if ($is_staff): ?><th class="col-check" onclick="event.stopPropagation();"><input type="checkbox" id="logSelectAll" aria-label="Select all on this page"></th><?php endif; ?>
                            <th>RFID tag</th>
                            <th>Timestamp</th>
                            <th>IN/OUT/HOLD</th>
                            <th>Type</th>
                            <th>Auth Level</th>
                            <th>Card status</th>
                            <th>Name</th>
                            <th class="col-msg">Message</th>
                            <th>Details</th>
                        </tr>
                    </thead>
                    <tbody>
                    <?php if (empty($events)): ?>
                        <tr><td colspan="<?= $is_staff ? 10 : 9 ?>">No log entries found.</td></tr>
                    <?php else: foreach ($events as $event): ?>
                        <?php
                            $ev_uid = $event['uid'] ?? '';
                            $uk = '';
                            if ($ev_uid !== null && $ev_uid !== '') {
                                $uk = sentricell_normalize_rfid_uid((string) $ev_uid);
                            }
                            $event_for_dom = $event;
                            $event_for_dom['_auth_level_stored'] = trim((string) ($event['authorization_level'] ?? ''));
                            $auth_display = sentricell_infer_auth_level_for_display($event['authorization_level'] ?? null, $ev_uid !== null ? (string) $ev_uid : null, $rfid_uid_to_tag_code);
                            if ($event_for_dom['_auth_level_stored'] === '' && $auth_display !== '--' && $auth_display !== 'N/A') {
                                $event_for_dom['authorization_level'] = $auth_display;
                            }
                            $msg_preview = trim((string) ($event['message'] ?? ''));
                        ?>
                        <tr class="row-click" data-personnel-b64="<?= htmlspecialchars(base64_encode(sentricell_json_encode_event_row_for_dom($event_for_dom)), ENT_QUOTES, 'UTF-8') ?>">
                            <?php if ($is_staff): ?>
                            <td class="col-check" onclick="event.stopPropagation();">
                                <input type="checkbox" class="log-row-check" name="event_ids[]" value="<?= (int) $event['id'] ?>" aria-label="Select row">
                            </td>
                            <?php endif; ?>
                            <?php
                            $display_rfid = 'N/A';
                            $badge_slot = (!empty($event['badge_number']) && preg_match('/^(VIS|PER)-/i', (string) $event['badge_number']))
                                ? strtoupper(preg_replace('/[^A-Z0-9\-]/', '', (string) $event['badge_number']))
                                : '';
                            if ($ev_uid !== null && $ev_uid !== '') {
                                if ($uk !== '' && isset($rfid_uid_to_tag_code[$uk])) {
                                    $display_rfid = $rfid_uid_to_tag_code[$uk];
                                } elseif ($badge_slot !== '') {
                                    $display_rfid = $badge_slot;
                                } else {
                                    $display_rfid = (string) $ev_uid;
                                }
                            } elseif ($badge_slot !== '') {
                                $display_rfid = $badge_slot;
                            }
                            $rfid_title = ($uk !== '') ? ('EPC UID: ' . $uk) : '';
                            ?>
                            <td<?= $rfid_title !== '' ? ' title="' . htmlspecialchars($rfid_title, ENT_QUOTES, 'UTF-8') . '"' : '' ?>><?= htmlspecialchars($display_rfid) ?></td>
                            <td><?= htmlspecialchars(date('M d, Y h:i:s A', strtotime($event['timestamp']))) ?></td>
                            <?php $io_disp = sentricell_display_in_out_for_log($event); ?>
                            <td><?= sentricell_monitoring_io_badge_html($io_disp) ?></td>
                            <td><?= sentricell_monitoring_type_badge_html((string) ($event['event_type'] ?? '')) ?></td>
                            <td><?= htmlspecialchars($auth_display) ?></td>
                            <td class="card-status-cell"><?php
                                $peer_ret = sentricell_visitor_row_has_peer_return_stamp($event, $visitor_card_peer_stamps);
                                $card_st = sentricell_visitor_card_status_label(
                                    $auth_display,
                                    $uk,
                                    $visitor_card_hold_active,
                                    $visitor_card_hold_pending,
                                    isset($event['visitor_card_returned_at']) ? (string) $event['visitor_card_returned_at'] : null,
                                    $peer_ret
                                );
                                if ($card_st === 'Returned' || $card_st === 'Not returned') {
                                    echo sentricell_monitoring_card_status_badge_html($card_st);
                                } else {
                                    echo '--';
                                }
                            ?></td>
                            <td><?php
                                $name_cell = trim((string) ($event['name'] ?? ''));
                                echo htmlspecialchars(($name_cell !== '' && strcasecmp($name_cell, 'Unknown') !== 0) ? $name_cell : '--');
                            ?></td>
                            <td class="log-message-cell" title="<?= htmlspecialchars($event['message'] ?? '', ENT_QUOTES, 'UTF-8') ?>"><span class="log-message-inner"><?= htmlspecialchars($msg_preview !== '' ? $msg_preview : '—') ?></span></td>
                            <td>Click to view</td>
                        </tr>
                    <?php endforeach; endif; ?>
                    </tbody>
                </table>
            </div>
            <?php if ($is_staff): ?></form><?php endif; ?>
            <?php if ($total_pages > 1): ?>
            <div style="display:flex; gap:8px; justify-content:flex-end; margin-top:10px;">
                <?php
                    $base_params = [
                        'search' => $search,
                        'filter_event_type' => $filter_event_type,
                        'filter_auth_level' => $filter_auth_level
                    ];
                    $prev_page = max(1, $page - 1);
                    $next_page = min($total_pages, $page + 1);
                    $prev_url = 'recent_events.php?' . http_build_query(array_merge($base_params, ['page' => $prev_page])) . '#log-table';
                    $next_url = 'recent_events.php?' . http_build_query(array_merge($base_params, ['page' => $next_page])) . '#log-table';
                ?>
                <a class="btn btn-outline" href="<?= htmlspecialchars($prev_url) ?>" <?= $page <= 1 ? 'style="pointer-events:none; opacity:.5;"' : '' ?> aria-label="Previous page"><svg class="btn-ico" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="15 18 9 12 15 6"/></svg> Prev</a>
                <span class="muted" style="align-self:center;">Page <?= (int) $page ?> of <?= (int) $total_pages ?></span>
                <a class="btn btn-outline" href="<?= htmlspecialchars($next_url) ?>" <?= $page >= $total_pages ? 'style="pointer-events:none; opacity:.5;"' : '' ?> aria-label="Next page">Next <svg class="btn-ico" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="9 18 15 12 9 6"/></svg></a>
            </div>
            <?php endif; ?>
        </section>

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
window.LOG_PAGE_BASE = 'recent_events.php';
window.SENTRICELL_STAFF = <?= $is_staff ? 'true' : 'false' ?>;
window.__pollBaseline = <?= json_encode((string) $poll_baseline_timestamp) ?>;
window.RFID_TAGS_PERSONNEL = <?= json_encode($rfid_tags_personnel_all, JSON_HEX_TAG | JSON_HEX_APOS | JSON_HEX_AMP) ?>;
window.RFID_TAGS_VISITOR = <?= json_encode($rfid_tags_visitor_all, JSON_HEX_TAG | JSON_HEX_APOS | JSON_HEX_AMP) ?>;
window.RFID_UID_TO_TAG = <?= json_encode($rfid_uid_to_tag_code, JSON_HEX_TAG | JSON_HEX_APOS | JSON_HEX_AMP) ?>;
</script>
<script src="js/sidebar-toggle.js"></script>
<script src="js/recent_events_page.js"></script>
<script src="js/visitor_id_camera.js"></script>
<script src="js/visitor_id_ocr.js"></script>
<?php sentricell_render_eula_modal_if_needed($fresh_user); ?>
</body>
</html>

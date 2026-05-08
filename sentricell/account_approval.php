<?php
/**
 * Admin: pending sign-ups, approved accounts, and rejected requests (dashboard_users).
 */
require 'config.php';
require_once __DIR__ . '/includes/session_secure.php';
require 'auth_setup.php';
require_once __DIR__ . '/includes/sentricell_eula.php';
$pdo = get_db();

create_dashboard_users_table($pdo);
ensure_main_admin($pdo);

if (isset($_GET['logout'])) {
    session_destroy();
    header('Location: login.php?logged_out=1');
    exit;
}

if (!isset($_SESSION['user'])) {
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
    'role' => $fresh_user['role'],
];

$is_superadmin = sentricell_role_is_superadmin((string) $fresh_user['role']);

if (!$is_superadmin) {
    header('Location: dashboard.php');
    exit;
}

$needs_consent = sentricell_user_needs_any_consent($fresh_user);
sentricell_eula_block_post_if_needed($needs_consent);

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $action = $_POST['action'] ?? '';
    if ($action === 'set_user_status' && isset($_POST['user_id'], $_POST['new_status'])) {
        $target_user_id = (int) $_POST['user_id'];
        $new_status = trim((string) $_POST['new_status']);
        if ($target_user_id > 0 && $target_user_id !== (int) $_SESSION['user']['id'] && ($new_status === 'pending' || $new_status === 'rejected')) {
            $stmt = $pdo->prepare('SELECT id, role, status FROM dashboard_users WHERE id = ? LIMIT 1');
            $stmt->execute([$target_user_id]);
            $row = $stmt->fetch(PDO::FETCH_ASSOC);
            if ($row && ($row['role'] ?? '') === 'user') {
                $cur = (string) ($row['status'] ?? '');
                if ($cur === 'approved') {
                    if ($new_status === 'pending') {
                        $stmt = $pdo->prepare(
                            'UPDATE dashboard_users SET status = ?, approved_by = NULL, approved_at = NULL WHERE id = ? AND role = ? AND status = ?'
                        );
                        $stmt->execute(['pending', $target_user_id, 'user', 'approved']);
                    } else {
                        $stmt = $pdo->prepare(
                            'UPDATE dashboard_users SET status = ?, approved_by = ?, approved_at = NOW() WHERE id = ? AND role = ? AND status = ?'
                        );
                        $stmt->execute(['rejected', $_SESSION['user']['id'], $target_user_id, 'user', 'approved']);
                    }
                    header('Location: account_approval.php?account_updated=1');
                    exit;
                }
                if ($cur === 'rejected' && $new_status === 'pending') {
                    $stmt = $pdo->prepare(
                        'UPDATE dashboard_users SET status = ?, approved_by = NULL, approved_at = NULL WHERE id = ? AND role = ? AND status = ?'
                    );
                    $stmt->execute(['pending', $target_user_id, 'user', 'rejected']);
                    header('Location: account_approval.php?account_updated=1');
                    exit;
                }
            }
        }
        header('Location: account_approval.php?status_error=1');
        exit;
    }
    if (($action === 'approve_user' || $action === 'reject_user') && isset($_POST['user_id'])) {
        $target_user_id = (int) $_POST['user_id'];
        if ($target_user_id > 0 && $target_user_id !== (int) $_SESSION['user']['id']) {
            $new_status = $action === 'approve_user' ? 'approved' : 'rejected';
            $stmt = $pdo->prepare('UPDATE dashboard_users SET status=?, approved_by=?, approved_at=NOW() WHERE id=? AND role=\'user\'');
            $stmt->execute([$new_status, $_SESSION['user']['id'], $target_user_id]);
            header('Location: account_approval.php?account_updated=1');
            exit;
        }
    }
    if ($action === 'set_user_role' && $is_superadmin && isset($_POST['user_id'], $_POST['new_role'])) {
        $target_user_id = (int) $_POST['user_id'];
        $new_role = trim((string) $_POST['new_role']);
        if (
            $target_user_id > 0
            && in_array($new_role, ['superadmin', 'admin', 'user'], true)
        ) {
            $stmt = $pdo->prepare('SELECT id, role, status FROM dashboard_users WHERE id = ? LIMIT 1');
            $stmt->execute([$target_user_id]);
            $trow = $stmt->fetch(PDO::FETCH_ASSOC);
            if ($trow) {
                $cur_role = (string) ($trow['role'] ?? '');
                $tstatus = (string) ($trow['status'] ?? '');
                if ($cur_role === 'superadmin' && $new_role !== 'superadmin' && $tstatus === 'approved') {
                    if (sentricell_count_approved_superadmins_except($pdo, $target_user_id) < 1) {
                        header('Location: account_approval.php?role_error=last_superadmin');
                        exit;
                    }
                }
                $stmt = $pdo->prepare('UPDATE dashboard_users SET role = ? WHERE id = ?');
                $stmt->execute([$new_role, $target_user_id]);
                header('Location: account_approval.php?account_updated=1');
                exit;
            }
        }
        header('Location: account_approval.php?role_error=1');
        exit;
    }
}

$sqlUserCols = 'u.id, u.name, u.position, u.badge_number, u.email, u.auth_provider, u.role, u.created_at, u.approved_at, u.approved_by, ab.name AS approver_name';

$stmt = $pdo->query(
    "SELECT u.id, u.name, u.position, u.badge_number, u.email, u.auth_provider, u.created_at
     FROM dashboard_users u
     WHERE u.status = 'pending' AND u.role = 'user'
     ORDER BY u.created_at ASC"
);
$pending_accounts = $stmt->fetchAll(PDO::FETCH_ASSOC);

$stmt = $pdo->query(
    "SELECT {$sqlUserCols}
     FROM dashboard_users u
     LEFT JOIN dashboard_users ab ON ab.id = u.approved_by
     WHERE u.status = 'approved'
     ORDER BY COALESCE(u.approved_at, u.created_at) DESC, u.id DESC"
);
$approved_accounts = $stmt->fetchAll(PDO::FETCH_ASSOC);

$stmt = $pdo->query(
    "SELECT {$sqlUserCols}
     FROM dashboard_users u
     LEFT JOIN dashboard_users ab ON ab.id = u.approved_by
     WHERE u.status = 'rejected'
     ORDER BY COALESCE(u.approved_at, u.created_at) DESC, u.id DESC"
);
$rejected_accounts = $stmt->fetchAll(PDO::FETCH_ASSOC);

$count_pending = count($pending_accounts);
$count_approved = (int) $pdo->query("SELECT COUNT(*) FROM dashboard_users WHERE status = 'approved'")->fetchColumn();
$count_rejected = (int) $pdo->query("SELECT COUNT(*) FROM dashboard_users WHERE status = 'rejected'")->fetchColumn();

function account_fmt_dt(?string $dt): string
{
    if ($dt === null || trim($dt) === '') {
        return '—';
    }
    return date('M d, Y h:i A', strtotime($dt));
}
?>
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Account approval — SentriCell</title>
<link rel="icon" href="logos/4.png" type="image/png">
<link rel="stylesheet" href="css/style.css">
</head>
<body>
<div class="app-layout">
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
            <a href="recent_events.php"><svg class="sidebar-nav__ico" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><line x1="8" y1="6" x2="21" y2="6"/><line x1="8" y1="12" x2="21" y2="12"/><line x1="8" y1="18" x2="21" y2="18"/><line x1="3" y1="6" x2="3.01" y2="6"/><line x1="3" y1="12" x2="3.01" y2="12"/><line x1="3" y1="18" x2="3.01" y2="18"/></svg><span class="sidebar-nav__text">Monitoring Log</span></a>
            <a href="account_approval.php" class="active"><svg class="sidebar-nav__ico" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M19 21v-2a4 4 0 0 0-4-4H9a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/></svg><span class="sidebar-nav__text">Account Approval</span></a>
            <a href="email_alerts.php"><svg class="sidebar-nav__ico" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 4h16c1.1 0 2 .9 2 2v12c0 1.1-.9 2-2 2H4c-1.1 0-2-.9-2-2V6c0-1.1.9-2 2-2z"/><polyline points="22,6 12,13 2,6"/></svg><span class="sidebar-nav__text">Email alerts</span></a>
            <a href="backup_restore.php"><svg class="sidebar-nav__ico" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg><span class="sidebar-nav__text">Backup &amp; recovery</span></a>
            <a href="authorized_cards.php"><svg class="sidebar-nav__ico" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg><span class="sidebar-nav__text">RFID Personnel/Staff</span></a>
            <a href="rfid_registry.php"><svg class="sidebar-nav__ico" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M21 12c0 1.66-4 3-9 3s-9-1.34-9-3"/><path d="M3 5v14c0 1.66 4 3 9 3s9-1.34 9-3V5"/></svg><span class="sidebar-nav__text">RFID registry</span></a>
        </nav>
        <div class="sidebar-footer">
            <p>Facility Mode</p>
            <strong>Police Detention Security</strong>
        </div>
    </aside>

    <main class="main main--account-approval">
        <header class="topbar">
            <div>
                <h1>Account approval</h1>
                <p>Pending sign-ups, approved users, and rejected requests</p>
            </div>
            <div class="topbar-right">
                <div class="profile-chip">
                    <strong><?= htmlspecialchars($fresh_user['name']) ?></strong>
                    <span><?= htmlspecialchars($fresh_user['position']) ?> | <?= htmlspecialchars(strtoupper($fresh_user['role'])) ?></span>
                </div>
                <a href="dashboard.php?logout=1" class="btn btn-outline">Logout</a>
            </div>
        </header>

        <?php if (isset($_GET['account_updated'])): ?>
            <div class="flash success">Account request updated.</div>
        <?php endif; ?>
        <?php if (isset($_GET['status_error'])): ?>
            <div class="flash error">Could not change that account. Only standard users in approved or rejected state can be moved this way.</div>
        <?php endif; ?>
        <?php if (isset($_GET['role_error'])): ?>
            <?php if (($_GET['role_error'] ?? '') === 'last_superadmin'): ?>
            <div class="flash error">Cannot demote the last approved superadmin. Promote another account to superadmin first.</div>
            <?php else: ?>
            <div class="flash error">Role could not be updated.</div>
            <?php endif; ?>
        <?php endif; ?>

        <section class="panel dashboard-analytics-panel" id="account-overview">
            <div class="panel-head">
                <h2>Overview</h2>
            </div>
            <div class="analytics">
                <div class="analytics-item">
                    <span>Pending</span>
                    <strong><?= (int) $count_pending ?></strong>
                </div>
                <div class="analytics-item">
                    <span>Approved (total)</span>
                    <strong><?= (int) $count_approved ?></strong>
                </div>
                <div class="analytics-item">
                    <span>Rejected (total)</span>
                    <strong><?= (int) $count_rejected ?></strong>
                </div>
            </div>
        </section>

        <section class="panel" id="pending-accounts">
            <div class="panel-head">
                <h2>Pending requests</h2>
                <p class="muted" style="font-size:12px;margin:4px 0 0;font-weight:normal;">Drag and drop</p>
            </div>
            <div class="table-wrap table-wrap--account account-drop-zone" data-drop-status="pending" id="dropzone-pending" aria-label="Drop zone: move approved or rejected user to pending">
                <table class="dark-table account-approval-table">
                    <thead>
                        <tr>
                            <th>Name</th>
                            <th>Position</th>
                            <th>Badge</th>
                            <th>Email</th>
                            <th>Provider</th>
                            <th>Role</th>
                            <th>Requested</th>
                            <th>Actions</th>
                        </tr>
                    </thead>
                    <tbody>
                    <?php if (empty($pending_accounts)): ?>
                        <tr><td colspan="8">No pending account requests.</td></tr>
                    <?php else: foreach ($pending_accounts as $account): ?>
                        <tr class="account-row--draggable" draggable="true" data-user-id="<?= (int) $account['id'] ?>" data-current-status="pending" title="Drag to Approved to approve">
                            <td><?= htmlspecialchars($account['name']) ?></td>
                            <td><?= htmlspecialchars($account['position']) ?></td>
                            <td><?= htmlspecialchars($account['badge_number']) ?></td>
                            <td><?= htmlspecialchars($account['email'] ?: '—') ?></td>
                            <td><?= htmlspecialchars(ucfirst($account['auth_provider'] ?: 'local')) ?></td>
                            <td><span class="badge badge-info">user</span></td>
                            <td><?= htmlspecialchars(account_fmt_dt($account['created_at'] ?? null)) ?></td>
                            <td class="actions">
                                <form method="POST" action="account_approval.php" style="display:inline;">
                                    <input type="hidden" name="action" value="approve_user">
                                    <input type="hidden" name="user_id" value="<?= (int) $account['id'] ?>">
                                    <button type="submit" class="btn btn-success">Approve</button>
                                </form>
                                <form method="POST" action="account_approval.php" style="display:inline;">
                                    <input type="hidden" name="action" value="reject_user">
                                    <input type="hidden" name="user_id" value="<?= (int) $account['id'] ?>">
                                    <button type="submit" class="btn btn-danger" onclick="return confirm('Reject this account request?');">Reject</button>
                                </form>
                            </td>
                        </tr>
                    <?php endforeach; endif; ?>
                    </tbody>
                </table>
            </div>
        </section>

        <section class="panel" id="approved-accounts">
            <div class="panel-head">
                <h2>Approved accounts</h2>
                <p class="muted" style="font-size:12px;margin:4px 0 0;font-weight:normal;">Drag and drop</p>
                <?php if ($is_superadmin): ?>
                <p class="muted" style="font-size:12px;margin:8px 0 0;font-weight:normal;">As superadmin you can assign <strong>superadmin</strong>, <strong>admin</strong> (IT), or <strong>user</strong> (custodian, view-only monitoring).</p>
                <?php endif; ?>
            </div>
            <div class="table-wrap table-wrap--account account-drop-zone" data-drop-status="approved" id="dropzone-approved" aria-label="Drop zone: approve pending or rejected user">
                <table class="dark-table account-approval-table">
                    <thead>
                        <tr>
                            <th>Name</th>
                            <th>Position</th>
                            <th>Badge</th>
                            <th>Email</th>
                            <th>Provider</th>
                            <th>Role</th>
                            <?php if ($is_superadmin): ?><th>Assign role</th><?php endif; ?>
                            <th>Registered</th>
                            <th>Approved</th>
                            <th>By</th>
                        </tr>
                    </thead>
                    <tbody>
                    <?php
                        $approved_colspan = $is_superadmin ? 10 : 9;
                    ?>
                    <?php if (empty($approved_accounts)): ?>
                        <tr><td colspan="<?= (int) $approved_colspan ?>">No approved accounts.</td></tr>
                    <?php else: foreach ($approved_accounts as $account): ?>
                        <?php
                            $can_drag_approved = (($account['role'] ?? '') === 'user');
                            $arole = (string) ($account['role'] ?? '');
                            $role_badge_class = 'badge-info';
                            if ($arole === 'superadmin') {
                                $role_badge_class = 'badge-danger';
                            } elseif ($arole === 'admin') {
                                $role_badge_class = 'badge-success';
                            }
                        ?>
                        <tr<?php if ($can_drag_approved): ?> class="account-row--draggable" draggable="true" data-user-id="<?= (int) $account['id'] ?>" data-current-status="approved" title="Drag to Pending or Rejected"<?php endif; ?>>
                            <td><?= htmlspecialchars($account['name']) ?></td>
                            <td><?= htmlspecialchars($account['position']) ?></td>
                            <td><?= htmlspecialchars($account['badge_number']) ?></td>
                            <td><?= htmlspecialchars($account['email'] ?: '—') ?></td>
                            <td><?= htmlspecialchars(ucfirst($account['auth_provider'] ?: 'local')) ?></td>
                            <td><span class="badge <?= htmlspecialchars($role_badge_class) ?>"><?= htmlspecialchars($arole) ?></span></td>
                            <?php if ($is_superadmin): ?>
                            <td>
                                <form method="POST" action="account_approval.php" class="account-role-form" style="display:flex;flex-wrap:wrap;gap:6px;align-items:center;">
                                    <input type="hidden" name="action" value="set_user_role">
                                    <input type="hidden" name="user_id" value="<?= (int) $account['id'] ?>">
                                    <select name="new_role" style="min-width:9rem" aria-label="Role for <?= htmlspecialchars($account['name'], ENT_QUOTES, 'UTF-8') ?>">
                                        <option value="superadmin" <?= $arole === 'superadmin' ? 'selected' : '' ?>>superadmin</option>
                                        <option value="admin" <?= $arole === 'admin' ? 'selected' : '' ?>>admin</option>
                                        <option value="user" <?= $arole === 'user' ? 'selected' : '' ?>>user</option>
                                    </select>
                                    <button type="submit" class="btn btn-outline btn-sm">Apply</button>
                                </form>
                            </td>
                            <?php endif; ?>
                            <td><?= htmlspecialchars(account_fmt_dt($account['created_at'] ?? null)) ?></td>
                            <td><?= htmlspecialchars(account_fmt_dt($account['approved_at'] ?? null)) ?></td>
                            <td><?= htmlspecialchars($account['approver_name'] ? $account['approver_name'] : '—') ?></td>
                        </tr>
                    <?php endforeach; endif; ?>
                    </tbody>
                </table>
            </div>
        </section>

        <section class="panel" id="rejected-accounts">
            <div class="panel-head">
                <h2>Rejected requests</h2>
                <p class="muted" style="font-size:12px;margin:4px 0 0;font-weight:normal;">Drag and drop</p>
            </div>
            <div class="table-wrap table-wrap--account account-drop-zone" data-drop-status="rejected" id="dropzone-rejected" aria-label="Drop zone: reject approved user">
                <table class="dark-table account-approval-table">
                    <thead>
                        <tr>
                            <th>Name</th>
                            <th>Position</th>
                            <th>Badge</th>
                            <th>Email</th>
                            <th>Provider</th>
                            <th>Requested</th>
                            <th>Processed</th>
                            <th>By</th>
                        </tr>
                    </thead>
                    <tbody>
                    <?php if (empty($rejected_accounts)): ?>
                        <tr><td colspan="8">No rejected requests.</td></tr>
                    <?php else: foreach ($rejected_accounts as $account): ?>
                        <?php
                            $can_drag_rejected = (($account['role'] ?? '') === 'user');
                        ?>
                        <tr<?php if ($can_drag_rejected): ?> class="account-row--draggable" draggable="true" data-user-id="<?= (int) $account['id'] ?>" data-current-status="rejected" title="Drag to Pending to re-open, or to Approved to approve"<?php endif; ?>>
                            <td><?= htmlspecialchars($account['name']) ?></td>
                            <td><?= htmlspecialchars($account['position']) ?></td>
                            <td><?= htmlspecialchars($account['badge_number']) ?></td>
                            <td><?= htmlspecialchars($account['email'] ?: '—') ?></td>
                            <td><?= htmlspecialchars(ucfirst($account['auth_provider'] ?: 'local')) ?></td>
                            <td><?= htmlspecialchars(account_fmt_dt($account['created_at'] ?? null)) ?></td>
                            <td><?= htmlspecialchars(account_fmt_dt($account['approved_at'] ?? null)) ?></td>
                            <td><?= htmlspecialchars($account['approver_name'] ? $account['approver_name'] : '—') ?></td>
                        </tr>
                    <?php endforeach; endif; ?>
                    </tbody>
                </table>
            </div>
        </section>
    </main>
</div>
<script src="js/sidebar-toggle.js"></script>
<script>
(function () {
    var draggedUserId = null;
    var draggedSourceStatus = '';
    var zones = document.querySelectorAll('.account-drop-zone');

    function postStatus(userId, newStatus) {
        var f = document.createElement('form');
        f.method = 'POST';
        f.action = 'account_approval.php';
        var a = document.createElement('input');
        a.type = 'hidden';
        a.name = 'action';
        a.value = 'set_user_status';
        f.appendChild(a);
        var u = document.createElement('input');
        u.type = 'hidden';
        u.name = 'user_id';
        u.value = String(userId);
        f.appendChild(u);
        var s = document.createElement('input');
        s.type = 'hidden';
        s.name = 'new_status';
        s.value = newStatus;
        f.appendChild(s);
        document.body.appendChild(f);
        f.submit();
    }

    function postApprove(userId) {
        var f = document.createElement('form');
        f.method = 'POST';
        f.action = 'account_approval.php';
        var a = document.createElement('input');
        a.type = 'hidden';
        a.name = 'action';
        a.value = 'approve_user';
        f.appendChild(a);
        var u = document.createElement('input');
        u.type = 'hidden';
        u.name = 'user_id';
        u.value = String(userId);
        f.appendChild(u);
        document.body.appendChild(f);
        f.submit();
    }

    document.querySelectorAll('tr.account-row--draggable').forEach(function (row) {
        row.addEventListener('dragstart', function (e) {
            draggedUserId = row.getAttribute('data-user-id');
            draggedSourceStatus = row.getAttribute('data-current-status') || '';
            if (e.dataTransfer) {
                e.dataTransfer.setData('text/plain', draggedUserId || '');
                e.dataTransfer.effectAllowed = 'move';
            }
            row.classList.add('account-row--dragging');
        });
        row.addEventListener('dragend', function () {
            row.classList.remove('account-row--dragging');
            draggedUserId = null;
            draggedSourceStatus = '';
            zones.forEach(function (z) { z.classList.remove('account-drop-zone--over'); });
        });
    });

    zones.forEach(function (zone) {
        zone.addEventListener('dragover', function (e) {
            e.preventDefault();
            if (e.dataTransfer) e.dataTransfer.dropEffect = 'move';
            zone.classList.add('account-drop-zone--over');
        });
        zone.addEventListener('dragleave', function (e) {
            if (!zone.contains(e.relatedTarget)) zone.classList.remove('account-drop-zone--over');
        });
        zone.addEventListener('drop', function (e) {
            e.preventDefault();
            zone.classList.remove('account-drop-zone--over');
            var uid = (e.dataTransfer && e.dataTransfer.getData('text/plain')) || draggedUserId;
            if (!uid) return;
            var id = parseInt(uid, 10);
            if (!id) return;
            var src = draggedSourceStatus;
            var st = zone.getAttribute('data-drop-status');
            if (st === 'pending') {
                if (src === 'approved') {
                    if (!window.confirm('Move this user back to pending? They will not be able to use the dashboard until approved again.')) return;
                    postStatus(id, 'pending');
                } else if (src === 'rejected') {
                    if (!window.confirm('Move this request back to pending for review?')) return;
                    postStatus(id, 'pending');
                }
            } else if (st === 'rejected') {
                if (src === 'approved') {
                    if (!window.confirm('Reject this user? They will lose access.')) return;
                    postStatus(id, 'rejected');
                }
            } else if (st === 'approved') {
                if (src === 'pending' || src === 'rejected') {
                    if (!window.confirm('Approve this account?')) return;
                    postApprove(id);
                }
            }
        });
    });
})();
</script>
<?php sentricell_render_eula_modal_if_needed($fresh_user); ?>
</body>
</html>

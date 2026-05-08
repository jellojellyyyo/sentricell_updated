<?php
/**
 * Superadmin: download SQL backup of core tables and restore from a SentriCell-generated file.
 */
require 'config.php';
require_once __DIR__ . '/includes/session_secure.php';
require 'auth_setup.php';
require_once __DIR__ . '/includes/sentricell_eula.php';
require_once __DIR__ . '/includes/sentricell_backup.php';

$pdo = get_db();
create_security_events_table($pdo);
create_dashboard_users_table($pdo);
ensure_pending_security_registration_table($pdo);
ensure_rfid_tag_registry_tables($pdo);
ensure_authorized_rfid_cards_table($pdo);
create_visitor_logs_table($pdo);
create_monitoring_logs_table($pdo);
ensure_sentricell_mail_digest_table($pdo);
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

$stmt = $pdo->prepare('SELECT id, role, status, name, position, badge_number, email, eula_accepted_at, privacy_accepted_at, terms_accepted_at FROM dashboard_users WHERE id = ? LIMIT 1');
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

if (!sentricell_role_is_superadmin((string) $fresh_user['role'])) {
    header('Location: dashboard.php');
    exit;
}

$needs_consent = sentricell_user_needs_any_consent($fresh_user);
sentricell_eula_block_post_if_needed($needs_consent);

$flash_ok = '';
$flash_err = '';
$maxBytes = 52 * 1024 * 1024;

if ($needs_consent && isset($_GET['download']) && $_GET['download'] === '1') {
    header('Location: backup_restore.php');
    exit;
}

if (isset($_GET['download']) && $_GET['download'] === '1') {
    if (function_exists('set_time_limit')) {
        @set_time_limit(600);
    }
    $sql = sentricell_backup_generate_sql($pdo);
    $name = 'sentricell_backup_' . date('Y-m-d_His') . '.sql';
    header('Content-Type: application/octet-stream; charset=utf-8');
    header('Content-Disposition: attachment; filename="' . $name . '"');
    header('Cache-Control: no-store');
    echo $sql;
    exit;
}

if ($_SERVER['REQUEST_METHOD'] === 'POST' && ($_POST['action'] ?? '') === 'restore') {
    if (function_exists('set_time_limit')) {
        @set_time_limit(600);
    }
    $phrase = trim((string) ($_POST['confirm_phrase'] ?? ''));
    $tick = isset($_POST['restore_ack']);
    if (!$tick || $phrase !== 'RESTORE') {
        $flash_err = 'Type RESTORE exactly and check the box to confirm.';
    } elseif (!isset($_FILES['backup_file']) || !is_array($_FILES['backup_file'])) {
        $flash_err = 'No file uploaded.';
    } else {
        $errUp = (int) ($_FILES['backup_file']['error'] ?? UPLOAD_ERR_NO_FILE);
        if ($errUp === UPLOAD_ERR_INI_SIZE || $errUp === UPLOAD_ERR_FORM_SIZE) {
            $flash_err = 'Upload too large. Increase upload_max_filesize in php.ini or use a smaller backup.';
        } elseif ($errUp !== UPLOAD_ERR_OK) {
            $flash_err = 'Upload failed (error code ' . $errUp . ').';
        } else {
            $path = (string) ($_FILES['backup_file']['tmp_name'] ?? '');
            $size = is_file($path) ? (int) filesize($path) : 0;
            if ($size <= 0) {
                $flash_err = 'Empty file.';
            } elseif ($size > $maxBytes) {
                $flash_err = 'File exceeds the maximum allowed size for this page.';
            } else {
                $sql = (string) file_get_contents($path);
                $runErr = sentricell_backup_run_sql($sql);
                if ($runErr !== null) {
                    $flash_err = $runErr;
                } else {
                    ensure_sentricell_mail_digest_table($pdo);
                    ensure_main_admin($pdo);
                    header('Location: backup_restore.php?restored=1');
                    exit;
                }
            }
        }
    }
}

$mysqli_ok = class_exists(mysqli::class);
$tables = [];
foreach (sentricell_backup_core_tables() as $t) {
    if (sentricell_backup_table_exists($pdo, $t)) {
        $tables[] = $t;
    }
}
?>
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Backup &amp; recovery — SentriCell</title>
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
            <a href="account_approval.php"><svg class="sidebar-nav__ico" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M19 21v-2a4 4 0 0 0-4-4H9a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/></svg><span class="sidebar-nav__text">Account Approval</span></a>
            <a href="email_alerts.php"><svg class="sidebar-nav__ico" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 4h16c1.1 0 2 .9 2 2v12c0 1.1-.9 2-2 2H4c-1.1 0-2-.9-2-2V6c0-1.1.9-2 2-2z"/><polyline points="22,6 12,13 2,6"/></svg><span class="sidebar-nav__text">Email alerts</span></a>
            <a href="backup_restore.php" class="active"><svg class="sidebar-nav__ico" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg><span class="sidebar-nav__text">Backup &amp; recovery</span></a>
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
                <h1>Backup &amp; recovery</h1>
                <p>Export or restore core database tables (superadmin only)</p>
            </div>
            <div class="topbar-right">
                <div class="profile-chip">
                    <strong><?= htmlspecialchars((string) $fresh_user['name']) ?></strong>
                    <span><?= htmlspecialchars((string) $fresh_user['position']) ?> | SUPERADMIN</span>
                </div>
                <a href="dashboard.php?logout=1" class="btn btn-outline">Logout</a>
            </div>
        </header>

        <?php if (isset($_GET['restored'])): ?>
        <div class="flash success">Database restored from backup. If pages stop working, log out and sign in with an account that exists in the restored data.</div>
        <?php endif; ?>
        <?php if ($flash_ok !== ''): ?><div class="flash success"><?= htmlspecialchars($flash_ok) ?></div><?php endif; ?>
        <?php if ($flash_err !== ''): ?><div class="flash error"><?= htmlspecialchars($flash_err) ?></div><?php endif; ?>

        <section class="panel">
            <div class="panel-head">
                <h2>What is included</h2>
            </div>
            <div class="panel-body" style="padding:16px;">
                <p class="muted" style="margin:0 0 12px;line-height:1.6;">Backup is a single <code>.sql</code> file with <strong>data</strong> for these tables (empty tables produce no rows):</p>
                <ul class="muted" style="margin:0;padding-left:1.2rem;line-height:1.7;">
                    <?php foreach ($tables as $t): ?>
                    <li><code><?= htmlspecialchars($t) ?></code></li>
                    <?php endforeach; ?>
                </ul>
                <p class="muted" style="margin:12px 0 0;line-height:1.6;"><strong>Not</strong> included: files under your uploads folder (e.g. visitor ID images referenced by path in the log). Copy those separately if you need a full disaster recovery.</p>
            </div>
        </section>

        <section class="panel">
            <div class="panel-head">
                <h2>Download backup</h2>
            </div>
            <div class="panel-body" style="padding:16px;">
                <p class="muted" style="margin:0 0 12px;">Creates a timestamped SQL file. Store it somewhere safe (not only on this server).</p>
                <a class="btn" href="backup_restore.php?download=1">Download backup (.sql)</a>
            </div>
        </section>

        <section class="panel">
            <div class="panel-head">
                <h2>Restore from backup</h2>
            </div>
            <div class="panel-body" style="padding:16px;max-width:720px;">
                <?php if (!$mysqli_ok): ?>
                <p class="flash error">The PHP <code>mysqli</code> extension is disabled. Enable it to use restore (XAMPP: uncomment <code>extension=mysqli</code> in <code>php.ini</code>).</p>
                <?php else: ?>
                <p class="muted" style="margin:0 0 12px;line-height:1.6;">Only files created by <strong>Download backup</strong> on this app are accepted. This <strong>replaces all rows</strong> in the tables above with the contents of the file. Current data in those tables is removed first.</p>
                <form method="POST" enctype="multipart/form-data" onsubmit="return confirm('This will overwrite data in the listed tables. Continue?');">
                    <input type="hidden" name="action" value="restore">
                    <div class="form-grid" style="gap:12px;">
                        <label>
                            <span class="muted" style="display:block;margin-bottom:6px;">Backup file (.sql)</span>
                            <input type="file" name="backup_file" accept=".sql,.txt,text/plain" required>
                        </label>
                        <label style="display:flex;align-items:flex-start;gap:8px;cursor:pointer;">
                            <input type="checkbox" name="restore_ack" value="1" required style="margin-top:4px;">
                            <span>I understand this will erase current data in the backup tables and replace it from the file.</span>
                        </label>
                        <label>
                            <span class="muted" style="display:block;margin-bottom:6px;">Type <strong>RESTORE</strong> to confirm</span>
                            <input type="text" name="confirm_phrase" autocomplete="off" placeholder="RESTORE" required>
                        </label>
                        <button type="submit" class="btn" style="align-self:flex-start;">Restore database</button>
                    </div>
                </form>
                <p class="muted" style="margin:16px 0 0;font-size:13px;">Maximum upload size for this form is limited by PHP (<code>upload_max_filesize</code> / <code>post_max_size</code>) and a <?= (int) ($maxBytes / 1024 / 1024) ?> MB cap on this page. Very large logs may need a manual import via phpMyAdmin instead.</p>
                <?php endif; ?>
            </div>
        </section>
    </main>
</div>
<script src="js/sidebar-toggle.js" defer></script>
<?php sentricell_render_eula_modal_if_needed($fresh_user); ?>
</body>
</html>

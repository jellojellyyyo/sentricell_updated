<?php
/**
 * Superadmin: Gmail-backed monitoring log digest (anti-spam: one email per batch of new events).
 */
require 'config.php';
require_once __DIR__ . '/includes/session_secure.php';
require 'auth_setup.php';
require_once __DIR__ . '/includes/sentricell_eula.php';
require_once __DIR__ . '/includes/sentricell_gmail.php';

$pdo = get_db();
create_security_events_table($pdo);
create_dashboard_users_table($pdo);
ensure_main_admin($pdo);
ensure_sentricell_mail_digest_table($pdo);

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

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $action = (string) ($_POST['action'] ?? '');
    if ($action === 'save_digest') {
        $rec = trim((string) ($_POST['recipient_emails'] ?? ''));
        $interval = (int) ($_POST['digest_interval_minutes'] ?? 60);
        $enabled = isset($_POST['digest_enabled']);
        sentricell_mail_digest_update($pdo, [
            'recipient_emails' => $rec,
            'digest_interval_minutes' => $interval,
            'enabled' => $enabled,
        ]);
        $flash_ok = 'Digest settings saved.';
    } elseif ($action === 'disconnect_gmail') {
        sentricell_mail_digest_update($pdo, [
            'gmail_refresh_token_enc' => null,
            'gmail_sender_email' => null,
        ]);
        $flash_ok = 'Gmail disconnected.';
    } elseif ($action === 'reset_cursor') {
        $maxId = (int) $pdo->query('SELECT COALESCE(MAX(id), 0) FROM security_events')->fetchColumn();
        sentricell_mail_digest_update($pdo, ['last_event_id_cursor' => $maxId]);
        $flash_ok = 'Digest cursor reset to current log (no backlog in next digest).';
    } elseif ($action === 'test_mail') {
        $err = sentricell_mail_send_test($pdo);
        if ($err === null) {
            $flash_ok = 'Test email sent.';
        } else {
            $flash_err = $err;
        }
    }
}

$settings = sentricell_mail_digest_get($pdo);
$gmail_connected = $settings && trim((string) ($settings['gmail_refresh_token_enc'] ?? '')) !== '';
$sender = trim((string) ($settings['gmail_sender_email'] ?? ''));
$recipients = (string) ($settings['recipient_emails'] ?? '');
$interval = (int) ($settings['digest_interval_minutes'] ?? 60);
$allowedInterval = [15, 30, 60, 120, 360, 1440];
if (!in_array($interval, $allowedInterval, true)) {
    $interval = 60;
}
$enabled = !empty($settings['enabled']);
$lastSent = $settings['last_digest_sent_at'] ?? null;
$cursor = (int) ($settings['last_event_id_cursor'] ?? 0);

$has_secret = trim((string) ($GOOGLE_CLIENT_SECRET ?? '')) !== '';
$redirect_uri = sentricell_gmail_redirect_uri();
$enc_key_set = sentricell_cipher_key() !== null;
?>
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Email alerts — SentriCell</title>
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
            <a href="email_alerts.php" class="active"><svg class="sidebar-nav__ico" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 4h16c1.1 0 2 .9 2 2v12c0 1.1-.9 2-2 2H4c-1.1 0-2-.9-2-2V6c0-1.1.9-2 2-2z"/><polyline points="22,6 12,13 2,6"/></svg><span class="sidebar-nav__text">Email alerts</span></a>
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
                <h1>Email alerts</h1>
                <p>Gmail digest of new monitoring log entries (not one email per scan)</p>
            </div>
            <div class="topbar-right">
                <div class="profile-chip">
                    <strong><?= htmlspecialchars((string) $fresh_user['name']) ?></strong>
                    <span><?= htmlspecialchars((string) $fresh_user['position']) ?> | SUPERADMIN</span>
                </div>
                <a href="dashboard.php?logout=1" class="btn btn-outline">Logout</a>
            </div>
        </header>

        <?php if (isset($_GET['gmail_ok'])): ?><div class="flash success">Gmail connected. You can enable the digest and run a test send.</div><?php endif; ?>
        <?php if (isset($_GET['gmail_err'])): ?><div class="flash error"><?= htmlspecialchars((string) $_GET['gmail_err']) ?></div><?php endif; ?>
        <?php if ($flash_ok !== ''): ?><div class="flash success"><?= htmlspecialchars($flash_ok) ?></div><?php endif; ?>
        <?php if ($flash_err !== ''): ?><div class="flash error"><?= htmlspecialchars($flash_err) ?></div><?php endif; ?>

        <section class="panel">
            <div class="panel-head">
                <h2>How it works</h2>
            </div>
            <div class="panel-body" style="padding:16px;">
                <ul class="muted" style="margin:0;padding-left:1.2rem;line-height:1.6;">
                    <li>Connect a Google account that will <strong>send</strong> mail (Gmail API). Google is asked for <strong>send</strong> plus <strong>your email address</strong> so we know the From: line — not mailbox read.</li>
                    <li>Add recipient addresses (comma or space separated). They receive <strong>one digest per interval</strong> when <strong>new</strong> log rows exist since the last run.</li>
                    <li>Schedule <code>php alert_digest_cron.php</code> (Task Scheduler / cron) every few minutes, or call the HTTPS URL with your cron secret (see below).</li>
                    <li>In Google Cloud: enable <strong>Gmail API</strong>; create an <strong>OAuth 2.0 Web client</strong>; add this redirect URI exactly:</li>
                </ul>
                <p style="margin:12px 0 0;"><code style="word-break:break-all;"><?= htmlspecialchars($redirect_uri !== '' ? $redirect_uri : '(set SENTRICELL_BASE_URL — e.g. https://localhost/sentricell)') ?></code></p>
                <?php if (!$has_secret): ?>
                <p class="flash error" style="margin-top:12px;">Set <code>$GOOGLE_CLIENT_SECRET</code> in <code>config.php</code> (or env <code>GOOGLE_CLIENT_SECRET</code>) to the Web client secret.</p>
                <?php endif; ?>
                <?php if (!$enc_key_set): ?>
                <p class="muted" style="margin-top:12px;">Tip: set <code>SENTRICELL_ENC_KEY_B64</code> so the stored Gmail refresh token is encrypted at rest.</p>
                <?php endif; ?>
            </div>
        </section>

        <section class="panel">
            <div class="panel-head">
                <h2>Gmail connection</h2>
            </div>
            <div class="panel-body" style="padding:16px;">
                <?php if ($gmail_connected): ?>
                    <p>Connected as <strong><?= htmlspecialchars($sender) ?></strong></p>
                    <p class="muted" style="font-size:13px;">Digest cursor: last event id <?= (int) $cursor ?> · Last digest sent: <?= $lastSent ? htmlspecialchars((string) $lastSent) : 'never' ?></p>
                    <p style="margin-top:12px;">
                        <a class="btn btn-outline" href="gmail_oauth_start.php">Reconnect Gmail</a>
                    </p>
                    <form method="POST" style="display:inline;margin-left:8px;" onsubmit="return confirm('Disconnect Gmail? Digest will stop until you connect again.');">
                        <input type="hidden" name="action" value="disconnect_gmail">
                        <button type="submit" class="btn btn-outline">Disconnect</button>
                    </form>
                    <form method="POST" style="display:inline;margin-left:8px;" onsubmit="return confirm('Skip any backlog? New digests will only include entries after this moment.');">
                        <input type="hidden" name="action" value="reset_cursor">
                        <button type="submit" class="btn btn-outline">Reset cursor to now</button>
                    </form>
                <?php else: ?>
                    <p class="muted">Not connected.</p>
                    <p style="margin-top:12px;"><a class="btn" href="gmail_oauth_start.php">Connect Gmail</a></p>
                <?php endif; ?>
            </div>
        </section>

        <section class="panel">
            <div class="panel-head">
                <h2>Digest settings</h2>
            </div>
            <form method="POST" class="form-grid" style="padding:16px;max-width:640px;">
                <input type="hidden" name="action" value="save_digest">
                <div class="form-group">
                    <label for="recipient_emails">Recipients</label>
                    <textarea id="recipient_emails" name="recipient_emails" rows="3" placeholder="duty@agency.gov, supervisor@agency.gov"><?= htmlspecialchars($recipients) ?></textarea>
                </div>
                <div class="form-group">
                    <label for="digest_interval_minutes">Minimum minutes between digests</label>
                    <select id="digest_interval_minutes" name="digest_interval_minutes">
                        <?php foreach ([15 => '15', 30 => '30', 60 => '60 (1 hr)', 120 => '120 (2 hr)', 360 => '360 (6 hr)', 1440 => '1440 (24 hr)'] as $v => $label): ?>
                        <option value="<?= (int) $v ?>" <?= $interval === (int) $v ? 'selected' : '' ?>><?= htmlspecialchars($label) ?></option>
                        <?php endforeach; ?>
                    </select>
                </div>
                <div class="form-group">
                    <label><input type="checkbox" name="digest_enabled" value="1" <?= $enabled ? 'checked' : '' ?>> Enable digest</label>
                </div>
                <button type="submit" class="btn">Save</button>
            </form>
        </section>

        <section class="panel">
            <div class="panel-head">
                <h2>Test &amp; cron</h2>
            </div>
            <div class="panel-body" style="padding:16px;">
                <form method="POST" style="margin-bottom:16px;">
                    <input type="hidden" name="action" value="test_mail">
                    <button type="submit" class="btn btn-outline" <?= !$gmail_connected ? 'disabled' : '' ?>>Send test email</button>
                </form>
                <p class="muted" style="font-size:13px;line-height:1.5;">
                    CLI: <code>php <?= htmlspecialchars(str_replace('\\', '/', __DIR__)) ?>/alert_digest_cron.php</code><br>
                    HTTPS (set <code>SENTRICELL_CRON_SECRET</code> or <code>MAKASECURECELL_CRON_SECRET</code> in config/env):<br>
                    <code style="word-break:break-all;"><?= htmlspecialchars(sentricell_public_base_url() !== '' ? sentricell_public_base_url() . '/alert_digest_cron.php?key=YOUR_SECRET' : '(set SENTRICELL_BASE_URL)') ?></code>
                </p>
            </div>
        </section>
    </main>
</div>
<script src="js/sidebar-toggle.js"></script>
<?php sentricell_render_eula_modal_if_needed($fresh_user); ?>
</body>
</html>

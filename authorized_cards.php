<?php
/**
 * RFID Personnel/Staff registry (authorized_rfid_cards) for ESP32 / rfid_receive.php — not the same as editing the access log.
 */
require 'config.php';
require_once __DIR__ . '/includes/session_secure.php';
require_once __DIR__ . '/auth_setup.php';
require_once __DIR__ . '/includes/sentricell_eula.php';

$pdo = get_db();
create_dashboard_users_table($pdo);
ensure_authorized_rfid_cards_table($pdo);

if (!isset($_SESSION['user']['id']) || !sentricell_role_is_staff((string) ($_SESSION['user']['role'] ?? ''))) {
    header('Location: login.php');
    exit;
}

$stmt = $pdo->prepare('SELECT id, role, status, eula_accepted_at, privacy_accepted_at, terms_accepted_at FROM dashboard_users WHERE id = ? LIMIT 1');
$stmt->execute([(int) $_SESSION['user']['id']]);
$fresh_user = $stmt->fetch(PDO::FETCH_ASSOC) ?: ['status' => '', 'role' => 'user', 'eula_accepted_at' => null, 'privacy_accepted_at' => null, 'terms_accepted_at' => null];
$needs_consent = sentricell_user_needs_any_consent($fresh_user);
sentricell_eula_block_post_if_needed($needs_consent);

$is_superadmin = sentricell_role_is_superadmin((string) ($_SESSION['user']['role'] ?? ''));

$registry_tag_by_uid = [];
try {
    $stSlots = $pdo->query("SELECT tag_code, uid_hex FROM rfid_tag_slots WHERE uid_hex IS NOT NULL AND TRIM(uid_hex) != ''");
    while ($slotRow = $stSlots->fetch(PDO::FETCH_ASSOC)) {
        $u = strtoupper(preg_replace('/[^a-fA-F0-9]/', '', (string) ($slotRow['uid_hex'] ?? '')));
        if ($u !== '') {
            $registry_tag_by_uid[$u] = (string) ($slotRow['tag_code'] ?? '');
        }
    }
} catch (PDOException $e) {
    // ignore
}

/**
 * Personnel/staff whitelist only: exclude Visitor level and UIDs mapped to VIS-xxx in RFID registry.
 */
function authorized_cards_is_personnel_row(array $r, array $registry_tag_by_uid): bool {
    $lev = trim((string) ($r['authorization_level'] ?? ''));
    if ($lev !== '' && strcasecmp($lev, 'Visitor') === 0) {
        return false;
    }
    $uid_norm = strtoupper(preg_replace('/[^a-fA-F0-9]/', '', (string) ($r['uid'] ?? '')));
    if ($uid_norm !== '' && isset($registry_tag_by_uid[$uid_norm])) {
        $code = (string) $registry_tag_by_uid[$uid_norm];
        if (preg_match('/^VIS-/i', $code)) {
            return false;
        }
    }
    return true;
}

$error = '';
$flash = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $action = $_POST['action'] ?? '';
    try {
        if ($action === 'update_card') {
            $id = (int) ($_POST['id'] ?? 0);
            $uid = strtoupper(preg_replace('/[^a-fA-F0-9]/', '', (string) ($_POST['uid'] ?? '')));
            $name = trim((string) ($_POST['name'] ?? ''));
            $badge = trim((string) ($_POST['badge_number'] ?? ''));
            $level = trim((string) ($_POST['authorization_level'] ?? ''));
            $is_active = isset($_POST['is_active']) ? 1 : 0;
            if ($id <= 0 || $uid === '' || $name === '' || $level === '') {
                throw new RuntimeException('Invalid card data.');
            }
            if (strcasecmp($level, 'Visitor') === 0) {
                throw new RuntimeException('Visitor access is not edited on this page — use the monitoring log and RFID registry.');
            }
            $stmt = $pdo->prepare('SELECT * FROM authorized_rfid_cards WHERE id=? LIMIT 1');
            $stmt->execute([$id]);
            $existing = $stmt->fetch(PDO::FETCH_ASSOC);
            if (!$existing || !authorized_cards_is_personnel_row($existing, $registry_tag_by_uid)) {
                throw new RuntimeException('That entry is not a personnel whitelist row.');
            }
            $draft = array_merge($existing, ['uid' => $uid, 'authorization_level' => $level]);
            if (!authorized_cards_is_personnel_row($draft, $registry_tag_by_uid)) {
                throw new RuntimeException('Visitor level and VIS-xxx registry tags are not edited here — use the monitoring log and RFID registry.');
            }
            $pcExisting = trim((string) ($existing['privacy_consent_at'] ?? ''));
            if ($pcExisting === '' && (!isset($_POST['cardholder_privacy_consent']) || $_POST['cardholder_privacy_consent'] !== '1')) {
                throw new RuntimeException('Confirm the Privacy Notice (RA 10173) for this cardholder before saving.');
            }
            $stmt = $pdo->prepare(
                'UPDATE authorized_rfid_cards SET uid=?, name=?, badge_number=?, authorization_level=?, is_active=?, privacy_consent_at = COALESCE(privacy_consent_at, NOW()) WHERE id=?'
            );
            $stmt->execute([$uid, $name, $badge === '' ? null : $badge, $level, $is_active, $id]);
            header('Location: authorized_cards.php?updated=1');
            exit;
        }
        if ($action === 'delete_card') {
            $id = (int) ($_POST['id'] ?? 0);
            if ($id > 0) {
                $stmt = $pdo->prepare('SELECT * FROM authorized_rfid_cards WHERE id=? LIMIT 1');
                $stmt->execute([$id]);
                $existing = $stmt->fetch(PDO::FETCH_ASSOC);
                if (!$existing || !authorized_cards_is_personnel_row($existing, $registry_tag_by_uid)) {
                    throw new RuntimeException('That entry is not a personnel whitelist row.');
                }
                $pdo->prepare('DELETE FROM authorized_rfid_cards WHERE id=?')->execute([$id]);
            }
            header('Location: authorized_cards.php?deleted=1');
            exit;
        }
    } catch (PDOException $e) {
        if ((int) $e->errorInfo[1] === 1062) {
            $error = 'That UID is already registered.';
        } else {
            $error = 'Database error.';
        }
    } catch (RuntimeException $e) {
        $error = $e->getMessage();
    }
}

$rows = array_values(array_filter(
    $pdo->query('SELECT * FROM authorized_rfid_cards ORDER BY id ASC')->fetchAll(PDO::FETCH_ASSOC),
    static function (array $r) use ($registry_tag_by_uid): bool {
        return authorized_cards_is_personnel_row($r, $registry_tag_by_uid);
    }
));

$auth_level_options = [
    'Patrolman',
    'Staff Sergeant',
    'Police Corporal',
    'Police Lieutenant',
    'IT Police',
];

?>
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>RFID Personnel/Staff — SentriCell</title>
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
            <?php if ($is_superadmin): ?><a href="account_approval.php"><svg class="sidebar-nav__ico" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M19 21v-2a4 4 0 0 0-4-4H9a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/></svg><span class="sidebar-nav__text">Account Approval</span></a><a href="email_alerts.php"><svg class="sidebar-nav__ico" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 4h16c1.1 0 2 .9 2 2v12c0 1.1-.9 2-2 2H4c-1.1 0-2-.9-2-2V6c0-1.1.9-2 2-2z"/><polyline points="22,6 12,13 2,6"/></svg><span class="sidebar-nav__text">Email alerts</span></a><a href="backup_restore.php"><svg class="sidebar-nav__ico" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg><span class="sidebar-nav__text">Backup &amp; recovery</span></a><?php endif; ?>
            <a href="authorized_cards.php" class="active"><svg class="sidebar-nav__ico" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg><span class="sidebar-nav__text">RFID Personnel/Staff</span></a>
            <a href="rfid_registry.php"><svg class="sidebar-nav__ico" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M21 12c0 1.66-4 3-9 3s-9-1.34-9-3"/><path d="M3 5v14c0 1.66 4 3 9 3s9-1.34 9-3V5"/></svg><span class="sidebar-nav__text">RFID registry</span></a>
        </nav>
        <div class="sidebar-footer">
            <p>Facility Mode</p>
            <strong>Police Detention Security</strong>
        </div>
    </aside>
    <main class="main main--rfid-personnel">
        <header class="topbar">
            <div>
                <h1>RFID Personnel/Staff</h1>
                <p class="muted">Gate readers use this registry (<code>authorized_rfid_cards</code>) for <strong>personnel and staff</strong> only. New UIDs are added from the <strong>dashboard</strong> security log.</p>
            </div>
            <div class="topbar-right">
                <div class="profile-chip">
                    <strong><?= htmlspecialchars((string) ($_SESSION['user']['name'] ?? '')) ?></strong>
                    <span><?= htmlspecialchars((string) ($_SESSION['user']['position'] ?? '')) ?> | <?= htmlspecialchars(strtoupper((string) ($_SESSION['user']['role'] ?? ''))) ?></span>
                </div>
                <a href="dashboard.php?logout=1" class="btn btn-outline">Logout</a>
            </div>
        </header>

        <?php if (isset($_GET['updated'])): ?><div class="flash success">Card updated.</div><?php endif; ?>
        <?php if (isset($_GET['deleted'])): ?><div class="flash success">Entry removed.</div><?php endif; ?>
        <?php if ($error !== ''): ?><div class="flash error"><?= htmlspecialchars($error) ?></div><?php endif; ?>

        <section class="panel whitelist-registered-panel">
            <div class="panel-head panel-head--stack">
                <h2>Registered personnel and staff</h2>
                <p class="muted">Personnel/staff only (PER-xxx tags). Synced from the dashboard. Edit details or turn off gate access without deleting the row.</p>
            </div>
            <?php if (empty($rows)): ?>
                <p class="whitelist-empty">No personnel/staff entries yet. Register access from the <a href="dashboard.php">dashboard</a> security log.</p>
            <?php else: ?>
            <div class="whitelist-cards-grid">
                <?php foreach ($rows as $r): ?>
                <?php
                    $uid_norm_card = strtoupper(preg_replace('/[^a-fA-F0-9]/', '', (string) ($r['uid'] ?? '')));
                    $registry_slot_label = $uid_norm_card !== '' && isset($registry_tag_by_uid[$uid_norm_card])
                        ? $registry_tag_by_uid[$uid_norm_card]
                        : null;
                ?>
                <article class="whitelist-card">
                    <form method="post" class="whitelist-card-form">
                        <input type="hidden" name="action" value="update_card">
                        <input type="hidden" name="id" value="<?= (int) $r['id'] ?>">
                        <div class="whitelist-card-fields">
                            <div class="form-group whitelist-field-span-2">
                                <label>RFID UID — RFID tag</label>
                                <input type="text" name="uid" required value="<?= htmlspecialchars($r['uid']) ?>" class="whitelist-input-mono" pattern="[A-Fa-f0-9]+" minlength="4" maxlength="64" aria-describedby="rfid-tag-hint-<?= (int) $r['id'] ?>">
                                <p class="whitelist-rfid-tag-hint muted" id="rfid-tag-hint-<?= (int) $r['id'] ?>">
                                    <?php if ($registry_slot_label !== null && $registry_slot_label !== ''): ?>
                                        RFID tag: <strong><?= htmlspecialchars($registry_slot_label) ?></strong> (registry slot)
                                    <?php else: ?>
                                        RFID tag: not linked to a PER/VIS slot in RFID registry
                                    <?php endif; ?>
                                </p>
                            </div>
                            <div class="form-group">
                                <label>Name</label>
                                <input type="text" name="name" required value="<?= htmlspecialchars($r['name']) ?>">
                            </div>
                            <div class="form-group">
                                <label>Badge</label>
                                <input type="text" name="badge_number" value="<?= htmlspecialchars($r['badge_number'] ?? '') ?>">
                            </div>
                            <div class="form-group">
                                <label>Authorization level</label>
                                <select name="authorization_level">
                                    <?php
                                    $current = (string) ($r['authorization_level'] ?? '');
                                    foreach ($auth_level_options as $opt):
                                        $sel = ($current === $opt) ? ' selected' : '';
                                    ?>
                                    <option value="<?= htmlspecialchars($opt) ?>"<?= $sel ?>><?= htmlspecialchars($opt) ?></option>
                                    <?php endforeach; ?>
                                    <?php if ($current !== '' && !in_array($current, $auth_level_options, true)): ?>
                                    <option value="<?= htmlspecialchars($current) ?>" selected><?= htmlspecialchars($current) ?></option>
                                    <?php endif; ?>
                                </select>
                            </div>
                            <div class="form-group">
                                <span class="whitelist-field-label">Gate access</span>
                                <label class="whitelist-check-label"><input type="checkbox" name="is_active" value="1" <?= !empty($r['is_active']) ? 'checked' : '' ?>> Authorized</label>
                            </div>
                            <?php if (empty($r['privacy_consent_at'])): ?>
                            <div class="form-group whitelist-field-span-2" style="padding:10px;border:1px solid var(--border);border-radius:8px;background:var(--surface-2);">
                                <label class="whitelist-check-label" style="align-items:flex-start;white-space:normal;">
                                    <input type="checkbox" name="cardholder_privacy_consent" value="1" required style="margin-top:4px;">
                                    <span>I confirm privacy consent (RA 10173) was obtained for this personnel/cardholder <strong>before</strong> saving (issuance / registration — not at gate scan).</span>
                                </label>
                            </div>
                            <?php else: ?>
                            <p class="muted" style="grid-column:1/-1;font-size:12px;margin:0;">Privacy consent recorded: <?= htmlspecialchars((string) $r['privacy_consent_at']) ?></p>
                            <?php endif; ?>
                        </div>
                        <div class="whitelist-card-actions">
                            <button type="submit" class="btn btn-success">Save changes</button>
                        </div>
                    </form>
                    <form method="post" class="whitelist-card-delete" onsubmit="return confirm('Remove this personnel/staff entry? The UID will no longer be authorized at the gate.');">
                        <input type="hidden" name="action" value="delete_card">
                        <input type="hidden" name="id" value="<?= (int) $r['id'] ?>">
                        <button type="submit" class="btn btn-outline-danger btn-sm">Remove personnel entry</button>
                    </form>
                </article>
                <?php endforeach; ?>
            </div>
            <?php endif; ?>
        </section>
    </main>
</div>
<script src="js/sidebar-toggle.js"></script>
<?php sentricell_render_eula_modal_if_needed($fresh_user); ?>
</body>
</html>

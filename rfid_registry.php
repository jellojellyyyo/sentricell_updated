<?php
/**
 * Assign scanned UHF EPC hex to PER-001..PER-005 and VIS-001..VIS-005 slots.
 */
require 'config.php';
require_once __DIR__ . '/includes/session_secure.php';
require_once __DIR__ . '/auth_setup.php';
require_once __DIR__ . '/includes/sentricell_eula.php';

$pdo = get_db();
create_dashboard_users_table($pdo);
ensure_rfid_tag_registry_tables($pdo);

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

$error = '';

function pool_list(PDO $pdo): array {
    return $pdo->query('SELECT id, uid_hex, created_at FROM rfid_scan_pool ORDER BY id DESC')->fetchAll(PDO::FETCH_ASSOC);
}

function slots_by_kind(PDO $pdo, string $kind): array {
    $stmt = $pdo->prepare("SELECT tag_code, uid_hex FROM rfid_tag_slots WHERE tag_kind = ? ORDER BY tag_code ASC");
    $stmt->execute([$kind]);
    return $stmt->fetchAll(PDO::FETCH_ASSOC);
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $action = $_POST['action'] ?? '';
    try {
        if ($action === 'add_pool') {
            $uid = sentricell_normalize_rfid_uid((string) ($_POST['uid_raw'] ?? ''));
            if (strlen($uid) < 4) {
                throw new RuntimeException('Enter a valid RFID UID (hex digits).');
            }
            $pdo->prepare('INSERT INTO rfid_scan_pool (uid_hex) VALUES (?)')->execute([$uid]);
            header('Location: rfid_registry.php?pool=1');
            exit;
        }
        if ($action === 'remove_pool') {
            $id = (int) ($_POST['id'] ?? 0);
            if ($id > 0) {
                $pdo->prepare('DELETE FROM rfid_scan_pool WHERE id=?')->execute([$id]);
            }
            header('Location: rfid_registry.php');
            exit;
        }
        if ($action === 'assign_slot') {
            $tag_code = preg_replace('/[^A-Z0-9\-]/', '', strtoupper((string) ($_POST['tag_code'] ?? '')));
            $uid = sentricell_normalize_rfid_uid((string) ($_POST['uid_hex'] ?? ''));
            if ($tag_code === '' || strlen($uid) < 4) {
                throw new RuntimeException('Tag code and UID are required.');
            }
            $chk = $pdo->prepare('SELECT tag_kind FROM rfid_tag_slots WHERE tag_code = ? LIMIT 1');
            $chk->execute([$tag_code]);
            $row = $chk->fetch(PDO::FETCH_ASSOC);
            if (!$row) {
                throw new RuntimeException('Invalid tag slot.');
            }
            $pdo->prepare('UPDATE rfid_tag_slots SET uid_hex = NULL WHERE uid_hex = ?')->execute([$uid]);
            $pdo->prepare('UPDATE rfid_tag_slots SET uid_hex = NULL WHERE tag_code = ?')->execute([$tag_code]);
            $pdo->prepare('UPDATE rfid_tag_slots SET uid_hex = ? WHERE tag_code = ?')->execute([$uid, $tag_code]);
            $pdo->prepare('DELETE FROM rfid_scan_pool WHERE uid_hex = ?')->execute([$uid]);
            header('Location: rfid_registry.php?assigned=1');
            exit;
        }
        if ($action === 'clear_slot') {
            $tag_code = (string) ($_POST['tag_code'] ?? '');
            if ($tag_code !== '') {
                sentricell_manual_return_slot_to_pool($pdo, $tag_code);
            }
            header('Location: rfid_registry.php?cleared=1');
            exit;
        }
    } catch (PDOException $e) {
        if ((int) $e->errorInfo[1] === 1062) {
            $error = 'That UID is already assigned to another slot or in the pool.';
        } else {
            $error = 'Database error.';
        }
    } catch (RuntimeException $e) {
        $error = $e->getMessage();
    }
}

$pool = pool_list($pdo);
$slotsPersonnel = slots_by_kind($pdo, 'personnel');
$slotsVisitor = slots_by_kind($pdo, 'visitor');

?>
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>RFID tag registry — SentriCell</title>
<link rel="icon" href="logos/4.png" type="image/png">
<link rel="stylesheet" href="css/style.css">
<style>
.registry-grid { display:grid; grid-template-columns: repeat(auto-fill, minmax(200px, 1fr)); gap: 12px; margin-top: 12px; }
.slot-card { border: 1px solid var(--border); border-radius: 10px; padding: 12px; background: var(--surface-2); }
.slot-card h4 { margin: 0 0 8px; font-size: 14px; color: var(--text-2); }
.slot-card .code { font-weight: 700; font-size: 16px; color: var(--primary-2); margin-bottom: 8px; }
.pool-strip { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; min-height: 44px; padding: 10px; border: 2px dashed var(--border-2); border-radius: 10px; background: var(--surface); margin: 10px 0; }
.rfid-chip { display: inline-flex; align-items: center; gap: 6px; padding: 6px 10px; border-radius: 999px; background: var(--primary-soft); border: 1px solid var(--border); cursor: grab; font-family: ui-monospace, monospace; font-size: 12px; }
.rfid-chip:active { cursor: grabbing; }
.drop-hint { font-size: 12px; color: var(--text-muted); }
.slot-drop { min-height: 36px; padding: 8px; border: 2px dashed transparent; border-radius: 8px; transition: border-color .15s, background .15s; }
.slot-drop.drag-over { border-color: var(--primary); background: var(--primary-soft); }
</style>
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
            <a href="authorized_cards.php"><svg class="sidebar-nav__ico" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg><span class="sidebar-nav__text">RFID Personnel/Staff</span></a>
            <a href="rfid_registry.php" class="active"><svg class="sidebar-nav__ico" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M21 12c0 1.66-4 3-9 3s-9-1.34-9-3"/><path d="M3 5v14c0 1.66 4 3 9 3s9-1.34 9-3V5"/></svg><span class="sidebar-nav__text">RFID registry</span></a>
        </nav>
        <div class="sidebar-footer">
            <p>Facility Mode</p>
            <strong>Police Detention Security</strong>
        </div>
    </aside>
    <main class="main">
        <header class="topbar">
            <div>
                <h1>RFID tag registry</h1>
                <p class="muted">Add UIDs to the <strong>pool</strong>, assign them to <strong>PER-xxx</strong> / <strong>VIS-xxx</strong> slots, and use <strong>Remove &amp; return to pool</strong> when eligible (latest log <strong>Authorized</strong> + <strong>Out</strong>). Security log entries are not deleted.</p>
            </div>
            <div class="topbar-right">
                <div class="profile-chip">
                    <strong><?= htmlspecialchars((string) ($_SESSION['user']['name'] ?? '')) ?></strong>
                    <span><?= htmlspecialchars((string) ($_SESSION['user']['position'] ?? '')) ?> | <?= htmlspecialchars(strtoupper((string) ($_SESSION['user']['role'] ?? ''))) ?></span>
                </div>
                <a href="dashboard.php?logout=1" class="btn btn-outline">Logout</a>
            </div>
        </header>

        <?php if (isset($_GET['pool'])): ?><div class="flash success">UID added to scan pool.</div><?php endif; ?>
        <?php if (isset($_GET['assigned'])): ?><div class="flash success">Slot updated.</div><?php endif; ?>
        <?php if (isset($_GET['cleared'])): ?><div class="flash success">Slot cleared — the UID was returned to the scan pool (if a tag was assigned).</div><?php endif; ?>
        <?php if ($error !== ''): ?><div class="flash error"><?= htmlspecialchars($error) ?></div><?php endif; ?>

        <section class="panel" id="return-to-pool" style="margin-bottom: 20px;">
            <div class="panel-head"><h2>Return UID to scan pool</h2></div>
            <p class="muted" style="margin:0;">In <a href="#grid-personnel">Personnel / staff</a> or <a href="#grid-visitor">Visitors</a> below, use <strong>Remove &amp; return to pool</strong> on a slot when the holder is eligible. The UID is cleared from the slot and added back to the <strong>Scanned UIDs (pool)</strong> above. Monitoring log history is unchanged.</p>
        </section>

        <section class="panel" style="margin-bottom: 20px;">
            <div class="panel-head"><h2>Scanned UIDs (pool)</h2></div>
            <p class="muted" style="margin-bottom:8px;">Paste a UID from the UHF reader / Serial Monitor, then add. Drag a chip onto a slot below, or use the form on each slot.</p>
            <form method="post" class="form-row" style="align-items:flex-end; gap:10px; flex-wrap:wrap;">
                <input type="hidden" name="action" value="add_pool">
                <div class="form-group" style="flex:1; min-width:220px;">
                    <label>Hex UID</label>
                    <input type="text" name="uid_raw" placeholder="E28069950000500EA2661A80" autocomplete="off">
                </div>
                <button type="submit" class="btn btn-primary">Add to pool</button>
            </form>
            <div class="pool-strip" id="scan-pool">
                <span class="drop-hint" id="pool-empty" style="<?= $pool === [] ? '' : 'display:none;' ?>">No UIDs in pool yet.</span>
                <?php foreach ($pool as $p): ?>
                <span class="rfid-chip" draggable="true" data-uid="<?= htmlspecialchars($p['uid_hex']) ?>" title="Drag to a slot"><?= htmlspecialchars($p['uid_hex']) ?></span>
                <form method="post" style="display:inline;" onsubmit="return confirm('Remove from pool?');">
                    <input type="hidden" name="action" value="remove_pool">
                    <input type="hidden" name="id" value="<?= (int) $p['id'] ?>">
                    <button type="submit" class="btn btn-outline btn-sm" title="Remove">×</button>
                </form>
                <?php endforeach; ?>
            </div>
        </section>

        <section class="panel" style="margin-bottom: 20px;">
            <div class="panel-head"><h2>Personnel / staff — edit or remove tags</h2></div>
            <p class="muted" style="margin-bottom:10px;">Change the hex UID and <strong>Save</strong>, or <strong>Remove &amp; return to pool</strong> when the latest log for that UID is <strong>Authorized</strong> and <strong>Out</strong>. Clearing a slot does not delete security log history.</p>
            <div class="registry-grid" id="grid-personnel">
                <?php foreach ($slotsPersonnel as $s): ?>
                <?php
                    $can_remove = !empty($s['uid_hex']) && sentricell_rfid_eligible_for_manual_pool_return($pdo, (string) $s['uid_hex']);
                ?>
                <div class="slot-card" data-tag="<?= htmlspecialchars($s['tag_code']) ?>">
                    <div class="code"><?= htmlspecialchars($s['tag_code']) ?></div>
                    <div class="slot-drop" data-drop-for="personnel">Drop UID here or enter below</div>
                    <form method="post" class="form-grid" style="margin-top:8px;">
                        <input type="hidden" name="action" value="assign_slot">
                        <input type="hidden" name="tag_code" value="<?= htmlspecialchars($s['tag_code']) ?>">
                        <input type="text" name="uid_hex" value="<?= htmlspecialchars($s['uid_hex'] ?? '') ?>" placeholder="EPC hex" style="font-family:monospace;font-size:12px;width:100%;">
                        <button type="submit" class="btn btn-success btn-sm">Save</button>
                    </form>
                    <?php if (!empty($s['uid_hex'])): ?>
                    <form method="post" style="margin-top:8px;" onsubmit="return confirm('Remove this UID from the slot and return the card to the scan pool?');">
                        <input type="hidden" name="action" value="clear_slot">
                        <input type="hidden" name="tag_code" value="<?= htmlspecialchars($s['tag_code']) ?>">
                        <button type="submit" class="btn btn-outline-danger btn-sm"<?= $can_remove ? '' : ' disabled' ?> title="<?= $can_remove ? 'Clear slot and add UID back to the scan pool' : 'Enabled when the latest security log for this UID is Authorized and Out.' ?>">Remove &amp; return to pool</button>
                    </form>
                        <?php if (!$can_remove): ?>
                    <p class="muted" style="font-size:11px;margin-top:8px;margin-bottom:0;">Pool return requires latest log: <strong>Authorized</strong> + <strong>Out</strong>.</p>
                        <?php endif; ?>
                    <?php endif; ?>
                </div>
                <?php endforeach; ?>
            </div>
        </section>

        <section class="panel">
            <div class="panel-head"><h2>Visitors — edit or remove tags</h2></div>
            <p class="muted" style="margin-bottom:10px;">Same eligibility as personnel. When a visitor checks <strong>Out</strong> on the dashboard, their VIS slot is cleared automatically and the UID reappears in the pool.</p>
            <div class="registry-grid" id="grid-visitor">
                <?php foreach ($slotsVisitor as $s): ?>
                <?php
                    $can_remove_v = !empty($s['uid_hex']) && sentricell_rfid_eligible_for_manual_pool_return($pdo, (string) $s['uid_hex']);
                ?>
                <div class="slot-card" data-tag="<?= htmlspecialchars($s['tag_code']) ?>">
                    <div class="code"><?= htmlspecialchars($s['tag_code']) ?></div>
                    <div class="slot-drop" data-drop-for="visitor">Drop UID here or enter below</div>
                    <form method="post" class="form-grid" style="margin-top:8px;">
                        <input type="hidden" name="action" value="assign_slot">
                        <input type="hidden" name="tag_code" value="<?= htmlspecialchars($s['tag_code']) ?>">
                        <input type="text" name="uid_hex" value="<?= htmlspecialchars($s['uid_hex'] ?? '') ?>" placeholder="EPC hex" style="font-family:monospace;font-size:12px;width:100%;">
                        <button type="submit" class="btn btn-success btn-sm">Save</button>
                    </form>
                    <?php if (!empty($s['uid_hex'])): ?>
                    <form method="post" style="margin-top:8px;" onsubmit="return confirm('Remove this UID from the slot and return the card to the scan pool?');">
                        <input type="hidden" name="action" value="clear_slot">
                        <input type="hidden" name="tag_code" value="<?= htmlspecialchars($s['tag_code']) ?>">
                        <button type="submit" class="btn btn-outline-danger btn-sm"<?= $can_remove_v ? '' : ' disabled' ?> title="<?= $can_remove_v ? 'Clear slot and add UID back to the scan pool' : 'Enabled when the latest security log for this UID is Authorized and Out.' ?>">Remove &amp; return to pool</button>
                    </form>
                        <?php if (!$can_remove_v): ?>
                    <p class="muted" style="font-size:11px;margin-top:8px;margin-bottom:0;">Pool return requires latest log: <strong>Authorized</strong> + <strong>Out</strong>.</p>
                        <?php endif; ?>
                    <?php endif; ?>
                </div>
                <?php endforeach; ?>
            </div>
        </section>
    </main>
</div>
<script src="js/sidebar-toggle.js"></script>
<script>
(function () {
    var draggedUid = '';
    document.querySelectorAll('.rfid-chip[draggable]').forEach(function (chip) {
        chip.addEventListener('dragstart', function (e) {
            draggedUid = chip.getAttribute('data-uid') || '';
            e.dataTransfer.setData('text/plain', draggedUid);
            e.dataTransfer.effectAllowed = 'copy';
        });
    });
    document.querySelectorAll('.slot-drop').forEach(function (zone) {
        zone.addEventListener('dragover', function (e) {
            e.preventDefault();
            zone.classList.add('drag-over');
        });
        zone.addEventListener('dragleave', function () {
            zone.classList.remove('drag-over');
        });
        zone.addEventListener('drop', function (e) {
            e.preventDefault();
            zone.classList.remove('drag-over');
            var uid = (e.dataTransfer.getData('text/plain') || draggedUid).replace(/[^a-fA-F0-9]/g, '');
            if (!uid) return;
            var form = zone.closest('.slot-card').querySelector('form[method="post"]');
            if (!form) return;
            var input = form.querySelector('input[name="uid_hex"]');
            if (input) input.value = uid;
            form.submit();
        });
    });
})();
</script>
<?php sentricell_render_eula_modal_if_needed($fresh_user); ?>
</body>
</html>

<?php

/**
 * Dashboard account consents (RA 10173 + institutional terms + end-user agreement).
 * Order when multiple apply: Privacy → Terms (superadmin/admin) → EULA (admin/user only).
 */

function sentricell_consent_token(): string
{
    if (empty($_SESSION['sentricell_consent_csrf']) || !is_string($_SESSION['sentricell_consent_csrf'])) {
        $_SESSION['sentricell_consent_csrf'] = bin2hex(random_bytes(16));
    }

    return $_SESSION['sentricell_consent_csrf'];
}

function sentricell_consent_verify(string $t): bool
{
    if (!isset($_SESSION['sentricell_consent_csrf']) || !is_string($_SESSION['sentricell_consent_csrf'])) {
        return false;
    }
    $ok = hash_equals($_SESSION['sentricell_consent_csrf'], $t);
    if ($ok) {
        unset($_SESSION['sentricell_consent_csrf']);
    }

    return $ok;
}

function sentricell_consent_privacy_needed(array $userRow): bool
{
    if (($userRow['status'] ?? '') !== 'approved') {
        return false;
    }
    $p = $userRow['privacy_accepted_at'] ?? null;

    return $p === null || $p === '';
}

function sentricell_consent_terms_needed(array $userRow): bool
{
    if (($userRow['status'] ?? '') !== 'approved') {
        return false;
    }
    $role = (string) ($userRow['role'] ?? '');
    if ($role !== 'superadmin' && $role !== 'admin') {
        return false;
    }
    $t = $userRow['terms_accepted_at'] ?? null;

    return $t === null || $t === '';
}

/** EULA: Admin and User only (not superadmin). */
function sentricell_consent_eula_needed(array $userRow): bool
{
    if (($userRow['status'] ?? '') !== 'approved') {
        return false;
    }
    $role = (string) ($userRow['role'] ?? '');
    if ($role !== 'admin' && $role !== 'user') {
        return false;
    }
    $e = $userRow['eula_accepted_at'] ?? null;

    return $e === null || $e === '';
}

/** Next step to show (single screen at a time). */
function sentricell_consent_current_kind(array $userRow): ?string
{
    if (sentricell_consent_privacy_needed($userRow)) {
        return 'privacy';
    }
    if (sentricell_consent_terms_needed($userRow)) {
        return 'terms';
    }
    if (sentricell_consent_eula_needed($userRow)) {
        return 'eula';
    }

    return null;
}

function sentricell_user_needs_any_consent(array $userRow): bool
{
    return sentricell_consent_current_kind($userRow) !== null;
}

/** @deprecated use sentricell_user_needs_any_consent */
function sentricell_user_needs_eula(array $userRow): bool
{
    return sentricell_user_needs_any_consent($userRow);
}

function sentricell_consent_redirect_target(string $raw): string
{
    $allowed = [
        'dashboard.php',
        'recent_events.php',
        'account_approval.php',
        'email_alerts.php',
        'backup_restore.php',
        'authorized_cards.php',
        'rfid_registry.php',
    ];
    $path = parse_url($raw, PHP_URL_PATH);
    $base = $path ? basename((string) $path) : '';
    if (!in_array($base, $allowed, true)) {
        return 'dashboard.php';
    }
    $q = parse_url($raw, PHP_URL_QUERY);
    if (is_string($q) && $q !== '' && preg_match('/^[\w.&=%+\-]*$/', $q)) {
        return $base . '?' . $q;
    }

    return $base;
}

function sentricell_consent_block_post_if_needed(bool $needs): void
{
    if (!$needs || ($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
        return;
    }
    $t = sentricell_consent_redirect_target((string) ($_SERVER['REQUEST_URI'] ?? 'dashboard.php'));
    header('Location: ' . $t, true, 303);
    exit;
}

/** @deprecated use sentricell_consent_block_post_if_needed */
function sentricell_eula_block_post_if_needed(bool $needs): void
{
    sentricell_consent_block_post_if_needed($needs);
}

/**
 * Blocking overlay for the next required consent (pass full dashboard_users row for current session user).
 */
function sentricell_render_consent_modals_if_needed(array $userRow): void
{
    $kind = sentricell_consent_current_kind($userRow);
    if ($kind === null) {
        return;
    }
    $titles = [
        'privacy' => 'Privacy consent (RA 10173)',
        'terms' => 'Terms &amp; conditions',
        'eula' => 'End user agreement',
    ];
    $title = $titles[$kind] ?? 'Consent required';
    $token = htmlspecialchars(sentricell_consent_token(), ENT_QUOTES, 'UTF-8');
    $uri = (string) ($_SERVER['REQUEST_URI'] ?? 'dashboard.php');
    $redir = htmlspecialchars(sentricell_consent_redirect_target($uri), ENT_QUOTES, 'UTF-8');
    $kindEsc = htmlspecialchars($kind, ENT_QUOTES, 'UTF-8');
    ?>
<div id="sentricellConsentBackdrop" class="eula-backdrop" role="dialog" aria-modal="true" aria-labelledby="sentricellConsentTitle">
    <div class="eula-dialog eula-dialog--consent">
        <h2 id="sentricellConsentTitle" class="eula-dialog__title"><?= $title ?></h2>
        <div class="eula-dialog__body eula-dialog__body--scroll">
            <?php if ($kind === 'privacy'): ?>
            <p>Before this system collects or processes personal data (including your name, role, identifiers, RFID-related data, and access logs), you must acknowledge the following:</p>
            <ul>
                <li><strong>Personal information</strong> may include name, position, badge or account identifiers, email (if used), RFID tag identifiers, and facility access records.</li>
                <li><strong>Purpose</strong>: secure access control, auditing, visitor management, and lawful security operations for your organization.</li>
                <li><strong>Legal basis</strong>: consent where required, and legitimate interest / legal obligation as applicable under <strong>RA 10173</strong> and institutional policy.</li>
                <li><strong>Your rights</strong> (as applicable): access, correction, objection where allowed, and complaints to the <strong>National Privacy Commission</strong>.</li>
                <li>Retention and security follow your organization’s policies. <em>Replace this text with your agency’s full Privacy Notice after legal review.</em></li>
            </ul>
            <?php elseif ($kind === 'terms'): ?>
            <p>For <strong>Superadmin</strong> and <strong>Admin</strong> accounts:</p>
            <ul>
                <li>You are responsible for access control, roles, monitoring configuration, and lawful use of the system.</li>
                <li>You will ensure backups, incident handling, and compliance with applicable laws and institutional rules.</li>
                <li>The system is deployed for your organization; your organization bears operational and legal responsibility.</li>
                <li>Terms may be updated by your organization; continued use after notice is governed by your policies.</li>
            </ul>
            <p class="muted" style="font-size:12px;line-height:1.5;margin-top:10px;">Template only — obtain institutional legal approval.</p>
            <?php else: ?>
            <p>For <strong>Admin</strong> and <strong>User</strong> accounts:</p>
            <ul>
                <li>You will use SentriCell only for authorized security and operational purposes.</li>
                <li>Credentials and RFID assignments must not be shared or misused; you will protect sensitive monitoring and visitor-related data.</li>
                <li>You will follow your organization’s policies and applicable laws (including data protection).</li>
                <li>The software is provided as-is for your deployment; your organization is responsible for access control and compliance.</li>
            </ul>
            <p class="muted" style="font-size:12px;line-height:1.5;margin-top:10px;">Template only — replace with your institution’s approved agreement.</p>
            <?php endif; ?>
        </div>
        <div class="eula-dialog__actions">
            <form method="POST" action="consent_accept.php" class="eula-dialog__form">
                <input type="hidden" name="csrf" value="<?= $token ?>">
                <input type="hidden" name="redirect" value="<?= $redir ?>">
                <input type="hidden" name="kind" value="<?= $kindEsc ?>">
                <input type="hidden" name="action" value="accept">
                <button type="submit" class="btn btn-primary">I have read and agree</button>
            </form>
            <a href="dashboard.php?logout=1" class="btn btn-outline">Decline and sign out</a>
        </div>
    </div>
</div>
    <?php
}

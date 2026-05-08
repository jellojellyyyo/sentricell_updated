<?php

/** Monitoring log event type for scans/motion outside visiting hours (see sentricell_is_within_visiting_hours). */
const SENTRICELL_EVENT_TYPE_ANOMALY = 'Anomaly Detected';

/**
 * Visiting hours: 08:00:00–17:59:59 (8am–5pm, Asia/Manila by default). Env SENTRICELL_TZ or legacy MAKASECURECELL_TZ.
 * Outside this window, RFID/motion events are logged as "Anomaly Detected" when applicable.
 */
function sentricell_is_within_visiting_hours(?DateTimeInterface $when = null): bool
{
    $tzName = getenv('SENTRICELL_TZ');
    if (!is_string($tzName) || $tzName === '') {
        $tzName = getenv('MAKASECURECELL_TZ');
    }
    $tz = new DateTimeZone(is_string($tzName) && $tzName !== '' ? $tzName : 'Asia/Manila');
    if ($when === null) {
        $dt = new DateTimeImmutable('now', $tz);
    } elseif ($when instanceof DateTimeImmutable) {
        $dt = $when->setTimezone($tz);
    } else {
        $dt = DateTimeImmutable::createFromInterface($when)->setTimezone($tz);
    }
    $h = (int) $dt->format('G');
    $i = (int) $dt->format('i');
    $s = (int) $dt->format('s');
    $sec = $h * 3600 + $i * 60 + $s;
    $start = 8 * 3600;
    $end = 17 * 3600 + 59 * 60 + 59;

    return $sec >= $start && $sec <= $end;
}

function sentricell_event_type_is_anomaly(string $event_type): bool
{
    return strcasecmp(trim($event_type), SENTRICELL_EVENT_TYPE_ANOMALY) === 0;
}

function create_security_events_table(PDO $pdo): void {
    $pdo->exec("CREATE TABLE IF NOT EXISTS security_events (
        id INT AUTO_INCREMENT PRIMARY KEY,
        uid VARCHAR(64),
        timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
        in_out ENUM('In', 'Out') DEFAULT 'In',
        event_type ENUM('Authorized', 'Unauthorized', 'Anomaly Detected') DEFAULT 'Authorized',
        authorization_level VARCHAR(50),
        name VARCHAR(255),
        badge_number VARCHAR(50),
        message TEXT,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,

        visitor_contact_no VARCHAR(50) NULL,
        visitor_date_of_birth DATE NULL,
        visitor_address VARCHAR(255) NULL,
        visitor_email VARCHAR(255) NULL,
        visitor_visiting_to VARCHAR(255) NULL,
        visitor_relationship VARCHAR(80) NULL,
        visitor_proof_id_path VARCHAR(255) NULL,
        visitor_card_returned_at DATETIME NULL
    )");

    ensure_security_events_columns($pdo);
    ensure_security_events_event_type_enum($pdo);
}

function ensure_security_events_columns(PDO $pdo): void {
    $columns = $pdo->query("SHOW COLUMNS FROM security_events")->fetchAll(PDO::FETCH_COLUMN, 0);

    $add = function (string $name, string $sql) use ($pdo, $columns): void {
        if (!in_array($name, $columns, true)) {
            $pdo->exec($sql);
        }
    };

    $add('visitor_contact_no', "ALTER TABLE security_events ADD COLUMN visitor_contact_no VARCHAR(50) NULL AFTER message");
    $add('visitor_date_of_birth', "ALTER TABLE security_events ADD COLUMN visitor_date_of_birth DATE NULL AFTER visitor_contact_no");
    $add('visitor_address', "ALTER TABLE security_events ADD COLUMN visitor_address VARCHAR(255) NULL AFTER visitor_date_of_birth");
    $add('visitor_email', "ALTER TABLE security_events ADD COLUMN visitor_email VARCHAR(255) NULL AFTER visitor_address");
    $add('visitor_visiting_to', "ALTER TABLE security_events ADD COLUMN visitor_visiting_to VARCHAR(255) NULL AFTER visitor_email");
    $add('visitor_relationship', "ALTER TABLE security_events ADD COLUMN visitor_relationship VARCHAR(80) NULL AFTER visitor_visiting_to");
    $add('visitor_proof_id_path', "ALTER TABLE security_events ADD COLUMN visitor_proof_id_path VARCHAR(255) NULL AFTER visitor_relationship");
    $add('visitor_card_returned_at', "ALTER TABLE security_events ADD COLUMN visitor_card_returned_at DATETIME NULL AFTER visitor_proof_id_path");

    ensure_security_events_encryption_schema($pdo);
}

/**
 * Widen columns for AES-GCM ciphertext; date column becomes VARCHAR for encrypted payloads.
 */
function ensure_security_events_encryption_schema(PDO $pdo): void
{
    try {
        $cols = $pdo->query('SHOW COLUMNS FROM security_events')->fetchAll(PDO::FETCH_ASSOC);
    } catch (PDOException $e) {
        return;
    }
    $types = [];
    foreach ($cols as $c) {
        $types[$c['Field']] = $c['Type'];
    }
    $textify = ['visitor_contact_no', 'visitor_address', 'visitor_email', 'visitor_visiting_to', 'visitor_relationship', 'visitor_proof_id_path'];
    foreach ($textify as $col) {
        if (!isset($types[$col])) {
            continue;
        }
        $t = strtolower($types[$col]);
        if (strpos($t, 'text') !== false) {
            continue;
        }
        try {
            $pdo->exec("ALTER TABLE security_events MODIFY COLUMN {$col} TEXT NULL");
        } catch (PDOException $e) {
            // ignore
        }
    }
    if (isset($types['visitor_date_of_birth']) && stripos($types['visitor_date_of_birth'], 'date') !== false) {
        try {
            $pdo->exec('ALTER TABLE security_events MODIFY COLUMN visitor_date_of_birth VARCHAR(200) NULL');
        } catch (PDOException $e) {
            // ignore
        }
    }
}

/**
 * Add "Anomaly Detected" to event_type on existing MySQL installs (CREATE TABLE only runs for new DBs).
 */
function ensure_security_events_event_type_enum(PDO $pdo): void
{
    try {
        $row = $pdo->query("SHOW COLUMNS FROM security_events LIKE 'event_type'")->fetch(PDO::FETCH_ASSOC);
        if (!$row || empty($row['Type'])) {
            return;
        }
        if (strpos(strtolower((string) $row['Type']), 'anomaly') !== false) {
            return;
        }
        $pdo->exec(
            "ALTER TABLE security_events MODIFY COLUMN event_type ENUM('Authorized','Unauthorized','Anomaly Detected') NOT NULL DEFAULT 'Authorized'"
        );
    } catch (PDOException $e) {
        // ignore (e.g. non-MySQL)
    }
}

function ensure_pending_security_event_type_enum(PDO $pdo): void
{
    try {
        $row = $pdo->query("SHOW COLUMNS FROM pending_security_registration LIKE 'event_type'")->fetch(PDO::FETCH_ASSOC);
        if (!$row || empty($row['Type'])) {
            return;
        }
        if (strpos(strtolower((string) $row['Type']), 'anomaly') !== false) {
            return;
        }
        $pdo->exec(
            "ALTER TABLE pending_security_registration MODIFY COLUMN event_type ENUM('Authorized','Unauthorized','Anomaly Detected') NOT NULL"
        );
    } catch (PDOException $e) {
        // ignore
    }
}

/**
 * Desk form saves here until the physical RFID scan at the turnstile creates the security_events row.
 */
function ensure_pending_security_registration_table(PDO $pdo): void {
    $pdo->exec("CREATE TABLE IF NOT EXISTS pending_security_registration (
        uid VARCHAR(64) PRIMARY KEY,
        event_type ENUM('Authorized','Unauthorized','Anomaly Detected') NOT NULL,
        authorization_level VARCHAR(50) NULL,
        name VARCHAR(255) NULL,
        badge_number VARCHAR(50) NULL,
        message TEXT NULL,
        visitor_contact_no TEXT NULL,
        visitor_date_of_birth VARCHAR(200) NULL,
        visitor_address TEXT NULL,
        visitor_email TEXT NULL,
        visitor_visiting_to TEXT NULL,
        visitor_relationship TEXT NULL,
        visitor_proof_id_path TEXT NULL,
        privacy_consent_at DATETIME NULL DEFAULT NULL,
        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
    ensure_pending_security_registration_columns($pdo);
    ensure_pending_security_event_type_enum($pdo);
}

/**
 * Older installs may predate visitor columns or use VARCHARs too short for ENC1: ciphertext.
 */
function ensure_pending_security_registration_columns(PDO $pdo): void {
    try {
        $cols = $pdo->query('SHOW COLUMNS FROM pending_security_registration')->fetchAll(PDO::FETCH_ASSOC);
    } catch (PDOException $e) {
        return;
    }
    if ($cols === []) {
        return;
    }
    $names = array_column($cols, 'Field');
    $add = function (string $col, string $sql) use ($pdo, &$names): void {
        if (in_array($col, $names, true)) {
            return;
        }
        try {
            $pdo->exec($sql);
            $names[] = $col;
        } catch (PDOException $e) {
            // ignore
        }
    };
    $add('visitor_contact_no', 'ALTER TABLE pending_security_registration ADD COLUMN visitor_contact_no TEXT NULL');
    $add('visitor_date_of_birth', 'ALTER TABLE pending_security_registration ADD COLUMN visitor_date_of_birth VARCHAR(200) NULL');
    $add('visitor_address', 'ALTER TABLE pending_security_registration ADD COLUMN visitor_address TEXT NULL');
    $add('visitor_email', 'ALTER TABLE pending_security_registration ADD COLUMN visitor_email TEXT NULL');
    $add('visitor_visiting_to', 'ALTER TABLE pending_security_registration ADD COLUMN visitor_visiting_to TEXT NULL');
    $add('visitor_relationship', 'ALTER TABLE pending_security_registration ADD COLUMN visitor_relationship TEXT NULL');
    $add('visitor_proof_id_path', 'ALTER TABLE pending_security_registration ADD COLUMN visitor_proof_id_path TEXT NULL');
    $add('privacy_consent_at', 'ALTER TABLE pending_security_registration ADD COLUMN privacy_consent_at DATETIME NULL DEFAULT NULL');

    try {
        $cols2 = $pdo->query('SHOW COLUMNS FROM pending_security_registration')->fetchAll(PDO::FETCH_ASSOC);
    } catch (PDOException $e) {
        return;
    }
    $types = [];
    foreach ($cols2 as $c) {
        $types[$c['Field']] = $c['Type'];
    }
    foreach (['visitor_contact_no', 'visitor_address', 'visitor_email', 'visitor_visiting_to', 'visitor_relationship', 'visitor_proof_id_path'] as $col) {
        if (!isset($types[$col])) {
            continue;
        }
        $t = strtolower((string) $types[$col]);
        if (strpos($t, 'text') !== false) {
            continue;
        }
        try {
            $pdo->exec("ALTER TABLE pending_security_registration MODIFY COLUMN {$col} TEXT NULL");
        } catch (PDOException $e) {
            // ignore
        }
    }
    if (isset($types['visitor_date_of_birth']) && stripos((string) $types['visitor_date_of_birth'], 'date') !== false) {
        try {
            $pdo->exec('ALTER TABLE pending_security_registration MODIFY COLUMN visitor_date_of_birth VARCHAR(200) NULL');
        } catch (PDOException $e) {
            // ignore
        }
    }
}

function create_dashboard_users_table(PDO $pdo): void {
    $pdo->exec("CREATE TABLE IF NOT EXISTS dashboard_users (
        id INT AUTO_INCREMENT PRIMARY KEY,
        name VARCHAR(255) NOT NULL,
        position VARCHAR(120) NOT NULL,
        badge_number VARCHAR(50) NOT NULL UNIQUE,
        password_hash VARCHAR(255) NOT NULL,
        role ENUM('superadmin', 'admin', 'user') DEFAULT 'user',
        status ENUM('pending', 'approved', 'rejected') DEFAULT 'pending',
        approved_by INT NULL,
        approved_at DATETIME NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        INDEX idx_status (status),
        INDEX idx_role (role)
    )");

    ensure_dashboard_users_columns($pdo);
}

/** IT / management: superadmin or admin (custodian facility = user only). */
function sentricell_role_is_staff(string $role): bool
{
    return $role === 'superadmin' || $role === 'admin';
}

function sentricell_role_is_superadmin(string $role): bool
{
    return $role === 'superadmin';
}

/**
 * Days of security_events visible to admin/user (superadmin = unlimited via scope helper).
 * Mirrors common CAD/RMS practice: operational online window; full archive for system owner / records.
 * Override: define MAKASECURECELL_STAFF_HISTORY_RETENTION_DAYS in config.php, or env SENTRICELL_STAFF_HISTORY_RETENTION_DAYS / MAKASECURECELL_STAFF_HISTORY_RETENTION_DAYS (0 = no limit for staff).
 */
function sentricell_staff_history_retention_days(): int
{
    if (defined('MAKASECURECELL_STAFF_HISTORY_RETENTION_DAYS')) {
        return max(0, (int) MAKASECURECELL_STAFF_HISTORY_RETENTION_DAYS);
    }
    $e = getenv('SENTRICELL_STAFF_HISTORY_RETENTION_DAYS');
    if ($e === false || $e === '') {
        $e = getenv('MAKASECURECELL_STAFF_HISTORY_RETENTION_DAYS');
    }
    if ($e !== false && $e !== '') {
        return max(0, (int) $e);
    }

    return 90;
}

/**
 * @return array{0: string, 1: array} SQL fragment (empty or " AND timestamp >= ?") and bound params
 */
function sentricell_security_events_history_scope(string $role): array
{
    if (sentricell_role_is_superadmin($role)) {
        return ['', []];
    }
    $days = sentricell_staff_history_retention_days();
    if ($days <= 0) {
        return ['', []];
    }
    $cutoff = date('Y-m-d H:i:s', strtotime('-' . $days . ' days'));

    return [' AND timestamp >= ?', [$cutoff]];
}

function sentricell_security_event_accessible_by_role(PDO $pdo, int $eventId, string $role): bool
{
    if ($eventId <= 0) {
        return false;
    }
    [$frag, $params] = sentricell_security_events_history_scope($role);
    $stmt = $pdo->prepare('SELECT 1 FROM security_events WHERE id = ?' . $frag . ' LIMIT 1');
    $stmt->execute(array_merge([$eventId], $params));

    return (bool) $stmt->fetchColumn();
}

function sentricell_count_approved_superadmins(PDO $pdo): int
{
    return (int) $pdo->query("SELECT COUNT(*) FROM dashboard_users WHERE role = 'superadmin' AND status = 'approved'")->fetchColumn();
}

/** Approved superadmins other than $exceptUserId (for “last superadmin” checks). */
function sentricell_count_approved_superadmins_except(PDO $pdo, int $exceptUserId): int
{
    $stmt = $pdo->prepare('SELECT COUNT(*) FROM dashboard_users WHERE role = \'superadmin\' AND status = \'approved\' AND id != ?');
    $stmt->execute([$exceptUserId]);

    return (int) $stmt->fetchColumn();
}

/**
 * Migrate legacy role ENUM (admin/user) to superadmin/admin/user; map admin → superadmin.
 */
function ensure_dashboard_users_role_enum(PDO $pdo): void
{
    $row = $pdo->query("SHOW COLUMNS FROM dashboard_users LIKE 'role'")->fetch(PDO::FETCH_ASSOC);
    if ($row === false) {
        return;
    }
    $type = strtolower((string) ($row['Type'] ?? ''));
    if (str_contains($type, 'superadmin')) {
        return;
    }
    try {
        $pdo->exec('ALTER TABLE dashboard_users MODIFY COLUMN role VARCHAR(32) NOT NULL DEFAULT \'user\'');
        $pdo->exec('UPDATE dashboard_users SET role = \'superadmin\' WHERE role = \'admin\'');
        $pdo->exec("ALTER TABLE dashboard_users MODIFY COLUMN role ENUM('superadmin', 'admin', 'user') NOT NULL DEFAULT 'user'");
    } catch (PDOException $e) {
        // ignore if concurrent migration or permissions
    }
}

function create_visitor_logs_table(PDO $pdo): void {
    $pdo->exec("CREATE TABLE IF NOT EXISTS visitor_logs (
        id INT AUTO_INCREMENT PRIMARY KEY,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        created_by_user_id INT NULL,

        visitor_full_name VARCHAR(255) NOT NULL,
        visitor_date_of_birth DATE NOT NULL,
        visitor_address VARCHAR(255) NOT NULL,
        visitor_phone VARCHAR(50) NOT NULL,
        visitor_email VARCHAR(255) NULL,
        visitor_id_number VARCHAR(80) NOT NULL,
        relationship_to_detainee VARCHAR(80) NOT NULL,

        detainee_full_name VARCHAR(255) NOT NULL,
        detainee_id_number VARCHAR(80) NOT NULL
    )");
}

function create_monitoring_logs_table(PDO $pdo): void {
    $pdo->exec("CREATE TABLE IF NOT EXISTS monitoring_logs (
        id INT AUTO_INCREMENT PRIMARY KEY,
        occurred_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        created_by_user_id INT NULL,
        source VARCHAR(30) NOT NULL DEFAULT 'manual',
        log_kind ENUM('PERSONNEL','VISITOR','SENSOR') NOT NULL,

        event_type VARCHAR(50) NULL,
        authorization_level VARCHAR(50) NULL,
        in_out ENUM('In','Out') NULL,
        uid VARCHAR(64) NULL,

        name VARCHAR(255) NULL,
        badge_number VARCHAR(50) NULL,
        message TEXT NULL,

        visitor_date_of_birth DATE NULL,
        visitor_address VARCHAR(255) NULL,
        visitor_phone VARCHAR(50) NULL,
        visitor_email VARCHAR(255) NULL,
        visitor_id_number VARCHAR(80) NULL,
        relationship_to_detainee VARCHAR(80) NULL,

        detainee_full_name VARCHAR(255) NULL,
        detainee_id_number VARCHAR(80) NULL,

        INDEX idx_occurred_at (occurred_at),
        INDEX idx_kind (log_kind),
        INDEX idx_uid (uid),
        INDEX idx_badge (badge_number)
    )");
}

function ensure_dashboard_users_columns(PDO $pdo): void {
    $columns = $pdo->query("SHOW COLUMNS FROM dashboard_users")->fetchAll(PDO::FETCH_COLUMN, 0);

    if (!in_array('email', $columns, true)) {
        $pdo->exec("ALTER TABLE dashboard_users ADD COLUMN email VARCHAR(255) NULL AFTER badge_number");
        $pdo->exec("ALTER TABLE dashboard_users ADD UNIQUE INDEX idx_email (email)");
    }
    if (!in_array('google_sub', $columns, true)) {
        $pdo->exec("ALTER TABLE dashboard_users ADD COLUMN google_sub VARCHAR(255) NULL AFTER email");
        $pdo->exec("ALTER TABLE dashboard_users ADD UNIQUE INDEX idx_google_sub (google_sub)");
    }
    if (!in_array('auth_provider', $columns, true)) {
        $pdo->exec("ALTER TABLE dashboard_users ADD COLUMN auth_provider VARCHAR(30) NOT NULL DEFAULT 'local' AFTER password_hash");
        $pdo->exec("ALTER TABLE dashboard_users ADD INDEX idx_auth_provider (auth_provider)");
    }
    if (!in_array('eula_accepted_at', $columns, true)) {
        try {
            $pdo->exec('ALTER TABLE dashboard_users ADD COLUMN eula_accepted_at DATETIME NULL DEFAULT NULL');
        } catch (PDOException $e) {
            // ignore duplicate / lock
        }
    }
    if (!in_array('privacy_accepted_at', $columns, true)) {
        try {
            $pdo->exec('ALTER TABLE dashboard_users ADD COLUMN privacy_accepted_at DATETIME NULL DEFAULT NULL AFTER eula_accepted_at');
        } catch (PDOException $e) {
            try {
                $pdo->exec('ALTER TABLE dashboard_users ADD COLUMN privacy_accepted_at DATETIME NULL DEFAULT NULL');
            } catch (PDOException $e2) {
                // ignore
            }
        }
    }
    if (!in_array('terms_accepted_at', $columns, true)) {
        try {
            $pdo->exec('ALTER TABLE dashboard_users ADD COLUMN terms_accepted_at DATETIME NULL DEFAULT NULL AFTER privacy_accepted_at');
        } catch (PDOException $e) {
            try {
                $pdo->exec('ALTER TABLE dashboard_users ADD COLUMN terms_accepted_at DATETIME NULL DEFAULT NULL');
            } catch (PDOException $e2) {
                // ignore
            }
        }
    }

    ensure_dashboard_users_role_enum($pdo);

    try {
        $pdo->exec(
            'UPDATE dashboard_users SET privacy_accepted_at = eula_accepted_at
             WHERE privacy_accepted_at IS NULL AND eula_accepted_at IS NOT NULL'
        );
        $pdo->exec(
            "UPDATE dashboard_users SET terms_accepted_at = eula_accepted_at
             WHERE terms_accepted_at IS NULL AND eula_accepted_at IS NOT NULL
             AND role IN ('superadmin','admin')"
        );
    } catch (PDOException $e) {
        // ignore
    }
}

/**
 * Gmail API digest settings (singleton row id=1). Refresh token encrypted with SENTRICELL_ENC_KEY_B64 when set.
 */
function ensure_sentricell_mail_digest_table(PDO $pdo): void
{
    $pdo->exec("CREATE TABLE IF NOT EXISTS sentricell_mail_digest (
        id TINYINT UNSIGNED NOT NULL PRIMARY KEY DEFAULT 1,
        gmail_refresh_token_enc TEXT NULL,
        gmail_sender_email VARCHAR(255) NULL,
        recipient_emails TEXT NULL,
        digest_interval_minutes INT UNSIGNED NOT NULL DEFAULT 60,
        enabled TINYINT(1) NOT NULL DEFAULT 0,
        last_digest_sent_at DATETIME NULL,
        last_event_id_cursor BIGINT UNSIGNED NOT NULL DEFAULT 0,
        updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
    $n = (int) $pdo->query('SELECT COUNT(*) FROM sentricell_mail_digest')->fetchColumn();
    if ($n === 0) {
        $pdo->exec('INSERT INTO sentricell_mail_digest (id) VALUES (1)');
    }
}

/**
 * Last-seen timestamps for gate hardware (updated by rfid_receive.php / motion_receive.php).
 */
function ensure_sentricell_device_last_seen_table(PDO $pdo): void
{
    $pdo->exec("CREATE TABLE IF NOT EXISTS sentricell_device_last_seen (
        channel VARCHAR(64) NOT NULL PRIMARY KEY,
        last_seen_at DATETIME NOT NULL,
        last_note VARCHAR(255) NULL,
        updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
}

/** Record device activity (channel: alnum + underscore, max 64). */
function sentricell_device_touch(PDO $pdo, string $channel, ?string $note = null): void
{
    $channel = strtolower(preg_replace('/[^a-z0-9_]/', '', $channel));
    $channel = substr($channel, 0, 64);
    if ($channel === '') {
        return;
    }
    $note = $note !== null && $note !== '' ? substr($note, 0, 255) : null;
    try {
        if ($note !== null) {
            $st = $pdo->prepare(
                'INSERT INTO sentricell_device_last_seen (channel, last_seen_at, last_note) VALUES (?, NOW(), ?)
                 ON DUPLICATE KEY UPDATE last_seen_at = NOW(), last_note = ?'
            );
            $st->execute([$channel, $note, $note]);
        } else {
            $st = $pdo->prepare(
                'INSERT INTO sentricell_device_last_seen (channel, last_seen_at) VALUES (?, NOW())
                 ON DUPLICATE KEY UPDATE last_seen_at = NOW()'
            );
            $st->execute([$channel]);
        }
    } catch (PDOException $e) {
        // ignore — receive endpoints must stay responsive
    }
}

function ensure_main_admin(PDO $pdo): void {
    ensure_dashboard_users_role_enum($pdo);
    if (sentricell_count_approved_superadmins($pdo) > 0) {
        return;
    }

    $stmt = $pdo->prepare("SELECT id FROM dashboard_users WHERE badge_number = ? LIMIT 1");
    $stmt->execute(['ADMIN001']);
    $existing = $stmt->fetch(PDO::FETCH_ASSOC);

    $password_hash = password_hash('admin123', PASSWORD_DEFAULT);
    if ($existing) {
        $stmt = $pdo->prepare("UPDATE dashboard_users
            SET name='Main Admin', position='System Administrator', role='superadmin', status='approved', password_hash=?, approved_at=NOW()
            WHERE id=?");
        $stmt->execute([$password_hash, $existing['id']]);
    } else {
        $stmt = $pdo->prepare("INSERT INTO dashboard_users (name, position, badge_number, password_hash, role, status, approved_at)
            VALUES (?, ?, ?, ?, 'superadmin', 'approved', NOW())");
        $stmt->execute(['Main Admin', 'System Administrator', 'ADMIN001', $password_hash]);
    }
}

function fetch_json_url(string $url): ?array {
    $response_body = null;

    if (function_exists('curl_init')) {
        $ch = curl_init($url);
        curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
        curl_setopt($ch, CURLOPT_TIMEOUT, 8);
        $response_body = curl_exec($ch);
        curl_close($ch);
    } else {
        $context = stream_context_create([
            'http' => ['timeout' => 8]
        ]);
        $response_body = @file_get_contents($url, false, $context);
    }

    if (!$response_body) {
        return null;
    }

    $decoded = json_decode($response_body, true);
    return is_array($decoded) ? $decoded : null;
}

function verify_google_id_token(string $id_token, string $expected_client_id): ?array {
    if ($id_token === '' || $expected_client_id === '') {
        return null;
    }

    $url = 'https://oauth2.googleapis.com/tokeninfo?id_token=' . urlencode($id_token);
    $payload = fetch_json_url($url);
    if (!$payload) {
        return null;
    }

    $aud = $payload['aud'] ?? '';
    $sub = $payload['sub'] ?? '';
    $email = $payload['email'] ?? '';
    $email_verified = $payload['email_verified'] ?? 'false';
    $exp = isset($payload['exp']) ? (int) $payload['exp'] : 0;

    if ($aud !== $expected_client_id) {
        return null;
    }
    if ($sub === '' || $email === '' || $email_verified !== 'true') {
        return null;
    }
    if ($exp > 0 && $exp < time()) {
        return null;
    }

    return [
        'sub' => $sub,
        'email' => $email,
        'name' => $payload['name'] ?? $email,
        'given_name' => $payload['given_name'] ?? '',
        'family_name' => $payload['family_name'] ?? ''
    ];
}

/**
 * Whitelist for physical RFID scans (used by rfid_receive.php). Not the same as security_events rows.
 */
function ensure_authorized_rfid_cards_table(PDO $pdo): void {
    try {
        $pdo->query('SELECT 1 FROM authorized_rfid_cards LIMIT 1');
    } catch (PDOException $e) {
        if ($e->getCode() == '42S02') {
            $pdo->exec("CREATE TABLE IF NOT EXISTS authorized_rfid_cards (
                id INT AUTO_INCREMENT PRIMARY KEY,
                uid VARCHAR(64) UNIQUE NOT NULL,
                name VARCHAR(255) NOT NULL,
                badge_number VARCHAR(50),
                authorization_level VARCHAR(50) NOT NULL,
                is_active TINYINT(1) DEFAULT 1,
                privacy_consent_at DATETIME NULL DEFAULT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                INDEX idx_uid (uid)
            )");
        }
    }
    try {
        $cols = $pdo->query('SHOW COLUMNS FROM authorized_rfid_cards')->fetchAll(PDO::FETCH_COLUMN, 0);
        if (is_array($cols) && !in_array('privacy_consent_at', $cols, true)) {
            $pdo->exec('ALTER TABLE authorized_rfid_cards ADD COLUMN privacy_consent_at DATETIME NULL DEFAULT NULL');
        }
    } catch (PDOException $e) {
        // ignore
    }
}

/**
 * Mirror dashboard log changes into authorized_rfid_cards (used by rfid_receive.php for physical scans).
 * Personnel + visitors: Authorized → upsert and activate. Unauthorized → deactivate that UID at the gate.
 */
function sync_authorized_rfid_whitelist_from_dashboard(
    PDO $pdo,
    string $event_type,
    ?string $uid_raw,
    string $name,
    ?string $badge_number,
    string $authorization_level,
    bool $is_visitor,
    bool $record_privacy_consent_at = false
): void {
    if ($uid_raw === null || $uid_raw === '') {
        return;
    }
    $uid = strtoupper(preg_replace('/[^a-fA-F0-9]/', '', $uid_raw));
    if ($uid === '' || strlen($uid) < 4) {
        return;
    }
    ensure_authorized_rfid_cards_table($pdo);

    if ($is_visitor) {
        if (strcasecmp($event_type, 'Unauthorized') === 0) {
            $stmt = $pdo->prepare('UPDATE authorized_rfid_cards SET is_active = 0 WHERE uid = ?');
            $stmt->execute([$uid]);
            return;
        }
        if (strcasecmp($event_type, 'Authorized') !== 0) {
            return;
        }
        $name = trim($name);
        if ($name === '') {
            $name = 'Visitor';
        }
        $pcVal = $record_privacy_consent_at ? date('Y-m-d H:i:s') : null;
        $stmt = $pdo->prepare(
            'INSERT INTO authorized_rfid_cards (uid, name, badge_number, authorization_level, is_active, privacy_consent_at)
             VALUES (?,?,?,?,1,?)
             ON DUPLICATE KEY UPDATE
               name = VALUES(name),
               badge_number = VALUES(badge_number),
               authorization_level = VALUES(authorization_level),
               is_active = 1,
               privacy_consent_at = COALESCE(authorized_rfid_cards.privacy_consent_at, VALUES(privacy_consent_at))'
        );
        $stmt->execute([$uid, $name, $badge_number ?: null, 'Visitor', $pcVal]);
        return;
    }

    if (strcasecmp($event_type, 'Unauthorized') === 0) {
        $stmt = $pdo->prepare('UPDATE authorized_rfid_cards SET is_active = 0 WHERE uid = ?');
        $stmt->execute([$uid]);
        return;
    }

    if (strcasecmp($event_type, 'Authorized') !== 0) {
        return;
    }

    $name = trim($name);
    if ($name === '') {
        return;
    }
    $authorization_level = trim($authorization_level);
    if ($authorization_level === '') {
        return;
    }
    $pcVal = $record_privacy_consent_at ? date('Y-m-d H:i:s') : null;
    $stmt = $pdo->prepare(
        'INSERT INTO authorized_rfid_cards (uid, name, badge_number, authorization_level, is_active, privacy_consent_at)
         VALUES (?,?,?,?,1,?)
         ON DUPLICATE KEY UPDATE
           name = VALUES(name),
           badge_number = VALUES(badge_number),
           authorization_level = VALUES(authorization_level),
           is_active = 1,
           privacy_consent_at = COALESCE(authorized_rfid_cards.privacy_consent_at, VALUES(privacy_consent_at))'
    );
    $stmt->execute([$uid, $name, $badge_number ?: null, $authorization_level, $pcVal]);
}

/**
 * Fixed PER-xxx / VIS-xxx slots linked to scanned UHF EPC (hex). Used by dashboard log + rfid_registry.php.
 */
function ensure_rfid_tag_registry_tables(PDO $pdo): void {
    $pdo->exec("CREATE TABLE IF NOT EXISTS rfid_tag_slots (
        tag_code VARCHAR(20) PRIMARY KEY,
        tag_kind ENUM('personnel','visitor') NOT NULL,
        uid_hex VARCHAR(64) NULL,
        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
        UNIQUE KEY uq_uid_hex (uid_hex)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");

    $pdo->exec("CREATE TABLE IF NOT EXISTS rfid_scan_pool (
        id INT AUTO_INCREMENT PRIMARY KEY,
        uid_hex VARCHAR(64) NOT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        UNIQUE KEY uq_pool_uid (uid_hex)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");

    for ($i = 1; $i <= 5; $i++) {
        $code = sprintf('PER-%03d', $i);
        $pdo->prepare("INSERT IGNORE INTO rfid_tag_slots (tag_code, tag_kind, uid_hex) VALUES (?, 'personnel', NULL)")
            ->execute([$code]);
    }
    for ($i = 1; $i <= 5; $i++) {
        $code = sprintf('VIS-%03d', $i);
        $pdo->prepare("INSERT IGNORE INTO rfid_tag_slots (tag_code, tag_kind, uid_hex) VALUES (?, 'visitor', NULL)")
            ->execute([$code]);
    }
}

/**
 * Clear a registry slot and put its UID into the scan pool for reassignment.
 * Security event rows are unchanged — only rfid_tag_slots / rfid_scan_pool are updated.
 */
function sentricell_return_rfid_slot_uid_to_pool(PDO $pdo, string $tag_code): bool {
    ensure_rfid_tag_registry_tables($pdo);
    $tag_code = preg_replace('/[^A-Z0-9\-]/', '', strtoupper($tag_code));
    if ($tag_code === '') {
        return false;
    }
    $stmt = $pdo->prepare('SELECT uid_hex FROM rfid_tag_slots WHERE tag_code = ? LIMIT 1');
    $stmt->execute([$tag_code]);
    $row = $stmt->fetch(PDO::FETCH_ASSOC);
    $uid = isset($row['uid_hex']) ? sentricell_normalize_rfid_uid((string) $row['uid_hex']) : '';
    if ($uid === '' || strlen($uid) < 4) {
        return false;
    }
    $pdo->prepare('INSERT IGNORE INTO rfid_scan_pool (uid_hex) VALUES (?)')->execute([$uid]);
    $pdo->prepare('UPDATE rfid_tag_slots SET uid_hex = NULL WHERE tag_code = ?')->execute([$tag_code]);
    return true;
}

/**
 * Manual "return to pool" is allowed only when the latest security_events row for this UID
 * is Authorized and Out (card holder not currently checked in).
 */
function sentricell_rfid_eligible_for_manual_pool_return(PDO $pdo, string $uid_hex_raw): bool {
    $uid = sentricell_normalize_rfid_uid($uid_hex_raw);
    if ($uid === '' || strlen($uid) < 4) {
        return false;
    }
    try {
        $pdo->query('SELECT 1 FROM security_events LIMIT 1');
    } catch (PDOException $e) {
        return false;
    }
    $stmt = $pdo->prepare('SELECT event_type, in_out FROM security_events WHERE uid = ? ORDER BY timestamp DESC LIMIT 1');
    $stmt->execute([$uid]);
    $row = $stmt->fetch(PDO::FETCH_ASSOC);
    if (!$row) {
        return false;
    }
    $et = trim((string) ($row['event_type'] ?? ''));
    $io = trim((string) ($row['in_out'] ?? ''));
    return strcasecmp($et, 'Authorized') === 0 && strcasecmp($io, 'Out') === 0;
}

/**
 * Validates manual pool-return rules, then clears the slot and adds UID to the scan pool.
 *
 * @throws RuntimeException
 */
function sentricell_manual_return_slot_to_pool(PDO $pdo, string $tag_code_raw): void {
    ensure_rfid_tag_registry_tables($pdo);
    $tag_code = preg_replace('/[^A-Z0-9\-]/', '', strtoupper($tag_code_raw));
    if ($tag_code === '') {
        throw new RuntimeException('Invalid tag code.');
    }
    $stmt = $pdo->prepare('SELECT uid_hex FROM rfid_tag_slots WHERE tag_code = ? LIMIT 1');
    $stmt->execute([$tag_code]);
    $row = $stmt->fetch(PDO::FETCH_ASSOC);
    $uid = isset($row['uid_hex']) ? sentricell_normalize_rfid_uid((string) $row['uid_hex']) : '';
    if ($uid === '' || strlen($uid) < 4) {
        throw new RuntimeException('This slot has no UID assigned.');
    }
    if (!sentricell_rfid_eligible_for_manual_pool_return($pdo, $uid)) {
        throw new RuntimeException('Remove & return to pool is only allowed when the latest security log for this UID is Authorized and Out.');
    }
    sentricell_return_rfid_slot_uid_to_pool($pdo, $tag_code);
}

/**
 * Desk "Card Returned" after visitor is Out: deactivate gate whitelist, remove desk pre-registration row,
 * and stamp this visit's log rows (same UID + visitor name up to this event) with visitor_card_returned_at
 * so later reuse of the tag does not change historical "Returned" in the table.
 *
 * @throws RuntimeException
 */
function sentricell_visitor_card_returned(PDO $pdo, string $uid_raw, int $event_id, string $requesting_user_role): void {
    if ($event_id <= 0) {
        throw new RuntimeException('Invalid log entry.');
    }
    if (!sentricell_security_event_accessible_by_role($pdo, $event_id, $requesting_user_role)) {
        throw new RuntimeException('Log entry not found or outside your access period.');
    }
    $uid = sentricell_normalize_rfid_uid($uid_raw);
    if ($uid === '' || strlen($uid) < 4) {
        throw new RuntimeException('Invalid RFID UID.');
    }
    if (!sentricell_rfid_eligible_for_manual_pool_return($pdo, $uid)) {
        throw new RuntimeException('Card return is only allowed when the latest log for this UID is Authorized and Out.');
    }
    $stmt = $pdo->prepare('SELECT id, uid, timestamp, in_out, event_type, authorization_level, name FROM security_events WHERE id = ? LIMIT 1');
    $stmt->execute([$event_id]);
    $ev = $stmt->fetch(PDO::FETCH_ASSOC);
    if (!$ev) {
        throw new RuntimeException('Log entry not found.');
    }
    $ev_uid = sentricell_normalize_rfid_uid((string) ($ev['uid'] ?? ''));
    if ($ev_uid !== $uid) {
        throw new RuntimeException('Log entry does not match this RFID.');
    }
    $stmt = $pdo->prepare('SELECT id FROM security_events WHERE uid = ? ORDER BY timestamp DESC, id DESC LIMIT 1');
    $stmt->execute([$uid]);
    $latest_id = (int) $stmt->fetchColumn();
    if ($latest_id !== $event_id) {
        throw new RuntimeException('Use Card Returned on the latest log line for this RFID (current visit).');
    }
    if (trim((string) ($ev['in_out'] ?? '')) !== 'Out' || strcasecmp(trim((string) ($ev['event_type'] ?? '')), 'Authorized') !== 0) {
        throw new RuntimeException('Card return applies only to Authorized Out events.');
    }
    $lev = trim((string) ($ev['authorization_level'] ?? ''));
    if ($lev !== '' && strcasecmp($lev, 'Visitor') !== 0) {
        throw new RuntimeException('Card return applies only to visitor visits.');
    }
    $stSlot = $pdo->prepare('SELECT tag_code, tag_kind FROM rfid_tag_slots WHERE uid_hex = ? LIMIT 1');
    $stSlot->execute([$uid]);
    $slot = $stSlot->fetch(PDO::FETCH_ASSOC);
    if ($lev === '') {
        if ($slot && ($slot['tag_kind'] ?? '') === 'visitor') {
            // latest row has no level stored; registry says visitor — OK
        } elseif ($slot && ($slot['tag_kind'] ?? '') === 'personnel') {
            throw new RuntimeException('Card return applies only to visitor visits.');
        } else {
            ensure_authorized_rfid_cards_table($pdo);
            $stW = $pdo->prepare("SELECT authorization_level FROM authorized_rfid_cards WHERE uid = ? AND is_active = 1 LIMIT 1");
            $stW->execute([$uid]);
            $wlev = trim((string) ($stW->fetchColumn() ?: ''));
            if ($wlev !== '' && strcasecmp($wlev, 'Visitor') !== 0) {
                throw new RuntimeException('Card return applies only to visitor visits.');
            }
        }
    }
    $vn = trim((string) ($ev['name'] ?? ''));
    sync_authorized_rfid_whitelist_from_dashboard(
        $pdo,
        'Unauthorized',
        $uid,
        $vn !== '' ? $vn : 'Visitor',
        null,
        'Visitor',
        true
    );
    ensure_pending_security_registration_table($pdo);
    $pdo->prepare('DELETE FROM pending_security_registration WHERE uid = ?')->execute([$uid]);

    $ts = (string) ($ev['timestamp'] ?? '');
    $visit_name = trim((string) ($ev['name'] ?? ''));
    $upd = $pdo->prepare(
        'UPDATE security_events SET visitor_card_returned_at = NOW() WHERE uid = ?
         AND TRIM(COALESCE(name, \'\')) = ?
         AND (timestamp < ? OR (timestamp = ? AND id <= ?))
         AND visitor_card_returned_at IS NULL'
    );
    $upd->execute([$uid, $visit_name, $ts, $ts, $event_id]);
}

function sentricell_normalize_rfid_uid(string $raw): string {
    return strtoupper(preg_replace('/[^a-fA-F0-9]/', '', $raw));
}

/**
 * Monitoring log IN/OUT/HOLD column: Unauthorized scans are not a real In/Out cycle — show HOLD (stored in_out kept for device/toggle logic).
 *
 * @return array{label: string, badge_class: string}
 */
function sentricell_display_in_out_for_log(array $event): array {
    $et = trim((string) ($event['event_type'] ?? ''));
    if (strcasecmp($et, 'Unauthorized') === 0 || sentricell_event_type_is_anomaly($et)) {
        return ['label' => 'HOLD', 'badge_class' => 'hold'];
    }
    $io = trim((string) ($event['in_out'] ?? ''));
    if ($io === '') {
        return ['label' => '—', 'badge_class' => 'info'];
    }
    if (strcasecmp($io, 'In') === 0) {
        return ['label' => 'IN', 'badge_class' => 'in'];
    }
    if (strcasecmp($io, 'Out') === 0) {
        return ['label' => 'OUT', 'badge_class' => 'out'];
    }
    return ['label' => strtoupper($io), 'badge_class' => strtolower($io)];
}

/**
 * IN/OUT/HOLD column: pill + circular icon (matches dashboard monitoring style).
 *
 * @param array{label: string, badge_class: string} $io_disp
 */
function sentricell_monitoring_io_badge_html(array $io_disp): string {
    $bc = preg_replace('/[^a-z0-9\-]/', '', strtolower($io_disp['badge_class'] ?? ''));
    if ($bc === '') {
        $bc = 'info';
    }
    $label = (string) ($io_disp['label'] ?? '');
    $svg = '';
    switch ($bc) {
        case 'in':
            $svg = '<svg class="badge-pill-ico" viewBox="0 0 20 20" width="16" height="16" aria-hidden="true"><circle cx="10" cy="10" r="7.25" fill="none" stroke="currentColor" stroke-width="1.35"/><path d="M6.5 10h6M10 7l3 3-3 3" fill="none" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round"/></svg>';
            break;
        case 'out':
            $svg = '<svg class="badge-pill-ico" viewBox="0 0 20 20" width="16" height="16" aria-hidden="true"><circle cx="10" cy="10" r="7.25" fill="none" stroke="currentColor" stroke-width="1.35"/><path d="M13.5 10h-6M10 7L7 10l3 3" fill="none" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round"/></svg>';
            break;
        case 'hold':
            $svg = '<svg class="badge-pill-ico" viewBox="0 0 20 20" width="16" height="16" aria-hidden="true"><circle cx="10" cy="10" r="7.25" fill="none" stroke="currentColor" stroke-width="1.35"/><path d="M8 7.5v5M12 7.5v5" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/></svg>';
            break;
        default:
            $svg = '<svg class="badge-pill-ico" viewBox="0 0 20 20" width="16" height="16" aria-hidden="true"><circle cx="10" cy="10" r="7.25" fill="none" stroke="currentColor" stroke-width="1.25" opacity="0.55"/></svg>';
            break;
    }
    $cls = 'badge badge-' . htmlspecialchars($bc, ENT_QUOTES, 'UTF-8') . ' badge--with-ico';
    return '<span class="' . $cls . '">' . $svg . '<span class="badge-text">' . htmlspecialchars($label, ENT_QUOTES, 'UTF-8') . '</span></span>';
}

/**
 * Monitoring log Type column: Authorized / Unauthorized with circle icons (thin pill style).
 */
function sentricell_monitoring_type_badge_html(string $event_type): string {
    $et = trim($event_type);
    if (strcasecmp($et, 'Authorized') === 0) {
        $svg = '<svg class="badge-pill-ico" viewBox="0 0 20 20" width="16" height="16" aria-hidden="true"><circle cx="10" cy="10" r="7.25" fill="none" stroke="currentColor" stroke-width="1.35"/><path d="M6.2 10.2l2.4 2.4L13.8 7" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/></svg>';
        return '<span class="badge badge-authorized badge--with-ico">' . $svg . '<span class="badge-text">Authorized</span></span>';
    }
    if (strcasecmp($et, 'Unauthorized') === 0) {
        $svg = '<svg class="badge-pill-ico" viewBox="0 0 20 20" width="16" height="16" aria-hidden="true"><circle cx="10" cy="10" r="7.25" fill="none" stroke="currentColor" stroke-width="1.35"/><path d="M7.2 7.2l5.6 5.6M12.8 7.2l-5.6 5.6" fill="none" stroke="currentColor" stroke-width="1.35" stroke-linecap="round"/></svg>';
        return '<span class="badge badge-unauthorized badge--with-ico">' . $svg . '<span class="badge-text">Unauthorized</span></span>';
    }
    if (sentricell_event_type_is_anomaly($et)) {
        $svg = '<svg class="badge-pill-ico" viewBox="0 0 20 20" width="16" height="16" aria-hidden="true"><circle cx="10" cy="10" r="7.25" fill="none" stroke="currentColor" stroke-width="1.35"/><path d="M10 6v3.2l2.2 2.2" fill="none" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round"/><circle cx="10" cy="14.2" r="0.9" fill="currentColor"/></svg>';
        return '<span class="badge badge-anomaly badge--with-ico">' . $svg . '<span class="badge-text">Anomaly</span></span>';
    }
    return '<span class="badge badge-info">' . htmlspecialchars($et !== '' ? $et : '—', ENT_QUOTES, 'UTF-8') . '</span>';
}

/**
 * Monitoring log Card status column: Returned / Not returned with circle icons.
 */
function sentricell_monitoring_card_status_badge_html(string $card_st): string {
    if ($card_st === 'Returned') {
        $svg = '<svg class="badge-pill-ico" viewBox="0 0 20 20" width="16" height="16" aria-hidden="true"><circle cx="10" cy="10" r="7.25" fill="none" stroke="currentColor" stroke-width="1.35"/><path d="M6.2 10.2l2.4 2.4L13.8 7" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/></svg>';
        return '<span class="badge badge-card-returned badge--with-ico">' . $svg . '<span class="badge-text">Returned</span></span>';
    }
    if ($card_st === 'Not returned') {
        $svg = '<svg class="badge-pill-ico" viewBox="0 0 20 20" width="16" height="16" aria-hidden="true"><circle cx="10" cy="10" r="7.25" fill="none" stroke="currentColor" stroke-width="1.35"/><path d="M10 6.5V10h3" fill="none" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round"/></svg>';
        return '<span class="badge badge-card-not-returned badge--with-ico">' . $svg . '<span class="badge-text">Not returned</span></span>';
    }
    return '';
}

/**
 * When authorization_level is empty in DB, infer Visitor vs Personnel from current PER-xxx / VIS-xxx registry mapping (UID → tag_code).
 * Used so Unauthorized physical scans and legacy rows show a consistent Auth Level next to the RFID column.
 * Returns "--" when the UID cannot be mapped to Visitor or Personnel.
 *
 * @param array<string, string> $uid_to_tag_code normalized UID hex → tag_code (e.g. rfid_uid_to_tag_code on dashboard)
 */
function sentricell_infer_auth_level_for_display(?string $stored_level, ?string $uid_hex, array $uid_to_tag_code): string {
    $s = trim((string) ($stored_level ?? ''));
    if ($s !== '') {
        return $s;
    }
    $u = $uid_hex === null || $uid_hex === '' ? '' : sentricell_normalize_rfid_uid((string) $uid_hex);
    if ($u === '' || !isset($uid_to_tag_code[$u])) {
        return '--';
    }
    $code = (string) $uid_to_tag_code[$u];
    if (preg_match('/^VIS-/i', $code)) {
        return 'Visitor';
    }
    if (preg_match('/^PER-/i', $code)) {
        return 'Personnel';
    }
    return '--';
}

/**
 * Edit-sync: other rows with the same RFID are updated only if they match the edited row’s identity before save.
 * Visitors: same name (case-insensitive) and same contact number. Personnel: same name and same badge/slot code.
 *
 * @param array<string, mixed> $a Decrypted row (typically the row being edited, before POST apply)
 * @param array<string, mixed> $b Another decrypted row with the same uid
 */
function sentricell_log_rows_same_identity_for_sync(array $a, array $b, bool $editedRowIsVisitor): bool
{
    $na = trim((string) ($a['name'] ?? ''));
    $nb = trim((string) ($b['name'] ?? ''));
    if ($na === '' || strcasecmp($na, $nb) !== 0) {
        return false;
    }
    if ($editedRowIsVisitor) {
        $ca = trim((string) ($a['visitor_contact_no'] ?? ''));
        $cb = trim((string) ($b['visitor_contact_no'] ?? ''));

        return $ca === $cb;
    }
    $ba = strtoupper(preg_replace('/[^A-Z0-9\-]/', '', (string) ($a['badge_number'] ?? '')));
    $bb = strtoupper(preg_replace('/[^A-Z0-9\-]/', '', (string) ($b['badge_number'] ?? '')));

    return $ba !== '' && $ba === $bb;
}

/**
 * Log form (chips + RFID dropdown): show only registry tags not already used — no active authorized_rfid_cards row and no pending desk prereg for that UID.
 *
 * @param array<int, array<string, mixed>> $rows tag_code + uid_hex from rfid_tag_slots
 * @return array<int, array<string, mixed>>
 */
function sentricell_filter_rfid_tags_available_for_log(PDO $pdo, array $rows): array {
    ensure_authorized_rfid_cards_table($pdo);
    ensure_pending_security_registration_table($pdo);
    $out = [];
    foreach ($rows as $row) {
        $u = sentricell_normalize_rfid_uid((string) ($row['uid_hex'] ?? ''));
        if ($u === '' || strlen($u) < 4) {
            continue;
        }
        $stmt = $pdo->prepare('SELECT 1 FROM authorized_rfid_cards WHERE uid = ? AND is_active = 1 LIMIT 1');
        $stmt->execute([$u]);
        if ($stmt->fetchColumn()) {
            continue;
        }
        $stmt = $pdo->prepare('SELECT 1 FROM pending_security_registration WHERE uid = ? LIMIT 1');
        $stmt->execute([$u]);
        if ($stmt->fetchColumn()) {
            continue;
        }
        $out[] = $row;
    }
    return $out;
}

/**
 * Active whitelist row or pending desk prereg means the visitor RFID is still treated as not returned.
 *
 * @param array<int, string> $normalized_uids
 * @return array{active: array<string, true>, pending: array<string, true>}
 */
function sentricell_visitor_uid_hold_maps(PDO $pdo, array $normalized_uids): array {
    $active = [];
    $pending = [];
    $list = [];
    foreach ($normalized_uids as $u) {
        $n = sentricell_normalize_rfid_uid((string) $u);
        if ($n !== '' && strlen($n) >= 4) {
            $list[$n] = true;
        }
    }
    $keys = array_keys($list);
    if ($keys === []) {
        return ['active' => $active, 'pending' => $pending];
    }
    ensure_authorized_rfid_cards_table($pdo);
    ensure_pending_security_registration_table($pdo);
    $ph = implode(',', array_fill(0, count($keys), '?'));
    $stmt = $pdo->prepare("SELECT uid FROM authorized_rfid_cards WHERE is_active = 1 AND uid IN ($ph)");
    $stmt->execute($keys);
    while ($row = $stmt->fetch(PDO::FETCH_ASSOC)) {
        $active[sentricell_normalize_rfid_uid((string) ($row['uid'] ?? ''))] = true;
    }
    $stmt = $pdo->prepare("SELECT uid FROM pending_security_registration WHERE uid IN ($ph)");
    $stmt->execute($keys);
    while ($row = $stmt->fetch(PDO::FETCH_ASSOC)) {
        $pending[sentricell_normalize_rfid_uid((string) ($row['uid'] ?? ''))] = true;
    }
    return ['active' => $active, 'pending' => $pending];
}

/**
 * Rows with visitor_card_returned_at for UIDs on this page (for peer matching — same card, earlier holder).
 *
 * @param array<int, string> $normalized_uids
 * @return array<int, array<string, mixed>>
 */
function sentricell_visitor_peer_return_stamp_rows(PDO $pdo, array $normalized_uids): array {
    $list = [];
    foreach ($normalized_uids as $u) {
        $n = sentricell_normalize_rfid_uid((string) $u);
        if ($n !== '' && strlen($n) >= 4) {
            $list[$n] = true;
        }
    }
    $keys = array_keys($list);
    if ($keys === []) {
        return [];
    }
    try {
        $pdo->query('SELECT visitor_card_returned_at FROM security_events LIMIT 1');
    } catch (PDOException $e) {
        return [];
    }
    $ph = implode(',', array_fill(0, count($keys), '?'));
    $stmt = $pdo->prepare(
        "SELECT uid, TRIM(COALESCE(name, '')) AS name_norm, `timestamp`, id FROM security_events
         WHERE visitor_card_returned_at IS NOT NULL AND uid IN ($ph)"
    );
    $stmt->execute($keys);
    return $stmt->fetchAll(PDO::FETCH_ASSOC);
}

/**
 * In/Out lines from the same visit may only have the stamp on the Out row; this marks earlier lines as Returned too.
 * Same UID + same visitor name + strictly later stamped row => this row is part of a completed return.
 *
 * @param array<string, mixed> $event_row
 * @param array<int, array<string, mixed>> $stamped_rows from sentricell_visitor_peer_return_stamp_rows()
 */
function sentricell_visitor_row_has_peer_return_stamp(array $event_row, array $stamped_rows): bool {
    $ru = sentricell_normalize_rfid_uid((string) ($event_row['uid'] ?? ''));
    if ($ru === '' || strlen($ru) < 4) {
        return false;
    }
    $rname = trim((string) ($event_row['name'] ?? ''));
    $rts = trim((string) ($event_row['timestamp'] ?? ''));
    $rid = (int) ($event_row['id'] ?? 0);
    foreach ($stamped_rows as $s) {
        $su = sentricell_normalize_rfid_uid((string) ($s['uid'] ?? ''));
        if ($su !== $ru) {
            continue;
        }
        $sn = trim((string) ($s['name_norm'] ?? ''));
        if (strcasecmp($rname, $sn) !== 0) {
            continue;
        }
        $sts = trim((string) ($s['timestamp'] ?? ''));
        $sid = (int) ($s['id'] ?? 0);
        if ($sts > $rts || ($sts === $rts && $sid > $rid)) {
            return true;
        }
    }
    return false;
}

/**
 * Monitoring log "Card status" column: mirrors Auth Level rules — "--" when level is N/A or non-visitor;
 * stamped row or peer-stamp => Returned; else whitelist/pending for the UID (only for rows not already returned).
 *
 * @param array<string, true> $active_uids
 * @param array<string, true> $pending_uids
 * @return 'Returned'|'Not returned'|'--'
 */
function sentricell_visitor_card_status_label(
    string $auth_display,
    string $uid_norm,
    array $active_uids,
    array $pending_uids,
    ?string $row_visitor_card_returned_at = null,
    bool $peer_returned = false
): string {
    $ad = trim($auth_display);
    if ($ad === '' || $ad === '--' || strcasecmp($ad, 'N/A') === 0) {
        return '--';
    }
    if (strcasecmp($ad, 'Visitor') !== 0) {
        return '--';
    }
    $ret = trim((string) ($row_visitor_card_returned_at ?? ''));
    if ($ret !== '') {
        return 'Returned';
    }
    if ($peer_returned) {
        return 'Returned';
    }
    $u = sentricell_normalize_rfid_uid($uid_norm);
    if ($u === '' || strlen($u) < 4) {
        return '--';
    }
    $held = !empty($active_uids[$u]) || !empty($pending_uids[$u]);
    return $held ? 'Not returned' : 'Returned';
}

function generate_google_badge(PDO $pdo, string $google_sub): string {
    $base = 'GOOG-' . strtoupper(substr(preg_replace('/[^a-zA-Z0-9]/', '', $google_sub), 0, 8));
    if ($base === 'GOOG-') {
        $base = 'GOOG-' . strtoupper(substr(md5($google_sub), 0, 8));
    }

    $badge = $base;
    $counter = 1;
    while (true) {
        $stmt = $pdo->prepare("SELECT id FROM dashboard_users WHERE badge_number = ? LIMIT 1");
        $stmt->execute([$badge]);
        if (!$stmt->fetch(PDO::FETCH_ASSOC)) {
            return $badge;
        }
        $badge = $base . '-' . $counter;
        $counter++;
    }
}

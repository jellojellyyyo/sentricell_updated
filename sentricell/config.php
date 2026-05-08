<?php
// Send normal pages to HTTPS before sessions/cookies. Device POSTs stay on HTTP.
// Set env SENTRICELL_ALLOW_HTTP=1 (or legacy MAKASECURECELL_ALLOW_HTTP=1) to disable HTTPS redirect.
$allowHttpEnv = getenv('SENTRICELL_ALLOW_HTTP');
if ($allowHttpEnv === false || $allowHttpEnv === '') {
    $allowHttpEnv = getenv('MAKASECURECELL_ALLOW_HTTP');
}
if (PHP_SAPI !== 'cli' && (string) $allowHttpEnv !== '1') {
    $script = basename((string) ($_SERVER['SCRIPT_FILENAME'] ?? $_SERVER['SCRIPT_NAME'] ?? ''));
    $allowHttpScripts = ['rfid_receive.php', 'motion_receive.php', 'test_connection.php'];
    $onTls = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
        || ((string) ($_SERVER['SERVER_PORT'] ?? '') === '443');
    if (!$onTls && !in_array($script, $allowHttpScripts, true)) {
        $uri = (string) ($_SERVER['REQUEST_URI'] ?? '/');
        if (preg_match('/[\r\n]/', $uri)) {
            $uri = '/';
        }
        $host = (string) ($_SERVER['HTTP_HOST'] ?? 'localhost');
        header('Location: https://' . $host . $uri, true, 301);
        exit;
    }
}

$DB_HOST = '127.0.0.1';
$DB_USER = 'root';
$DB_PASS = ''; // XAMPP default
// Default DB name matches app folder /sentricell/. If upgrading from makasecurecell, rename in MySQL or point $DB_NAME to the old name.
$DB_NAME = 'sentricell';

// Monitoring log: admin/user see the last N days only; superadmin sees full history. Set 0 for no limit (staff).
if (!defined('MAKASECURECELL_STAFF_HISTORY_RETENTION_DAYS')) {
    define('MAKASECURECELL_STAFF_HISTORY_RETENTION_DAYS', 90);
}

// Staff dashboard device row: treat RFID/PIR as "Connected" if last POST within this many seconds (min 120).
if (!defined('SENTRICELL_DEVICE_ONLINE_SEC')) {
    define('SENTRICELL_DEVICE_ONLINE_SEC', 900);
}

$GOOGLE_CLIENT_ID = '595470639875-ujl3ooa8bs0vh8790llklb2t9tmj03sl.apps.googleusercontent.com';
// Gmail digest OAuth: Web client secret. Prefer env GOOGLE_CLIENT_SECRET in production (overrides this value when set).
$GOOGLE_CLIENT_SECRET = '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';
if (getenv('GOOGLE_CLIENT_SECRET') !== false && (string) getenv('GOOGLE_CLIENT_SECRET') !== '') {
    $GOOGLE_CLIENT_SECRET = (string) getenv('GOOGLE_CLIENT_SECRET');
}

// Optional: full public URL (no trailing slash), e.g. https://localhost/sentricell — Gmail OAuth + digest links. Env SENTRICELL_BASE_URL or legacy MAKASECURECELL_BASE_URL.
if (!defined('MAKASECURECELL_BASE_URL')) {
    $bu = getenv('SENTRICELL_BASE_URL');
    if ($bu === false || trim((string) $bu) === '') {
        $bu = getenv('MAKASECURECELL_BASE_URL');
    }
    define('MAKASECURECELL_BASE_URL', $bu !== false ? (string) $bu : '');
}

// Shared secret for HTTPS cron: alert_digest_cron.php?key=... Env SENTRICELL_CRON_SECRET or legacy MAKASECURECELL_CRON_SECRET.
if (!defined('MAKASECURECELL_CRON_SECRET')) {
    $cs = getenv('SENTRICELL_CRON_SECRET');
    if ($cs === false || (string) $cs === '') {
        $cs = getenv('MAKASECURECELL_CRON_SECRET');
    }
    define('MAKASECURECELL_CRON_SECRET', $cs !== false ? (string) $cs : '');
}

// 32-byte AES key, base64 — generate: php -r "echo base64_encode(random_bytes(32));"
// If empty, sensitive columns are stored plaintext (development only).
if (!defined('SENTRICELL_ENC_KEY_B64')) {
    $k = getenv('SENTRICELL_ENC_KEY_B64');
    define('SENTRICELL_ENC_KEY_B64', is_string($k) && $k !== '' ? $k : '');
}

require_once __DIR__ . '/includes/sentricell_crypto.php';

function get_db() {
    global $DB_HOST, $DB_USER, $DB_PASS, $DB_NAME;
    $pdo = new PDO("mysql:host=$DB_HOST;dbname=$DB_NAME;charset=utf8mb4", $DB_USER, $DB_PASS, [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION
    ]);
    return $pdo;
}

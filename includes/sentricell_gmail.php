<?php
/**
 * Gmail API: OAuth token exchange, refresh, send. Digest runner for security_events.
 */
declare(strict_types=1);

require_once __DIR__ . '/sentricell_crypto.php';

/** gmail.send alone does not allow oauth2 userinfo; include email scope for From: address. */
const SENTRICELL_GMAIL_OAUTH_SCOPES = 'https://www.googleapis.com/auth/gmail.send https://www.googleapis.com/auth/userinfo.email';

function sentricell_public_base_url(): string
{
    if (defined('MAKASECURECELL_BASE_URL') && is_string(MAKASECURECELL_BASE_URL) && MAKASECURECELL_BASE_URL !== '') {
        return rtrim(MAKASECURECELL_BASE_URL, '/');
    }
    if (PHP_SAPI === 'cli') {
        return '';
    }
    $isHttps = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
        || ((string) ($_SERVER['SERVER_PORT'] ?? '') === '443');
    $host = (string) ($_SERVER['HTTP_HOST'] ?? 'localhost');
    $script = (string) ($_SERVER['SCRIPT_NAME'] ?? '/');
    $dir = rtrim(str_replace('\\', '/', dirname($script)), '/');

    return ($isHttps ? 'https://' : 'http://') . $host . ($dir !== '' && $dir !== '.' ? $dir : '');
}

function sentricell_gmail_redirect_uri(): string
{
    $base = sentricell_public_base_url();
    if ($base === '') {
        return '';
    }

    return $base . '/gmail_oauth_callback.php';
}

/**
 * @return array<string, mixed>|null
 */
function sentricell_http_post_form(string $url, array $fields): ?array
{
    if (!function_exists('curl_init')) {
        return null;
    }
    $body = http_build_query($fields, '', '&', PHP_QUERY_RFC3986);
    $ch = curl_init($url);
    curl_setopt_array($ch, [
        CURLOPT_POST => true,
        CURLOPT_POSTFIELDS => $body,
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_TIMEOUT => 25,
        CURLOPT_HTTPHEADER => ['Content-Type: application/x-www-form-urlencoded'],
    ]);
    $resp = curl_exec($ch);
    $code = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
    curl_close($ch);
    if ($resp === false || $resp === '') {
        return null;
    }
    $json = json_decode($resp, true);
    if (!is_array($json)) {
        return null;
    }
    if ($code >= 400) {
        $json['_http_status'] = $code;

        return $json;
    }

    return $json;
}

/**
 * @return array<string, mixed>|null
 */
function sentricell_http_get_json(string $url, string $accessToken): ?array
{
    if (function_exists('curl_init')) {
        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT => 15,
            CURLOPT_HTTPHEADER => ['Authorization: Bearer ' . $accessToken],
        ]);
        $resp = curl_exec($ch);
        curl_close($ch);
    } else {
        $ctx = stream_context_create([
            'http' => [
                'header' => "Authorization: Bearer {$accessToken}\r\n",
                'timeout' => 15,
            ],
        ]);
        $resp = @file_get_contents($url, false, $ctx);
    }
    if ($resp === false || $resp === '') {
        return null;
    }
    $json = json_decode($resp, true);

    return is_array($json) ? $json : null;
}

/**
 * @return array<string, mixed>|null token payload or error array with error key
 */
function sentricell_gmail_exchange_code(string $code, string $redirectUri): ?array
{
    global $GOOGLE_CLIENT_ID, $GOOGLE_CLIENT_SECRET;
    $cid = trim((string) ($GOOGLE_CLIENT_ID ?? ''));
    $sec = trim((string) ($GOOGLE_CLIENT_SECRET ?? ''));
    if ($cid === '' || $sec === '' || $code === '' || $redirectUri === '') {
        return null;
    }

    return sentricell_http_post_form('https://oauth2.googleapis.com/token', [
        'code' => $code,
        'client_id' => $cid,
        'client_secret' => $sec,
        'redirect_uri' => $redirectUri,
        'grant_type' => 'authorization_code',
    ]);
}

/**
 * @return array<string, mixed>|null
 */
function sentricell_gmail_refresh_access_token(string $refreshTokenPlain): ?array
{
    global $GOOGLE_CLIENT_ID, $GOOGLE_CLIENT_SECRET;
    $cid = trim((string) ($GOOGLE_CLIENT_ID ?? ''));
    $sec = trim((string) ($GOOGLE_CLIENT_SECRET ?? ''));
    if ($cid === '' || $sec === '' || $refreshTokenPlain === '') {
        return null;
    }

    return sentricell_http_post_form('https://oauth2.googleapis.com/token', [
        'refresh_token' => $refreshTokenPlain,
        'client_id' => $cid,
        'client_secret' => $sec,
        'grant_type' => 'refresh_token',
    ]);
}

function sentricell_gmail_fetch_sender_email(string $accessToken): ?string
{
    $u = sentricell_http_get_json('https://www.googleapis.com/oauth2/v2/userinfo', $accessToken);
    if (is_array($u)) {
        $email = trim((string) ($u['email'] ?? ''));
        if ($email !== '') {
            return $email;
        }
    }
    $p = sentricell_http_get_json('https://gmail.googleapis.com/gmail/v1/users/me/profile', $accessToken);
    if (is_array($p)) {
        $email = trim((string) ($p['emailAddress'] ?? ''));
        if ($email !== '') {
            return $email;
        }
    }

    return null;
}

function sentricell_gmail_base64url_encode(string $raw): string
{
    return rtrim(strtr(base64_encode($raw), '+/', '-_'), '=');
}

/**
 * @param list<string> $toAddresses
 * @return string|null error message or null on success
 */
function sentricell_gmail_send_message(string $accessToken, string $fromEmail, array $toAddresses, string $subject, string $htmlBody, string $textBody): ?string
{
    $toAddresses = array_values(array_filter(array_map('trim', $toAddresses), static fn ($e) => $e !== '' && filter_var($e, FILTER_VALIDATE_EMAIL)));
    if ($toAddresses === []) {
        return 'No valid recipient addresses.';
    }
    $boundary = 'sc_' . bin2hex(random_bytes(12));
    $toHeader = implode(', ', $toAddresses);
    $subEnc = '=?UTF-8?B?' . base64_encode($subject) . '?=';
    $mime = "From: {$fromEmail}\r\n";
    $mime .= "To: {$toHeader}\r\n";
    $mime .= "Subject: {$subEnc}\r\n";
    $mime .= "MIME-Version: 1.0\r\n";
    $mime .= "Content-Type: multipart/alternative; boundary=\"{$boundary}\"\r\n\r\n";
    $mime .= "--{$boundary}\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n{$textBody}\r\n";
    $mime .= "--{$boundary}\r\nContent-Type: text/html; charset=UTF-8\r\n\r\n{$htmlBody}\r\n";
    $mime .= "--{$boundary}--\r\n";

    $raw = sentricell_gmail_base64url_encode($mime);
    $payload = json_encode(['raw' => $raw], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    if ($payload === false) {
        return 'Failed to build message JSON.';
    }

    if (function_exists('curl_init')) {
        $ch = curl_init('https://gmail.googleapis.com/gmail/v1/users/me/messages/send');
        curl_setopt_array($ch, [
            CURLOPT_POST => true,
            CURLOPT_POSTFIELDS => $payload,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT => 25,
            CURLOPT_HTTPHEADER => [
                'Authorization: Bearer ' . $accessToken,
                'Content-Type: application/json',
            ],
        ]);
        $resp = curl_exec($ch);
        $code = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);
    } else {
        return 'cURL is required to send Gmail messages.';
    }
    if ($resp === false) {
        return 'Gmail API request failed.';
    }
    if ($code >= 400) {
        $j = json_decode((string) $resp, true);

        return is_array($j) ? (string) ($j['error']['message'] ?? $resp) : 'Gmail API HTTP ' . $code;
    }

    return null;
}

/**
 * @return array<string, mixed>|null
 */
function sentricell_mail_digest_get(PDO $pdo): ?array
{
    $stmt = $pdo->query('SELECT * FROM sentricell_mail_digest WHERE id = 1 LIMIT 1');
    $row = $stmt->fetch(PDO::FETCH_ASSOC);

    return $row ?: null;
}

/**
 * @param array{recipient_emails?: string, digest_interval_minutes?: int, enabled?: bool} $patch
 */
function sentricell_mail_digest_update(PDO $pdo, array $patch): void
{
    $sets = [];
    $params = [];
    if (array_key_exists('gmail_refresh_token_enc', $patch)) {
        $sets[] = 'gmail_refresh_token_enc = ?';
        $params[] = $patch['gmail_refresh_token_enc'];
    }
    if (array_key_exists('gmail_sender_email', $patch)) {
        $sets[] = 'gmail_sender_email = ?';
        $params[] = $patch['gmail_sender_email'];
    }
    if (array_key_exists('recipient_emails', $patch)) {
        $sets[] = 'recipient_emails = ?';
        $params[] = $patch['recipient_emails'];
    }
    if (array_key_exists('digest_interval_minutes', $patch)) {
        $sets[] = 'digest_interval_minutes = ?';
        $params[] = max(15, min(10080, (int) $patch['digest_interval_minutes']));
    }
    if (array_key_exists('enabled', $patch)) {
        $sets[] = 'enabled = ?';
        $params[] = !empty($patch['enabled']) ? 1 : 0;
    }
    if (array_key_exists('last_digest_sent_at', $patch)) {
        $sets[] = 'last_digest_sent_at = ?';
        $params[] = $patch['last_digest_sent_at'];
    }
    if (array_key_exists('last_event_id_cursor', $patch)) {
        $sets[] = 'last_event_id_cursor = ?';
        $params[] = (int) $patch['last_event_id_cursor'];
    }
    if ($sets === []) {
        return;
    }
    $sql = 'UPDATE sentricell_mail_digest SET ' . implode(', ', $sets) . ' WHERE id = 1';
    $stmt = $pdo->prepare($sql);
    $stmt->execute($params);
}

function sentricell_mail_digest_parse_recipients(string $raw): array
{
    $parts = preg_split('/[\s,;]+/', $raw, -1, PREG_SPLIT_NO_EMPTY);
    if (!is_array($parts)) {
        return [];
    }
    $out = [];
    foreach ($parts as $p) {
        $p = trim((string) $p);
        if ($p !== '' && filter_var($p, FILTER_VALIDATE_EMAIL)) {
            $out[] = $p;
        }
    }

    return array_values(array_unique($out));
}

/**
 * Run digest: send one email if interval elapsed and new security_events since cursor.
 *
 * @return string status message for logs/UI
 */
function sentricell_mail_digest_run(PDO $pdo): string
{
    $row = sentricell_mail_digest_get($pdo);
    if (!$row) {
        return 'mail settings missing';
    }
    if (empty((int) $row['enabled'])) {
        return 'digest disabled';
    }
    $tokEnc = (string) ($row['gmail_refresh_token_enc'] ?? '');
    if ($tokEnc === '') {
        return 'gmail not connected';
    }
    $recipients = sentricell_mail_digest_parse_recipients((string) ($row['recipient_emails'] ?? ''));
    if ($recipients === []) {
        return 'no recipients';
    }
    $sender = trim((string) ($row['gmail_sender_email'] ?? ''));
    if ($sender === '' || !filter_var($sender, FILTER_VALIDATE_EMAIL)) {
        return 'sender email missing';
    }

    $intervalMin = max(15, min(10080, (int) ($row['digest_interval_minutes'] ?? 60)));
    $lastSent = $row['last_digest_sent_at'] ?? null;
    if ($lastSent) {
        $elapsed = time() - strtotime((string) $lastSent);
        if ($elapsed < $intervalMin * 60) {
            return 'interval not reached (' . $intervalMin . ' min)';
        }
    }

    $cursor = (int) ($row['last_event_id_cursor'] ?? 0);
    $stmt = $pdo->prepare(
        'SELECT id, timestamp, event_type, authorization_level, name, in_out, uid, badge_number
         FROM security_events WHERE id > ? ORDER BY id ASC LIMIT 500'
    );
    $stmt->execute([$cursor]);
    $evs = $stmt->fetchAll(PDO::FETCH_ASSOC);
    if ($evs === []) {
        return 'no new events';
    }

    $maxId = 0;
    foreach ($evs as $e) {
        $maxId = max($maxId, (int) ($e['id'] ?? 0));
    }

    $plainTok = sentricell_decrypt($tokEnc);
    if ($plainTok === null || $plainTok === '') {
        return 'token decrypt failed';
    }

    $tokResp = sentricell_gmail_refresh_access_token($plainTok);
    if ($tokResp === null || empty($tokResp['access_token'])) {
        $err = is_array($tokResp) ? ($tokResp['error_description'] ?? $tokResp['error'] ?? 'token') : 'token';

        return 'refresh failed: ' . (string) $err;
    }
    $access = (string) $tokResp['access_token'];

    $counts = ['Authorized' => 0, 'Unauthorized' => 0, 'Anomaly' => 0, 'other' => 0];
    foreach ($evs as $e) {
        $t = (string) ($e['event_type'] ?? '');
        if ($t === 'Authorized') {
            ++$counts['Authorized'];
        } elseif ($t === 'Unauthorized') {
            ++$counts['Unauthorized'];
        } elseif ($t === 'Anomaly Detected') {
            ++$counts['Anomaly'];
        } else {
            ++$counts['other'];
        }
    }

    $site = sentricell_public_base_url();
    $lines = [];
    $htmlRows = '';
    $nShow = min(25, count($evs));
    for ($i = 0; $i < $nShow; ++$i) {
        $e = $evs[$i];
        $ts = htmlspecialchars((string) ($e['timestamp'] ?? ''), ENT_QUOTES, 'UTF-8');
        $ty = htmlspecialchars((string) ($e['event_type'] ?? ''), ENT_QUOTES, 'UTF-8');
        $nm = htmlspecialchars((string) ($e['name'] ?? ''), ENT_QUOTES, 'UTF-8');
        $io = htmlspecialchars((string) ($e['in_out'] ?? ''), ENT_QUOTES, 'UTF-8');
        $lev = htmlspecialchars((string) ($e['authorization_level'] ?? ''), ENT_QUOTES, 'UTF-8');
        $lines[] = "{$ts}\t{$ty}\t{$io}\t{$lev}\t{$nm}";
        $htmlRows .= '<tr><td>' . $ts . '</td><td>' . $ty . '</td><td>' . $io . '</td><td>' . $lev . '</td><td>' . $nm . '</td></tr>';
    }
    $more = count($evs) > $nShow ? "\n… and " . (count($evs) - $nShow) . ' more (see dashboard).' : '';
    $moreHtml = count($evs) > $nShow ? '<p>… and ' . (count($evs) - $nShow) . ' more (see dashboard).</p>' : '';

    $subject = 'SentriCell log digest (' . count($evs) . ' new entr' . (count($evs) === 1 ? 'y' : 'ies') . ')';
    $textBody = "SentriCell monitoring digest\r\n\r\n";
    $textBody .= 'Authorized: ' . $counts['Authorized'] . ', Unauthorized: ' . $counts['Unauthorized'] . ', Anomaly: ' . $counts['Anomaly'];
    if ($counts['other'] > 0) {
        $textBody .= ', Other: ' . $counts['other'];
    }
    $textBody .= "\r\n\r\nRecent lines:\r\n" . implode("\r\n", $lines) . $more;
    if ($site !== '') {
        $textBody .= "\r\n\r\nDashboard: {$site}/dashboard.php";
    }

    $htmlBody = '<p><strong>SentriCell</strong> monitoring digest</p>';
    $htmlBody .= '<p>Authorized: ' . (int) $counts['Authorized'] . ', Unauthorized: ' . (int) $counts['Unauthorized'] . ', Anomaly: ' . (int) $counts['Anomaly'];
    if ($counts['other'] > 0) {
        $htmlBody .= ', Other: ' . (int) $counts['other'];
    }
    $htmlBody .= '</p><table border="1" cellpadding="6" cellspacing="0" style="border-collapse:collapse;font-size:13px">';
    $htmlBody .= '<tr><th>Time</th><th>Type</th><th>In/Out</th><th>Level</th><th>Name</th></tr>' . $htmlRows . '</table>';
    $htmlBody .= $moreHtml;
    if ($site !== '') {
        $htmlBody .= '<p><a href="' . htmlspecialchars($site . '/dashboard.php', ENT_QUOTES, 'UTF-8') . '">Open dashboard</a></p>';
    }

    $err = sentricell_gmail_send_message($access, $sender, $recipients, $subject, $htmlBody, $textBody);
    if ($err !== null) {
        return 'send failed: ' . $err;
    }

    sentricell_mail_digest_update($pdo, [
        'last_digest_sent_at' => date('Y-m-d H:i:s'),
        'last_event_id_cursor' => $maxId,
    ]);

    return 'sent digest, events=' . count($evs) . ', max_id=' . $maxId;
}

/**
 * @return string|null error or null OK
 */
function sentricell_mail_send_test(PDO $pdo): ?string
{
    $row = sentricell_mail_digest_get($pdo);
    if (!$row) {
        return 'Settings missing.';
    }
    $tokEnc = (string) ($row['gmail_refresh_token_enc'] ?? '');
    if ($tokEnc === '') {
        return 'Connect Gmail first.';
    }
    $recipients = sentricell_mail_digest_parse_recipients((string) ($row['recipient_emails'] ?? ''));
    if ($recipients === []) {
        return 'Add at least one recipient.';
    }
    $sender = trim((string) ($row['gmail_sender_email'] ?? ''));
    if ($sender === '') {
        return 'Sender email missing; reconnect Gmail.';
    }
    $plainTok = sentricell_decrypt($tokEnc);
    if ($plainTok === null || $plainTok === '') {
        return 'Could not read stored token.';
    }
    $tokResp = sentricell_gmail_refresh_access_token($plainTok);
    if ($tokResp === null || empty($tokResp['access_token'])) {
        return 'Token refresh failed.';
    }
    $access = (string) $tokResp['access_token'];

    return sentricell_gmail_send_message(
        $access,
        $sender,
        $recipients,
        'SentriCell — test message',
        '<p>This is a test email from <strong>SentriCell</strong> Gmail integration.</p>',
        "This is a test email from SentriCell Gmail integration.\r\n"
    );
}

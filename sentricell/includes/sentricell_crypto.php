<?php
/**
 * At-rest encryption for SentriCell security_events (AES-256-GCM).
 * Aligns with lightweight-device security goals: strong protection for stored logs/PII.
 * Set SENTRICELL_ENC_KEY_B64 (32-byte key, base64) in config or environment; if unset, values are stored plaintext (dev only).
 */

declare(strict_types=1);

const SENTRICELL_ENC_PREFIX = 'ENC1:';

/** Columns encrypted at rest (message + visitor PII + proof path). Name/UID/badge stay searchable. */
const SENTRICELL_ENCRYPTED_EVENT_COLUMNS = [
    'message',
    'visitor_contact_no',
    'visitor_date_of_birth',
    'visitor_address',
    'visitor_email',
    'visitor_visiting_to',
    'visitor_relationship',
    'visitor_proof_id_path',
];

function sentricell_cipher_key(): ?string
{
    if (!defined('SENTRICELL_ENC_KEY_B64')) {
        return null;
    }
    $b64 = trim((string) SENTRICELL_ENC_KEY_B64);
    if ($b64 === '') {
        return null;
    }
    $raw = base64_decode($b64, true);
    if ($raw === false || strlen($raw) !== 32) {
        return null;
    }
    return $raw;
}

function sentricell_encrypt(?string $plain): ?string
{
    if ($plain === null || $plain === '') {
        return $plain;
    }
    $key = sentricell_cipher_key();
    if ($key === null) {
        return $plain;
    }
    $iv = random_bytes(12);
    $tag = '';
    $cipher = openssl_encrypt($plain, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag, '', 16);
    if ($cipher === false) {
        return $plain;
    }
    return SENTRICELL_ENC_PREFIX . base64_encode($iv . $tag . $cipher);
}

function sentricell_decrypt(?string $stored): ?string
{
    if ($stored === null || $stored === '') {
        return $stored;
    }
    if (strncmp($stored, SENTRICELL_ENC_PREFIX, strlen(SENTRICELL_ENC_PREFIX)) !== 0) {
        return $stored;
    }
    $key = sentricell_cipher_key();
    if ($key === null) {
        return $stored;
    }
    $raw = base64_decode(substr($stored, strlen(SENTRICELL_ENC_PREFIX)), true);
    if ($raw === false || strlen($raw) < 28) {
        return $stored;
    }
    $iv = substr($raw, 0, 12);
    $tag = substr($raw, 12, 16);
    $cipher = substr($raw, 28);
    $plain = openssl_decrypt($cipher, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag);
    return $plain !== false ? $plain : $stored;
}

/**
 * @param array<string, mixed> $row
 * @return array<string, mixed>
 */
function sentricell_decrypt_security_event_row(array $row): array
{
    foreach (SENTRICELL_ENCRYPTED_EVENT_COLUMNS as $col) {
        if (!array_key_exists($col, $row)) {
            continue;
        }
        $v = $row[$col];
        $row[$col] = is_string($v) || $v === null ? sentricell_decrypt($v) : $v;
    }
    return $row;
}

/**
 * @param array<string, mixed> $fields
 * @return array<string, mixed>
 */
function sentricell_encrypt_security_event_fields(array $fields): array
{
    foreach (SENTRICELL_ENCRYPTED_EVENT_COLUMNS as $col) {
        if (!array_key_exists($col, $fields)) {
            continue;
        }
        $v = $fields[$col];
        $fields[$col] = $v === null || $v === '' ? $v : sentricell_encrypt(is_string($v) ? $v : (string) $v);
    }
    return $fields;
}

/**
 * Encode a security_events row for data-* JSON (row click / edit modal). Survives invalid UTF-8 in decrypted fields.
 *
 * @param array<string, mixed> $event
 */
function sentricell_json_encode_event_row_for_dom(array $event): string
{
    $flags = JSON_UNESCAPED_UNICODE;
    if (defined('JSON_INVALID_UTF8_SUBSTITUTE')) {
        $flags |= JSON_INVALID_UTF8_SUBSTITUTE;
    }
    $json = json_encode($event, $flags);
    if ($json !== false) {
        return $json;
    }
    $trim = $event;
    unset($trim['message'], $trim['visitor_address'], $trim['visitor_visiting_to']);
    $json = json_encode($trim, $flags);
    if ($json !== false) {
        return $json;
    }
    $id = (int) ($event['id'] ?? 0);
    $uidSafe = isset($event['uid']) ? strtoupper(preg_replace('/[^a-fA-F0-9]/', '', (string) $event['uid'])) : '';

    return '{"id":' . $id . ',"uid":"' . $uidSafe . '","_json_truncated":true}';
}

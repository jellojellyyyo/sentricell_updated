<?php

/**
 * Superadmin SQL backup/restore for core application tables (data only; files on disk are not included).
 */

/** @return list<string> */
function sentricell_backup_core_tables(): array
{
    return [
        'security_events',
        'pending_security_registration',
        'dashboard_users',
        'sentricell_mail_digest',
        'sentricell_device_last_seen',
        'visitor_logs',
        'monitoring_logs',
        'authorized_rfid_cards',
        'rfid_tag_slots',
        'rfid_scan_pool',
    ];
}

function sentricell_backup_magic_first_line(): string
{
    return '-- SentriCell data backup';
}

function sentricell_backup_header_sql(): string
{
    return sentricell_backup_magic_first_line() . "\n"
        . '-- format-version: 1' . "\n"
        . '-- generated: ' . gmdate('c') . " UTC\n"
        . '-- scope: core tables only (visitor ID images / uploads folder not included)' . "\n\n";
}

function sentricell_sql_value(PDO $pdo, mixed $v): string
{
    if ($v === null) {
        return 'NULL';
    }

    return $pdo->quote((string) $v);
}

function sentricell_backup_table_exists(PDO $pdo, string $table): bool
{
    $st = $pdo->prepare('SELECT 1 FROM information_schema.tables WHERE table_schema = DATABASE() AND table_name = ? LIMIT 1');
    $st->execute([$table]);

    return (bool) $st->fetchColumn();
}

/** @return list<string> */
function sentricell_backup_columns(PDO $pdo, string $table): array
{
    $q = str_replace('`', '``', $table);
    $stmt = $pdo->query('SHOW COLUMNS FROM `' . $q . '`');
    $names = [];
    while ($r = $stmt->fetch(PDO::FETCH_ASSOC)) {
        $names[] = (string) $r['Field'];
    }

    return $names;
}

function sentricell_backup_generate_sql(PDO $pdo): string
{
    $out = sentricell_backup_header_sql();
    $out .= "SET NAMES utf8mb4;\n";
    $out .= "SET FOREIGN_KEY_CHECKS=0;\n";
    $out .= "SET UNIQUE_CHECKS=0;\n";

    $existing = [];
    foreach (sentricell_backup_core_tables() as $t) {
        if (sentricell_backup_table_exists($pdo, $t)) {
            $existing[] = $t;
        }
    }

    if ($existing === []) {
        $out .= "\n-- (no matching tables in this database)\n";
        $out .= "SET UNIQUE_CHECKS=1;\n";
        $out .= "SET FOREIGN_KEY_CHECKS=1;\n";

        return $out;
    }

    $out .= "\n-- Clear existing rows (structure unchanged)\n";
    foreach ($existing as $t) {
        $q = str_replace('`', '``', $t);
        $out .= 'TRUNCATE TABLE `' . $q . "`;\n";
    }

    $batchSize = 150;
    $oldBuffered = $pdo->getAttribute(PDO::MYSQL_ATTR_USE_BUFFERED_QUERY);
    $pdo->setAttribute(PDO::MYSQL_ATTR_USE_BUFFERED_QUERY, false);

    try {
        foreach ($existing as $table) {
            $cols = sentricell_backup_columns($pdo, $table);
            if ($cols === []) {
                continue;
            }
            $tq = str_replace('`', '``', $table);
            $colList = '`' . implode('`,`', array_map(static fn (string $c): string => str_replace('`', '``', $c), $cols)) . '`';
            $out .= "\n-- Table `{$table}`\n";
            $stmt = $pdo->query('SELECT * FROM `' . $tq . '`');
            $buf = [];
            while ($row = $stmt->fetch(PDO::FETCH_ASSOC)) {
                $vals = [];
                foreach ($cols as $c) {
                    $vals[] = sentricell_sql_value($pdo, $row[$c] ?? null);
                }
                $buf[] = '(' . implode(',', $vals) . ')';
                if (count($buf) >= $batchSize) {
                    $out .= 'INSERT INTO `' . $tq . '` (' . $colList . ") VALUES\n" . implode(",\n", $buf) . ";\n";
                    $buf = [];
                }
            }
            $stmt->closeCursor();
            if ($buf !== []) {
                $out .= 'INSERT INTO `' . $tq . '` (' . $colList . ") VALUES\n" . implode(",\n", $buf) . ";\n";
            }
        }
    } finally {
        $pdo->setAttribute(PDO::MYSQL_ATTR_USE_BUFFERED_QUERY, $oldBuffered);
    }

    $out .= "\nSET UNIQUE_CHECKS=1;\n";
    $out .= "SET FOREIGN_KEY_CHECKS=1;\n";

    return $out;
}

function sentricell_backup_strip_bom(string $sql): string
{
    return preg_replace('/^\xEF\xBB\xBF/', '', $sql) ?? $sql;
}

function sentricell_backup_validate_file(string $sql): ?string
{
    $sql = sentricell_backup_strip_bom($sql);
    preg_match('/^[^\r\n]*/', $sql, $m);
    $line1 = $m[0] ?? '';
    if (trim($line1) !== sentricell_backup_magic_first_line()) {
        return 'This file is not a SentriCell backup (wrong header line).';
    }
    $okVersion = false;
    foreach (preg_split('/\R/', substr($sql, 0, 4096)) as $line) {
        $line = trim($line);
        if (str_starts_with($line, '-- format-version:')) {
            $ver = trim(substr($line, strlen('-- format-version:')));
            if ($ver === '1') {
                $okVersion = true;
            }
            break;
        }
    }
    if (!$okVersion) {
        return 'Unsupported backup format (expected format-version: 1).';
    }
    $lower = strtolower($sql);
    if (str_contains($lower, 'drop database') || str_contains($lower, 'drop schema')) {
        return 'This file contains disallowed statements and cannot be run from here.';
    }

    return null;
}

/** @return string|null Error message or null on success */
function sentricell_backup_run_sql(string $sql): ?string
{
    global $DB_HOST, $DB_USER, $DB_PASS, $DB_NAME;

    $sql = sentricell_backup_strip_bom($sql);
    $err = sentricell_backup_validate_file($sql);
    if ($err !== null) {
        return $err;
    }

    if (!class_exists(mysqli::class)) {
        return 'PHP mysqli extension is required for restore. Enable mysqli in php.ini (typical on XAMPP).';
    }

    $mysqli = @new mysqli($DB_HOST, $DB_USER, $DB_PASS, $DB_NAME);
    if ($mysqli->connect_errno) {
        return 'Could not connect to the database for restore.';
    }
    $mysqli->set_charset('utf8mb4');

    if (!$mysqli->multi_query($sql)) {
        $e = $mysqli->error;
        $mysqli->close();

        return 'SQL error: ' . $e;
    }

    do {
        if ($res = $mysqli->store_result()) {
            $res->free();
        }
    } while ($mysqli->more_results() && $mysqli->next_result());

    if ($mysqli->errno) {
        $e = $mysqli->error;
        $mysqli->close();

        return 'SQL error: ' . $e;
    }
    $mysqli->close();

    return null;
}

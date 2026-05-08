-- ============================================================
-- SentriCell — full database schema
-- Import in phpMyAdmin: Import → choose this file → Go
-- Matches auth_setup.php + authorized_rfid_cards (final column types)
-- ============================================================

CREATE DATABASE IF NOT EXISTS sentricell
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE sentricell;

-- ------------------------------------------------------------
-- security_events — RFID / motion log (visitor fields TEXT for encryption)
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS security_events (
    id INT AUTO_INCREMENT PRIMARY KEY,
    uid VARCHAR(64) NULL,
    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
    in_out ENUM('In', 'Out') DEFAULT 'In',
    event_type ENUM('Authorized', 'Unauthorized', 'Anomaly Detected') DEFAULT 'Authorized',
    authorization_level VARCHAR(50) NULL,
    name VARCHAR(255) NULL,
    badge_number VARCHAR(50) NULL,
    message TEXT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    visitor_contact_no TEXT NULL,
    visitor_date_of_birth VARCHAR(200) NULL,
    visitor_address TEXT NULL,
    visitor_email TEXT NULL,
    visitor_visiting_to TEXT NULL,
    visitor_relationship TEXT NULL,
    visitor_proof_id_path TEXT NULL,
    visitor_card_returned_at DATETIME NULL,
    INDEX idx_uid (uid),
    INDEX idx_timestamp (timestamp),
    INDEX idx_event_type (event_type)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ------------------------------------------------------------
-- pending_security_registration — desk form until turnstile scan
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS pending_security_registration (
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
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ------------------------------------------------------------
-- dashboard_users — login / Google / approvals
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS dashboard_users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    name VARCHAR(255) NOT NULL,
    position VARCHAR(120) NOT NULL,
    badge_number VARCHAR(50) NOT NULL UNIQUE,
    email VARCHAR(255) NULL,
    google_sub VARCHAR(255) NULL,
    password_hash VARCHAR(255) NOT NULL,
    auth_provider VARCHAR(30) NOT NULL DEFAULT 'local',
    role ENUM('superadmin', 'admin', 'user') DEFAULT 'user',
    status ENUM('pending', 'approved', 'rejected') DEFAULT 'pending',
    approved_by INT NULL,
    approved_at DATETIME NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_status (status),
    INDEX idx_role (role),
    UNIQUE INDEX idx_email (email),
    UNIQUE INDEX idx_google_sub (google_sub),
    INDEX idx_auth_provider (auth_provider)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ------------------------------------------------------------
-- sentricell_mail_digest — Gmail OAuth + log digest settings (singleton id=1)
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS sentricell_mail_digest (
    id TINYINT UNSIGNED NOT NULL PRIMARY KEY DEFAULT 1,
    gmail_refresh_token_enc TEXT NULL,
    gmail_sender_email VARCHAR(255) NULL,
    recipient_emails TEXT NULL,
    digest_interval_minutes INT UNSIGNED NOT NULL DEFAULT 60,
    enabled TINYINT(1) NOT NULL DEFAULT 0,
    last_digest_sent_at DATETIME NULL,
    last_event_id_cursor BIGINT UNSIGNED NOT NULL DEFAULT 0,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
INSERT IGNORE INTO sentricell_mail_digest (id) VALUES (1);

-- ------------------------------------------------------------
-- visitor_logs — paper-style visitor intake (register flow)
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS visitor_logs (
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
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ------------------------------------------------------------
-- monitoring_logs — defined in app (optional / future use)
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS monitoring_logs (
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
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ------------------------------------------------------------
-- authorized_rfid_cards — gate whitelist (synced from dashboard)
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS authorized_rfid_cards (
    id INT AUTO_INCREMENT PRIMARY KEY,
    uid VARCHAR(64) UNIQUE NOT NULL,
    name VARCHAR(255) NOT NULL,
    badge_number VARCHAR(50) NULL,
    authorization_level VARCHAR(50) NOT NULL,
    is_active TINYINT(1) DEFAULT 1,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    INDEX idx_uid (uid),
    INDEX idx_authorization_level (authorization_level)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ------------------------------------------------------------
-- rfid_tag_slots / rfid_scan_pool — PER-xxx / VIS-xxx registry
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS rfid_tag_slots (
    tag_code VARCHAR(20) PRIMARY KEY,
    tag_kind ENUM('personnel','visitor') NOT NULL,
    uid_hex VARCHAR(64) NULL,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY uq_uid_hex (uid_hex)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS rfid_scan_pool (
    id INT AUTO_INCREMENT PRIMARY KEY,
    uid_hex VARCHAR(64) NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY uq_pool_uid (uid_hex)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Seed empty PER-001..005 and VIS-001..005 slots (same as PHP ensure_rfid_tag_registry_tables)
INSERT IGNORE INTO rfid_tag_slots (tag_code, tag_kind, uid_hex) VALUES
('PER-001', 'personnel', NULL),
('PER-002', 'personnel', NULL),
('PER-003', 'personnel', NULL),
('PER-004', 'personnel', NULL),
('PER-005', 'personnel', NULL),
('VIS-001', 'visitor', NULL),
('VIS-002', 'visitor', NULL),
('VIS-003', 'visitor', NULL),
('VIS-004', 'visitor', NULL),
('VIS-005', 'visitor', NULL);

-- ============================================================
-- After import: open the app (e.g. dashboard.php) once — it runs
-- ensure_main_admin() and creates default admin if none exists
-- (badge ADMIN001 / password from ensure_main_admin in auth_setup.php).
-- ============================================================

-- ============================================================
-- Fake seed logs for dashboard/testing
-- ============================================================
-- Includes: Total Logs, Authorized, Unauthorized, Anomaly,
-- Visitors, Personnel, and Today
INSERT INTO security_events
    (uid, timestamp, in_out, event_type, authorization_level, name, badge_number, message, created_at)
VALUES
    ('04A1B2C3D4', NOW() - INTERVAL 5 HOUR,  'In',  'Authorized',        'Level 3', 'Capt. Miguel Santos',   'PER-001', 'Card Active | Routine shift entry',                  NOW() - INTERVAL 5 HOUR),
    ('04A1B2C3D4', NOW() - INTERVAL 3 HOUR,  'Out', 'Authorized',        'Level 3', 'Capt. Miguel Santos',   'PER-001', 'Card Active | Temporary exit to motor pool',        NOW() - INTERVAL 3 HOUR),
    ('0499EE7721', NOW() - INTERVAL 2 HOUR,  'In',  'Authorized',        'Level 2', 'Sgt. Liza Hernandez',   'PER-002', 'Card Active | Patrol briefing attendance',          NOW() - INTERVAL 2 HOUR),
    ('07FFAA1100', NOW() - INTERVAL 110 MINUTE, 'In', 'Unauthorized',    'Level 0', 'Unknown Holder',        'VIS-008', 'Card Expired | Access denied at Gate A',            NOW() - INTERVAL 110 MINUTE),
    ('07CC009922', NOW() - INTERVAL 95 MINUTE,  'In', 'Authorized',      'Visitor', 'Ana Villanueva',        'VIS-001', 'Card Active | Visitor admitted after verification', NOW() - INTERVAL 95 MINUTE),
    ('07CC009922', NOW() - INTERVAL 60 MINUTE,  'Out','Authorized',      'Visitor', 'Ana Villanueva',        'VIS-001', 'Card Active | Visitor exit recorded',               NOW() - INTERVAL 60 MINUTE),
    ('0477ABCD99', NOW() - INTERVAL 50 MINUTE,  'In', 'Anomaly Detected','Level 1', 'Ofc. Ramon dela Cruz',  'PER-004', 'HOLD | Duplicate scan burst detected',              NOW() - INTERVAL 50 MINUTE),
    ('0555AB1234', NOW() - INTERVAL 35 MINUTE,  'In', 'Unauthorized',    'Level 0', 'Rico Mendoza',          'VIS-004', 'Card Disabled | Badge reported lost',               NOW() - INTERVAL 35 MINUTE),
    ('041111AAAA', NOW() - INTERVAL 20 MINUTE,  'In', 'Authorized',      'Level 2', 'Lt. Karen Bautista',    'PER-003', 'Card Active | Entry approved by duty officer',      NOW() - INTERVAL 20 MINUTE),
    ('07DD778899', NOW() - INTERVAL 12 MINUTE,  'In', 'Authorized',      'Visitor', 'Joel M. Ignacio',       'VIS-002', 'Card Active | Visiting room access granted',        NOW() - INTERVAL 12 MINUTE),
    ('041111AAAA', NOW() - INTERVAL 4 MINUTE,   'Out','Authorized',      'Level 2', 'Lt. Karen Bautista',    'PER-003', 'Card Active | Exit swipe successful',               NOW() - INTERVAL 4 MINUTE),
    ('0488FACE01', NOW() - INTERVAL 1 DAY + INTERVAL 2 HOUR, 'In', 'Authorized', 'Level 1', 'Ofc. Paolo Reyes', 'PER-005', 'Card Active | Previous-day historical log', NOW() - INTERVAL 1 DAY + INTERVAL 2 HOUR),
    ('07BB001133', NOW() - INTERVAL 2 DAY + INTERVAL 4 HOUR, 'In', 'Unauthorized', 'Level 0', 'Unregistered Visitor', 'VIS-009', 'Card Unknown | No pre-registration found', NOW() - INTERVAL 2 DAY + INTERVAL 4 HOUR);

-- Pending requests table seed:
-- Name | Position | Badge | Email | Provider | Role | Requested | Actions
INSERT IGNORE INTO dashboard_users
    (name, position, badge_number, email, password_hash, auth_provider, role, status, created_at)
VALUES
    ('Nina Salazar',   'Records Assistant',  'PER-101', 'nina.salazar@fake.sentricell.local',   '$2y$10$placeholderhashvalueforseedonly1234567890ab', 'local',  'user',  'pending', NOW() - INTERVAL 3 HOUR),
    ('Mark De Vera',   'Gate Operator',      'PER-102', 'mark.devera@fake.sentricell.local',     '$2y$10$placeholderhashvalueforseedonly1234567890ab', 'google', 'user',  'pending', NOW() - INTERVAL 2 HOUR),
    ('Ivy Navarro',    'Security Analyst',   'PER-103', 'ivy.navarro@fake.sentricell.local',     '$2y$10$placeholderhashvalueforseedonly1234567890ab', 'local',  'admin', 'pending', NOW() - INTERVAL 95 MINUTE);

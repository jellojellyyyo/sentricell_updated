-- ============================================
-- QUICK SQL COMMANDS - Copy & Paste Ready
-- ============================================

USE sentricell;

-- ============================================
-- 1. DROP OLD TABLE (if exists and you want to start fresh)
-- ============================================
DROP TABLE IF EXISTS security_events;
DROP TABLE IF EXISTS authorized_rfid_cards;

-- ============================================
-- 2. CREATE security_events TABLE
-- ============================================
CREATE TABLE security_events (
    id INT AUTO_INCREMENT PRIMARY KEY,
    uid VARCHAR(64) NULL,
    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
    in_out ENUM('In', 'Out') DEFAULT 'In',
    event_type ENUM('Authorized', 'Unauthorized') DEFAULT 'Authorized',
    authorization_level VARCHAR(50) NULL,
    name VARCHAR(255) NULL,
    badge_number VARCHAR(50) NULL,
    message TEXT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_uid (uid),
    INDEX idx_timestamp (timestamp),
    INDEX idx_event_type (event_type)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ============================================
-- 3. CREATE authorized_rfid_cards TABLE
-- ============================================
CREATE TABLE authorized_rfid_cards (
    id INT AUTO_INCREMENT PRIMARY KEY,
    uid VARCHAR(64) UNIQUE NOT NULL,
    name VARCHAR(255) NOT NULL,
    badge_number VARCHAR(50),
    authorization_level VARCHAR(50) NOT NULL,
    is_active TINYINT(1) DEFAULT 1,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    INDEX idx_uid (uid),
    INDEX idx_authorization_level (authorization_level)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ============================================
-- 4. VERIFY TABLES CREATED
-- ============================================
SHOW TABLES;
DESCRIBE security_events;
DESCRIBE authorized_rfid_cards;


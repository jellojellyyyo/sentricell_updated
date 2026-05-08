-- ============================================
-- SentriCell Database Migration Script
-- ============================================
-- This script migrates from old rfid_events table
-- to the new security_events table structure
-- ============================================

USE sentricell;

-- Step 1: Drop old rfid_events table if you want to completely replace it
-- (Uncomment the line below if you want to drop the old table)
-- DROP TABLE IF EXISTS rfid_events;

-- Step 2: Create the new security_events table
-- (This will create the table if it doesn't exist, or you can drop it first)
DROP TABLE IF EXISTS security_events;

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

-- Step 3: (Optional) Migrate existing data from rfid_events to security_events
-- This will convert old RFID events to the new format
-- Uncomment the following if you have existing data to migrate:

/*
INSERT INTO security_events (uid, timestamp, in_out, event_type, message, created_at)
SELECT 
    tag_uid as uid,
    event_time as timestamp,
    'In' as in_out,  -- Default to 'In' for old records
    'Authorized' as event_type,  -- Default to 'Authorized'
    CONCAT('RFID Scan - Type: ', IFNULL(tag_type, 'Unknown'), ', Reader: ', IFNULL(reader_id, 'Unknown')) as message,
    event_time as created_at
FROM rfid_events
ORDER BY event_time ASC;
*/

-- Step 4: Verify the table structure
DESCRIBE security_events;

-- Step 5: Show table count
SELECT COUNT(*) as total_events FROM security_events;


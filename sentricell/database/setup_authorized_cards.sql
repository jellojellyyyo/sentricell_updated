-- ============================================
-- Setup Authorized RFID Cards Table
-- ============================================
-- This table stores authorized RFID cards
-- You can add cards manually or through the dashboard
-- ============================================

USE sentricell;

-- Create authorized_rfid_cards table
CREATE TABLE IF NOT EXISTS authorized_rfid_cards (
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

-- Example: Insert some sample authorized cards
-- Replace the UID values with actual RFID card UIDs from your ESP32
-- You can get the UID by scanning a card and checking the Serial Monitor

INSERT INTO authorized_rfid_cards (uid, name, badge_number, authorization_level) VALUES
-- Staff Sergeant example
('A1B2C3D4', 'Staff Sergeant Juan Dela Cruz', 'MPD-2024-1234', 'Staff Sergeant'),
-- Police Corporal example
('E5F6G7H8', 'Police Corporal Maria Santos', 'MPD-2024-5678', 'Police Corporal'),
-- Additional examples for other ranks
('I9J0K1L2', 'Patrolman Roberto Garcia', 'MPD-2024-9001', 'Patrolman'),
('M3N4O5P6', 'Police Lieutenant Carlos Reyes', 'MPD-2023-3456', 'Police Lieutenant'),
('Q7R8S9T0', 'IT Police Ana Lopez', 'MPD-2024-7890', 'IT Police')
ON DUPLICATE KEY UPDATE name=VALUES(name);

-- View all authorized cards
SELECT * FROM authorized_rfid_cards WHERE is_active = 1;


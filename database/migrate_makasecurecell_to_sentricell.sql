-- =============================================================================
-- Copy all data (and matching structure) from database `makasecurecell` → `sentricell`
-- =============================================================================
-- BEFORE YOU RUN:
--   1. Back up: mysqldump -u root -p makasecurecell > backup_makasecurecell.sql
--   2. In config.php set $DB_NAME = 'sentricell' only AFTER this migration succeeds.
--   3. Run this script in phpMyAdmin (Import) or: mysql -u root -p < migrate_makasecurecell_to_sentricell.sql
--
-- If a table does not exist in makasecurecell (older install), skip that block or you will get an error.
-- =============================================================================

CREATE DATABASE IF NOT EXISTS sentricell
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

SET FOREIGN_KEY_CHECKS = 0;
SET NAMES utf8mb4;

-- ---------------------------------------------------------------------------
-- dashboard_users
-- ---------------------------------------------------------------------------
DROP TABLE IF EXISTS sentricell.dashboard_users;
CREATE TABLE sentricell.dashboard_users LIKE makasecurecell.dashboard_users;
INSERT INTO sentricell.dashboard_users SELECT * FROM makasecurecell.dashboard_users;

-- ---------------------------------------------------------------------------
-- security_events
-- ---------------------------------------------------------------------------
DROP TABLE IF EXISTS sentricell.security_events;
CREATE TABLE sentricell.security_events LIKE makasecurecell.security_events;
INSERT INTO sentricell.security_events SELECT * FROM makasecurecell.security_events;

-- ---------------------------------------------------------------------------
-- pending_security_registration
-- ---------------------------------------------------------------------------
DROP TABLE IF EXISTS sentricell.pending_security_registration;
CREATE TABLE sentricell.pending_security_registration LIKE makasecurecell.pending_security_registration;
INSERT INTO sentricell.pending_security_registration SELECT * FROM makasecurecell.pending_security_registration;

-- ---------------------------------------------------------------------------
-- authorized_rfid_cards
-- ---------------------------------------------------------------------------
DROP TABLE IF EXISTS sentricell.authorized_rfid_cards;
CREATE TABLE sentricell.authorized_rfid_cards LIKE makasecurecell.authorized_rfid_cards;
INSERT INTO sentricell.authorized_rfid_cards SELECT * FROM makasecurecell.authorized_rfid_cards;

-- ---------------------------------------------------------------------------
-- RFID registry
-- ---------------------------------------------------------------------------
DROP TABLE IF EXISTS sentricell.rfid_tag_slots;
CREATE TABLE sentricell.rfid_tag_slots LIKE makasecurecell.rfid_tag_slots;
INSERT INTO sentricell.rfid_tag_slots SELECT * FROM makasecurecell.rfid_tag_slots;

DROP TABLE IF EXISTS sentricell.rfid_scan_pool;
CREATE TABLE sentricell.rfid_scan_pool LIKE makasecurecell.rfid_scan_pool;
INSERT INTO sentricell.rfid_scan_pool SELECT * FROM makasecurecell.rfid_scan_pool;

-- ---------------------------------------------------------------------------
-- visitor_logs (if used)
-- ---------------------------------------------------------------------------
DROP TABLE IF EXISTS sentricell.visitor_logs;
CREATE TABLE sentricell.visitor_logs LIKE makasecurecell.visitor_logs;
INSERT INTO sentricell.visitor_logs SELECT * FROM makasecurecell.visitor_logs;

-- ---------------------------------------------------------------------------
-- monitoring_logs (if used)
-- ---------------------------------------------------------------------------
DROP TABLE IF EXISTS sentricell.monitoring_logs;
CREATE TABLE sentricell.monitoring_logs LIKE makasecurecell.monitoring_logs;
INSERT INTO sentricell.monitoring_logs SELECT * FROM makasecurecell.monitoring_logs;

-- ---------------------------------------------------------------------------
-- Gmail digest settings
-- ---------------------------------------------------------------------------
DROP TABLE IF EXISTS sentricell.sentricell_mail_digest;
CREATE TABLE sentricell.sentricell_mail_digest LIKE makasecurecell.sentricell_mail_digest;
INSERT INTO sentricell.sentricell_mail_digest SELECT * FROM makasecurecell.sentricell_mail_digest;

-- ---------------------------------------------------------------------------
-- Device last-seen — uncomment ONLY if `makasecurecell.sentricell_device_last_seen` exists
-- ---------------------------------------------------------------------------
-- DROP TABLE IF EXISTS sentricell.sentricell_device_last_seen;
-- CREATE TABLE sentricell.sentricell_device_last_seen LIKE makasecurecell.sentricell_device_last_seen;
-- INSERT INTO sentricell.sentricell_device_last_seen SELECT * FROM makasecurecell.sentricell_device_last_seen;

SET FOREIGN_KEY_CHECKS = 1;

-- =============================================================================
-- NEXT STEPS
--   1. Confirm row counts in phpMyAdmin (sentricell vs makasecurecell).
--   2. Set $DB_NAME = 'sentricell' in config.php.
--   3. Open dashboard once — PHP will add any newer columns (e.g. consent flags)
--      to sentricell via ensure_* migrations.
--   4. Keep makasecurecell as backup until you are satisfied; then you may drop it.
-- =============================================================================

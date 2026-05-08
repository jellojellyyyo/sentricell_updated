-- ============================================================
-- Fake Entry Logs Seed Data (SentriCell)
-- ============================================================
-- Purpose:
-- 1) Insert fake personnel/visitor entry logs
-- 2) Include Authorized / Unauthorized / Anomaly records
-- 3) Populate pending account approvals for the "Requested" table
-- 4) Provide ready-to-run summary queries for dashboard cards
-- ============================================================

USE sentricell;

-- Optional cleanup (uncomment if you want fresh fake data only)
-- DELETE FROM security_events;
-- DELETE FROM dashboard_users WHERE email LIKE '%@fake.sentricell.local';

-- ------------------------------------------------------------
-- Fake security entry logs
-- Columns represented:
-- RFID tag | Timestamp | IN/OUT/HOLD | Type | Auth Level | Card status | Name
-- RFID tag | Timestamp | IN/OUT/HOLD | Type | Auth Level | Card status | Name | Message | Details
-- ------------------------------------------------------------
-- NOTE:
-- - Type is inferred here from badge/UID naming: PER* = Personnel, VIS* = Visitor
-- - "HOLD" is represented via message/details because `in_out` accepts only In/Out
-- - Card status is represented in `message`/`authorization_level`
INSERT INTO security_events
    (uid, timestamp, in_out, event_type, authorization_level, name, badge_number, message, created_at)
VALUES
    ('04A1B2C3D4', NOW() - INTERVAL 5 HOUR,  'In',  'Authorized',       'Level 3', 'Capt. Miguel Santos',     'PER-001', 'Card Active | Routine shift entry',                          NOW() - INTERVAL 5 HOUR),
    ('04A1B2C3D4', NOW() - INTERVAL 3 HOUR,  'Out', 'Authorized',       'Level 3', 'Capt. Miguel Santos',     'PER-001', 'Card Active | Temporary exit to motor pool',                NOW() - INTERVAL 3 HOUR),
    ('0499EE7721', NOW() - INTERVAL 2 HOUR,  'In',  'Authorized',       'Level 2', 'Sgt. Liza Hernandez',     'PER-002', 'Card Active | Patrol briefing attendance',                  NOW() - INTERVAL 2 HOUR),
    ('07FFAA1100', NOW() - INTERVAL 110 MINUTE, 'In', 'Unauthorized',   'Level 0', 'Unknown Holder',          'VIS-008', 'Card Expired | Access denied at Gate A',                    NOW() - INTERVAL 110 MINUTE),
    ('07CC009922', NOW() - INTERVAL 95 MINUTE,  'In', 'Authorized',     'Visitor', 'Ana Villanueva',          'VIS-001', 'Card Active | Visitor admitted after verification',         NOW() - INTERVAL 95 MINUTE),
    ('07CC009922', NOW() - INTERVAL 60 MINUTE,  'Out','Authorized',     'Visitor', 'Ana Villanueva',          'VIS-001', 'Card Active | Visitor exit recorded',                       NOW() - INTERVAL 60 MINUTE),
    ('0477ABCD99', NOW() - INTERVAL 50 MINUTE,  'In', 'Anomaly Detected','Level 1', 'Ofc. Ramon dela Cruz',    'PER-004', 'HOLD | Duplicate scan burst detected',                      NOW() - INTERVAL 50 MINUTE),
    ('0477ABCD99', NOW() - INTERVAL 48 MINUTE,  'In', 'Anomaly Detected','Level 1', 'Ofc. Ramon dela Cruz',    'PER-004', 'HOLD | Possible tailgating alarm near Turnstile 2',         NOW() - INTERVAL 48 MINUTE),
    ('0555AB1234', NOW() - INTERVAL 35 MINUTE,  'In', 'Unauthorized',   'Level 0', 'Rico Mendoza',            'VIS-004', 'Card Disabled | Badge reported lost; access denied',        NOW() - INTERVAL 35 MINUTE),
    ('041111AAAA', NOW() - INTERVAL 20 MINUTE,  'In', 'Authorized',     'Level 2', 'Lt. Karen Bautista',      'PER-003', 'Card Active | Entry approved by duty officer',              NOW() - INTERVAL 20 MINUTE),
    ('07DD778899', NOW() - INTERVAL 12 MINUTE,  'In', 'Authorized',     'Visitor', 'Joel M. Ignacio',         'VIS-002', 'Card Active | Visiting room access granted',                NOW() - INTERVAL 12 MINUTE),
    ('041111AAAA', NOW() - INTERVAL 4 MINUTE,   'Out','Authorized',     'Level 2', 'Lt. Karen Bautista',      'PER-003', 'Card Active | Exit swipe successful',                       NOW() - INTERVAL 4 MINUTE),
    ('0488FACE01', NOW() - INTERVAL 1 DAY + INTERVAL 2 HOUR, 'In', 'Authorized', 'Level 1', 'Ofc. Paolo Reyes', 'PER-005', 'Card Active | Previous-day historical log',                 NOW() - INTERVAL 1 DAY + INTERVAL 2 HOUR),
    ('07BB001133', NOW() - INTERVAL 2 DAY + INTERVAL 4 HOUR, 'In', 'Unauthorized', 'Level 0', 'Unregistered Visitor', 'VIS-009', 'Card Unknown | No pre-registration found',            NOW() - INTERVAL 2 DAY + INTERVAL 4 HOUR);

-- ------------------------------------------------------------
-- Fake pending account requests (for Requested/Actions table)
-- Columns represented:
-- Name | Position | Badge | Email | Provider | Role | Requested | Actions
-- ------------------------------------------------------------
INSERT INTO dashboard_users
    (name, position, badge_number, email, password_hash, auth_provider, role, status, created_at)
VALUES
    ('Nina Salazar',      'Records Assistant',   'PER-101', 'nina.salazar@fake.sentricell.local',      '$2y$10$placeholderhashvalueforseedonly1234567890ab', 'local',  'user',  'pending',  NOW() - INTERVAL 3 HOUR),
    ('Mark De Vera',      'Gate Operator',       'PER-102', 'mark.devera@fake.sentricell.local',        '$2y$10$placeholderhashvalueforseedonly1234567890ab', 'google', 'user',  'pending',  NOW() - INTERVAL 2 HOUR),
    ('Ivy Navarro',       'Security Analyst',    'PER-103', 'ivy.navarro@fake.sentricell.local',        '$2y$10$placeholderhashvalueforseedonly1234567890ab', 'local',  'admin', 'pending',  NOW() - INTERVAL 95 MINUTE),
    ('Carlos Dimaano',    'Visitor Desk Clerk',  'PER-104', 'carlos.dimaano@fake.sentricell.local',     '$2y$10$placeholderhashvalueforseedonly1234567890ab', 'local',  'user',  'approved', NOW() - INTERVAL 2 DAY),
    ('Fatima Mendoza',    'IT Support',          'PER-105', 'fatima.mendoza@fake.sentricell.local',     '$2y$10$placeholderhashvalueforseedonly1234567890ab', 'google', 'user',  'approved', NOW() - INTERVAL 5 DAY);

-- ============================================================
-- Dashboard card queries
-- ============================================================
-- Total Logs
SELECT COUNT(*) AS total_logs
FROM security_events;

-- Authorized
SELECT COUNT(*) AS authorized_logs
FROM security_events
WHERE event_type = 'Authorized';

-- Unauthorized
SELECT COUNT(*) AS unauthorized_logs
FROM security_events
WHERE event_type = 'Unauthorized';

-- Anomaly
SELECT COUNT(*) AS anomaly_logs
FROM security_events
WHERE event_type = 'Anomaly Detected';

-- Visitors (inferred by badge prefix VIS-)
SELECT COUNT(*) AS visitor_logs
FROM security_events
WHERE badge_number LIKE 'VIS-%';

-- Personnel (inferred by badge prefix PER-)
SELECT COUNT(*) AS personnel_logs
FROM security_events
WHERE badge_number LIKE 'PER-%';

-- Today
SELECT COUNT(*) AS today_logs
FROM security_events
WHERE DATE(timestamp) = CURDATE();

-- ============================================================
-- Table data queries (for your UI tables)
-- ============================================================
-- Table 1: RFID tag | Timestamp | IN/OUT/HOLD | Type | Auth Level | Card status | Name
SELECT
    uid AS `RFID tag`,
    timestamp AS `Timestamp`,
    CASE
        WHEN message LIKE '%HOLD%' THEN 'HOLD'
        ELSE UPPER(in_out)
    END AS `IN/OUT/HOLD`,
    CASE
        WHEN badge_number LIKE 'VIS-%' THEN 'Visitor'
        ELSE 'Personnel'
    END AS `Type`,
    authorization_level AS `Auth Level`,
    CASE
        WHEN message LIKE '%Disabled%' THEN 'Disabled'
        WHEN message LIKE '%Expired%' THEN 'Expired'
        WHEN message LIKE '%Unknown%' THEN 'Unknown'
        ELSE 'Active'
    END AS `Card status`,
    name AS `Name`
FROM security_events
ORDER BY timestamp DESC;

-- Table 2: RFID tag | Timestamp | IN/OUT/HOLD | Type | Auth Level | Card status | Name | Message | Details
SELECT
    uid AS `RFID tag`,
    timestamp AS `Timestamp`,
    CASE
        WHEN message LIKE '%HOLD%' THEN 'HOLD'
        ELSE UPPER(in_out)
    END AS `IN/OUT/HOLD`,
    CASE
        WHEN badge_number LIKE 'VIS-%' THEN 'Visitor'
        ELSE 'Personnel'
    END AS `Type`,
    authorization_level AS `Auth Level`,
    CASE
        WHEN message LIKE '%Disabled%' THEN 'Disabled'
        WHEN message LIKE '%Expired%' THEN 'Expired'
        WHEN message LIKE '%Unknown%' THEN 'Unknown'
        ELSE 'Active'
    END AS `Card status`,
    name AS `Name`,
    message AS `Message`,
    CONCAT('event_type=', event_type, '; badge=', IFNULL(badge_number, 'N/A')) AS `Details`
FROM security_events
ORDER BY timestamp DESC;

-- Table 3: Name | Position | Badge | Email | Provider | Role | Requested | Actions
SELECT
    name AS `Name`,
    position AS `Position`,
    badge_number AS `Badge`,
    email AS `Email`,
    auth_provider AS `Provider`,
    role AS `Role`,
    created_at AS `Requested`,
    'Approve / Reject' AS `Actions`
FROM dashboard_users
WHERE status = 'pending'
ORDER BY created_at DESC;

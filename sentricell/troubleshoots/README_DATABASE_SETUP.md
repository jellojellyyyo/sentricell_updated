# Database Setup Instructions

## Fresh install (recommended)

Import `database/sentricell_full_schema.sql` in phpMyAdmin (creates database `sentricell` and tables). Then open the app once so `ensure_main_admin()` can run.

## Migrating from database `makasecurecell` → `sentricell` (keep existing rows)

1. **Backup:** `mysqldump -u root -p makasecurecell > backup_makasecurecell.sql`
2. In phpMyAdmin, confirm database **`makasecurecell`** exists and has your data.
3. Import **`database/migrate_makasecurecell_to_sentricell.sql`** (SQL tab → paste file contents → Go, or Import the file).  
   - If MySQL errors on a table that does not exist in `makasecurecell`, remove or comment out that block in the script and run again.  
   - If you use **`sentricell_device_last_seen`**, uncomment the last block in that file.
4. Spot-check row counts in **`sentricell`** vs **`makasecurecell`**.
5. Set **`$DB_NAME = 'sentricell'`** in `config.php` (already the default for new installs).
6. Open the site once; PHP migrations will add any newer columns to `sentricell` if needed.
7. When satisfied, you can keep **`makasecurecell`** as archive or drop it after another backup.

**Alternative (full dump rename):**  
`mysqldump -u root -p makasecurecell` → replace `makasecurecell` with `sentricell` in the dump (including `CREATE DATABASE` / `USE`) → import into a new `sentricell` database.

## Step 1: Run Database Migration (existing installs)

1. Open phpMyAdmin (http://localhost/phpmyadmin)
2. Select the `sentricell` database (or create it / rename from `makasecurecell` if upgrading)
3. Go to the "SQL" tab
4. Copy and paste the contents of `database_migration.sql`
5. Click "Go" to execute

**OR** run via command line:
```bash
mysql -u root -p sentricell < database_migration.sql
```

## Step 2: Setup Authorized RFID Cards

1. In phpMyAdmin, go to the SQL tab
2. Copy and paste the contents of `setup_authorized_cards.sql`
3. Click "Go" to execute

**Important:** Replace the example UID values with actual RFID card UIDs from your ESP32.

## Step 3: Get RFID Card UIDs

1. Upload the ESP32 code to your device
2. Open Serial Monitor (115200 baud)
3. Scan your RFID cards
4. Copy the UID values shown in Serial Monitor
5. Update the `authorized_rfid_cards` table with real UIDs

## Step 4: Add Cards via SQL

```sql
INSERT INTO authorized_rfid_cards (uid, name, badge_number, authorization_level) 
VALUES ('YOUR_ACTUAL_UID', 'Person Name', 'BADGE-123', 'Officer');
```

## Database Tables

### `security_events`
Stores all security events (RFID scans, manual logs, etc.)

### `authorized_rfid_cards`
Stores authorized RFID card information for automatic lookup

## Manual SQL Commands

### View all events:
```sql
SELECT * FROM security_events ORDER BY timestamp DESC;
```

### View authorized cards:
```sql
SELECT * FROM authorized_rfid_cards WHERE is_active = 1;
```

### Add a new authorized card:
```sql
INSERT INTO authorized_rfid_cards (uid, name, badge_number, authorization_level) 
VALUES ('UID_HERE', 'Name Here', 'BADGE-123', 'Officer');
```

### Deactivate a card:
```sql
UPDATE authorized_rfid_cards SET is_active = 0 WHERE uid = 'UID_HERE';
```

### Delete old events:
```sql
DELETE FROM security_events WHERE timestamp < DATE_SUB(NOW(), INTERVAL 30 DAY);
```


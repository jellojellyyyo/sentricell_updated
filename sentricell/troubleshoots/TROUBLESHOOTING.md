# Troubleshooting Connection Issues

## Issue: ESP32 gets "Connection Refused" but browser works

### Step 1: Test Basic Connectivity

1. Open this URL in your browser (from your PC):
   ```
   http://192.168.1.8/sentricell/test_connection.php
   ```
   
   You should see JSON with server info. If this works, the server is accessible.

### Step 2: Configure XAMPP to Accept Network Connections

**By default, XAMPP only accepts connections from localhost. You need to configure it to accept network connections:**

1. Open XAMPP Control Panel
2. Click **Config** button next to Apache
3. Select **httpd.conf**
4. Find this line (around line 245):
   ```
   Listen 80
   ```
5. Change it to:
   ```
   Listen 0.0.0.0:80
   ```
   OR
   ```
   Listen *:80
   ```

6. Find this section (around line 280-290):
   ```
   <Directory />
       AllowOverride none
       Require all denied
   </Directory>
   ```
   
7. Change `Require all denied` to:
   ```
   Require all granted
   ```

8. Find this section (around line 250):
   ```
   <Directory "C:/xampp/htdocs">
       Options Indexes FollowSymLinks Includes ExecCGI
       AllowOverride All
       Require local
   </Directory>
   ```
   
9. Change `Require local` to:
   ```
   Require all granted
   ```

10. Save the file and restart Apache in XAMPP Control Panel

### Step 3: Configure Windows Firewall

1. Open **Windows Defender Firewall**
2. Click **Advanced settings**
3. Click **Inbound Rules** → **New Rule**
4. Select **Port** → **Next**
5. Select **TCP**, enter port **80** → **Next**
6. Select **Allow the connection** → **Next**
7. Check all profiles (Domain, Private, Public) → **Next**
8. Name it "XAMPP Apache" → **Finish**

**OR** Temporarily disable firewall to test:
- Control Panel → Windows Defender Firewall → Turn Windows Defender Firewall on or off
- Turn off for Private networks (temporarily for testing)

### Step 4: Verify Your IP Address

1. Open Command Prompt (cmd)
2. Type: `ipconfig`
3. Look for your active network adapter (WiFi or Ethernet)
4. Find **IPv4 Address** - this should match `192.168.1.8` in your ESP32 code

If your IP is different (e.g., `192.168.1.9`), update line 31 in ESP32_RFID_Reader.ino:
```cpp
const char* SERVER_IP = "192.168.1.9";  // Your actual IP
```

### Step 5: Test from ESP32

After making changes:
1. Restart Apache in XAMPP
2. Upload updated ESP32 code
3. Check Serial Monitor - it should show "✓ Server is reachable!"

### Step 6: Alternative - Use Your PC's Hostname

If IP keeps changing, you can use your PC's hostname:
1. Find your PC name: Right-click This PC → Properties → Computer name
2. Update ESP32 code:
   ```cpp
   const char* SERVER_IP = "YOUR-PC-NAME.local";  // e.g., "DESKTOP-ABC123.local"
   ```

### Quick Test Commands

**From Command Prompt (on your PC):**
```cmd
netstat -an | findstr :80
```
This shows if Apache is listening on all interfaces (0.0.0.0:80) or just localhost (127.0.0.1:80)

**From another device on same network:**
Try accessing: `http://192.168.1.8/sentricell/test_connection.php`

If this works from another device, ESP32 should work too.


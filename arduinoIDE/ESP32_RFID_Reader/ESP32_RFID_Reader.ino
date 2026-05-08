/*
 * SentriCell - ESP32 PIR + UHF RFID Reader
 * Sends RFID tag data to web server with LED/Buzzer feedback
 * 
 * Required Libraries:
 * - WiFi (built-in)
 * - HTTPClient (built-in)
 * 
 * Hardware Connections:
 * - Power: expansion board DC jack 6.5–16 V (e.g. 12 V 1 A adapter) OR USB 5 V — follow board silkscreen.
 * - LED          -> GPIO 2 (optional series resistor ~220 Ω if bare LED)
 * - Buzzer       -> GPIO 4 (active buzzer: + to GPIO via transistor if needed; − to GND)
 * - PIR #1 “approach / in” (HC-SR501 style): VCC -> 5V, GND -> GND, OUT -> GPIO 27
 * - PIR #2 “exit / out”: same power rails, OUT -> GPIO 32 (aim so each side of the turnstile has its own zone)
 *
 * EXPANSION BOARD / ESP32 SHIELD — wiring checklist (code uses GPIO numbers 27 and 32):
 * - Open your board’s **pinout diagram**. Use holes labeled **GPIO27 / IO27** and **GPIO32 / IO32**, not a random
 *   “D27” unless the doc says it maps to that GPIO. Many boards print both “GPIO” and “D#”; they must match this sketch.
 * - **Three wires per PIR**: (1) GND → expansion **GND** (same ground as ESP32). (2) VCC → **5V** (or 3.3V only if
 *   your module is 3.3 V rated — HC-SR501 is usually 5 V). (3) **OUT → signal GPIO only** — never to 3.3V/5V rails.
 * - HC-SR501 pin order **varies by brand**: often [VCC | OUT | GND] or [VCC | GND | OUT]. Read the **silkscreen**
 *   on the PIR PCB; swapping OUT and VCC fries the sensor or sticks the ESP32 pin HIGH.
 * - **OUT voltage**: ESP32 inputs are **3.3 V max**. Many HC-SR501 modules output ~3.3 V logic even with VCC=5 V; if
 *   you measure **~5 V on OUT** with a meter, add a divider (e.g. 10 kΩ from OUT to GPIO, 20 kΩ from GPIO to GND)
 *   or use a 3.3 V-compatible PIR.
 * - **Quick test**: unplug OUT from GPIO27 — with INPUT_PULLDOWN, boot snapshot for that pin should read **LOW**. If
 *   it stays HIGH, wrong pin or short to supply.
 * - **“Covering” the dome** often does **not** trigger (no IR *change*). Test with a **slow wave** 0.5–2 m in front.
 * - UHF RFID UART TX -> ESP32 RX (see RFID_RX_PIN)
 * - UHF RFID UART RX -> ESP32 TX (see RFID_TX_PIN)
 * - Turnstile servo signal -> SERVO_PIN (default GPIO 18; many expansion boards use 13 or 15 — change
 *   SERVO_PIN below to match your silkscreen). Servo needs adequate 5 V current; tie servo supply GND to ESP32 GND.
 *   Yellow/orange = signal to GPIO; red = +5 V; brown = GND. 3.3 V PWM often works; if not, use a logic-level shifter.
 *   Authorized scans: server "in_out" In → turn one way (outward), Out → opposite; magnitude SERVO_TURN_DEGREES from SERVO_REST_ANGLE.
 *
 * Turnstile uses native LEDC PWM (50 Hz) — no ESP32Servo library required.
 *
 * PIR wiring checks if you get random motion: shared GND with ESP32; OUT must be 3.3 V logic (many
 * boards are OK at 5 V VCC). Loose OUT = floating pin = garbage. Turn sensitivity down if it triggers
 * to heat/air. If your module is active-LOW, set PIR_ACTIVE_STATE to LOW below.
 *
 * PIRs react to *moving* heat (IR change). Firmware treats “debounced ON” as an occupancy spell so
 * standing in the beam still alarms once the sensor has latched ON; if the module goes LOW while you
 * stand perfectly still, only a new ON spell can re-trigger. For true presence ranging use ultrasonic/ToF.
 */

#include <WiFi.h>
#include <HTTPClient.h>
#include "esp32-hal-ledc.h"

// ===== WIFI CONFIG =====
const char* WIFI_SSID = "cloudtek internet 2.4G";
const char* WIFI_PASS = "abcd1234";

// ===== SERVER CONFIG =====
// Change this to your PC's local IPv4 (not localhost!)
const char* SERVER_IP = "192.168.100.38";   // <-- replace with your own IP
const char* ENDPOINT_PATH = "/sentricell/rfid_receive.php";
const char* TEST_ENDPOINT_PATH = "/sentricell/test_connection.php";
const char* MOTION_ENDPOINT_PATH = "/sentricell/motion_receive.php";
const char* SECRET_KEY = "MY_SECRET_KEY_123";  // must match PHP side

// ===== UHF RFID (JRD-R035) UART CONFIG =====
// NOTE: Adjust these pins to match your wiring.
#define RFID_RX_PIN 26
#define RFID_TX_PIN 25
#define RFID_UART_BAUD 115200

// If your module outputs 5V UART TX, use a level shifter before ESP32 RX.
// On many UHF modules, baud is 115200 and output is text with EPC/ID.

// ===== LED & BUZZER PINS =====
#define LED_PIN 2
#define BUZZER_PIN 4

// ===== TURNSTILE SERVO (authorized RFID only) =====
// If the servo never moves, set SERVO_PIN to the GPIO your expansion board labels for servo (often 13, 15, or 18).
#define SERVO_PIN 13
// Set to 1 to swap which direction is used for In vs Out (hardware mirrored).
#define SERVO_REVERSE_ANGLES 0
// Idle position between moves (degrees). In/Out each move SERVO_TURN_DEGREES from here, opposite directions.
// SERVO_REST_TRIM_PERCENT shifts idle (and open positions) left: subtracts N% of 180° from 90° (e.g. 3 → 85°). Use a negative value to shift right instead.
#define SERVO_REST_TRIM_PERCENT 8
#define SERVO_REST_ANGLE (90 - (180 * SERVO_REST_TRIM_PERCENT) / 100)
// How far the servo turns each access from SERVO_REST_ANGLE (In one way, Out the other).
// Percent of a 90° swing from rest toward 0° or 180° (e.g. 70 → 63°). Adjust 45–100 as needed.
#define SERVO_TURN_PERCENT 75
#define SERVO_TURN_DEGREES ((90 * SERVO_TURN_PERCENT) / 100)
// How long to hold open before returning (ms).
#define TURNSTILE_HOLD_MS 4000
// Pulse width limits (µs) — widen if your servo doesn’t reach full travel (common: 500–2500).
#define SERVO_MIN_US 500
#define SERVO_MAX_US 2500
// 1 = print servo steps on Serial (115200) when opening gate
#define SERVO_DEBUG 0
// 1 = on boot, pulse servo between min/max µs once (proves wiring / power — disable after test)
#define SERVO_BOOT_TEST 0
// LEDC channel (Arduino core 2.x); ignored on core 3.x pin-based API
#define SERVO_LEDC_CHANNEL 7

// ===== PIR SENSOR CONFIG =====
// PIR only sees IR heat change — it cannot measure distance. For ~1 m range, turn the
// sensitivity pot on the module (often clockwise = farther) and aim the sensor; it is
// not set in code. If you need true distance, use ultrasonic instead.
#define PIR_IN_PIN 27   // side A — must match a **free** GPIO on YOUR expansion board pinout (not just “pin 27” label)
#define PIR_OUT_PIN 32  // side B — if 27/32 are used by shield LCD/SD/etc., change both to other free GPIOs here
// Most PIR modules output HIGH when motion is detected. If yours idles HIGH and pulls LOW on motion,
// set this to LOW.
#define PIR_ACTIVE_STATE HIGH
// 1 = INPUT (no pull). Unconnected/floating GPIO on ESP32 often reads HIGH forever — looks like PIR stuck ON.
// 0 = INPUT_PULLDOWN (default): idle reads LOW unless PIR OUT strongly drives HIGH — use for real wiring.
#ifndef PIR_PIN_INPUT_ONLY
#define PIR_PIN_INPUT_ONLY 0
#endif
// 0 = off (recommended when stable). Set e.g. 4000 to print [PIR raw] every N ms while debugging.
#ifndef PIR_RAW_STATUS_INTERVAL_MS
#define PIR_RAW_STATUS_INTERVAL_MS 0
#endif
// 1 = print one “zones NOT armed” help block per boot if both pins stay MOTION (no Serial spam every 20 s).
#ifndef PIR_STUCK_HIGH_HELP_ONCE
#define PIR_STUCK_HIGH_HELP_ONCE 1
#endif
// Hot rooms / sun / retrigger can keep HC-SR501 OUT HIGH so the chip never sees “idle LOW” → zones stay disarmed.
// Set to 1 to arm anyway after PIR_ARM_WITHOUT_IDLE_LOW_AFTER_MS (no instant alert; still need a real LOW→HIGH later).
#ifndef PIR_ARM_WITHOUT_IDLE_LOW
#define PIR_ARM_WITHOUT_IDLE_LOW 0
#endif
#ifndef PIR_ARM_WITHOUT_IDLE_LOW_AFTER_MS
#define PIR_ARM_WITHOUT_IDLE_LOW_AFTER_MS 45000UL  // ms after boot guard ends
#endif
const unsigned long MOTION_CHECK_INTERVAL = 25; // ms — sample often enough for short PIR pulses
// Min time between separate motion events (after PIR has gone inactive again).
const unsigned long MOTION_COOLDOWN = 5000;      // ms between edge-triggered events (per sensor)
const char* MOTION_SENSOR_ID_IN = "PIR_TURNSTILE_IN";
const char* MOTION_SENSOR_ID_OUT = "PIR_TURNSTILE_OUT";
// Short delay before treating PIR as “real” (filters power spikes).
const unsigned long PIR_DETECTION_GRACE_MS = 400;
const unsigned long PIR_RFID_GRACE_WINDOW = 1800; // ms to wait for RFID after PIR edge
// After power-up, PIR often goes HIGH briefly — do not treat edges until this time (sync prev each loop).
const unsigned long PIR_BOOT_GUARD_MS = 15000;
// If PIR stays filtered-HIGH (retrigger / heat / drafts) with no filtered LOW for this long, reset the
// stuck timer only. Do NOT clear prevFiltered here — that would fake a rising edge every interval and
// cause periodic false “motion + no RFID” beeps (was 60s with old false assignment).
const unsigned long PIR_STUCK_HIGH_REARM_MS = 60000;
// Fewer samples = catch brief pulses; 2 * 25ms ≈ 50ms “on” to assert motion.
const uint8_t PIR_ACTIVE_CONSECUTIVE_REQUIRED = 3;  // 3 * 25ms — fewer glitch “motion” starts
const uint8_t PIR_CLEAR_CONSECUTIVE_REQUIRED = 2;  // stable LOW before session clears
// Debounced LOW must last at least this long before a HIGH spell can start an intruder (ms). Stops
// noise / brief dips before the PIR sticks HIGH from counting as “you walked in.” Set 0 to disable.
#ifndef PIR_MIN_QUIET_LOW_MS
#define PIR_MIN_QUIET_LOW_MS 600
#endif
// If filtered “occupancy spell” lasts this long, start the same grace window as a rising edge (covers
// retrigger mode / missed edges). Time is from spell start, not “since last LOW” — standing still no
// longer disables this after a few seconds.
const unsigned long PIR_SUSTAINED_FILTERED_MS = 250;
// No *sustained* intruder from a PIR that has not seen any LOW sample for this long (stuck sensor / wiring).
const unsigned long PIR_CHRONIC_STUCK_NO_LOW_MS = 420000; // 7 min
// Set to 1 to allow RFID scan to cancel PIR intruder alert (was falsely blocking motion when UHF polled).
#define PIR_RFID_CAN_CANCEL_INTRUDER_ALERT 0
// 1 = print PIR pin + state every few seconds (Serial Monitor)
#define PIR_SERIAL_DEBUG 0

// ===== GLOBAL OBJECTS =====
String lastEpc = "";
unsigned long lastScanTime = 0;
const unsigned long SCAN_DELAY = 2000; // 2 seconds between scans

// ===== MOTION DETECTION STATE (one row per PIR) =====
struct PirChannel {
  uint8_t pin;
  const char* sensorId;
  const char* inOutPost; // sent to PHP: "In" or "Out"
  uint8_t highCount;
  uint8_t lowCount;
  bool prevFiltered;
  unsigned long lastFilteredLowMs;
  bool pending;
  unsigned long pendingStart;
  bool beepLatched;
  bool cancelledByRfid;
  unsigned long lastPostedMs;
  bool sessionMotionActive;
  // After an intruder beep, require clear LOW before another *sustained* trigger (edge still needs LOW→HIGH).
  bool rearmAfterLow;
  unsigned long lastStuckHighReconcileMs;   // throttle prevFiltered sync when HIGH never drops
  unsigned long occupancySpellStartMs;       // 0 = inactive; set when debounced motion becomes active
  bool sustainedFiredThisSpell;              // one sustained-based pending per occupancy spell
  // No edge/sustained/intruder POST until this channel has seen debounced idle LOW once (blocks stuck HIGH).
  bool motionLogicArmed;
  unsigned long anchorQuietLowMs;            // 0 = not in debounced LOW spell; else millis() when LOW started
  unsigned long lowDurationBeforeHighMs;     // length of last debounced LOW before current HIGH spell
};

static PirChannel g_pirChannels[] = {
    {PIR_IN_PIN, MOTION_SENSOR_ID_IN, "In", 0, 0, false, 0, false, 0, false, false, 0, false, false, 0, 0, false, false, 0, 0},
    {PIR_OUT_PIN, MOTION_SENSOR_ID_OUT, "Out", 0, 0, false, 0, false, 0, false, false, 0, false, false, 0, 0, false, false, 0, 0},
};
static const int G_PIR_CHANNEL_COUNT = sizeof(g_pirChannels) / sizeof(g_pirChannels[0]);

unsigned long lastMotionCheck = 0;

// Avoid spamming WiFi.begin() in loop; it can cause ESP32 warnings.
unsigned long lastWifiReconnectAttempt = 0;
const unsigned long WIFI_RECONNECT_INTERVAL = 5000; // ms
// Brief wait / retries so motion POST isn’t lost if WiFi reconnects seconds later (see loop reconnect).
const unsigned long MOTION_POST_WIFI_WAIT_MS = 4000;
const int MOTION_POST_HTTP_RETRIES = 3;
const unsigned long UHF_POLL_INTERVAL = 350; // ms

unsigned long lastUartDataTime = 0;
unsigned long lastUhfPollTime = 0;
#if PIR_SERIAL_DEBUG
unsigned long lastPirDebugPrint = 0;
#endif

// Forward declarations (avoid relying on auto-generated Arduino prototypes).
void checkPirSensor();
void checkUhfReader();
void triggerMotionAlert();
struct RfidServerResult {
  bool authorized;
  bool inOutIsIn; // from JSON in_out: true=In (outward turn), false=Out (other way)
};

void triggerAlert(bool authorized, bool inOutIsIn = true);
RfidServerResult sendToServer(String uid, String tagType);
void sendMotionDetection(const char* sensorId, const char* inOutPost);
void initUhfUart(uint32_t baud);
void sendUhfSinglePollCommand();
void processUhfFrameHex(const String& frameHex);
bool isLikelyValidUhfEpc(const String& epc);
void notifyPirRfidReadDuringScan(unsigned long readMillis);
void setupTurnstileServo();
void turnstileOpenAuthorized(bool inOutIsIn);

// ========== SETUP ==========
void setup() {
  Serial.begin(115200);
  delay(1000);
  
  Serial.println("\n=== SentriCell RFID Reader ===");
  
  // Initialize LED and Buzzer
  pinMode(LED_PIN, OUTPUT);
  pinMode(BUZZER_PIN, OUTPUT);
  digitalWrite(LED_PIN, LOW);
  digitalWrite(BUZZER_PIN, LOW);

  for (int i = 0; i < G_PIR_CHANNEL_COUNT; i++) {
#if PIR_PIN_INPUT_ONLY
    pinMode(g_pirChannels[i].pin, INPUT);
#else
    pinMode(g_pirChannels[i].pin, INPUT_PULLDOWN);
#endif
  }

  setupTurnstileServo();

  // Initialize UHF RFID UART
  initUhfUart(RFID_UART_BAUD);
  delay(200);
  Serial.println("UHF RFID Reader initialized (UART)");
  
  // Connect to WiFi
  Serial.print("Connecting to WiFi: ");
  Serial.println(WIFI_SSID);
  WiFi.mode(WIFI_STA);
  WiFi.persistent(false);
  WiFi.setAutoReconnect(false);
  WiFi.setSleep(false);
  WiFi.disconnect(true);
  delay(200);
  WiFi.begin(WIFI_SSID, WIFI_PASS);
  
  int attempts = 0;
  while (WiFi.status() != WL_CONNECTED && attempts < 40) {
    Serial.print(".");
    delay(500);
    attempts++;
  }
  
  if (WiFi.status() == WL_CONNECTED) {
    Serial.println("\nWiFi connected!");
    Serial.print("Local IP: ");
    Serial.println(WiFi.localIP());
    Serial.print("RSSI: ");
    Serial.println(WiFi.RSSI());
    Serial.print("Server URL: http://");
    Serial.print(SERVER_IP);
    Serial.println(ENDPOINT_PATH);
    
    // Test server connection
    Serial.println("\nTesting server connection...");
    testServerConnection();
    
    // Quick LED blink to indicate WiFi connected
    digitalWrite(LED_PIN, HIGH);
    delay(100);
    digitalWrite(LED_PIN, LOW);
  } else {
    Serial.println("\nWiFi connection failed!");
    Serial.print("WiFi.status(): ");
    Serial.println((int)WiFi.status());
    Serial.print("RSSI: ");
    Serial.println(WiFi.RSSI());
    Serial.println("WiFi diagnostics:");
    WiFi.printDiag(Serial);

    // Extra: scan nearby networks to confirm visibility of the SSID.
    Serial.println("\nScanning nearby WiFi networks...");
    int n = WiFi.scanNetworks(/*async=*/false, /*show_hidden=*/true);
    Serial.printf("Found %d networks\n", n);

    bool foundTarget = false;
    for (int i = 0; i < n; i++) {
      String ssid = WiFi.SSID(i);
      if (ssid == WIFI_SSID) {
        foundTarget = true;
        Serial.print("Target SSID found: ");
        Serial.println(ssid);
        Serial.print("  RSSI: ");
        Serial.println(WiFi.RSSI(i));
        Serial.print("  Channel: ");
        Serial.println(WiFi.channel(i));
        Serial.print("  Encryption: ");
        Serial.println(WiFi.encryptionType(i));
      }
    }
    if (!foundTarget) {
      Serial.println("Target SSID not found in scan results (or hidden/blocked).");
    }
  }
  
  Serial.println("\n=== System Ready ===");
  Serial.print("PIR: ignoring motion edges for ");
  Serial.print(PIR_BOOT_GUARD_MS / 1000);
  Serial.println(" s after boot (avoids false trigger on upload).");
  Serial.println("\n--- PIR snapshot (digitalRead) ---");
#if PIR_PIN_INPUT_ONLY
  Serial.println("(Pin mode: INPUT — if nothing wired, GPIO may falsely read HIGH.)");
#else
  Serial.println("(Pin mode: INPUT_PULLDOWN — with PIR OUT disconnected, expect LOW here.)");
#endif
  for (int i = 0; i < G_PIR_CHANNEL_COUNT; i++) {
    Serial.print("  ");
    Serial.print(g_pirChannels[i].sensorId);
    Serial.print(" GPIO");
    Serial.print(g_pirChannels[i].pin);
    Serial.print(" = ");
    Serial.println(digitalRead(g_pirChannels[i].pin) ? "HIGH" : "LOW");
  }
  Serial.println("Do not rely on *covering* the lens — PIR needs IR *change*; wave across the sensor.");
  Serial.println("If GPIO stays LOW while moving: check OUT->GPIO, GND common, 3.3 V logic (not 5 V OUT).");
  Serial.println("If GPIO stays HIGH at idle: fix sensitivity/retrigger; motion alarms wait for idle LOW once.");
#if PIR_RAW_STATUS_INTERVAL_MS > 0
  Serial.print("[PIR raw] every ");
  Serial.print(PIR_RAW_STATUS_INTERVAL_MS / 1000);
  Serial.println(" s (set PIR_RAW_STATUS_INTERVAL_MS 0 to disable).\n");
#endif
  Serial.println("Waiting for RFID cards...\n");
}

// ========== MAIN LOOP ==========
void loop() {
  // Check WiFi connection
  if (WiFi.status() != WL_CONNECTED) {
    unsigned long now = millis();
    if (now - lastWifiReconnectAttempt > WIFI_RECONNECT_INTERVAL) {
      lastWifiReconnectAttempt = now;
      Serial.println("\nWiFi not connected. Reconnecting...");
      WiFi.disconnect();
      WiFi.begin(WIFI_SSID, WIFI_PASS);
    }
  }

  // Priority 1: Check UHF first (registered/unregistered tag detection).
  checkUhfReader();

  // Priority 2: PIR fallback only when no RFID is detected in grace window.
  checkPirSensor();
}

// ========== FUNCTIONS ==========

// Test server connection on startup
void testServerConnection() {
  HTTPClient http;
  String url = String("http://") + String(SERVER_IP) + String(TEST_ENDPOINT_PATH);
  
  http.setTimeout(8000);
  http.begin(url);

  Serial.print("Testing server connection (GET): ");
  Serial.println(url);

  int httpCode = http.GET();
  
  if (httpCode > 0) {
    Serial.println("✓ Server is reachable!");
    Serial.printf("  Response code: %d\n", httpCode);
    String payload = http.getString();
    Serial.print("  Response: ");
    Serial.println(payload);
  } else {
    Serial.println("✗ Server connection failed!");
    Serial.printf("  Error code: %d\n", httpCode);
    Serial.println("  Troubleshooting:");
    Serial.println("    1. Verify XAMPP/Apache is running");
    Serial.println("    2. Check server IP: " + String(SERVER_IP));
    Serial.println("    3. Test in browser: " + url);
    Serial.println("    4. Check Windows Firewall settings");
    Serial.println("    5. Ensure ESP32 and PC are on same network");
  }
  
  http.end();
}

// Extract EPC/UID from a UART line coming from the UHF reader.
// Many UHF firmwares print EPC as spaced/colon-separated bytes (e.g. "30 13 AB ..."),
// so we collect ALL hex digits (preferably from the portion after "EPC").
static bool isHexChar(char c) {
  return (c >= '0' && c <= '9') ||
         (c >= 'A' && c <= 'F') ||
         (c >= 'a' && c <= 'f');
}

static String extractEpcFromLine(const String& line) {
  // If line has "EPC" keyword, parse only after that to avoid grabbing other hex values.
  String up = line;
  up.toUpperCase();
  int idx = up.indexOf("EPC");
  // Skip the "EPC" token itself so we don't accidentally include 'E'/'C' in UID.
  String relevant = (idx >= 0) ? line.substring(idx + 3) : line;

  String hex = "";
  hex.reserve(relevant.length());
  for (size_t i = 0; i < relevant.length(); i++) {
    char c = relevant[i];
    if (isHexChar(c)) {
      hex += c;
    }
  }

  hex.toUpperCase();

  // EPC should be much longer than a short token.
  if (hex.length() < 8) return "";
  return hex;
}

bool isLikelyValidUhfEpc(const String& epc) {
  if (epc.length() < 8 || epc.length() > 64) return false;
  if ((epc.length() % 2) != 0) return false;

  // Filter obvious noise patterns like F1F1F1... or 000000...
  bool allSame = true;
  for (size_t i = 1; i < epc.length(); i++) {
    if (epc[i] != epc[0]) {
      allSame = false;
      break;
    }
  }
  if (allSame) return false;
  if (epc.indexOf("F1F1F1F1") >= 0) return false;
  return true;
}

// Only cancel PIR "intruder" when a tag is actually read during the PIR window.
// Optional: cancel PIR intruder alert if a tag is read during the grace window.
void notifyPirRfidReadDuringScan(unsigned long readMillis) {
#if !PIR_RFID_CAN_CANCEL_INTRUDER_ALERT
  (void)readMillis;
  return;
#else
  for (int i = 0; i < G_PIR_CHANNEL_COUNT; i++) {
    PirChannel& ch = g_pirChannels[i];
    if (!ch.pending) continue;
    if (readMillis < ch.pendingStart + PIR_DETECTION_GRACE_MS) continue;
    if (readMillis > ch.pendingStart + PIR_RFID_GRACE_WINDOW) continue;
    ch.cancelledByRfid = true;
  }
#endif
}

// Continuously reads UHF UART text output and posts new EPCs to the server.
void checkUhfReader() {
  static String lineBuf = "";
  static unsigned long lastUartByteTime = 0;
  static String rawFrameHex = "";

  auto flushAndParse = [&]() {
    if (lineBuf.length() == 0) return;
    String epc = extractEpcFromLine(lineBuf);
    if (epc.length() > 0 && isLikelyValidUhfEpc(epc)) {
      unsigned long currentTime = millis();
      if (epc == lastEpc && (currentTime - lastScanTime) < SCAN_DELAY) {
        lineBuf = "";
        return; // debounce duplicate EPC
      }

      lastEpc = epc;
      lastScanTime = currentTime;
      notifyPirRfidReadDuringScan(currentTime);

      Serial.println("\n=== UHF Tag Detected ===");
      Serial.print("EPC/UID: ");
      Serial.println(epc);

      // Visual/audio feedback on scan
      digitalWrite(LED_PIN, HIGH);
      digitalWrite(BUZZER_PIN, HIGH);
      delay(200);
      digitalWrite(LED_PIN, LOW);
      digitalWrite(BUZZER_PIN, LOW);

      String tagType = "UHF";
      if (WiFi.status() == WL_CONNECTED) {
        RfidServerResult r = sendToServer(epc, tagType);
        triggerAlert(r.authorized, r.inOutIsIn);
      } else {
        Serial.println("ERROR: WiFi not connected!");
        triggerAlert(false);
      }
    }
    lineBuf = "";
  };

  // JRD-R035 commonly needs explicit inventory command to return EPC data.
  if (millis() - lastUhfPollTime > UHF_POLL_INTERVAL) {
    lastUhfPollTime = millis();
    sendUhfSinglePollCommand();
  }

  while (Serial1.available() > 0) {
    uint8_t b = (uint8_t)Serial1.read();
    char c = (char)b;
    lastUartByteTime = millis();
    lastUartDataTime = millis();

    if (b < 0x10) rawFrameHex += "0";
    rawFrameHex += String(b, HEX);
    rawFrameHex.toUpperCase();

    if (c == '\n' || c == '\r') {
      flushAndParse();
    } else {
      // Keep only printable characters for UART preview; parser can still extract hex.
      // (Some modules output extra control characters.)
      // Avoid huge buffers if reader spams data without newlines.
      if (lineBuf.length() < 220) {
        lineBuf += c;
      } else {
        // If buffer is full, parse what we have.
        flushAndParse();
      }
    }

    // Frame terminator for JRD protocol is typically 0x7E.
    if (b == 0x7E) {
      if (rawFrameHex.length() > 0) {
        processUhfFrameHex(rawFrameHex);
      }
      rawFrameHex = "";
    }
  }

  // Some UHF modules don’t send '\n'. Flush if we haven't seen data for a moment.
  if (lineBuf.length() > 0 && (millis() - lastUartByteTime) > 250) {
    flushAndParse();
  }

}

void initUhfUart(uint32_t baud) {
  Serial1.end();
  delay(20);
  Serial1.begin(baud, SERIAL_8N1, RFID_RX_PIN, RFID_TX_PIN);
}

void sendUhfSinglePollCommand() {
  // JRD-4035 single poll command from protocol examples.
  static const uint8_t cmd[] = {0xBB, 0x00, 0x22, 0x00, 0x00, 0x22, 0x7E};
  Serial1.write(cmd, sizeof(cmd));
}

void processUhfFrameHex(const String& frameHex) {
  String up = frameHex;
  up.toUpperCase();

  // Typical "status/error" response frame (no EPC payload).
  if (up.startsWith("BB01FF")) {
    return;
  }

  // Single inventory success frame pattern:
  // BB 02 22 00 11 RSSI(1) PC(2) EPC(12) CRC(2) CHK(1) 7E
  // In hex string, EPC starts at chars [16..40).
  if (up.startsWith("BB02220011") && up.length() >= 40) {
    String epc = up.substring(16, 40);
    if (epc.length() >= 8 && isLikelyValidUhfEpc(epc)) {
      unsigned long currentTime = millis();
      if (epc == lastEpc && (currentTime - lastScanTime) < SCAN_DELAY) {
        return; // debounce duplicate EPC
      }

      lastEpc = epc;
      lastScanTime = currentTime;
      notifyPirRfidReadDuringScan(currentTime);

      Serial.println("\n=== UHF Tag Detected ===");
      Serial.print("EPC/UID: ");
      Serial.println(epc);

      digitalWrite(LED_PIN, HIGH);
      digitalWrite(BUZZER_PIN, HIGH);
      delay(200);
      digitalWrite(LED_PIN, LOW);
      digitalWrite(BUZZER_PIN, LOW);

      if (WiFi.status() == WL_CONNECTED) {
        RfidServerResult r = sendToServer(epc, "UHF");
        triggerAlert(r.authorized, r.inOutIsIn);
      } else {
        Serial.println("ERROR: WiFi not connected!");
        triggerAlert(false);
      }
    }
    return;
  }

  // Ignore unknown frames in normal operation.
}

// Send RFID data to server
RfidServerResult sendToServer(String uid, String tagType) {
  RfidServerResult out;
  out.authorized = false;
  out.inOutIsIn = true;
  // Check WiFi first
  if (WiFi.status() != WL_CONNECTED) {
    Serial.println("ERROR: WiFi not connected!");
    return out;
  }
  
  HTTPClient http;
  String url = String("http://") + String(SERVER_IP) + String(ENDPOINT_PATH);
  
  Serial.print("Connecting to: ");
  Serial.println(url);
  
  // Set timeout
  http.setTimeout(8000);
  http.begin(url);
  http.addHeader("Content-Type", "application/x-www-form-urlencoded");
  
  // Prepare POST data
  String postData = "key=" + String(SECRET_KEY);
  postData += "&tag_uid=" + uid;
  postData += "&tag_type=" + tagType;
  postData += "&reader_id=ESP32_Reader1";
  
  Serial.print("POST data: ");
  Serial.println(postData);
  Serial.print("Sending to server... ");
  
  int httpCode = http.POST(postData);
  
  // Detailed error reporting
  if (httpCode > 0) {
    Serial.printf("HTTP Response code: %d\n", httpCode);
    String payload = http.getString();
    Serial.print("Server response: ");
    Serial.println(payload);
    
    // Parse JSON: check Unauthorized first (substring "Authorized" can appear inside words).
    if (httpCode == 200) {
      if (payload.indexOf("\"event_type\":\"Unauthorized\"") >= 0) {
        out.authorized = false;
      } else if (payload.indexOf("\"event_type\":\"Authorized\"") >= 0) {
        out.authorized = true;
        out.inOutIsIn = (payload.indexOf("\"in_out\":\"Out\"") < 0);
      }
    }
    
    if (out.authorized) {
      Serial.print("✓ Authorized access — in_out=");
      Serial.println(out.inOutIsIn ? "In (outward turn)" : "Out (return turn)");
    } else if (httpCode == 200) {
      Serial.println("⚠ Unauthorized access (card not in whitelist / rfid_receive)");
    } else {
      Serial.printf("⚠ Server returned error code: %d\n", httpCode);
    }
    
    http.end();
    return out;
  } else {
    // HTTP request failed
    Serial.printf("ERROR: HTTP request failed! Code: %d\n", httpCode);
    Serial.print("Error details: ");
    
    if (httpCode == -1) {
      Serial.println("Connection failed - Check:");
      Serial.println("  1. Server IP address is correct: " + String(SERVER_IP));
      Serial.println("  2. XAMPP/Apache is running");
      Serial.println("  3. Server and ESP32 are on same network");
      Serial.println("  4. Firewall allows connections on port 80");
      Serial.print("  5. Try accessing in browser: ");
      Serial.println(url);
    } else if (httpCode == -2) {
      Serial.println("Invalid server response");
    } else if (httpCode == -3) {
      Serial.println("Connection timeout");
    } else if (httpCode == -4) {
      Serial.println("Connection lost");
    } else if (httpCode == -5) {
      Serial.println("Invalid server response");
    } else if (httpCode == -6) {
      Serial.println("Connection refused");
    } else if (httpCode == -7) {
      Serial.println("Connection closed");
    } else if (httpCode == -8) {
      Serial.println("File not found (404)");
    } else if (httpCode == -9) {
      Serial.println("Invalid server response");
    } else if (httpCode == -10) {
      Serial.println("Too many redirects");
    } else if (httpCode == -11) {
      Serial.println("Range request not supported");
    } else {
      Serial.println("Unknown error");
    }
    
    String errorMsg = http.errorToString(httpCode);
    if (errorMsg.length() > 0) {
      Serial.print("Error string: ");
      Serial.println(errorMsg);
    }
    
    http.end();
    return out;
  }
}

// Monitor PIRs: rising-edge starts a session; grace/POST runs even if PIR goes low before window ends.
void checkPirSensor() {
  unsigned long now = millis();
#if PIR_RAW_STATUS_INTERVAL_MS > 0
  static unsigned long lastPirRawLineMs = 0;
  if (now - lastPirRawLineMs >= (unsigned long)PIR_RAW_STATUS_INTERVAL_MS) {
    lastPirRawLineMs = now;
    Serial.print("[PIR raw] IN=");
    Serial.print(digitalRead(PIR_IN_PIN));
    Serial.print(" OUT=");
    Serial.println(digitalRead(PIR_OUT_PIN));
  }
#endif
#if PIR_STUCK_HIGH_HELP_ONCE
  if (now >= PIR_BOOT_GUARD_MS) {
    static bool pirStuckHelpPrintedThisBoot = false;
    if (!pirStuckHelpPrintedThisBoot) {
      bool anyArmed = false;
      for (int j = 0; j < G_PIR_CHANNEL_COUNT; j++) {
        if (g_pirChannels[j].motionLogicArmed) {
          anyArmed = true;
          break;
        }
      }
      if (!anyArmed) {
        bool inAct = (digitalRead(PIR_IN_PIN) == PIR_ACTIVE_STATE);
        bool outAct = (digitalRead(PIR_OUT_PIN) == PIR_ACTIVE_STATE);
        if (inAct && outAct) {
          pirStuckHelpPrintedThisBoot = true;
          Serial.println("\n*** PIR: zones NOT armed — both GPIO read MOTION (no idle LOW). Hardware fix required.");
          Serial.println("    Unplug ONE PIR signal wire: if that GPIO goes LOW, that sensor is stuck ON or miswired.");
          Serial.println("    OUT -> GPIO27/32 only (not 3.3V), common GND, 3.3V-safe logic to ESP32.");
          Serial.println("    HOT ROOM: warm air/sun/heaters can keep PIR output HIGH (no idle LOW) — aim away, lower");
          Serial.println("    sensitivity, add airflow shield, or set PIR_ARM_WITHOUT_IDLE_LOW 1 (see sketch).\n");
        }
      }
    }
  }
#endif
  if (now - lastMotionCheck < MOTION_CHECK_INTERVAL) {
    return;
  }
  lastMotionCheck = now;

  for (int i = 0; i < G_PIR_CHANNEL_COUNT; i++) {
    PirChannel& ch = g_pirChannels[i];
    int pirState = digitalRead(ch.pin);
    bool pirActiveFiltered = false;

    if (pirState == PIR_ACTIVE_STATE) {
      if (ch.highCount < 255) ch.highCount++;
      ch.lowCount = 0;
      if (ch.highCount >= PIR_ACTIVE_CONSECUTIVE_REQUIRED) {
        pirActiveFiltered = true;
      }
    } else {
      if (ch.lowCount < 255) ch.lowCount++;
      ch.highCount = 0;
    }

    if (!pirActiveFiltered) {
      ch.lastFilteredLowMs = now;
      if (ch.anchorQuietLowMs == 0) {
        ch.anchorQuietLowMs = now;
      }
    } else {
      if (ch.anchorQuietLowMs != 0) {
        ch.lowDurationBeforeHighMs = now - ch.anchorQuietLowMs;
        ch.anchorQuietLowMs = 0;
      }
    }

    if (ch.pending) {
      unsigned long elapsed = now - ch.pendingStart;

      if (elapsed >= PIR_DETECTION_GRACE_MS) {
#if PIR_RFID_CAN_CANCEL_INTRUDER_ALERT
        if (ch.cancelledByRfid) {
          ch.cancelledByRfid = false;
          ch.pending = false;
          ch.sessionMotionActive = true;
          ch.lastPostedMs = now;
          Serial.println("RFID during PIR window — alert cancelled.");
        } else
#endif
        if (elapsed >= PIR_RFID_GRACE_WINDOW) {
          Serial.print("\n=== MOTION (No RFID) ");
          Serial.print(ch.sensorId);
          Serial.println(" ===");
          if (!ch.beepLatched) {
            triggerMotionAlert();
            ch.beepLatched = true;
          }

          if (WiFi.status() == WL_CONNECTED) {
            sendMotionDetection(ch.sensorId, ch.inOutPost);
          } else {
            Serial.println("ERROR: WiFi not connected! Unable to send motion event.");
          }

          ch.pending = false;
          ch.sessionMotionActive = true;
          ch.lastPostedMs = now;
          ch.rearmAfterLow = true;
        }
      }
    }

    if (now < PIR_BOOT_GUARD_MS) {
      ch.prevFiltered = pirActiveFiltered;
      if (!pirActiveFiltered) {
        ch.occupancySpellStartMs = 0;
        ch.lastStuckHighReconcileMs = 0;
      }
      if (!ch.pending && ch.lowCount >= PIR_CLEAR_CONSECUTIVE_REQUIRED) {
        ch.rearmAfterLow = false;
        if (ch.sessionMotionActive || ch.beepLatched) {
          ch.cancelledByRfid = false;
          ch.sessionMotionActive = false;
          ch.beepLatched = false;
          Serial.print("Motion cleared ");
          Serial.print(ch.sensorId);
          Serial.println(" — ready.");
        }
      }
      continue;
    }

    if (!ch.motionLogicArmed) {
      ch.prevFiltered = pirActiveFiltered;
      if (!pirActiveFiltered && ch.lowCount >= PIR_CLEAR_CONSECUTIVE_REQUIRED) {
        ch.motionLogicArmed = true;
        ch.prevFiltered = false;
        ch.occupancySpellStartMs = 0;
        ch.sustainedFiredThisSpell = false;
        ch.lastStuckHighReconcileMs = 0;
        ch.anchorQuietLowMs = 0;
        ch.lowDurationBeforeHighMs = 0;
        Serial.print("PIR ");
        Serial.print(ch.sensorId);
        Serial.println(" armed after idle LOW — intruder detection active for this zone.");
      }
#if PIR_ARM_WITHOUT_IDLE_LOW
      else if (now >= PIR_BOOT_GUARD_MS + PIR_ARM_WITHOUT_IDLE_LOW_AFTER_MS && pirActiveFiltered) {
        ch.motionLogicArmed = true;
        ch.prevFiltered = true;
        ch.sustainedFiredThisSpell = true;
        ch.occupancySpellStartMs = now;
        ch.lastStuckHighReconcileMs = 0;
        ch.anchorQuietLowMs = 0;
        ch.lowDurationBeforeHighMs = 0;
        Serial.print("PIR ");
        Serial.print(ch.sensorId);
        Serial.println(" armed (no idle LOW — PIR_ARM_WITHOUT_IDLE_LOW). Triggers only after OUT later goes LOW then HIGH.");
      }
#endif
      continue;
    }

    if (!ch.pending && (ch.lastPostedMs == 0 || (now - ch.lastPostedMs) > MOTION_COOLDOWN)) {
      unsigned long msSinceRealFilteredLow =
          (ch.lastFilteredLowMs == 0) ? (now - PIR_BOOT_GUARD_MS) : (now - ch.lastFilteredLowMs);
      bool stuckHighLong = pirActiveFiltered && msSinceRealFilteredLow > PIR_STUCK_HIGH_REARM_MS;
      unsigned long sinceReconcile =
          (ch.lastStuckHighReconcileMs == 0) ? 0 : (now - ch.lastStuckHighReconcileMs);
      if (stuckHighLong &&
          (ch.lastStuckHighReconcileMs == 0 || sinceReconcile >= PIR_STUCK_HIGH_REARM_MS)) {
        // Sync prevFiltered only; never touch lastFilteredLowMs here (sustained gating uses real LOWs).
        ch.prevFiltered = true;
        ch.lastStuckHighReconcileMs = now;
#if PIR_SERIAL_DEBUG
        Serial.print("[PIR] stuck-high reconcile ");
        Serial.println(ch.sensorId);
#endif
      }
    }

    bool cooldownOk = (ch.lastPostedMs == 0 || (now - ch.lastPostedMs) > MOTION_COOLDOWN);
    bool chronicStuckHigh =
        ch.lastFilteredLowMs != 0 && (now - ch.lastFilteredLowMs) > PIR_CHRONIC_STUCK_NO_LOW_MS;

    if (!pirActiveFiltered) {
      ch.occupancySpellStartMs = 0;
      ch.lastStuckHighReconcileMs = 0;
    } else if (ch.occupancySpellStartMs == 0) {
      ch.occupancySpellStartMs = now;
      ch.sustainedFiredThisSpell = false;
    }

    bool edgeRise = pirActiveFiltered && !ch.prevFiltered;

#if PIR_MIN_QUIET_LOW_MS > 0
    bool quietOkForIntruder = (ch.lowDurationBeforeHighMs >= (unsigned long)PIR_MIN_QUIET_LOW_MS);
#else
    bool quietOkForIntruder = true;
#endif

    if (!ch.pending && edgeRise && cooldownOk && quietOkForIntruder) {
      ch.cancelledByRfid = false;
      ch.pending = true;
      ch.pendingStart = now;
      ch.sessionMotionActive = true;
      ch.beepLatched = false;
      ch.sustainedFiredThisSpell = true;
      Serial.print("\nPIR edge ");
      Serial.print(ch.sensorId);
      Serial.println(" — grace timer...");
    } else if (!ch.pending && edgeRise && cooldownOk && !quietOkForIntruder) {
#if PIR_SERIAL_DEBUG
      Serial.print("[PIR] edge ignored (quiet ");
      Serial.print(ch.lowDurationBeforeHighMs);
      Serial.print(" ms < ");
      Serial.print(PIR_MIN_QUIET_LOW_MS);
      Serial.print(" ms) ");
      Serial.println(ch.sensorId);
#endif
    }

    bool canTrySustained =
        pirActiveFiltered && !ch.rearmAfterLow && !ch.pending && cooldownOk && !chronicStuckHigh &&
        quietOkForIntruder && !ch.sustainedFiredThisSpell && ch.occupancySpellStartMs != 0 &&
        (now - ch.occupancySpellStartMs) >= PIR_SUSTAINED_FILTERED_MS;

    if (canTrySustained) {
      ch.cancelledByRfid = false;
      ch.pending = true;
      ch.pendingStart = now;
      ch.sessionMotionActive = true;
      ch.beepLatched = false;
      ch.sustainedFiredThisSpell = true;
      Serial.print("\nPIR sustained ");
      Serial.print(ch.sensorId);
      Serial.println(" — grace timer...");
    }

    ch.prevFiltered = pirActiveFiltered;

    if (!ch.pending && ch.lowCount >= PIR_CLEAR_CONSECUTIVE_REQUIRED) {
      ch.rearmAfterLow = false;
      if (ch.sessionMotionActive || ch.beepLatched) {
        ch.cancelledByRfid = false;
        ch.sessionMotionActive = false;
        ch.beepLatched = false;
        Serial.print("Motion cleared ");
        Serial.print(ch.sensorId);
        Serial.println(" — ready.");
      }
    }
  }

#if PIR_SERIAL_DEBUG
  if (now - lastPirDebugPrint > 3000) {
    lastPirDebugPrint = now;
    for (int j = 0; j < G_PIR_CHANNEL_COUNT; j++) {
      PirChannel& c = g_pirChannels[j];
      Serial.print("[PIR dbg ");
      Serial.print(c.sensorId);
      Serial.print("] GPIO");
      Serial.print(c.pin);
      Serial.print(" raw=");
      Serial.print(digitalRead(c.pin));
      Serial.print(" pend=");
      Serial.println(c.pending);
    }
  }
#endif
}

// Send motion detection event to server
void sendMotionDetection(const char* sensorId, const char* inOutPost) {
  if (WiFi.status() != WL_CONNECTED) {
    Serial.println("Motion: WiFi down — waiting for link...");
    unsigned long waitStart = millis();
    while (WiFi.status() != WL_CONNECTED && (millis() - waitStart) < MOTION_POST_WIFI_WAIT_MS) {
      delay(200);
    }
  }
  if (WiFi.status() != WL_CONNECTED) {
    Serial.println("ERROR: WiFi not connected! Unable to send motion event.");
    return;
  }

  String url = String("http://") + String(SERVER_IP) + String(MOTION_ENDPOINT_PATH);
  String postData = "key=" + String(SECRET_KEY);
  postData += "&sensor_id=" + String(sensorId);
  postData += "&in_out=" + String(inOutPost);
  postData += "&distance=0";
  postData += "&detection_type=PIR";

  Serial.print("Sending motion event to: ");
  Serial.println(url);
  Serial.print("POST data: ");
  Serial.println(postData);

  int httpCode = -1;
  for (int attempt = 0; attempt < MOTION_POST_HTTP_RETRIES; attempt++) {
    if (WiFi.status() != WL_CONNECTED) {
      break;
    }
    HTTPClient http;
    http.setTimeout(8000);
    http.begin(url);
    http.addHeader("Content-Type", "application/x-www-form-urlencoded");
    httpCode = http.POST(postData);
    if (httpCode > 0) {
      Serial.printf("Motion HTTP response: %d\n", httpCode);
      String payload = http.getString();
      Serial.print("Server response: ");
      Serial.println(payload);
      http.end();
      return;
    }
    Serial.printf("Motion POST retry %d/%d (code %d)\n", attempt + 1, MOTION_POST_HTTP_RETRIES, httpCode);
    http.end();
    delay(400);
  }
  Serial.printf("ERROR: Motion POST failed. Last code: %d\n", httpCode);
}

static int servoRestAngle() {
  return SERVO_REST_ANGLE;
}

// In (entering): outward = +SERVO_TURN_DEGREES from rest. Out (leaving): −SERVO_TURN_DEGREES (opposite).
// SERVO_REVERSE_ANGLES swaps the two directions.
static int servoAngleForDirection(bool inOutIsIn) {
#if SERVO_REVERSE_ANGLES
  inOutIsIn = !inOutIsIn;
#endif
  int delta = SERVO_TURN_DEGREES;
  int a = inOutIsIn ? (SERVO_REST_ANGLE + delta) : (SERVO_REST_ANGLE - delta);
  if (a < 0) {
    a = 0;
  }
  if (a > 180) {
    a = 180;
  }
  return a;
}

// Map 0–180° to pulse width (µs). ESP32Servo was unreliable on GPIO 18; LEDC 50 Hz is used instead.
static int servoAngleToUs(int angle) {
  if (angle < 0) {
    angle = 0;
  }
  if (angle > 180) {
    angle = 180;
  }
  return SERVO_MIN_US + (SERVO_MAX_US - SERVO_MIN_US) * angle / 180;
}

static void servoWriteMicroseconds(int us) {
  if (us < SERVO_MIN_US) {
    us = SERVO_MIN_US;
  }
  if (us > SERVO_MAX_US) {
    us = SERVO_MAX_US;
  }
  const uint32_t maxDuty = (1UL << 14) - 1;
  uint32_t duty = (uint32_t)((uint64_t)maxDuty * (uint32_t)us / 20000UL);
#if defined(ESP_ARDUINO_VERSION_MAJOR) && (ESP_ARDUINO_VERSION_MAJOR >= 3)
  ledcWrite(SERVO_PIN, duty);
#else
  ledcWrite(SERVO_LEDC_CHANNEL, duty);
#endif
}

static void servoLedcSetup() {
#if defined(ESP_ARDUINO_VERSION_MAJOR) && (ESP_ARDUINO_VERSION_MAJOR >= 3)
  ledcAttach(SERVO_PIN, 50, 14);
#else
  ledcSetup(SERVO_LEDC_CHANNEL, 50, 14);
  ledcAttachPin(SERVO_PIN, SERVO_LEDC_CHANNEL);
#endif
  servoWriteMicroseconds(servoAngleToUs(servoRestAngle()));
}

void setupTurnstileServo() {
  servoLedcSetup();
  Serial.print("Turnstile servo (LEDC): GPIO ");
  Serial.print(SERVO_PIN);
  Serial.println(" — initialized CLOSED");
#if SERVO_BOOT_TEST
  Serial.println("SERVO_BOOT_TEST: min pulse -> max pulse -> closed");
  servoWriteMicroseconds(SERVO_MIN_US);
  delay(600);
  servoWriteMicroseconds(SERVO_MAX_US);
  delay(600);
  servoWriteMicroseconds(servoAngleToUs(servoRestAngle()));
  delay(300);
#endif
}

// Open turnstile after server confirms Authorized; then return to rest (idle).
void turnstileOpenAuthorized(bool inOutIsIn) {
  int aMove = servoAngleForDirection(inOutIsIn);
  int aRest = servoRestAngle();
  int usMove = servoAngleToUs(aMove);
  int usRest = servoAngleToUs(aRest);
#if SERVO_DEBUG
  Serial.print("Turnstile: ");
  Serial.print(inOutIsIn ? "In" : "Out");
  Serial.print(" -> ");
  Serial.print(aMove);
  Serial.print(" deg (");
  Serial.print(usMove);
  Serial.println(" us)");
#endif
  servoWriteMicroseconds(usMove);
  delay(120);
  {
    unsigned long end = millis() + TURNSTILE_HOLD_MS;
    while ((long)(millis() - end) < 0) {
      delay(50);
      yield();
    }
  }
#if SERVO_DEBUG
  Serial.println("Turnstile: back to REST");
#endif
  servoWriteMicroseconds(usRest);
  delay(500);
}

// Trigger alert specific to motion
void triggerMotionAlert() {
  for (int i = 0; i < 3; i++) {
    digitalWrite(LED_PIN, HIGH);
    digitalWrite(BUZZER_PIN, HIGH);
    delay(150);
    digitalWrite(LED_PIN, LOW);
    digitalWrite(BUZZER_PIN, LOW);
    delay(150);
  }
}

// Trigger LED and buzzer alert based on authorization
void triggerAlert(bool authorized, bool inOutIsIn) {
  if (authorized) {
    // Authorized: LED + turnstile servo (SERVO_TURN_PERCENT %) In vs Out from server in_out
    Serial.println("Access granted — driving turnstile servo.");
    digitalWrite(LED_PIN, HIGH);
    delay(300);
    digitalWrite(LED_PIN, LOW);
    turnstileOpenAuthorized(inOutIsIn);
  } else {
    // Unauthorized: Red LED + Buzzer pattern
    for (int i = 0; i < 3; i++) {
      digitalWrite(LED_PIN, HIGH);
      digitalWrite(BUZZER_PIN, HIGH);
      delay(200);
      digitalWrite(LED_PIN, LOW);
      digitalWrite(BUZZER_PIN, LOW);
      delay(200);
    }
  }
}

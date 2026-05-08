# Ultrasonic Motion Sensor Setup Guide

## Overview
The ultrasonic sensor detects people passing by without RFID cards and automatically logs them as "Unauthorized" events.

## Hardware Required
- ESP32 Development Board
- HC-SR04 Ultrasonic Sensor
- LED (optional, for visual feedback)
- Buzzer (optional, for audio feedback)
- Resistors (if needed for LED/buzzer)

## Wiring Connections

### HC-SR04 Ultrasonic Sensor
- **VCC** → ESP32 5V (or 3.3V if your sensor supports it)
- **GND** → ESP32 GND
- **Trig** → GPIO 5
- **Echo** → GPIO 16 (Note: GPIO 18 is used for SCK/SPI, so we use GPIO 16 instead)

### LED (Optional)
- **Anode (+)** → GPIO 2 (with 220Ω resistor)
- **Cathode (-)** → GND

### Buzzer (Optional)
- **Positive** → GPIO 4
- **Negative** → GND

## Configuration

### 1. Update ESP32 Code
Open `ESP32_Ultrasonic_Sensor.ino` and configure:

```cpp
// WiFi Settings
const char* WIFI_SSID = "Bubbles 2G";
const char* WIFI_PASS = "chico@2024";

// Server Settings
const char* SERVER_IP = "192.168.1.8";  // Your PC's IP address

// Detection Settings
#define DETECTION_DISTANCE 50    // cm - Adjust based on your needs
#define SENSOR_ID "Ultrasonic_01" // Change for each sensor location
```

### 2. Detection Parameters

**DETECTION_DISTANCE**: Distance threshold in centimeters
- Lower value (20-30 cm): Only detects very close objects
- Medium value (50-80 cm): Standard detection range
- Higher value (100+ cm): Detects from farther away

**SAMPLE_INTERVAL**: Time between distance readings (default: 100ms)
- Lower = more responsive but uses more power
- Higher = less responsive but saves power

**DETECTION_DURATION**: Cooldown period between detections (default: 2000ms)
- Prevents multiple detections for the same person
- Adjust if people pass quickly

### 3. Upload Code
1. Open Arduino IDE
2. Select Board: ESP32 Dev Module
3. Upload `ESP32_Ultrasonic_Sensor.ino`
4. Open Serial Monitor (115200 baud) to see status

## How It Works

1. **Continuous Monitoring**: Sensor measures distance every 100ms
2. **Detection Trigger**: When distance < DETECTION_DISTANCE, motion is detected
3. **Unauthorized Event**: Since no RFID card is present, event is logged as "Unauthorized"
4. **Alert**: LED and buzzer activate to indicate detection
5. **Server Logging**: Event is sent to server and appears in dashboard

## Testing

1. **Power On**: ESP32 should connect to WiFi and show "System Ready"
2. **Distance Reading**: Serial Monitor shows continuous distance readings
3. **Test Detection**: Wave hand or walk in front of sensor
4. **Check Dashboard**: New "Unauthorized" event should appear in dashboard

## Troubleshooting

### Sensor Not Detecting
- Check wiring connections
- Verify sensor is powered (VCC and GND)
- Test with Serial Monitor to see distance readings
- Adjust DETECTION_DISTANCE if too high/low

### False Positives
- Increase DETECTION_DISTANCE threshold
- Increase DETECTION_DURATION cooldown
- Check for environmental interference (wind, vibrations)

### No Connection to Server
- Verify WiFi credentials
- Check server IP address
- Ensure XAMPP/Apache is running
- Test `motion_receive.php` in browser

### Multiple Detections for One Person
- Increase DETECTION_DURATION
- Adjust sensor angle/position
- Fine-tune DETECTION_DISTANCE

## Placement Tips

- **Height**: Mount 1-1.5 meters above ground
- **Angle**: Point sensor horizontally or slightly downward
- **Location**: Place at entry/exit points
- **Range**: HC-SR04 works best within 2-200 cm
- **Environment**: Avoid direct sunlight, rain, or extreme temperatures

## Multiple Sensors

To use multiple sensors:
1. Change `SENSOR_ID` for each ESP32
2. Use different GPIO pins if needed
3. Each sensor will log independently
4. All events appear in the same dashboard

## Integration with RFID System

- **RFID + Motion**: If someone has RFID, RFID event takes priority
- **Motion Only**: If no RFID detected, motion creates "Unauthorized" event
- **Dashboard**: Both types of events appear in the same table
- **Filtering**: Use dashboard filters to view specific event types


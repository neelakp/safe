/*
 * SafeHeap custom sphere B — SH-02, ESP32-WROOM-32 + DHT22 + 4 copper pads.
 *
 * Same TelemetryPacket / CommandPacket / mesh layout as SH-01 and the hub.
 * The only hardware differences are the DHT22 on GPIO 16 and the 2.5 s sample
 * period (the DHT22 needs >= 2 s between reads).
 *
 * SH-02 also listens to SH-01's telemetry and reports the inter-sphere RSSI.
 * That gives the mesh solver the third side of the triangle and lets the
 * dashboard draw the real radio bond. `rssi_drop_db` is `baseline - smoothed`
 * clamped to 0..60, because the server rejects anything above 60 dB.
 *
 * This sketch never joins Wi-Fi. It stays on ESP-NOW channel 1.
 *
 * Risk bands are the friend's original 12 / 16 % wb (RISK / CRITICAL), not the
 * site's copra 10.5 / 12 % certificate bands. That is deliberate: the physical
 * relay must keep behaving exactly as it did before. Change RISK_WB / CRIT_WB
 * here if you want the live panel to match shared/thresholds.json instead.
 *
 * Libraries: DHT sensor library (installs Adafruit Unified Sensor),
 *            plus the core ESP32 Arduino 3.x ESP-NOW / WiFi.
 */

#include <Arduino.h>
#include <DHT.h>
#include <WiFi.h>
#include <esp_now.h>
#include <esp_wifi.h>
#include <cmath>
#include <cstring>
#include <strings.h>

// ---------------------------------------------------------------------------
// Locked pinout
// ---------------------------------------------------------------------------
constexpr int DHT_PIN = 16;
constexpr int DHT_TYPE = DHT22;
constexpr int STATUS_LED = 4;                 // D4 -> relay IN (active LOW)
const int PAD_PINS[4] = {32, 33, 27, 13};     // T9, T8, T7, T4
constexpr bool LED_ACTIVE_HIGH = false;
constexpr int RELAY_ON = LOW;
constexpr int RELAY_OFF = HIGH;

constexpr int TRIGGER_DROP = 55;
constexpr int FULL_WET_DROP = 220;

constexpr uint32_t SAMPLE_INTERVAL_MS = 2500UL;
constexpr float TEMP_OFFSET_C = 0.0f;
constexpr float RH_OFFSET_PCT = 0.0f;

// ---------------------------------------------------------------------------
// Copra isotherm and risk bands (same as SH-01)
// ---------------------------------------------------------------------------
constexpr float ISO_A = 3.242e-4f;
constexpr float ISO_B = 200.0f;
constexpr float ISO_C = 0.9004f;
constexpr float RISK_WB = 12.0f;
constexpr float CRIT_WB = 16.0f;
constexpr float RISK_TMP = 28.0f;

// ---------------------------------------------------------------------------
// Shared packets (byte-for-byte with the hub and SH-01)
// ---------------------------------------------------------------------------
struct __attribute__((packed)) TelemetryPacket {
  char id[8];
  float tempC;
  float rhPct;
  float moistureWb;
  float rssiDropDb;
  int8_t peerRssi;
  uint8_t activePads;
  uint8_t riskLevel;
};
static_assert(sizeof(TelemetryPacket) == 27, "TelemetryPacket must stay 27 bytes");

struct __attribute__((packed)) CommandPacket {
  char targetId[8];
  bool pingBuzzer;
  uint8_t cropMode;
};
static_assert(sizeof(CommandPacket) == 10, "CommandPacket must stay 10 bytes");

// The hub sends 1 in the unused cropMode byte to ask for a recalibration.
constexpr uint8_t CMD_RECAL = 1;

constexpr uint32_t MAGIC = 0x53484550UL;
constexpr uint8_t MESH_VERSION = 1;
constexpr uint8_t TYPE_MESH_BEACON = 4;
constexpr uint8_t TYPE_MESH_PROBE = 5;
constexpr uint8_t TYPE_MESH_REPORT = 6;

struct __attribute__((packed)) MeshBeacon {
  uint32_t magic;
  uint8_t type;
  uint8_t version;
  uint16_t round;
  uint16_t slotCount;
  uint16_t slotMs;
};
static_assert(sizeof(MeshBeacon) == 12, "MeshBeacon must stay 12 bytes");

struct __attribute__((packed)) MeshProbe {
  uint32_t magic;
  uint8_t type;
  uint8_t version;
  char nodeId[8];
  uint16_t round;
};
static_assert(sizeof(MeshProbe) == 16, "MeshProbe must stay 16 bytes");

struct __attribute__((packed)) MeshReportHeader {
  uint32_t magic;
  uint8_t type;
  char nodeId[8];
  uint16_t round;
  uint8_t count;
  uint8_t reserved;
};
static_assert(sizeof(MeshReportHeader) == 17, "MeshReportHeader must stay 17 bytes");

struct __attribute__((packed)) MeshReportEntry {
  char label[8];
  int8_t rssi;
  uint8_t bore;
};
static_assert(sizeof(MeshReportEntry) == 10, "MeshReportEntry must stay 10 bytes");

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------
constexpr char NODE_ID[] = "SH-02";
uint8_t broadcastMac[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};

DHT dht(DHT_PIN, DHT_TYPE);
bool dhtOk = false;
uint16_t padAir[4] = {1350, 1350, 1350, 1350};

volatile bool searchBlinking = false;
// Set from the ESP-NOW callback, consumed by loop(): the ~400 ms pad capture
// must not run inside the radio callback.
volatile bool recalRequested = false;
bool ledState = false;
uint8_t stateBlinksRemaining = 0;
uint8_t lastRiskLevel = 255;
uint32_t lastBlinkMs = 0;
uint32_t lastSampleMs = 0;

uint8_t hubMac[6];
bool hubKnown = false;

// 2.4 GHz inter-sphere "Radio X-Ray" state.
float baselineRssi = 0.0f;
float smoothRssi = 0.0f;
uint8_t baselineCount = 0;
bool peerHeard = false;

bool meshActive = false;
uint16_t meshRound = 0;
uint16_t meshSlotCount = 8;
uint16_t meshSlotMs = 60;
uint32_t meshProbeAt = 0;
uint32_t meshReportAt = 0;
MeshReportEntry meshPeers[6];
uint8_t meshPeerCount = 0;

constexpr uint8_t RX_QUEUE_SLOTS = 4;
constexpr uint16_t RX_FRAME_MAX = 96;
struct RxItem {
  uint8_t mac[6];
  int8_t rssi;
  uint16_t len;
  uint8_t data[RX_FRAME_MAX];
};
RxItem rxQueue[RX_QUEUE_SLOTS];
volatile uint8_t rxHead = 0;
volatile uint8_t rxTail = 0;

char serialBuf[32];
uint8_t serialLen = 0;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------
void setRelay(bool on) {
  digitalWrite(STATUS_LED, (on == LED_ACTIVE_HIGH) ? HIGH : LOW);
}

void blinkBoot3Times() {
  for (int i = 0; i < 3; i++) {
    setRelay(true);
    delay(150);
    setRelay(false);
    delay(150);
  }
}

uint16_t readPadMedian(int pin) {
  uint16_t samples[16];
  for (int i = 0; i < 16; i++) {
    samples[i] = touchRead(pin);
    delayMicroseconds(200);
  }
  for (int i = 0; i < 15; i++) {
    for (int j = i + 1; j < 16; j++) {
      if (samples[j] < samples[i]) {
        uint16_t tmp = samples[i];
        samples[i] = samples[j];
        samples[j] = tmp;
      }
    }
  }
  return (samples[7] + samples[8]) / 2;
}

void calibrateDryPads() {
  for (int p = 0; p < 4; p++) {
    uint32_t sum = 0;
    for (int i = 0; i < 5; i++) {
      sum += readPadMedian(PAD_PINS[p]);
      delay(20);
    }
    padAir[p] = (uint16_t)(sum / 5);
  }
  Serial.printf("[CAL] SH-02 dry pads: %u, %u, %u, %u\n", padAir[0],
                padAir[1], padAir[2], padAir[3]);
}

// RECAL means both halves for SH-02: re-zero the pads and re-lock the dry RSSI
// baseline, so `rssi_drop_db` is measured against fresh air again.
void recalibrateAll() {
  calibrateDryPads();
  baselineCount = 0;
  baselineRssi = 0.0f;
  smoothRssi = 0.0f;
  peerHeard = false;
  Serial.println("[CAL] dry RSSI baseline re-locks over 5 packets");
}

float calcCopraIsothermWb(float tempC, float rhPct) {
  float aw = constrain(rhPct / 100.0f, 0.05f, 0.98f);
  float tempK = tempC + 273.15f;
  float denom = ISO_A * (tempK + ISO_B);
  float m_db = pow(-log(1.0f - aw) / denom, 1.0f / ISO_C);
  return (m_db / (100.0f + m_db)) * 100.0f;
}

void ensurePeer(const uint8_t *mac) {
  if (esp_now_is_peer_exist(mac)) return;
  esp_now_peer_info_t peer = {};
  memcpy(peer.peer_addr, mac, 6);
  peer.channel = 1;
  peer.encrypt = false;
  esp_now_add_peer(&peer);
}

uint16_t slotHash(const char *id) {
  uint32_t h = 2166136261u;
  while (*id) {
    h ^= (uint8_t)(*id++);
    h *= 16777619u;
  }
  // Per-node step, not a shared +round: two spheres that collide in one round
  // must not stay collided in every round.
  uint32_t step = 1u + (h % 7u);
  return (uint16_t)((h + (uint32_t)meshRound * step) % meshSlotCount);
}

void recordPeer(const char *label, int8_t rssi) {
  if (label == nullptr || label[0] == '\0' || strcmp(label, NODE_ID) == 0) return;
  if (rssi >= 0) return;  // ESP32 core 2.x callback has no real RSSI
  for (uint8_t i = 0; i < meshPeerCount; i++) {
    if (strcmp(meshPeers[i].label, label) == 0) {
      if (rssi > meshPeers[i].rssi) meshPeers[i].rssi = rssi;
      return;
    }
  }
  if (meshPeerCount >= 6) return;
  memset(&meshPeers[meshPeerCount], 0, sizeof(MeshReportEntry));
  strncpy(meshPeers[meshPeerCount].label, label,
          sizeof(meshPeers[meshPeerCount].label) - 1);
  meshPeers[meshPeerCount].rssi = rssi;
  meshPeers[meshPeerCount].bore = 0;
  meshPeerCount++;
}

void onPeerTelemetry(const TelemetryPacket &pkt, int8_t rssi) {
  if (strcmp(pkt.id, "SH-01") != 0) return;  // only measure the other sphere
  if (rssi >= 0) return;  // no RSSI on ESP32 core 2.x
  if (baselineCount < 5) {
    baselineRssi =
        (baselineRssi * (float)baselineCount + (float)rssi) /
        (float)(baselineCount + 1);
    baselineCount++;
    smoothRssi = baselineRssi;
  } else {
    smoothRssi = 0.60f * smoothRssi + 0.40f * (float)rssi;
  }
  peerHeard = true;
}

// ---------------------------------------------------------------------------
// Mesh scheduling
// ---------------------------------------------------------------------------
void startMeshRound(const MeshBeacon &beacon) {
  meshActive = true;
  meshRound = beacon.round;
  meshSlotCount = beacon.slotCount;
  if (meshSlotCount < 1) meshSlotCount = 1;
  if (meshSlotCount > 32) meshSlotCount = 32;
  meshSlotMs = beacon.slotMs;
  if (meshSlotMs < 40) meshSlotMs = 40;
  if (meshSlotMs > 200) meshSlotMs = 200;
  meshPeerCount = 0;

  uint16_t slot = slotHash(NODE_ID);
  uint32_t now = millis();
  meshProbeAt = now + (uint32_t)slot * meshSlotMs + 1UL;
  meshReportAt =
      meshProbeAt + (uint32_t)meshSlotCount * meshSlotMs + 250UL;
}

void sendProbe() {
  MeshProbe probe = {};
  probe.magic = MAGIC;
  probe.type = TYPE_MESH_PROBE;
  probe.version = MESH_VERSION;
  strncpy(probe.nodeId, NODE_ID, sizeof(probe.nodeId) - 1);
  probe.round = meshRound;
  esp_now_send(broadcastMac, (uint8_t *)&probe, sizeof(probe));
}

void sendReport() {
  uint8_t buffer[sizeof(MeshReportHeader) + sizeof(MeshReportEntry) * 6] = {};
  MeshReportHeader header = {};
  header.magic = MAGIC;
  header.type = TYPE_MESH_REPORT;
  strncpy(header.nodeId, NODE_ID, sizeof(header.nodeId) - 1);
  header.round = meshRound;
  header.count = meshPeerCount;
  memcpy(buffer, &header, sizeof(header));
  if (meshPeerCount > 0) {
    memcpy(buffer + sizeof(header), meshPeers,
           sizeof(MeshReportEntry) * meshPeerCount);
  }
  esp_now_send(hubKnown ? hubMac : broadcastMac, buffer,
               sizeof(header) + sizeof(MeshReportEntry) * meshPeerCount);
  meshPeerCount = 0;
}

// ---------------------------------------------------------------------------
// Frame handling (runs in loop, never in the radio callback)
// ---------------------------------------------------------------------------
void handleFrame(const uint8_t *mac, const uint8_t *data, int len, int8_t rssi) {
  uint32_t magic = 0;
  if (len >= 4) memcpy(&magic, data, 4);

  if (magic == MAGIC) {
    if (len < 5) return;
    uint8_t type = data[4];
    if (type == TYPE_MESH_BEACON && len >= (int)sizeof(MeshBeacon)) {
      MeshBeacon beacon;
      memcpy(&beacon, data, sizeof(beacon));
      if (meshActive && beacon.round == meshRound) return;
      memcpy(hubMac, mac, 6);
      hubKnown = true;
      ensurePeer(hubMac);
      startMeshRound(beacon);
    } else if (type == TYPE_MESH_PROBE && len >= (int)sizeof(MeshProbe)) {
      MeshProbe probe;
      memcpy(&probe, data, sizeof(probe));
      probe.nodeId[sizeof(probe.nodeId) - 1] = '\0';
      if (meshActive && probe.round == meshRound) {
        recordPeer(probe.nodeId, rssi);
      }
    }
    return;
  }

  if (len == (int)sizeof(CommandPacket)) {
    CommandPacket cmd;
    memcpy(&cmd, data, sizeof(cmd));
    cmd.targetId[sizeof(cmd.targetId) - 1] = '\0';
    if (strcmp(cmd.targetId, NODE_ID) == 0 || strcmp(cmd.targetId, "ALL") == 0) {
      // Command code rides in cropMode so the 10-byte layout is unchanged.
      // A recalibrate must not also cancel an in-flight find-me blink.
      if (cmd.cropMode == CMD_RECAL) recalRequested = true;
      else searchBlinking = cmd.pingBuzzer;
    }
    return;
  }

  if (len == (int)sizeof(TelemetryPacket)) {
    TelemetryPacket pkt;
    memcpy(&pkt, data, sizeof(pkt));
    pkt.id[sizeof(pkt.id) - 1] = '\0';
    onPeerTelemetry(pkt, rssi);
    return;
  }

  if (len < 32) {
    char msg[32];
    memcpy(msg, data, len);
    msg[len] = '\0';
    if (strstr(msg, "PING:SH-02") || strstr(msg, "PING:ALL") ||
        strstr(msg, "SEARCH:SH-02")) {
      searchBlinking = true;
    } else if (strstr(msg, "STOP")) {
      searchBlinking = false;
    }
  }
}

#if ESP_ARDUINO_VERSION_MAJOR >= 3
void onDataRecv(const esp_now_recv_info_t *info, const uint8_t *data, int len) {
  const uint8_t *src = info->src_addr;
  int8_t rssi = info->rx_ctrl ? (int8_t)info->rx_ctrl->rssi : 0;
#else
void onDataRecv(const uint8_t *src, const uint8_t *data, int len) {
  int8_t rssi = 0;
#endif
  if (len < 2 || len > RX_FRAME_MAX) return;
  uint8_t next = (uint8_t)((rxHead + 1) % RX_QUEUE_SLOTS);
  if (next == rxTail) return;
  RxItem &item = rxQueue[rxHead];
  memcpy(item.mac, src, 6);
  item.rssi = rssi;
  item.len = (uint16_t)len;
  memcpy(item.data, data, len);
  rxHead = next;
}

void drainRxQueue() {
  while (rxTail != rxHead) {
    RxItem item = rxQueue[rxTail];
    rxTail = (uint8_t)((rxTail + 1) % RX_QUEUE_SLOTS);
    handleFrame(item.mac, item.data, item.len, item.rssi);
  }
}

// ---------------------------------------------------------------------------
// LED and sampling
// ---------------------------------------------------------------------------
void handleLed() {
  if (searchBlinking) {
    stateBlinksRemaining = 0;
    if (millis() - lastBlinkMs >= 250) {
      lastBlinkMs = millis();
      ledState = !ledState;
      setRelay(ledState);
    }
  } else if (stateBlinksRemaining > 0) {
    if (millis() - lastBlinkMs >= 160) {
      lastBlinkMs = millis();
      ledState = !ledState;
      setRelay(ledState);
      stateBlinksRemaining--;
    }
  } else if (ledState) {
    ledState = false;
    setRelay(false);
  }
}

void sampleAndSend() {
  float h = dht.readHumidity();
  float t = dht.readTemperature();
  if (isnan(t) || isnan(h)) {
    Serial.println("[WARN] waiting for DHT22");
    return;
  }
  t += TEMP_OFFSET_C;
  h = constrain(h + RH_OFFSET_PCT, 0.0f, 100.0f);

  float airWb = calcCopraIsothermWb(t, h);

  uint8_t activePads = 0;
  float padSumWb = 0.0f;
  float wettestPadWb = 0.0f;
  uint16_t raw[4];
  for (int i = 0; i < 4; i++) {
    raw[i] = readPadMedian(PAD_PINS[i]);
    float drop = (float)padAir[i] - (float)raw[i];
    if (drop >= TRIGGER_DROP) {
      float norm = constrain((drop - TRIGGER_DROP) /
                                 (float)(FULL_WET_DROP - TRIGGER_DROP),
                             0.0f, 1.0f);
      float padWb = 12.5f + norm * 11.5f;
      padSumWb += padWb;
      if (padWb > wettestPadWb) wettestPadWb = padWb;
      activePads++;
    }
  }

  float fusedWb = activePads == 0
                      ? airWb
                      : 0.65f * airWb + 0.35f * (padSumWb / activePads);
  float basisWb = activePads == 0 ? airWb : max(fusedWb, wettestPadWb);

  uint8_t risk = 0;
  if (basisWb > CRIT_WB) {
    risk = 2;
  } else if (basisWb > RISK_WB && t > RISK_TMP) {
    risk = 1;
  }

  if (lastRiskLevel != 255 && risk != lastRiskLevel) {
    stateBlinksRemaining = 4;
  }
  lastRiskLevel = risk;

  float dropDb = 0.0f;
  if (peerHeard) {
    dropDb = baselineRssi - smoothRssi;
    if (dropDb < 0.0f) dropDb = 0.0f;
    if (dropDb > 60.0f) dropDb = 60.0f;
  }

  TelemetryPacket pkt = {};
  strncpy(pkt.id, NODE_ID, sizeof(pkt.id) - 1);
  pkt.tempC = t;
  pkt.rhPct = h;
  pkt.moistureWb = basisWb;
  pkt.rssiDropDb = dropDb;
  pkt.peerRssi = peerHeard ? (int8_t)lroundf(smoothRssi) : 0;
  pkt.activePads = activePads;
  pkt.riskLevel = risk;

  esp_now_send(broadcastMac, (uint8_t *)&pkt, sizeof(pkt));

  Serial.printf(
      "[TX] SH-02 | T:%.1fC RH:%.1f%% MC:%.1f%% | Peer:%ddBm Drop:%.1fdB | "
      "Pads(%u): %u,%u,%u,%u | Risk:%u\n",
      t, h, basisWb, (int)pkt.peerRssi, dropDb, activePads, raw[0], raw[1],
      raw[2], raw[3], risk);
}

// ---------------------------------------------------------------------------
// Setup / loop
// ---------------------------------------------------------------------------
void setup() {
  digitalWrite(STATUS_LED, RELAY_OFF);
  pinMode(STATUS_LED, OUTPUT);

  Serial.begin(115200);
  delay(400);

  setRelay(false);
  blinkBoot3Times();
  setRelay(false);

  WiFi.mode(WIFI_STA);
  WiFi.disconnect();
  delay(100);
  esp_wifi_set_channel(1, WIFI_SECOND_CHAN_NONE);
  esp_wifi_set_max_tx_power(40);

  if (esp_now_init() != ESP_OK) {
    Serial.println("[FAIL] ESP-NOW init failed");
    return;
  }
  esp_now_register_recv_cb(onDataRecv);
  ensurePeer(broadcastMac);

  // No touchSetTiming/touchSetCycles call: the helper name changed between
  // ESP32 core 2.x and 3.x, and the default timing is fine for these pads.
  delay(2000);
  calibrateDryPads();

  dht.begin();
  delay(1000);
  dhtOk = !isnan(dht.readTemperature());
  Serial.println(dhtOk ? "[OK] DHT22 detected" : "[WARN] DHT22 not ready");

  Serial.println("[OK] Sphere B SH-02 ready on Ch 1");
}

void loop() {
  while (Serial.available()) {
    int c = Serial.read();
    if (c < 0) break;
    if (c == '\n' || c == '\r') {
      serialBuf[serialLen] = '\0';
      if (serialLen > 0) {
        if (strcasecmp(serialBuf, "CAL") == 0) calibrateDryPads();
        else if (strcasecmp(serialBuf, "SEARCH") == 0) searchBlinking = true;
        else if (strcasecmp(serialBuf, "STOP") == 0) searchBlinking = false;
        else if (strcasecmp(serialBuf, "RECAL") == 0) recalibrateAll();
      }
      serialLen = 0;
    } else if (serialLen < sizeof(serialBuf) - 1) {
      serialBuf[serialLen++] = (char)c;
    }
  }

  drainRxQueue();
  handleLed();

  if (meshActive) {
    if (meshProbeAt != 0 && (int32_t)(millis() - meshProbeAt) >= 0) {
      sendProbe();
      meshProbeAt = 0;
    }
    if (meshReportAt != 0 && (int32_t)(millis() - meshReportAt) >= 0) {
      sendReport();
      meshReportAt = 0;
      meshActive = false;
    }
  }

  // Wait for the mesh window to close so the probe still goes out on time.
  if (!meshActive && recalRequested) {
    recalRequested = false;
    recalibrateAll();
  }

  if (!meshActive && millis() - lastSampleMs >= SAMPLE_INTERVAL_MS) {
    lastSampleMs = millis();
    sampleAndSend();
  }
}

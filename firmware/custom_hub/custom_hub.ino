/*
 * SafeHeap custom totem hub — ESP32-WROOM-32 + 3-channel relay + microSD.
 *
 * This is the hub that matches the friend's TelemetryPacket / CommandPacket
 * firmware. It keeps the existing relay pins and the microSD log, and adds the
 * pieces the hosted live page needs:
 *
 *   - one flat JSON telemetry line per sphere, including live hub_rssi;
 *   - one `neighbors` JSON line per anchor-free mesh round, so the server can
 *     place the spheres from real radio distances instead of fixed slots;
 *   - auto-registration of each sphere's MAC on its first packet, so the hub
 *     can answer the website's find-me ping without a hardcoded MAC table;
 *   - serial commands from tools/hub-bridge.py: G / Y / R / OFF / AUTO,
 *     PING:<id> / PING:ALL, STOP / STOP_PING, RECAL:<id> / RECAL:ALL, and
 *     M / MESH for a manual round.
 *
 * The hub never joins Wi-Fi. It stays on ESP-NOW channel 1 and speaks only USB
 * serial to the laptop. The bridge owns the HTTPS token.
 *
 * Wire layout (must match both sphere sketches):
 *   TelemetryPacket  = 27 bytes (id[8], 4 floats, peerRssi, activePads, risk)
 *   CommandPacket    = 10 bytes (targetId[8], bool pingBuzzer, uint8 cropMode)
 *                      cropMode carries a command code: 1 = recalibrate
 *   MeshBeacon       = 12 bytes
 *   MeshProbe        = 16 bytes
 *   MeshReportHeader = 17 bytes + 10 bytes per neighbour
 *
 * Libraries: built into the ESP32 Arduino core 3.x (ESP-NOW, WiFi, SPI, SD).
 * Wiring:   relays IN1/IN2/IN3 = GPIO 25/26/27 (active LOW)
 *           microSD SCK=18 MISO=19 MOSI=23 CS=4
 */

#include <Arduino.h>
#include <WiFi.h>
#include <esp_now.h>
#include <esp_wifi.h>
#include <SPI.h>
#include <SD.h>
#include <cmath>
#include <cstring>
#include <strings.h>

// ---------------------------------------------------------------------------
// Relay pins and microSD
// ---------------------------------------------------------------------------
constexpr int RELAY_GREEN = 25;
constexpr int RELAY_YELLOW = 26;
constexpr int RELAY_RED = 27;
constexpr int RELAY_ON = LOW;
constexpr int RELAY_OFF = HIGH;
constexpr int SD_CS = 4;

// ---------------------------------------------------------------------------
// Mesh round tuning
// ---------------------------------------------------------------------------
constexpr uint32_t MAGIC = 0x53484550UL;  // "SHEP" on the wire (little-endian)
constexpr uint8_t MESH_VERSION = 1;
constexpr uint8_t TYPE_MESH_BEACON = 4;
constexpr uint8_t TYPE_MESH_PROBE = 5;
constexpr uint8_t TYPE_MESH_REPORT = 6;

constexpr uint8_t MAX_PEERS = 8;
constexpr uint8_t MAX_MESH_REPORTS = 16;
constexpr uint8_t MAX_REPORT_PEERS = 6;
constexpr uint8_t MESH_SLOT_COUNT = 8;
constexpr uint16_t MESH_SLOT_MS = 60;
constexpr uint32_t MESH_COLLECT_MS =
    (uint32_t)MESH_SLOT_COUNT * MESH_SLOT_MS + 1200UL;  // 1680 ms
constexpr uint32_t MESH_AUTO_MS = 15000UL;
constexpr uint32_t HUB_JSON_MAX_MS = 5000UL;  // peer freshness for a hub link

constexpr uint8_t RX_QUEUE_SLOTS = 8;
constexpr uint16_t RX_FRAME_MAX = 96;  // 17 + 6 * 10 = 77, plus headroom

// ---------------------------------------------------------------------------
// Shared packets
// ---------------------------------------------------------------------------
struct __attribute__((packed)) TelemetryPacket {
  char id[8];
  float tempC;
  float rhPct;
  float moistureWb;
  float rssiDropDb;
  int8_t peerRssi;
  uint8_t activePads;
  uint8_t riskLevel;  // 0 = NORMAL, 1 = RISK, 2 = CRITICAL
};
static_assert(sizeof(TelemetryPacket) == 27, "TelemetryPacket must stay 27 bytes");

struct __attribute__((packed)) CommandPacket {
  char targetId[8];
  bool pingBuzzer;
  uint8_t cropMode;
};
static_assert(sizeof(CommandPacket) == 10, "CommandPacket must stay 10 bytes");

// cropMode is otherwise unused, so the hub sends the recalibrate request there
// instead of growing CommandPacket. 0 = no command, 1 = re-zero the dry pads.
constexpr uint8_t CMD_RECAL = 1;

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
uint8_t broadcastMac[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
char hubId[12] = "HUB-0000";

struct Peer {
  char id[8];
  uint8_t mac[6];
  int8_t rssi;
  uint32_t lastMs;
};
Peer peers[MAX_PEERS];
uint8_t peerCount = 0;

uint8_t pendingAdds[MAX_PEERS][6];
uint8_t pendingAddCount = 0;

bool sdMounted = false;

uint8_t riskA = 0;
uint8_t riskB = 0;
uint32_t lastTelemetryA = 0;
uint32_t lastTelemetryB = 0;
int8_t remoteTotem = -1;  // -1 = local risk, 0..2 = G/Y/R, 3 = OFF
uint32_t remoteUntil = 0;

bool meshActive = false;
uint16_t meshRound = 0;
uint32_t meshEndsAt = 0;
uint32_t lastMeshAuto = 0;
uint8_t meshReportCount = 0;
MeshReportHeader meshReports[MAX_MESH_REPORTS];
MeshReportEntry meshEntries[MAX_MESH_REPORTS][MAX_REPORT_PEERS];

bool pingActive = false;
uint32_t pingStartedAt = 0;
uint32_t lastTotemRefresh = 0;

struct RxItem {
  uint8_t mac[6];
  int8_t rssi;
  uint16_t len;
  uint8_t data[RX_FRAME_MAX];
};
RxItem rxQueue[RX_QUEUE_SLOTS];
volatile uint8_t rxHead = 0;
volatile uint8_t rxTail = 0;

char serialBuf[64];
uint8_t serialLen = 0;

// ---------------------------------------------------------------------------
// Relay helpers
// ---------------------------------------------------------------------------
void setTotemLight(int level) {
  if (level == 3) {
    digitalWrite(RELAY_GREEN, RELAY_OFF);
    digitalWrite(RELAY_YELLOW, RELAY_OFF);
    digitalWrite(RELAY_RED, RELAY_OFF);
    return;
  }
  digitalWrite(RELAY_GREEN, level == 0 ? RELAY_ON : RELAY_OFF);
  digitalWrite(RELAY_YELLOW, level == 1 ? RELAY_ON : RELAY_OFF);
  digitalWrite(RELAY_RED, level == 2 ? RELAY_ON : RELAY_OFF);
}

void updateTotem() {
  int level;
  if (remoteTotem >= 0 && (int32_t)(millis() - remoteUntil) < 0) {
    level = remoteTotem;
  } else {
    // Match the dashboard's 10 s stale rule: a sphere that stopped talking
    // must not keep the physical totem red forever.
    uint32_t now = millis();
    uint8_t a = (now - lastTelemetryA <= 10000UL) ? riskA : 0;
    uint8_t b = (now - lastTelemetryB <= 10000UL) ? riskB : 0;
    level = a > b ? a : b;
  }
  setTotemLight(level);
}

const char *riskName(uint8_t risk) {
  if (risk >= 2) return "CRITICAL";
  if (risk == 1) return "RISK";
  return "NORMAL";
}

// ---------------------------------------------------------------------------
// ESP-NOW peer table
// ---------------------------------------------------------------------------
void addPeer(const uint8_t *mac) {
  if (esp_now_is_peer_exist(mac)) return;
  esp_now_peer_info_t peer = {};
  memcpy(peer.peer_addr, mac, 6);
  peer.channel = 1;
  peer.encrypt = false;
  esp_now_add_peer(&peer);
}

void queuePeerAdd(const uint8_t *mac) {
  for (uint8_t i = 0; i < pendingAddCount; i++) {
    if (memcmp(pendingAdds[i], mac, 6) == 0) return;
  }
  if (pendingAddCount < MAX_PEERS) {
    memcpy(pendingAdds[pendingAddCount++], mac, 6);
  }
}

void flushPeerAdds() {
  for (uint8_t i = 0; i < pendingAddCount; i++) addPeer(pendingAdds[i]);
  pendingAddCount = 0;
}

void upsertPeer(const uint8_t *mac, const char *id, int8_t rssi) {
  if (id == nullptr || id[0] == '\0') return;
  uint32_t now = millis();
  for (uint8_t i = 0; i < peerCount; i++) {
    if (strcmp(peers[i].id, id) == 0 || memcmp(peers[i].mac, mac, 6) == 0) {
      strncpy(peers[i].id, id, sizeof(peers[i].id) - 1);
      peers[i].id[sizeof(peers[i].id) - 1] = '\0';
      memcpy(peers[i].mac, mac, 6);
      peers[i].rssi = rssi;
      peers[i].lastMs = now;
      return;
    }
  }
  if (peerCount >= MAX_PEERS) return;
  Peer &peer = peers[peerCount++];
  memset(&peer, 0, sizeof(peer));
  strncpy(peer.id, id, sizeof(peer.id) - 1);
  peer.id[sizeof(peer.id) - 1] = '\0';
  memcpy(peer.mac, mac, 6);
  peer.rssi = rssi;
  peer.lastMs = now;
  queuePeerAdd(mac);
}

// ---------------------------------------------------------------------------
// Telemetry output
// ---------------------------------------------------------------------------
void printTelemetry(const TelemetryPacket &pkt, int8_t hubRssi) {
  // Exactly the fields LivePacket accepts. Do not add peer_rssi or a zone.
  // On ESP32 core 2.x the receive callback has no RSSI, so omit hub_rssi
  // instead of printing a fake 0 dBm; the server then uses its fallback.
  Serial.printf(
      "{\"node_id\":\"%s\",\"temp_c\":%.2f,\"rh_pct\":%.1f,"
      "\"moisture_wb\":%.2f,\"rssi_drop_db\":%.1f",
      pkt.id, pkt.tempC, pkt.rhPct, pkt.moistureWb, pkt.rssiDropDb);
  if (hubRssi < 0) Serial.printf(",\"hub_rssi\":%d", (int)hubRssi);
  Serial.printf(",\"active_pads\":%u,\"risk_level\":\"%s\"}\n",
                pkt.activePads, riskName(pkt.riskLevel));
}

void logTelemetry(const TelemetryPacket &pkt, int8_t hubRssi) {
  if (!sdMounted || meshActive) return;  // protect the 1.68 s mesh window
  File f = SD.open("/safeheap_log.csv", FILE_APPEND);
  if (!f) return;
  f.printf("%lu,%s,%.2f,%.1f,%.2f,%.1f,%d,%u,%s\n", millis(), pkt.id, pkt.tempC,
           pkt.rhPct, pkt.moistureWb, pkt.rssiDropDb, (int)hubRssi,
           pkt.activePads, riskName(pkt.riskLevel));
  f.flush();
  f.close();
}

// ---------------------------------------------------------------------------
// Mesh rounds
// ---------------------------------------------------------------------------
void startMeshRound() {
  if (meshActive) return;
  meshActive = true;
  meshRound++;
  meshReportCount = 0;

  MeshBeacon beacon = {};
  beacon.magic = MAGIC;
  beacon.type = TYPE_MESH_BEACON;
  beacon.version = MESH_VERSION;
  beacon.round = meshRound;
  beacon.slotCount = MESH_SLOT_COUNT;
  beacon.slotMs = MESH_SLOT_MS;
  esp_now_send(broadcastMac, (uint8_t *)&beacon, sizeof(beacon));

  meshEndsAt = millis() + MESH_COLLECT_MS;
  Serial.printf("[MESH] round %u starts; collecting %u ms\n", meshRound,
                (unsigned)MESH_COLLECT_MS);
}

void maybeAutoStartMesh() {
  // Two spheres plus the hub make a triangle. One sphere is already placed by
  // the radial hub_rssi fallback, so do not replace it with a 1-D mesh fix.
  if (meshActive || peerCount < 2) return;
  if (millis() - lastMeshAuto < MESH_AUTO_MS) return;
  lastMeshAuto = millis();
  startMeshRound();
}

void finishMeshRound() {
  if (!meshActive) return;
  meshActive = false;

  String line;
  line.reserve(4096);
  line += "{\"hub_id\":\"";
  line += hubId;
  line += "\",\"round\":";
  line += String(meshRound);
  line += ",\"neighbors\":[";

  bool first = true;
  for (uint8_t r = 0; r < meshReportCount; r++) {
    if (meshReports[r].count == 0) continue;  // no peer link to report
    bool hasValid = false;
    for (uint8_t e = 0; e < meshReports[r].count; e++) {
      if (meshEntries[r][e].rssi < 0) {
        hasValid = true;
        break;
      }
    }
    if (!hasValid) continue;  // core 2.x reports no RSSI at all
    if (!first) line += ',';
    first = false;
    line += "{\"node_id\":\"";
    line += meshReports[r].nodeId;
    line += "\",\"neighbors\":[";
    uint8_t count = meshReports[r].count;
    bool firstEntry = true;
    for (uint8_t e = 0; e < count; e++) {
      // Radio bytes are untrusted: force a terminator before String reads it.
      meshEntries[r][e].label[sizeof(meshEntries[r][e].label) - 1] = '\0';
      if (meshEntries[r][e].rssi >= 0) continue;  // core 2.x has no RSSI
      if (!firstEntry) line += ',';
      firstEntry = false;
      line += "{\"label\":\"";
      line += meshEntries[r][e].label;
      line += "\",\"rssi\":";
      line += String((int)meshEntries[r][e].rssi);
      line += '}';
    }
    line += "]}";
  }

  unsigned long now = millis();
  for (uint8_t i = 0; i < peerCount; i++) {
    if (now - peers[i].lastMs > HUB_JSON_MAX_MS) continue;
    if (peers[i].rssi >= 0) continue;  // core 2.x has no RSSI
    if (!first) line += ',';
    first = false;
    line += "{\"a\":\"";
    line += peers[i].id;
    line += "\",\"b\":\"";
    line += hubId;
    line += "\",\"rssi\":";
    line += String((int)peers[i].rssi);
    line += '}';
  }

  line += "]}";

  if (first) {
    Serial.println("[MESH] no links this round; line suppressed");
    return;
  }
  Serial.println(line);
}

// ---------------------------------------------------------------------------
// ESP-NOW receive: copy only, never print or add peers here
// ---------------------------------------------------------------------------
#if ESP_ARDUINO_VERSION_MAJOR >= 3
void onDataRecv(const esp_now_recv_info_t *info, const uint8_t *data, int len) {
  const uint8_t *src = info->src_addr;
  int8_t rssi = info->rx_ctrl ? (int8_t)info->rx_ctrl->rssi : 0;
#else
void onDataRecv(const uint8_t *src, const uint8_t *data, int len) {
  int8_t rssi = 0;
#endif
  if (len < 2 || len > RX_FRAME_MAX) return;

  uint32_t magic = 0;
  if (len >= 4) memcpy(&magic, data, 4);
  bool isMesh = (magic == MAGIC);
  bool isTelemetry = (!isMesh && len == (int)sizeof(TelemetryPacket));
  if (!isMesh && !isTelemetry) return;

  uint8_t next = (uint8_t)((rxHead + 1) % RX_QUEUE_SLOTS);
  if (next == rxTail) return;  // full: drop instead of blocking the radio

  RxItem &item = rxQueue[rxHead];
  memcpy(item.mac, src, 6);
  item.rssi = rssi;
  item.len = (uint16_t)len;
  memcpy(item.data, data, len);
  rxHead = next;
}

void handleMeshReport(const uint8_t *mac, const uint8_t *data, int len,
                      int8_t rssi) {
  if (!meshActive || len < (int)sizeof(MeshReportHeader)) return;
  MeshReportHeader header;
  memcpy(&header, data, sizeof(header));
  header.nodeId[sizeof(header.nodeId) - 1] = '\0';
  if (header.round != meshRound) return;

  uint8_t count = header.count > MAX_REPORT_PEERS ? MAX_REPORT_PEERS : header.count;
  if (len < (int)(sizeof(header) + sizeof(MeshReportEntry) * count)) return;

  upsertPeer(mac, header.nodeId, rssi);

  // A late duplicate from the same sphere replaces its earlier report.
  for (uint8_t i = 0; i < meshReportCount; i++) {
    if (strcmp(meshReports[i].nodeId, header.nodeId) == 0) {
      meshReports[i] = header;
      meshReports[i].count = count;
      if (count) {
        memcpy(meshEntries[i], data + sizeof(header),
               sizeof(MeshReportEntry) * count);
      }
      return;
    }
  }
  if (meshReportCount >= MAX_MESH_REPORTS) return;
  meshReports[meshReportCount] = header;
  meshReports[meshReportCount].count = count;
  if (count) {
    memcpy(meshEntries[meshReportCount], data + sizeof(header),
           sizeof(MeshReportEntry) * count);
  }
  meshReportCount++;
}

void handleFrame(const uint8_t *mac, const uint8_t *data, int len, int8_t rssi) {
  uint32_t magic = 0;
  if (len >= 4) memcpy(&magic, data, 4);

  if (magic == MAGIC) {
    if (len < 5) return;
    uint8_t type = data[4];
    if (type == TYPE_MESH_REPORT) {
      handleMeshReport(mac, data, len, rssi);
    } else if (type == TYPE_MESH_PROBE && len >= (int)sizeof(MeshProbe)) {
      // A fresh hub->sphere RSSI reading for the hub link of this round.
      MeshProbe probe;
      memcpy(&probe, data, sizeof(probe));
      probe.nodeId[sizeof(probe.nodeId) - 1] = '\0';
      upsertPeer(mac, probe.nodeId, rssi);
    }
    return;
  }

  if (len != (int)sizeof(TelemetryPacket)) return;
  TelemetryPacket pkt;
  memcpy(&pkt, data, sizeof(pkt));
  pkt.id[sizeof(pkt.id) - 1] = '\0';
  upsertPeer(mac, pkt.id, rssi);

  if (strcmp(pkt.id, "SH-01") == 0) {
    riskA = pkt.riskLevel;
    lastTelemetryA = millis();
  } else if (strcmp(pkt.id, "SH-02") == 0) {
    riskB = pkt.riskLevel;
    lastTelemetryB = millis();
  }
  updateTotem();
  printTelemetry(pkt, rssi);
  logTelemetry(pkt, rssi);
}

void drainRxQueue() {
  while (rxTail != rxHead) {
    RxItem item = rxQueue[rxTail];
    rxTail = (uint8_t)((rxTail + 1) % RX_QUEUE_SLOTS);
    handleFrame(item.mac, item.data, item.len, item.rssi);
  }
}

// ---------------------------------------------------------------------------
// USB serial commands from the laptop bridge
// ---------------------------------------------------------------------------
void sendSearchCommand(const char *target, bool enable) {
  CommandPacket cmd = {};
  strncpy(cmd.targetId, target, sizeof(cmd.targetId) - 1);
  cmd.pingBuzzer = enable;
  cmd.cropMode = 0;  // never CMD_RECAL: STOP must not trigger a calibration
  esp_now_send(broadcastMac, (uint8_t *)&cmd, sizeof(cmd));
  Serial.printf("[HUB -> SPHERES] %s %s\n", target, enable ? "PING" : "STOP");
}

// One broadcast, addressed by targetId exactly like a ping. A sphere that
// matches re-zeros its dry pad baseline and ignores the ping flag.
void sendRecalCommand(const char *target) {
  CommandPacket cmd = {};
  strncpy(cmd.targetId, target, sizeof(cmd.targetId) - 1);
  cmd.pingBuzzer = false;
  cmd.cropMode = CMD_RECAL;
  esp_now_send(broadcastMac, (uint8_t *)&cmd, sizeof(cmd));
  Serial.printf("[HUB -> SPHERES] %s RECAL\n", target);
}

void handleSerialCommand(char *line) {
  while (*line == ' ') line++;
  char *end = line + strlen(line);
  while (end > line && (end[-1] == ' ' || end[-1] == '\r')) *--end = '\0';
  if (*line == '\0') return;

  if (strcasecmp(line, "G") == 0) {
    remoteTotem = 0;
    remoteUntil = millis() + 3000;
    updateTotem();
    Serial.println("[RX] totem G");
  } else if (strcasecmp(line, "Y") == 0) {
    remoteTotem = 1;
    remoteUntil = millis() + 3000;
    updateTotem();
    Serial.println("[RX] totem Y");
  } else if (strcasecmp(line, "R") == 0) {
    remoteTotem = 2;
    remoteUntil = millis() + 3000;
    updateTotem();
    Serial.println("[RX] totem R");
  } else if (strcasecmp(line, "OFF") == 0) {
    remoteTotem = 3;
    remoteUntil = millis() + 3000;
    updateTotem();
    Serial.println("[RX] totem OFF");
  } else if (strcasecmp(line, "AUTO") == 0) {
    remoteTotem = -1;
    remoteUntil = 0;
    updateTotem();
    Serial.println("[RX] totem AUTO");
  } else if (strcasecmp(line, "M") == 0 || strcasecmp(line, "MESH") == 0) {
    startMeshRound();
  } else if (strncasecmp(line, "PING:", 5) == 0) {
    const char *target = line + 5;
    if (*target == '\0') target = "ALL";
    sendSearchCommand(target, true);
    pingActive = true;
    pingStartedAt = millis();
  } else if (strncasecmp(line, "RECAL:", 6) == 0) {
    const char *target = line + 6;
    if (*target == '\0') target = "ALL";
    sendRecalCommand(target);
  } else if (strcasecmp(line, "RECAL") == 0) {
    sendRecalCommand("ALL");
  } else if (strcasecmp(line, "STOP") == 0 ||
             strcasecmp(line, "STOP_PING") == 0) {
    sendSearchCommand("ALL", false);
    pingActive = false;
  }
}

void pollSerial() {
  while (Serial.available()) {
    int c = Serial.read();
    if (c < 0) break;
    if (c == '\r') continue;
    if (c == '\n') {
      serialBuf[serialLen] = '\0';
      if (serialLen > 0) handleSerialCommand(serialBuf);
      serialLen = 0;
    } else if (serialLen < sizeof(serialBuf) - 1) {
      serialBuf[serialLen++] = (char)c;
    }
  }
}

// ---------------------------------------------------------------------------
// Setup / loop
// ---------------------------------------------------------------------------
void setup() {
  // Force relays off before pinMode so they do not chatter on boot.
  digitalWrite(RELAY_GREEN, RELAY_OFF);
  digitalWrite(RELAY_YELLOW, RELAY_OFF);
  digitalWrite(RELAY_RED, RELAY_OFF);
  pinMode(RELAY_GREEN, OUTPUT);
  pinMode(RELAY_YELLOW, OUTPUT);
  pinMode(RELAY_RED, OUTPUT);

  Serial.begin(115200);
  delay(400);

  // Boot self-test: green, yellow, red, then the local risk state.
  setTotemLight(0);
  delay(350);
  setTotemLight(1);
  delay(350);
  setTotemLight(2);
  delay(350);
  setTotemLight(0);

  sdMounted = SD.begin(SD_CS);
  Serial.println(sdMounted ? "[OK] microSD mounted." : "SD card not loaded");

  uint64_t chip = ESP.getEfuseMac();
  snprintf(hubId, sizeof(hubId), "HUB-%04X", (uint16_t)(chip >> 32));

  WiFi.mode(WIFI_STA);
  WiFi.disconnect();
  delay(100);
  esp_wifi_set_channel(1, WIFI_SECOND_CHAN_NONE);

  if (esp_now_init() != ESP_OK) {
    Serial.println("[FAIL] ESP-NOW init failed");
    return;
  }
  esp_now_register_recv_cb(onDataRecv);
  addPeer(broadcastMac);

  Serial.printf("[OK] SafeHeap hub %s online on Ch 1 | MAC %s\n", hubId,
                WiFi.macAddress().c_str());
  Serial.println("Commands: G/Y/R/OFF/AUTO, PING:<id>, PING:ALL, STOP, RECAL:<id>, M/MESH");
}

void loop() {
  pollSerial();
  drainRxQueue();
  flushPeerAdds();
  maybeAutoStartMesh();

  // Safety net if the bridge dies mid-ping.
  if (pingActive && millis() - pingStartedAt > 12000UL) {
    sendSearchCommand("ALL", false);
    pingActive = false;
    Serial.println("[TX] STOP (12 s safety)");
  }

  if (meshActive && (int32_t)(millis() - meshEndsAt) >= 0) {
    finishMeshRound();
  }

  // Re-evaluate even when no packet arrives, so a dead sphere goes green.
  if (millis() - lastTotemRefresh >= 500UL) {
    lastTotemRefresh = millis();
    updateTotem();
  }

  // A remote totem command is a 3 s lease; after that local risk wins again.
  if (remoteTotem >= 0 && (int32_t)(millis() - remoteUntil) >= 0) {
    remoteTotem = -1;
    updateTotem();
  }
}

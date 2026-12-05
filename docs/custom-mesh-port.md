# Custom hub/sphere mesh port — corrected integration spec

**Status:** spec only. No reference sketch, bridge, server, or UI file was changed.

**Audience:** the hardware helper who owns the custom `custom_hub.ino` and
`custom_sphere.ino` sketches.

**Goal:** make `GET /api/heap/live` return `"posSource":"mesh"` with real
relative positions instead of the fixed `+30° / -30°` radial slots.

The bridge, server, and UI already support this end to end. The only work is in
the two custom sketches.

---

## 0. What this document fixes

This is the corrected version of the Freebuff section F draft. The draft was
directionally right, but six issues would have broken the port:

| # | Issue in the draft | Effect | Fixed in |
|---|---|---|---|
| 1 | Hub callback checked `magic` before detecting `SphereFrame` | **All telemetry dropped**; the site goes dark | §5.3 |
| 2 | Sphere `meshReportAt` omitted `millis() +` | Report fires immediately with zero probes; mesh never solves | §6.4 |
| 3 | Sphere ACK handling sat below the hub-only filter | Unpaired sphere drops the ACK and never pairs | §6.3 |
| 4 | Hub `RX_FRAME_MAX` was 32 | `MeshReport` with 2+ peers is 37+ bytes and is dropped | §4, §5.1 |
| 5 | Sphere kept the reference's blocking `delay(10000)` | Mesh probe/report miss the 1.68 s collection window | §6.6 |
| 6 | `snprintf` line builder could overrun its buffer | Corrupt or truncated `neighbors` line at scale | §5.8 |

---

## 1. Verified end-to-end path (do not rewrite)

| Layer | Behaviour |
|---|---|
| `tools/hub-bridge.py` | Any serial line whose JSON object contains `neighbors` is queued and POSTed to `/api/mesh-round` with `x-safeheap-token`, carrying `rounds`, `hubId`, `round`, `previous`, `baseline`. |
| `server/src/main.rs::mesh_round` | Calls `mesh::solve(&payload)` then `state.live()?.apply_mesh(&solution)`. |
| `server/src/mesh.rs::solve` | Accepts both `{node_id, neighbors:[{label,rssi}]}` and `{neighbors:[{a,b,rssi}]}` shapes. `node_count == 2` is supported. |
| `server/src/live.rs::apply_mesh` | Stores `mesh_fix` on each named node; `view()` prefers it over the radial fallback and sets `posSource: "mesh"`. |
| `web/src/components/CrystalLattice.tsx` | Reads `node.posSource === "mesh"`, `node.fixConfidence`, and derives bonds from `node.neighbors`. |

No server or UI change is required. The bridge needs no change for the basic
path. Two optional notes:

- The bridge does not forward a `mirror` key; the server defaults to `false`.
  Distance-only radio data cannot distinguish a layout from its mirror. Add
  mirror support later only if the demo layout looks flipped.
- The bridge batches mesh rounds (`--mesh-batch`, default 3; `--mesh-wait`,
  default 5 s). Use `--mesh-batch 1` while testing so each round posts
  immediately.

---

## 2. Hard invariants

These are non-negotiable. Breaking one turns a recoverable flash into a broken
demo.

1. **Do not change** `SphereFrame`, `HelloFrame`, `AckFrame`, or `CommandFrame`
   byte layouts. Only add the new mesh message types. Old and new firmware must
   still exchange telemetry during a partial flash.
2. Keep `MAGIC = 0x53484550UL` and type IDs:
   `1 HELLO`, `2 ACK`, `3 COMMAND`, `4 MESH_BEACON`, `5 MESH_PROBE`,
   `6 MESH_REPORT`.
3. `onDataRecv` must validate `magic` and `type`, and ignore unknown types.
4. Do **no** `Serial.printf`, `esp_now_add_peer`, `delay`, SD access, or
   allocation inside `onDataRecv`. Copy into a small queue and do the work in
   `loop()`. This is the main crash risk.
5. Keep the telemetry JSON line exactly:
   ```json
   {"node_id":"...","temp_c":...,"rh_pct":...,"moisture_wb":...,"rssi_drop_db":0.0,"hub_rssi":...,"active_pads":...,"risk_level":"..."}
   ```
   No `peer_rssi`, `sensor`, `zone`, `mc`, `temp`, or `rh`. Do not smooth
   `hub_rssi`; the server applies a 5-sample average.
6. Keep pins, SHT30/SHT4x, four pads, and relay/LED logic untouched.
7. Wrap the new mesh code in `#define ENABLE_MESH 1` so it can be disabled by
   setting `0` without reverting the file.

`seq` is accepted by the server and the bridge whitelist, but it is not
required. Omit it if you want the exact 8-key line above.

---

## 3. Blocking traps in the reference sketches

A straight copy of `firmware/safeheap_hub/safeheap_hub.ino` and
`firmware/safeheap_sphere/safeheap_sphere.ino` will **not** produce mesh
positions. These are the reasons.

1. **Type is read at the wrong offset.** Both sketches do
   `uint8_t type = data[1];`, but every magic-prefixed frame starts with
   `uint32_t magic`, so `type` is at offset **4**. With
   `0x53484550` little-endian, `data[1]` is `0x45` (`'E'`), so HELLO, ACK,
   COMMAND, MESH_BEACON and MESH_PROBE never match. Only the 24-byte
   `SphereFrame` fallback works, which is why telemetry survives and pairing
   and mesh do not.
2. **`SphereFrame` has no magic.** Its first byte is `version` (`1`), which is
   also the value of `TYPE_HELLO`. Telemetry must be detected by
   `len == sizeof(SphereFrame) && data[0] == FIRMWARE_VERSION` **before** the
   magic/type dispatch.
3. **The sphere drops its own peers.** The hub-only filter
   (`!hubPaired || memcmp(hubMac, src, 6) != 0`) runs before the
   `TYPE_MESH_PROBE` branch, so probes from other spheres are discarded and
   every `MeshReport` is empty. Probes must be handled before that filter.
4. **The callback does real work.** The reference prints, opens the SD card,
   adds ESP-NOW peers, and copies into shared arrays from `onDataRecv`. That is
   the crash risk the queue removes.
5. **The sphere sends `fusedWb`, not the risk basis.** The displayed moisture
   and the risk colour disagree whenever a wet pad dominates. Send `basisWb`.
6. **There are no automatic rounds.** Both sketches only start a round on serial
   `M` / `MESH`; the bridge never sends it. Add a 15 s timer with a 2-peer gate.
7. **The neighbor line is printed in many pieces.** A bridge `readline()` can
   see a partial line. Build one buffer and print it once.
8. **The sphere blocks for 10 s.** `delay(SAMPLE_INTERVAL_MS)` prevents the
   probe/report timers from firing inside the hub's 1.68 s collection window.
   Replace it with a non-blocking sample timer.
9. **The reference lacks `STOP` and `AUTO`.** The bridge writes `AUTO` at
   startup; the reference answers `unknown command`. Keep the custom hub's
   command handling and add both.
10. **`MAX_PEERS` is 32 in the reference.** 8 is enough for this demo, but do
    not shrink a custom table below the number of spheres plus the hub.
11. **`RX_FRAME_MAX` must be at least 77.** A `MeshReport` is
    `17 + 10 × count` bytes; six peers is 77. Use 96.
12. **`rssi_drop_db` is hardcoded `0.0`.** That is fine; the mesh bonds use the
    `neighbors` RSSI. Do not add `peer_rssi` to the telemetry JSON.

---

## 4. Wire format

All structs are packed. Sizes are checked with `static_assert`.

```cpp
struct __attribute__((packed)) FrameHeader {
  uint32_t magic;
  uint8_t  type;
};

struct __attribute__((packed)) SphereFrame {   // 24 bytes, NO magic
  uint8_t  version;
  char     nodeId[8];
  uint8_t  seq;
  int16_t  tempCenti;
  uint16_t rhPermille;
  uint16_t moistureCenti;
  uint8_t  padMask;
  uint8_t  risk;
  uint8_t  flags;
  uint8_t  reserved[5];
};
static_assert(sizeof(SphereFrame) == 24, "the locked ESP-NOW frame is 24 bytes");

struct __attribute__((packed)) HelloFrame   { uint32_t magic; uint8_t type; uint8_t version; char nodeId[8]; uint32_t yardGroup; }; // 18
struct __attribute__((packed)) AckFrame     { uint32_t magic; uint8_t type; uint8_t version; uint32_t yardGroup; };                // 10
struct __attribute__((packed)) CommandFrame { uint32_t magic; uint8_t type; uint8_t version; uint8_t command; uint8_t value; char target[8]; }; // 16

struct __attribute__((packed)) MeshBeacon       { uint32_t magic; uint8_t type; uint8_t version; uint16_t round; uint16_t slotCount; uint16_t slotMs; }; // 12
struct __attribute__((packed)) MeshProbe        { uint32_t magic; uint8_t type; uint8_t version; char nodeId[8]; uint16_t round; };                        // 16
struct __attribute__((packed)) MeshReportHeader { uint32_t magic; uint8_t type; char nodeId[8]; uint16_t round; uint8_t count; uint8_t reserved; };       // 17
struct __attribute__((packed)) MeshReportEntry  { char label[8]; int8_t rssi; uint8_t bore; };                                                             // 10

const uint32_t MAGIC = 0x53484550UL;
const uint8_t TYPE_HELLO = 1, TYPE_ACK = 2, TYPE_COMMAND = 3,
              TYPE_MESH_BEACON = 4, TYPE_MESH_PROBE = 5, TYPE_MESH_REPORT = 6;

#define RX_FRAME_MAX 96   // 17 + 6 * 10 = 77, plus headroom
```

---

## 5. Hub integration (`custom_hub.ino`)

### 5.1 Defines and state

Add the new defines and state. Do not alter the existing frame structs. If a
macro already exists (`MAX_PEERS`, `MAX_MESH_REPORTS`, `MAX_REPORT_PEERS`,
`MESH_SLOT_COUNT`, `MESH_SLOT_MS`, `MESH_COLLECT_MS`), keep **one** definition
with the value below; do not add a duplicate.

**Naming:** the state and helper names below (`peers`, `peerCount`,
`meshActive`, `meshRound`, `meshReportCount`, `meshEndsAt`, `meshReports`,
`meshEntries`, `hubId`, `broadcastMac`, `upsertPeer`, `addPeer`, `sendAck`,
`sendCommandToAll`, `pollSerial`, `printTelemetry`, `logFrame`) are the
reference names. Map them to your custom sketch; keep the wire fields and JSON
keys exactly as written. `peerCount` must count spheres, not the broadcast
peer.

```cpp
#define ENABLE_MESH 1
#define MAX_PEERS 8
#define MAX_MESH_REPORTS 16
#define MAX_REPORT_PEERS 6
#define MESH_SLOT_COUNT 8
#define MESH_SLOT_MS 60
#define MESH_COLLECT_MS (MESH_SLOT_COUNT * MESH_SLOT_MS + 1200UL)  // 1680 ms
#define MESH_AUTO_MS 15000UL
#define RX_QUEUE_SLOTS 4
#define RX_FRAME_MAX 96

struct RxItem {
  uint8_t mac[6];
  int8_t  rssi;
  uint8_t len;
  uint8_t data[RX_FRAME_MAX];
};

RxItem rxQueue[RX_QUEUE_SLOTS];
volatile uint8_t rxHead = 0, rxTail = 0;

uint8_t pendingAdds[MAX_PEERS][6];
uint8_t pendingAddCount = 0;

uint32_t lastMeshAuto = 0;
bool     pingActive = false;
uint32_t pingStartedAt = 0;
```

### 5.2 `onDataRecv` — queue only

This is the corrected version. Note that telemetry is detected **before** the
magic check, because `SphereFrame` has no magic.

Keep the reference's `#if ESP_ARDUINO_VERSION_MAJOR >= 3` guard. On core 2.x
the callback signature is
`void onDataRecv(const uint8_t *mac, const uint8_t *data, int len)`; use that
form and set `rssi = 0` (or the core's equivalent). Do not paste the 3.x-only
`esp_now_recv_info_t` body into a 2.x sketch.

```cpp
void onDataRecv(const esp_now_recv_info_t *info, const uint8_t *data, int len) {
  if (len < 2 || len > RX_FRAME_MAX) return;

  // SphereFrame has no magic: byte 0 is the version, and 1 == TYPE_HELLO.
  bool telemetry = (len == (int)sizeof(SphereFrame)) && data[0] == FIRMWARE_VERSION;

  if (!telemetry) {
    if (len < (int)sizeof(FrameHeader)) return;
    FrameHeader header;
    memcpy(&header, data, sizeof(header));
    if (header.magic != MAGIC) return;
    if (header.type != TYPE_HELLO &&
        header.type != TYPE_MESH_PROBE &&
        header.type != TYPE_MESH_REPORT) return;
  }

  uint8_t next = (uint8_t)((rxHead + 1) % RX_QUEUE_SLOTS);
  if (next == rxTail) return;                 // full: drop, never block

  RxItem &item = rxQueue[rxHead];
  memcpy(item.mac, info->src_addr, 6);
  item.rssi = info->rx_ctrl ? (int8_t)info->rx_ctrl->rssi : 0;
  item.len  = (uint8_t)len;
  memcpy(item.data, data, len);
  rxHead = next;
}
```

### 5.3 `handleFrame` — all callback work happens here

```cpp
void handleFrame(const uint8_t *src, const uint8_t *data, int len, int8_t rssi) {
  // Telemetry first: SphereFrame has no magic.
  if (len == (int)sizeof(SphereFrame) && data[0] == FIRMWARE_VERSION) {
    SphereFrame frame;
    memcpy(&frame, data, sizeof(frame));
    frame.nodeId[sizeof(frame.nodeId) - 1] = '\0';
    upsertPeer(src, frame.nodeId, rssi);
    printTelemetry(frame, rssi);      // exact 8-key line, no peer_rssi
    logFrame(frame, rssi);
    return;
  }

  FrameHeader h;
  memcpy(&h, data, sizeof(h));

  if (h.type == TYPE_HELLO && len >= (int)sizeof(HelloFrame)) {
    HelloFrame hello;
    memcpy(&hello, data, sizeof(hello));
    if (hello.yardGroup != YARD_GROUP) return;
    upsertPeer(src, hello.nodeId, rssi);
    sendAck(src);
    return;
  }

  if (h.type == TYPE_MESH_REPORT && meshActive &&
      len >= (int)sizeof(MeshReportHeader)) {
    MeshReportHeader header;
    memcpy(&header, data, sizeof(header));
    if (header.round != meshRound) return;
    header.nodeId[sizeof(header.nodeId) - 1] = '\0';
    upsertPeer(src, header.nodeId, rssi);

    if (meshReportCount >= MAX_MESH_REPORTS) return;
    uint8_t count = header.count > MAX_REPORT_PEERS ? MAX_REPORT_PEERS : header.count;
    if (len < (int)(sizeof(header) + sizeof(MeshReportEntry) * count)) return;

    meshReports[meshReportCount] = header;
    meshReports[meshReportCount].count = count;
    if (count) {
      memcpy(meshEntries[meshReportCount], data + sizeof(header),
             sizeof(MeshReportEntry) * count);
    }
    meshReportCount++;
    return;
  }

  if (h.type == TYPE_MESH_PROBE && len >= (int)sizeof(MeshProbe)) {
    MeshProbe probe;
    memcpy(&probe, data, sizeof(probe));
    if (probe.magic == MAGIC) upsertPeer(src, probe.nodeId, rssi);
    return;
  }
}
```

### 5.4 `upsertPeer` — queue peer adds

Keep the table update and the `Serial.printf` (it now runs in `loop()`).
Replace only the `addPeer(mac)` call:

```cpp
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
```

In `upsertPeer`, change `addPeer(mac);` to `queuePeerAdd(mac);`.

### 5.5 `startMeshRound`

```cpp
void startMeshRound() {
  if (meshActive) return;
  meshActive = true;
  meshRound++;
  meshReportCount = 0;

  MeshBeacon beacon = {};
  beacon.magic = MAGIC;
  beacon.type = TYPE_MESH_BEACON;
  beacon.version = FIRMWARE_VERSION;
  beacon.round = meshRound;
  beacon.slotCount = MESH_SLOT_COUNT;
  beacon.slotMs = MESH_SLOT_MS;
  esp_now_send(broadcastMac, (uint8_t *)&beacon, sizeof(beacon));

  meshEndsAt = millis() + MESH_COLLECT_MS;
  Serial.printf("[MESH] round %u starts; collecting for %u ms\n",
                meshRound, (unsigned)MESH_COLLECT_MS);
}
```

### 5.6 Automatic rounds

The bridge never sends `M`. Without this timer, no `neighbors` line is ever
printed.

```cpp
void maybeAutoStartMesh() {
  if (meshActive || peerCount < 2) return;
  if (millis() - lastMeshAuto < MESH_AUTO_MS) return;
  lastMeshAuto = millis();
  startMeshRound();
}
```

Keep the manual `M` / `MESH` command as a trigger too.

### 5.7 `finishMeshRound` — one line

Use a `String` (or a static buffer with clamped `snprintf`). One
`Serial.println` call; never split the line.

```cpp
void finishMeshRound() {
  if (!meshActive) return;
  meshActive = false;

  String line;
  line.reserve(2048);
  line += "{\"hub_id\":\"";
  line += hubId;
  line += "\",\"round\":";
  line += String(meshRound);
  line += ",\"neighbors\":[";

  bool first = true;
  for (uint8_t r = 0; r < meshReportCount; r++) {
    if (!first) line += ',';
    first = false;
    line += "{\"node_id\":\"";
    line += meshReports[r].nodeId;
    line += "\",\"neighbors\":[";
    for (uint8_t e = 0; e < meshReports[r].count; e++) {
      if (e) line += ',';
      line += "{\"label\":\"";
      line += meshEntries[r][e].label;
      line += "\",\"rssi\":";
      line += String((int)meshEntries[r][e].rssi);
      line += '}';
    }
    line += "]}";
  }

  unsigned long now = millis();
  for (size_t i = 0; i < peerCount; i++) {
    if (now - peers[i].lastMs > HUB_JSON_MAX_MS) continue;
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
  Serial.println(line);
}
```

### 5.8 `loop` — order matters

```cpp
void drainRxQueue() {
  while (rxTail != rxHead) {
    RxItem item = rxQueue[rxTail];
    rxTail = (uint8_t)((rxTail + 1) % RX_QUEUE_SLOTS);
    handleFrame(item.mac, item.data, item.len, item.rssi);
  }
}

void loop() {
  pollSerial();        // PING:<id>, PING:ALL, STOP/STOP_PING, G/Y/R/OFF, AUTO, M/MESH
  drainRxQueue();      // all callback work happens here
  flushPeerAdds();     // esp_now_add_peer from loop only
  maybeAutoStartMesh();

  if (pingActive && millis() - pingStartedAt > 12000UL) {
    sendCommandToAll(2, 0);   // 2 = STOP_PING
    pingActive = false;
    Serial.println("[TX] STOP (12 s safety)");
  }

  if (meshActive && (int32_t)(millis() - meshEndsAt) >= 0) finishMeshRound();
}
```

### 5.9 Serial commands and telemetry

Keep the existing `PING:<id>`, `PING:ALL`, `G/Y/R/OFF`, `AUTO`, `M`/`MESH`,
and 12 s safety. Add `STOP` and `STOP_PING` if the custom sketch lacks them:

```cpp
} else if (strcmp(line, "STOP") == 0 || strcmp(line, "STOP_PING") == 0) {
  sendCommandToAll(2, 0);
  pingActive = false;
  Serial.println("[TX] STOP");
} else if (strcmp(line, "AUTO") == 0) {
  pingActive = false;
  Serial.println("[RX] AUTO");
}
```

`PING:<id>` sets `pingActive = true; pingStartedAt = millis();`.

Telemetry line (8 keys, no `seq`, no smoothing):

```cpp
Serial.printf("{\"node_id\":\"%s\",\"temp_c\":%.2f,\"rh_pct\":%.1f,"
              "\"moisture_wb\":%.2f,\"rssi_drop_db\":0.0,\"hub_rssi\":%d,"
              "\"active_pads\":%u,\"risk_level\":\"%s\"}\n",
              frame.nodeId, frame.tempCenti / 100.0f,
              frame.rhPermille / 10.0f, frame.moistureCenti / 100.0f, rssi,
              __builtin_popcount(frame.padMask), riskName(frame.risk));
```

`rssi` is the `info->rx_ctrl->rssi` captured in the callback and carried in
`RxItem`.

---

## 6. Sphere integration (`custom_sphere.ino`)

### 6.1 Defines and state

```cpp
#define ENABLE_MESH 1
#define RX_QUEUE_SLOTS 4
#define RX_FRAME_MAX 96

struct RxItem {
  uint8_t mac[6];
  int8_t  rssi;
  uint8_t len;
  uint8_t data[RX_FRAME_MAX];
};

RxItem rxQueue[RX_QUEUE_SLOTS];
volatile uint8_t rxHead = 0, rxTail = 0;

uint32_t lastHelloMs = 0;
uint32_t lastSampleMs = 0;
```

Keep `SphereFrame` exactly 24 bytes. Keep the four mesh structs from §4.

**Naming:** `hubPaired`, `hubMac`, `broadcastMac`, `nodeId`, `meshActive`,
`meshRound`, `meshSlotCount`, `meshSlotMs`, `meshPeerCount`, `meshPeers`,
`meshProbeAt`, `meshReportAt`, `handleCommand`, `recordPeer`,
`addPeerIfMissing`, and `saveHubMac` are the reference names. Map them to your
custom sketch.

### 6.2 `onDataRecv` — magic and type only, then queue

Keep the `#if ESP_ARDUINO_VERSION_MAJOR >= 3` guard from the reference. On
core 2.x use `void onDataRecv(const uint8_t *mac, const uint8_t *data, int len)`
and set `rssi = 0`; do not paste the 3.x-only `esp_now_recv_info_t` body.

```cpp
void onDataRecv(const esp_now_recv_info_t *info, const uint8_t *data, int len) {
  if (len < (int)sizeof(FrameHeader) || len > RX_FRAME_MAX) return;

  FrameHeader header;
  memcpy(&header, data, sizeof(header));
  if (header.magic != MAGIC) return;
  if (header.type != TYPE_ACK &&
      header.type != TYPE_COMMAND &&
      header.type != TYPE_MESH_BEACON &&
      header.type != TYPE_MESH_PROBE) return;

  uint8_t next = (uint8_t)((rxHead + 1) % RX_QUEUE_SLOTS);
  if (next == rxTail) return;

  RxItem &item = rxQueue[rxHead];
  memcpy(item.mac, info->src_addr, 6);
  item.rssi = info->rx_ctrl ? (int8_t)info->rx_ctrl->rssi : 0;
  item.len  = (uint8_t)len;
  memcpy(item.data, data, len);
  rxHead = next;
}
```

### 6.3 `drainRxQueue` — ACK first, then probe, then hub filter

This is the corrected ordering. The draft put the hub filter first, which drops
the ACK and prevents pairing.

```cpp
void drainRxQueue() {
  while (rxTail != rxHead) {
    RxItem item = rxQueue[rxTail];
    rxTail = (uint8_t)((rxTail + 1) % RX_QUEUE_SLOTS);

    FrameHeader h;
    memcpy(&h, item.data, sizeof(h));

    // ACK pairs the sphere; it must be accepted before the hub filter.
    if (h.type == TYPE_ACK && item.len >= (int)sizeof(AckFrame)) {
      AckFrame ack;
      memcpy(&ack, item.data, sizeof(ack));
      if (ack.yardGroup == YARD_GROUP &&
          (!hubPaired || memcmp(hubMac, item.mac, 6) != 0)) {
        memcpy(hubMac, item.mac, 6);
        addPeerIfMissing(hubMac);
        hubPaired = true;
        saveHubMac();
        Serial.printf("[PAIRED] hub %02X:%02X:%02X:%02X:%02X:%02X\n",
                      hubMac[0], hubMac[1], hubMac[2],
                      hubMac[3], hubMac[4], hubMac[5]);
      }
      continue;
    }

    // Probes come from other spheres, not the hub.
    if (h.type == TYPE_MESH_PROBE && meshActive &&
        item.len >= (int)sizeof(MeshProbe)) {
      MeshProbe probe;
      memcpy(&probe, item.data, sizeof(probe));
      if (probe.round == meshRound) recordPeer(probe.nodeId, item.rssi);
      continue;
    }

    if (!hubPaired || memcmp(hubMac, item.mac, 6) != 0) continue;

    if (h.type == TYPE_COMMAND) {
      handleCommand(item.data, item.len);
    } else if (h.type == TYPE_MESH_BEACON) {
      startMeshRound(item.data, item.len, item.rssi);
    }
  }
}
```

### 6.4 `startMeshRound` — corrected timing

The `millis() +` on `meshReportAt` is mandatory. Without it the report fires
immediately, before any probe is heard. Define `slotHash` (§6.5) before this
function, or let the Arduino prototype generator handle it.

```cpp
void startMeshRound(const uint8_t *data, int len, int8_t rssi) {
  if (len < (int)sizeof(MeshBeacon)) return;
  MeshBeacon beacon;
  memcpy(&beacon, data, sizeof(beacon));
  if (beacon.magic != MAGIC || beacon.type != TYPE_MESH_BEACON) return;
  if (beacon.round == meshRound) return;

  meshActive = true;
  meshRound = beacon.round;
  meshSlotCount = beacon.slotCount < 1 ? 1 : beacon.slotCount;
  meshSlotMs = beacon.slotMs < 40 ? 40 : beacon.slotMs;
  meshHubRssi = rssi;
  meshPeerCount = 0;

  uint16_t slot = slotHash(nodeId);
  meshProbeAt  = millis() + (uint32_t)slot * meshSlotMs + 1UL;
  meshReportAt = meshProbeAt + (uint32_t)meshSlotCount * meshSlotMs + 250UL;

  Serial.printf("[MESH] round %u slot %u/%u\n", meshRound, slot, meshSlotCount);
}
```

### 6.5 Slot hash and peer recording

```cpp
uint16_t slotHash(const char *id) {
  uint32_t h = 2166136261u;
  while (*id) { h ^= (uint8_t)(*id++); h *= 16777619u; }
  return (uint16_t)(h % meshSlotCount);
}
```

`recordPeer` keeps the strongest RSSI per label, max 6, and skips its own id.
Keep the existing implementation; it is correct.

Optional: give each node its own step, e.g.
`(slotHash(nodeId) + meshRound * (1 + slotHash(nodeId) % 7)) % meshSlotCount`.
A shared `+ meshRound` does **not** work: both spheres shift by the same amount,
so a collision in round N repeats in every round.

### 6.6 `loop` — no blocking delay

Remove `delay(SAMPLE_INTERVAL_MS)`. The mesh probe and report must be serviced
inside the hub's 1.68 s collection window.

```cpp
void loop() {
  drainRxQueue();

  if (!hubPaired && millis() - lastHelloMs >= 1000) {
    lastHelloMs = millis();
    sendHello();
  }

  if (millis() - lastSampleMs >= SAMPLE_INTERVAL_MS) {
    lastSampleMs = millis();
    sampleAndSend();
  }

  if (meshActive && meshProbeAt != 0 &&
      (int32_t)(millis() - meshProbeAt) >= 0) {
    MeshProbe probe = {};
    probe.magic = MAGIC;
    probe.type = TYPE_MESH_PROBE;
    probe.version = FIRMWARE_VERSION;
    memcpy(probe.nodeId, nodeId, sizeof(probe.nodeId));
    probe.round = meshRound;
    esp_now_send(broadcastMac, (uint8_t *)&probe, sizeof(probe));
    meshProbeAt = 0;
  }

  if (meshActive && meshReportAt != 0 &&
      (int32_t)(millis() - meshReportAt) >= 0) {
    uint8_t buffer[sizeof(MeshReportHeader) + sizeof(MeshReportEntry) * 6] = {};
    MeshReportHeader header = {};
    header.magic = MAGIC;
    header.type = TYPE_MESH_REPORT;
    memcpy(header.nodeId, nodeId, sizeof(header.nodeId));
    header.round = meshRound;
    header.count = meshPeerCount;
    memcpy(buffer, &header, sizeof(header));
    if (meshPeerCount > 0) {
      memcpy(buffer + sizeof(header), meshPeers,
             sizeof(MeshReportEntry) * meshPeerCount);
    }
    esp_now_send(hubPaired ? hubMac : broadcastMac, buffer,
                 sizeof(header) + sizeof(MeshReportEntry) * meshPeerCount);
    meshActive = false;
    meshReportAt = 0;
    meshPeerCount = 0;
  }

  if (findMeUntil && (int32_t)(millis() - findMeOffAt) >= 0) {
    digitalWrite(FIND_ME_LED, LOW);
    findMeUntil = 0;
  }
}
```

Move the existing sensor read + frame build + `esp_now_send` + `Serial.printf`
block into `sampleAndSend()`. Keep `SAMPLE_INTERVAL_MS` below the server's
10 s stale threshold; 2 s is the demo value. If the custom sketch currently
sends every 10 s, lower it to 2–5 s.

### 6.7 Send the risk basis

```cpp
frame.moistureCenti = (uint16_t)lroundf(constrain(basisWb, 0.0f, 100.0f) * 100.0f);
```

Use the exact variable that feeds `riskFor(...)`. In the reference it is
`basisWb`; if the custom sketch names it differently, use that variable. Do not
send `fusedWb` unless it is also the risk basis.

Align `RISK_WB` / `CRITICAL_WB` with `shared/thresholds.json` (`10.5` / `12`),
or document the difference in the sketch header.

---

## 7. Flash order and rollback

1. **Save the current images first.** Arduino IDE → *Sketch → Export Compiled
   Binary* for both sketches, or
   `esptool.py read_flash 0x0 0x400000 hub.bin`. Keep both `.bin` files.
2. **Close the bridge.** COM5 is exclusive; flashing fails while
   `hub-bridge.py` holds it.
3. **Flash the hub first.** Open Serial Monitor at 115200. Expect
   `[OK] HUB-xxxx online`, the usual telemetry lines, and after a round
   `[MESH] round N starts`.
4. **Verify telemetry end to end before touching the spheres:** the bridge
   prints `[TX] SH-01 MC=... -> 202`.
5. **Flash sphere 1, verify, then sphere 2.** With both running, the hub prints
   one `neighbors` line within ~1.7 s of a round.
6. **Never run `erase_flash`.** It wipes NVS (pairing and calibration).
7. **Rollback:** flash the saved `.bin` with
   `esptool.py --chip esp32 write_flash 0x0 hub.bin`. Old and new firmware still
   exchange telemetry because `SphereFrame` and `CommandFrame` are unchanged
   and the old receiver ignores types 4–6.

---

## 8. Test plan

1. **Hub serial:** send `M`. Within ~1.7 s it prints exactly one line:
   ```json
   {"hub_id":"HUB-xxxx","round":N,"neighbors":[{"node_id":"SH-01","neighbors":[{"label":"SH-02","rssi":-61}]},{"a":"SH-01","b":"HUB-xxxx","rssi":-46}]}
   ```
   No `[MESH]` text inside the JSON line.
2. **Bridge:** run with `--mesh-batch 1`. Expect `[MESH] round N queued (1/1)`
   then `[FIX] ...` (a successful POST; a failure prints `[REJECT]` or
   `[ERR]`).
3. **API:** `curl https://safeheap.onrender.com/api/heap/live` → two nodes,
   each `"posSource":"mesh"` with non-empty `"neighbors"`. `fixConfidence` is
   present but may be low; below `0.4` the UI draws a halo, which is correct
   for a weak 2-sphere solve.
4. **UI:** both spheres appear at their measured distances and relative
   angles, with a bond between them. A low-confidence fix shows a halo, not a
   crisp dot.
5. **Telemetry uninterrupted:** `[TX] SH-01 MC=...% -> 202` every sample,
   plus state polls at 1 Hz with no `[REJECT]`.
6. **Find sphere:** click it; the hub serial shows `PING:SH-01`; the sphere
   blinks; after the 8 s server TTL the bridge writes `STOP`; the sphere stops.

---

## 9. Known limits

- **Two spheres are mirror-ambiguous.** Distance-only radio data cannot tell a
  layout from its reflection. The solver is stable because the bridge sends
  `previous`, but the handedness may be flipped. A third sphere removes the
  ambiguity.
- **The bridge does not forward `mirror`.** The server defaults to `false`.
  Add mirror support later only if the demo layout looks wrong.
- **Wet biomass inflates distance.** The solver keeps the worst directional
  report per pair, so it degrades rather than lies.
- **The mesh window is 1.68 s.** Any blocking code in the sphere loop (including
  a 10 s `delay`) makes mesh fail.
- **Slot collisions.** With two spheres and 8 slots there is a 1/8 chance per
  round that both pick the same slot; one probe is lost. The round offset in
  §6.5 removes persistent collisions.
- **Mesh fixes only apply to nodes already in the live yard.** Telemetry must
  arrive before the first round; with a 2 s sample interval this is automatic.
- **`bonds` in the API may be empty with one node.** The UI derives mesh bonds
  from `node.neighbors`, so two mesh nodes still show a bond.

---

## 10. Handoff checklist

- [ ] Custom sketches copied into the repo, or this spec given to the helper.
- [ ] `static_assert(sizeof(SphereFrame) == 24)` still present.
- [ ] Pairing (HELLO/ACK) works before mesh is tested.
- [ ] Hub prints one telemetry line per packet, with no `peer_rssi`.
- [ ] Sphere sends `basisWb` as `moistureCenti`.
- [ ] `RX_FRAME_MAX` is 96 on the hub.
- [ ] Sphere `loop()` has no `delay(SAMPLE_INTERVAL_MS)`.
- [ ] `meshReportAt` includes `millis() +`.
- [ ] ACK is handled before the hub-only filter.
- [ ] Both `.bin` rollbacks saved; no `erase_flash`.
- [ ] `curl /api/heap/live` shows `posSource: "mesh"`.

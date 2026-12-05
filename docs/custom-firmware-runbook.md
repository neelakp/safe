# Custom hub + spheres — flash and demo runbook

This is the exact path from the friend's ESP-NOW hardware to the hosted site.
It assumes the custom hub and two spheres, not the Wi-Fi ball sketch.

```
Sphere A (SH-01, SHT30) ─┐
                         ├─ ESP-NOW ch 1 ─ Hub ─ USB serial ─ Laptop ─ HTTPS ─ safeheap.onrender.com
Sphere B (SH-02, DHT22) ─┘
```

The hub is the only board on the USB cable. It never joins Wi-Fi. The laptop
bridge holds the ingest token and does the HTTPS posts.

## 1. What is in the repo

| File | Purpose |
|---|---|
| `firmware/custom_hub/custom_hub.ino` | Relay totem + SD log + telemetry JSON + mesh rounds + serial commands |
| `firmware/custom_sphere_a/custom_sphere_a.ino` | SH-01: SHT30, four pads, find-me LED, mesh probe/report |
| `firmware/custom_sphere_b/custom_sphere_b.ino` | SH-02: DHT22 on GPIO 16, four pads, find-me LED, mesh probe/report |
| `tools/hub-bridge.py` | USB serial → hosted API; also forwards totem colours and find-me pings |
| `docs/custom-mesh-port.md` | The full porting notes if you need to merge into the friend's source |

The three sketches must be flashed **together**. `TelemetryPacket` is now
**27 bytes** (it gained `int8_t peerRssi`). A new hub with an old sphere, or the
reverse, will drop every packet.

## 2. Back up the working firmware first

Do this before you upload anything. It is the only real rollback for the
boards.

1. Open the friend's current sketch for each board in Arduino IDE.
2. **Sketch → Export Compiled Binary**.
3. Keep the three `.bin` files somewhere outside the repo, e.g.
   `D:\safeheap-backup\hub-before.bin`, `sphere-a-before.bin`,
   `sphere-b-before.bin`.

If you prefer the command line (close Serial Monitor first):

```powershell
py -3 -m esptool --port COM5 read_flash 0x0 0x400000 D:\safeheap-backup\hub-before.bin
py -3 -m esptool --port COM6 read_flash 0x0 0x400000 D:\safeheap-backup\sphere-a-before.bin
py -3 -m esptool --port COM7 read_flash 0x0 0x400000 D:\safeheap-backup\sphere-b-before.bin
```

The hub's serial port and the two sphere ports are different. Check Device
Manager if you are not sure which is which.

## 3. Arduino setup

- **Board:** ESP32 Dev Module (ESP32-WROOM-32).
- **Core:** `esp32` by Espressif, **3.x**. Core 3.x exposes the receive RSSI.
  The sketches still compile on 2.x, but they deliberately omit `hub_rssi` and
  the mesh links, so real 3D positioning needs 3.x.
  All three sketches were compile-checked with `arduino-cli` against **3.3.12**
  (ESP32 Dev Module) and the 2.x guard against **2.0.18**.
- **Libraries:**
  - Sphere A: **Adafruit SHT31** (accept Adafruit BusIO).
  - Sphere B: **DHT sensor library** by Adafruit **and** **Adafruit Unified Sensor**.
  - Hub: nothing extra; WiFi, ESP-NOW, SPI and SD are in the core.
- **Upload speed:** 921600 is fine. If upload fails, drop to 115200.
- **Serial Monitor:** 115200. Close it before starting the bridge; COM5 is
  exclusive.

### Wiring recap

| Board | Signal | GPIO |
|---|---|---|
| Hub | Relay IN1 / IN2 / IN3 (active LOW) | 25 / 26 / 27 |
| Hub | microSD CS / SCK / MISO / MOSI | 4 / 18 / 19 / 23 |
| Sphere A | SHT30 SDA / SCL | 21 / 22 |
| Sphere B | DHT22 DATA | 16 |
| Both spheres | Copper pads T9 / T8 / T7 / T4 | 32 / 33 / 27 / 13 |
| Both spheres | Status / find-me LED (active LOW) | 4 |

All three boards use ESP-NOW **channel 1**. Do not change the channel on only
one board.

## 4. Flash order

1. **Hub** — `firmware/custom_hub/custom_hub.ino`.
2. **Sphere A (SH-01)** — `firmware/custom_sphere_a/custom_sphere_a.ino`.
3. **Sphere B (SH-02)** — `firmware/custom_sphere_b/custom_sphere_b.ino`.

After the hub boots, the Serial Monitor should show:

```text
[OK] microSD mounted.
[OK] SafeHeap hub HUB-xxxx online on Ch 1 | MAC ...
Commands: G/Y/R/OFF/AUTO, PING:<id>, PING:ALL, STOP, RECAL:<id>, RECAL:ALL, M/MESH
```

Then, as each sphere is heard, one line every 2–2.5 s:

```json
{"node_id":"SH-01","temp_c":29.9,"rh_pct":86.4,"moisture_wb":13.9,"rssi_drop_db":0.0,"hub_rssi":-46,"active_pads":1,"risk_level":"RISK"}
{"node_id":"SH-02","temp_c":30.1,"rh_pct":82.0,"moisture_wb":12.8,"rssi_drop_db":2.1,"hub_rssi":-49,"active_pads":0,"risk_level":"NORMAL"}
```

Every ~15 s, after both spheres have been seen, the hub prints one mesh round:

```text
[MESH] round 1 starts; collecting 1680 ms
{"hub_id":"HUB-xxxx","round":1,"neighbors":[{"node_id":"SH-01","neighbors":[{"label":"SH-02","rssi":-61}]},{"a":"SH-01","b":"HUB-xxxx","rssi":-46},{"a":"SH-02","b":"HUB-xxxx","rssi":-49}]}
```

`hub_rssi` is the real ESP-NOW RSSI at the hub. The server averages the last
five values. If you see no `hub_rssi`, the board is on core 2.x — fix the core
before chasing positions.

## 5. Deploy the one-line server change

The browser's **Find sphere** button posts to `/api/heap/ping` without the
ingest token. The server change allows that only when
`SAFEHEAP_ENABLE_DEMO_MUTATIONS=true`; telemetry and mesh posts still need the
token.

The change is in `server/src/main.rs`:

```rust
if !(state.demo_mutations_enabled || state.ingest_authorized(&headers)) {
```

The test `a_demo_deployment_queues_a_ping_without_the_bridge_token` covers it.
The full suite passes (126/126).

Commit and push to trigger the Render deploy:

```powershell
git add server/src/main.rs
git commit -m "Allow demo live find-me ping without the ingest token"
git push
```

Wait for `https://safeheap.onrender.com/api/health` to come back, then check
that `demoMutationsEnabled` is `true`.

### Rollback (do this if anything breaks)

If you have **not** committed yet, the file was clean before the change:

```powershell
git checkout -- server/src/main.rs
```

That restores the original `/api/heap/ping` token requirement and removes the
new test. Rebuild/redeploy.

If you already committed, revert the commit:

```powershell
git revert <commit-sha>
git push
```

The exact one-line revert is:

```rust
if !state.ingest_authorized(&headers) {
```

Keep the original hash for reference:
`5b61db57e4e7e4a38d675bd0bbd3a4fe288b4f48ff2cb343427729ec2b172130`.

## 6. Start the bridge

Close Arduino Serial Monitor first. Then, in PowerShell from the repo root:

```powershell
cd D:\SafeHeap
$env:SAFEHEAP_TOKEN = "<paste-the-ingest-token>"

py -3 tools/hub-bridge.py `
  --port COM5 `
  --base-url https://safeheap.onrender.com `
  --mesh-batch 1 `
  --mesh-interval 4
```

If you prefer the token on the command line:

```powershell
py -3 tools/hub-bridge.py --port COM5 --base-url https://safeheap.onrender.com --token "<token>" --mesh-batch 1
```

`--mesh-batch 1` posts every radio round immediately. The default is 3 rounds
with a 5 s partial wait; either works, but 1 is easier to watch during a demo.

`--mesh-interval 4` asks the hub for a mesh round every 4 s instead of waiting
for its own 15 s timer. The live page polls every 2 s, so the drawn positions
refresh in roughly 4 s. Set `--mesh-interval 0` to use only the hub's automatic
rounds. The bridge only triggers once two spheres have a fix, so a one-sphere
round cannot replace a good triangle with a radial estimate.

The bridge should print:

```text
[OK] COM5 open at 115200 baud
[RX] startup -> hub 'AUTO'
[RX] totem GREEN -> hub 'G'
[TX] SH-01 MC=13.9% -> 202  (1 packets)
[MESH] round 1 queued (1/1)
[FIX] 2 spheres +/-0.42 m | ...
```

If you have a gateway token and want the optional hub heartbeat:

```powershell
py -3 tools/hub-bridge.py --port COM5 --base-url https://safeheap.onrender.com `
  --mesh-batch 1 --gateway-token $env:SAFEHEAP_GATEWAY_TOKEN --hub-id HUB-xxxx
```

The heartbeat is not required for telemetry, positions, colours or find-me.

## 7. Verify real 3D positions

Open the live yard page and the Live hardware panel. Then check the API
directly in a browser or with `curl.exe`:

```powershell
curl.exe https://safeheap.onrender.com/api/heap/live
```

Look for each sphere:

- `"posSource": "mesh"` — the radio round solved it.
- `"position": [x, y, z]` — real relative metres, hub at the origin.
- `"neighbors": [...]` — the real radio bonds; the site draws them.
- `"hubRssiDbm": -46` — live RSSI, not a fixed placeholder.

If you see `"posSource": "assigned"`:

1. Does the hub print a line containing `"neighbors"` every ~15 s?
   If not, the spheres are not both being heard, or the hub is still on the old
   firmware.
2. Does the bridge print `[MESH] round ... queued` and `[FIX] ...`?
   If not, the bridge is not reading the line or the token is wrong.
3. Does `/api/heap/live` show both `SH-01` and `SH-02`?
   Mesh only applies to nodes already ingested by telemetry.

The radial `hub_rssi` fallback is still there for a single sphere. It is an
estimate; the mesh fix is the real triangle.

The Live hardware panel is keyed by the `node_id` in the packet, not by the
customer-batch registration. `SH-01` and `SH-02` will appear there even if they
are not in the batch table. Registering them only affects the batch
table/sparkline/CSV, not the live yard.

One honest limit: one hub plus two spheres resolves the **bench plane** (x/z)
and uses the known bench height for y. It cannot measure true height above the
bench; that needs a third anchor or a surveyed reference. The relative spacing
and the radio bonds between the spheres are real.

## 8. Test Find sphere

1. On the live yard page, open **Live hardware**.
2. Press **Find sphere** for `SH-01`.
3. The browser posts `{ "nodeId": "SH-01" }` to `/api/heap/ping`.
4. Within ~1 s the bridge writes `PING:SH-01` to the hub.
5. The hub prints `[HUB -> SPHERES] SH-01 PING` and broadcasts a
   `CommandPacket`.
6. Sphere A blinks its GPIO 4 LED (active LOW) every 250 ms.
7. After the 8 s ping TTL the bridge writes `STOP`; the hub broadcasts the stop
   and the sphere goes dark.

If you get **401**: the server change is not deployed, or
`SAFEHEAP_ENABLE_DEMO_MUTATIONS` is not `true`.

If the hub prints the PING but the sphere does not blink: check the LED/relay
wiring on GPIO 4, confirm the sphere id is exactly `SH-01`, and confirm the
sphere is running this sketch (the old `TelemetryPacket` will not parse).

If the bridge never sees `pendingPing`: check that the browser and the bridge
are talking to the same base URL, and that the site's live panel is polling
`/api/heap/state`.

## 9. What changed in behaviour (on purpose)

- **`moisture_wb` is the risk basis.** The sphere sends `basisWb`
  (`max(fused, wettest pad)`), not just the air isotherm. The dashboard can no
  longer show `NORMAL 6%` while a wet pad is driving the relay.
- **Risk bands are still the friend's 12 / 16 % wb.** The site's certificate
  uses copra 10.5 / 12 %. This is documented in both sphere headers; change
  `RISK_WB` / `CRIT_WB` only if you want the live panel to match the
  certificate instead of the existing relay behaviour.
- **`rssi_drop_db` is real on SH-02.** It is the drop from the dry inter-sphere
  baseline, clamped to 0–60 dB. SH-01 sends `0.0` because it has no peer-RSSI
  role.
- **Stale spheres go green.** The hub expires local risk after 10 s without a
  packet, matching the dashboard's stale rule.
- **Mesh slots de-collide.** Each sphere advances its probe slot by its own
  step, so a collision in one round does not repeat forever.

## 10. Rollback checklist

### Server

```powershell
git checkout -- server/src/main.rs   # if not committed
# or
git revert <commit-sha> && git push  # if committed
```

Redeploy and confirm `/api/health` is back.

### Firmware

Flash the three `.bin` files you exported in step 2, in the same order: hub,
sphere A, sphere B. Do not roll back only one board; the 27-byte packet layout
must match on all three.

If you still have the friend's original `.ino` files, uploading those is
equivalent and easier to read.

### Bridge / demo

- `Ctrl+C` stops the bridge. The hub's 12 s ping safety still sends `STOP` if
  the bridge dies mid-blink.
- Unplug the hub.
- Rotate `SAFEHEAP_INGEST_TOKEN` on Render.
- Set `SAFEHEAP_ENABLE_DEMO_MUTATIONS=false` (or remove it) and redeploy.

## 11. Security notes for the demo window

- The token lives only on the laptop and in Render's environment. It is never
  in the browser or the firmware.
- With demo mutations on, any visitor can queue a find-me blink. That is the
  only extra public write; telemetry and mesh posts still require the token.
- ESP-NOW is unencrypted and unauthenticated. At a controlled demo table that
  is acceptable; do not reuse the setup as a production deployment.
- Lock the laptop, disable sleep, and keep the bridge running for the demo.

The full porting rationale and wire contract are in
`docs/custom-mesh-port.md`. The live packet contract is in
`docs/hub-http-contract.md`.

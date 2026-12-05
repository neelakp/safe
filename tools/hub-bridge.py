#!/usr/bin/env python3
"""Forward a totem hub's USB serial JSON to SafeHeap, and commands back.

The hub firmware prints two kinds of JSON line:

* one telemetry frame per sphere (the flat shape in docs/hub-http-contract.md),
  posted to /api/heap/telemetry;
* one `neighbors` line per anchor-free radio round, batched and posted to
  /api/mesh-round. The bridge sends the dashboard's last fix as `previous`, so
  the solver only re-solves the spheres whose links moved, and a captured dry
  baseline as `baseline`, so residual loss becomes a wet-pocket map.

    python tools/hub-bridge.py --base-url http://127.0.0.1:8080

The port is optional: with no --port the bridge picks the first USB serial
device it finds (CH340/CP210x first on Windows) and keeps retrying until the hub
is plugged in. On boot it writes AUTO, then polls /api/heap/state once a second
and writes the dashboard totem colour (G/Y/R), any queued find-me ping
(PING:SH-01, then STOP when it expires) and any queued one-shot recalibration
(RECAL:ALL) back to the hub. A recalibration is written once per `recalSeq`,
not on every poll, so the spheres do not calibrate in a loop.

Dry baseline, for the RF residual map:

    # once, with the heap dry: record this fix as the reference geometry
    python tools/hub-bridge.py --port COM5 --baseline dry.json --capture-baseline

    # afterwards every round reports wet pockets against that geometry
    python tools/hub-bridge.py --port COM5 --baseline dry.json

Only pyserial is required:  pip install pyserial
Set SAFEHEAP_TOKEN (or --token) when the API was started with an ingest token.
Set SAFEHEAP_GATEWAY_TOKEN and SAFEHEAP_HUB_ID to also send hub heartbeats.
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import sys
import time
import urllib.error
import urllib.request

try:
    import serial  # type: ignore
except ImportError:  # pragma: no cover - the message is the point
    sys.exit("pyserial is missing: pip install pyserial")


TOTEM_TO_COMMAND = {"GREEN": "G", "ORANGE": "Y", "YELLOW": "Y", "RED": "R"}

# Ports to probe on macOS/Linux, in the order the contract lists them.
PORT_PATTERNS = (
    "/dev/cu.usbserial*",
    "/dev/cu.SLAB_USBtoUART*",
    "/dev/cu.wchusbserial*",
    "/dev/cu.usbmodem*",
    "/dev/ttyUSB*",
    "/dev/ttyACM*",
)

# Windows: prefer a known USB-serial bridge chip over an unrelated COM port.
WINDOWS_PORT_HINTS = (
    "ch340", "ch341", "cp210", "silicon labs", "wch", "ftdi",
    "usb-serial", "usb serial", "usb",
)

HEARTBEAT_FIRMWARE = "custom-hub-1"
HTTP_TIMEOUT_SECS = 10

# The server's LivePacket uses deny_unknown_fields, so a hub that prints an
# extra key (peer_rssi, sensor, zone, ...) is rejected with 400. Keep only the
# fields the live contract actually accepts; this also lets an older sketch work.
LIVE_FIELDS = {
    "node_id", "nodeId", "seq",
    "temp_c", "tempC", "rh_pct", "rhPct",
    "moisture_wb", "moistureWb",
    "rssi_drop_db", "rssiDropDb",
    "hub_rssi", "hubRssi",
    "active_pads", "activePads",
    "risk_level", "riskLevel",
    "battery_v", "batteryV",
    "captured_at_ms", "capturedAtMs",
}


def request_json(
    url: str,
    token: str | None,
    method: str = "GET",
    payload: dict | None = None,
    headers: dict[str, str] | None = None,
):
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(url, data=data, method=method)
    if payload is not None:
        request.add_header("content-type", "application/json")
    if token:
        request.add_header("x-safeheap-token", token)
    for name, value in (headers or {}).items():
        request.add_header(name, value)
    try:
        with urllib.request.urlopen(request, timeout=HTTP_TIMEOUT_SECS) as response:
            body = response.read().decode("utf-8", "replace")
            return response.status, json.loads(body) if body else {}
    except urllib.error.HTTPError as error:
        body = error.read().decode("utf-8", "replace")
        return error.code, {"error": body}
    except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as error:
        return None, {"error": str(error)}


def detect_port() -> str | None:
    """First USB serial device, or None. Never raises."""
    if sys.platform.startswith("win"):
        try:
            from serial.tools import list_ports  # type: ignore
        except ImportError:
            return None
        ports = list(list_ports.comports())
        if not ports:
            return None
        for port in ports:
            text = " ".join(
                str(value or "")
                for value in (
                    port.description,
                    getattr(port, "manufacturer", None),
                    getattr(port, "product", None),
                    port.hwid,
                )
            ).lower()
            if any(hint in text for hint in WINDOWS_PORT_HINTS):
                return port.device
        return ports[0].device
    for pattern in PORT_PATTERNS:
        matches = sorted(glob.glob(pattern))
        if matches:
            return matches[0]
    return None


def open_serial(port: str | None, baud: int):
    """Open the hub, retrying every 2 s until it is plugged in."""
    while True:
        candidate = port or detect_port()
        if not candidate:
            print(
                "[WAIT] no USB serial port found; plug the hub in "
                "(or pass --port), retrying every 2 s"
            )
            time.sleep(2)
            continue
        try:
            link = serial.Serial(candidate, baud, timeout=0.2)
            print(f"[OK] {candidate} open at {baud} baud")
            return link
        except (serial.SerialException, OSError) as error:
            print(f"[WAIT] {candidate}: {error}")
            time.sleep(2)


def write_line(link, text: str) -> bool:
    try:
        link.write(text.encode())
        link.flush()
        return True
    except (serial.SerialException, OSError) as error:
        print(f"[WAIT] serial write failed: {error}")
        return False


def mesh_positions(state: dict) -> dict[str, list[float]]:
    """The last anchor-free fix per sphere, from a /api/heap/state view."""
    positions = {}
    for node in state.get("nodes") or []:
        if not isinstance(node, dict) or node.get("posSource") != "mesh":
            continue
        position = node.get("position")
        node_id = node.get("nodeId")
        if node_id and isinstance(position, list) and len(position) == 3:
            positions[node_id] = [float(value) for value in position]
    return positions


def load_baseline(path: str | None) -> dict[str, list[float]]:
    if not path:
        return {}
    try:
        with open(path, "r", encoding="utf-8") as handle:
            raw = json.load(handle)
    except FileNotFoundError:
        return {}
    except (OSError, json.JSONDecodeError) as error:
        print(f"[WARN] baseline {path}: {error}; continuing without it")
        return {}
    positions: dict[str, list[float]] = {}
    for label, value in (raw.items() if isinstance(raw, dict) else []):
        if isinstance(value, list) and len(value) >= 3:
            positions[str(label)] = [float(value[0]), float(value[1]), float(value[2])]
        elif isinstance(value, dict) and "x" in value and "z" in value:
            positions[str(label)] = [float(value["x"]), 0.0, float(value["z"])]
    if positions:
        print(f"[OK] dry baseline {path}: {len(positions)} spheres")
    return positions


def save_baseline(path: str, positions: dict[str, list[float]]) -> bool:
    try:
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(positions, handle, indent=2, sort_keys=True)
            handle.write("\n")
        return True
    except OSError as error:
        print(f"[WARN] could not write baseline {path}: {error}")
        return False


def post_rounds(
    base: str,
    token: str | None,
    rounds: list[dict],
    previous: dict[str, list[float]],
    baseline: dict[str, list[float]],
):
    """One `/api/mesh-round` POST carrying every queued hub round."""
    payload: dict = {"rounds": rounds}
    for round_ in rounds:
        hub = round_.get("hub_id") or round_.get("hubId")
        if hub:
            payload["hubId"] = hub
        if isinstance(round_.get("round"), int):
            payload["round"] = round_["round"]
    if previous:
        payload["previous"] = previous
    if baseline:
        payload["baseline"] = baseline
    return request_json(f"{base}/api/mesh-round", token, "POST", payload)


def mesh_summary(solution: dict) -> str:
    nodes = solution.get("nodeCount", 0)
    error = solution.get("localizationErrorM")
    error_text = "no error yet" if error is None else f"+/-{float(error):.2f} m"
    notes = [f"{solution.get('rounds', 1)} rounds"]
    if solution.get("deltaSolve"):
        notes.append(f"delta, {len(solution.get('moved') or [])} moved")
    if solution.get("tomography"):
        notes.append(f"{len(solution.get('wetPockets') or [])} wet cells")
    return f"{nodes} spheres {error_text} | " + " | ".join(notes)


def main() -> None:
    parser = argparse.ArgumentParser(description="SafeHeap hub serial bridge")
    parser.add_argument(
        "--port",
        default="",
        help="COM5 on Windows, /dev/cu.usbserial-... on macOS; "
        "omit to auto-detect the first USB serial device",
    )
    parser.add_argument("--baud", type=int, default=115200)
    parser.add_argument(
        "--base-url",
        default=os.environ.get("SAFEHEAP_BASE_URL", "http://127.0.0.1:8080"),
        help="API origin; use the deployed URL for a hosted demo",
    )
    parser.add_argument("--token", default=os.environ.get("SAFEHEAP_TOKEN", ""))
    parser.add_argument(
        "--gateway-token", default=os.environ.get("SAFEHEAP_GATEWAY_TOKEN", "")
    )
    parser.add_argument("--hub-id", default=os.environ.get("SAFEHEAP_HUB_ID", ""))
    parser.add_argument(
        "--heartbeat-secs",
        type=float,
        default=60.0,
        help="hub heartbeat interval; needs --gateway-token and --hub-id",
    )
    parser.add_argument(
        "--mesh-batch",
        type=int,
        default=3,
        help="radio rounds per /api/mesh-round POST; 1 posts every round",
    )
    parser.add_argument(
        "--mesh-wait",
        type=float,
        default=5.0,
        help="seconds a partial mesh batch waits for more rounds",
    )
    parser.add_argument(
        "--mesh-interval",
        type=float,
        default=5.0,
        help="seconds between bridge-triggered mesh rounds; 0 uses only the "
        "hub's 15 s automatic rounds",
    )
    parser.add_argument(
        "--baseline",
        default="",
        help="dry-round positions (label -> [x, y, z]) used for the wet-pocket map",
    )
    parser.add_argument(
        "--capture-baseline",
        action="store_true",
        help="write this run's first fix to --baseline, then use it as the dry reference",
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="forward available lines and poll state once, then exit (wiring check)",
    )
    args = parser.parse_args()
    if args.capture_baseline and not args.baseline:
        parser.error("--capture-baseline needs --baseline PATH")
    args.mesh_batch = max(1, args.mesh_batch)

    base = args.base_url.rstrip("/")
    token = args.token.strip() or None
    gateway_token = args.gateway_token.strip() or None
    hub_id = args.hub_id.strip() or None
    heartbeat_secs = max(5.0, args.heartbeat_secs) if args.heartbeat_secs else 60.0

    link = open_serial(args.port.strip() or None, args.baud)
    write_line(link, "AUTO\n")
    print("[RX] startup -> hub 'AUTO'")
    baseline = load_baseline(args.baseline)
    previous: dict[str, list[float]] = {}
    mesh_queue: list[dict] = []
    mesh_since = 0.0
    last_color = None
    last_ping: tuple[str, int] | None = None
    # Kept across a reconnect on purpose: a recalibration must be written at
    # most once, never replayed because the cable was unplugged.
    last_recal_seq: int | None = None
    last_poll = 0.0
    last_mesh_request = time.time()
    last_heartbeat = 0.0
    forwarded = 0
    print(f"[OK] bridging {link.port if hasattr(link, 'port') else args.port} -> {base}")
    if not token:
        print("[WARN] no --token/SAFEHEAP_TOKEN; a token-protected API will answer 401")

    def flush_mesh() -> None:
        nonlocal mesh_queue, mesh_since, baseline
        if not mesh_queue:
            return
        batch = mesh_queue
        mesh_queue = []
        mesh_since = 0.0
        status, body = post_rounds(base, token, batch, previous, baseline)
        if status is None:
            print(f"[ERR] mesh round -> {body.get('error')}")
            return
        if status >= 400:
            print(f"[REJECT {status}] mesh round -> {body.get('error', body)}")
            return
        print(f"[FIX] {mesh_summary(body)}")
        if args.capture_baseline and not baseline:
            captured = {
                node["label"]: node["position"]
                for node in body.get("positions") or []
                if isinstance(node, dict) and "label" in node
            }
            if captured and save_baseline(args.baseline, captured):
                baseline = captured
                print(
                    f"[OK] dry baseline captured -> {args.baseline} "
                    f"({len(captured)} spheres); later rounds map wet pockets against it"
                )

    def send_heartbeat(now: float) -> None:
        nonlocal last_heartbeat
        last_heartbeat = now
        status, body = request_json(
            f"{base}/api/gateway/heartbeat",
            None,
            "POST",
            {
                "hubId": hub_id,
                "firmwareVersion": HEARTBEAT_FIRMWARE,
                "queueDepth": 0,
            },
            {"x-safeheap-gateway-token": gateway_token},
        )
        if status is None:
            print(f"[HB] hub {hub_id} -> error: {body.get('error')}")
        elif status >= 400:
            print(f"[HB] hub {hub_id} -> {status} {body.get('error', '')}".rstrip())
        else:
            print(f"[HB] hub {hub_id} -> {status}")

    if gateway_token and hub_id:
        send_heartbeat(time.time())
    elif gateway_token or hub_id:
        print("[WARN] heartbeat needs both --gateway-token and --hub-id; not sending")

    try:
        while True:
            try:
                line = link.readline().decode("utf-8", errors="ignore").strip()
            except (serial.SerialException, OSError) as error:
                print(f"[WAIT] serial link lost: {error}; reconnecting")
                try:
                    link.close()
                except Exception:  # noqa: BLE001 - closing a dead handle
                    pass
                if args.once:
                    break
                link = open_serial(args.port.strip() or None, args.baud)
                write_line(link, "AUTO\n")
                last_color = None
                last_ping = None
                continue

            if line.startswith("{"):
                try:
                    payload = json.loads(line)
                except json.JSONDecodeError:
                    print(f"[SKIP] not JSON: {line[:80]}")
                    payload = None
                if payload is not None and not isinstance(payload, dict):
                    print(f"[SKIP] not JSON: {line[:80]}")
                elif payload is not None and "neighbors" in payload:
                    mesh_queue.append(payload)
                    mesh_since = mesh_since or time.time()
                    print(
                        f"[MESH] round {payload.get('round', '?')} queued "
                        f"({len(mesh_queue)}/{args.mesh_batch})"
                    )
                elif payload is not None:
                    packet = {k: v for k, v in payload.items() if k in LIVE_FIELDS}
                    status, body = request_json(
                        f"{base}/api/heap/telemetry", token, "POST", packet
                    )
                    forwarded += 1
                    node = packet.get("node_id") or packet.get("nodeId") or "?"
                    moisture = packet.get("moisture_wb", packet.get("moistureWb", "?"))
                    if status is None:
                        print(f"[ERR] {node} -> {body.get('error')}")
                    elif status >= 400:
                        print(f"[REJECT {status}] {node} -> {body.get('error', body)}")
                    else:
                        print(f"[TX] {node} MC={moisture}% -> {status}  ({forwarded} packets)")

            now = time.time()
            if mesh_queue and (
                len(mesh_queue) >= args.mesh_batch
                or now - mesh_since >= args.mesh_wait
            ):
                flush_mesh()

            # The hub only solves positions every 15 s on its own. The live
            # panel polls every 2 s, so trigger a round more often. Wait until
            # two spheres are placed so a partial round cannot replace a good
            # triangle with a radial estimate.
            if (
                args.mesh_interval > 0
                and len(previous) >= 2
                and now - last_mesh_request >= args.mesh_interval
            ):
                last_mesh_request = now
                if write_line(link, "M\n"):
                    print("[MESH] trigger -> hub 'M'")

            if gateway_token and hub_id and now - last_heartbeat >= heartbeat_secs:
                send_heartbeat(now)

            if now - last_poll >= 1.0:
                last_poll = now
                status, state = request_json(f"{base}/api/heap/state", token)
                if status != 200:
                    if status is None:
                        print(f"[ERR] state -> {state.get('error')}")
                    else:
                        print(f"[ERR] state -> {status} {state.get('error', '')}".rstrip())
                else:
                    # The dashboard's own fix is the best `previous` a round
                    # can get; no fix yet means the next solve is cold.
                    previous = mesh_positions(state)

                    color = (state.get("totem") or {}).get("color")
                    command = TOTEM_TO_COMMAND.get(color or "")
                    if command and color != last_color:
                        if write_line(link, command + "\n"):
                            last_color = color
                            print(f"[RX] totem {color} -> hub '{command}'")

                    ping = state.get("pendingPing") or {}
                    requested = ping.get("requestedAtMs")
                    ping_id = ping.get("nodeId")
                    if ping_id and requested:
                        if (ping_id, requested) != last_ping:
                            if write_line(link, f"PING:{ping_id}\n"):
                                last_ping = (ping_id, requested)
                                print(f"[RX] find-me -> hub 'PING:{ping_id}'")
                    elif last_ping:
                        if write_line(link, "STOP\n"):
                            last_ping = None
                            print("[RX] find-me expired -> hub 'STOP'")

                    # A recalibration is one-shot: the monotonic seq is the
                    # only thing that lets the bridge tell a new click from the
                    # command it already forwarded a second ago.
                    recal = state.get("pendingRecal") or {}
                    recal_target = recal.get("target")
                    recal_seq = recal.get("seq")
                    if (
                        recal_target
                        and recal_seq is not None
                        and recal_seq != last_recal_seq
                    ):
                        command = f"RECAL:{recal_target}"
                        if write_line(link, command + "\n"):
                            last_recal_seq = recal_seq
                            print(f"[RX] Website -> Hub: {command}")

            # `--once` drains the serial buffer and exits on the first read that
            # times out, so a wiring check forwards every queued line.
            if args.once and not line:
                flush_mesh()
                break
    except KeyboardInterrupt:
        print("\n[STOP] bridge closed")
    finally:
        try:
            link.close()
        except Exception:  # noqa: BLE001 - closing a dead handle
            pass
        if mesh_queue:
            print(f"[WARN] {len(mesh_queue)} unsent mesh round(s)")


if __name__ == "__main__":
    main()

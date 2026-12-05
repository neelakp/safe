import { Suspense, lazy, useEffect, useState } from "react";
import {
  thresholds,
  type BatchCounts,
  type BatchMeta,
  type CollectionSource,
  type CollectionSummary,
  type GatewayState,
  type LiveNode,
  type LiveYard,
  type MeshGeometry,
  type Mode,
  type ReadingHistory,
  type SphereNode,
  type TotemCommand,
  type Zone,
} from "../data";
import type { BatchSummary, DemoAction } from "../api";
import { meshBonds, nodeLayer, nodeState, nodeWord, type Layer, type NodeState } from "../lattice";
import DemoPanel from "./DemoPanel";
import LiveHardwarePanel from "./LiveHardwarePanel";
import RecoveryPanel from "./RecoveryPanel";
import Sparkline from "./Sparkline";

// The three.js scene is the largest dependency, so it loads after the data and
// the text, not before them.
const CrystalLattice = lazy(() => import("./CrystalLattice"));

interface Props {
  batch: BatchMeta;
  batches: BatchSummary[];
  selectedBatchId: string;
  onSelectBatch: (id: string) => void;
  zones: Zone[];
  nodes: SphereNode[];
  totem: TotemCommand;
  collection: CollectionSummary;
  counts: BatchCounts;
  gateway: GatewayState;
  mesh: MeshGeometry;
  history: ReadingHistory | null;
  updatedAt: number | null;
  live: LiveYard | null;
  onLivePing: (nodeId: string) => void;
  livePingBusy: boolean;
  onLiveRecalibrate: () => void;
  liveRecalBusy: boolean;
  recalNotice: string;
  demoEnabled: boolean;
  mode: Mode;
  risk: number | null;
  selected: string;
  onSelect: (id: string) => void;
  onOpenExporter: () => void;
  onDemo: (action: DemoAction) => void;
  demoBusy: boolean;
  collectBusy: boolean;
  onCollect: (id: string, source: CollectionSource) => void;
  onDemoCollect: () => void;
  onResetCollection: () => void;
}

function layerOptions(nodes: SphereNode[]): Array<{ id: Layer; label: string; hint: string }> {
  const count = (id: Layer) => nodes.filter((n) => id === "all" || nodeLayer(n) === id).length;
  return [
    { id: "all", label: "All layers", hint: `${count("all")} spheres` },
    { id: "surface", label: "Surface", hint: `${count("surface")} · ~12 cm` },
    { id: "mid", label: "Mid-core", hint: `${count("mid")} · ~35 cm` },
    { id: "bottom", label: "Bottom", hint: `${count("bottom")} · ~75 cm` },
  ];
}

const LEGEND: Array<{ state: NodeState; label: string; color: string }> = [
  { state: "unknown", label: "Awaiting data", color: "#6c726b" },
  { state: "stable", label: "Within prototype band", color: "#2b6a4f" },
  { state: "risk", label: "Prototype watch", color: "#8e5b0b" },
  { state: "critical", label: "Prototype critical", color: "#96291f" },
  { state: "drying", label: "Raked · drying", color: "#6e560b" },
];

const LIVE_LEGEND: Array<{ label: string; color: string }> = [
  { label: "Within prototype band", color: "#2b6a4f" },
  { label: "Watch line", color: "#8e5b0b" },
  { label: "Critical line", color: "#96291f" },
  { label: "Stale packet", color: "#6c726b" },
];

const STATE_TONE: Record<NodeState, string> = {
  unknown: "unknown",
  stable: "green",
  risk: "amber",
  critical: "red",
  drying: "yellow",
};

function nodeAction(node: SphereNode, mode: Mode): string {
  const state = nodeState(node);
  if (node.simulated) return "Simulated moisture value. This is not a sensor reading and does not represent the physical heap.";
  if (state === "unknown") return "No calibrated moisture reading has reached the API for this position yet.";
  if (state === "stable") return "The latest reported moisture is inside the prototype target band. The next report depends on hub firmware.";
  if (state === "drying") {
    return "A rake action was recorded in the dashboard. Check the physical heap and later readings; the alert hardware is not connected.";
  }
  if (state === "critical") {
    return mode === "copra"
      ? "The reported value crosses the prototype 12% line. Verify with a calibrated reference and follow your field procedure."
      : "The reported value crosses the prototype 18% line. Verify with a calibrated reference and follow your field procedure.";
  }
  return "The reported value crosses the prototype watch line. Verify the reading and follow your field procedure.";
}

function timeSince(ms: number | null): string {
  if (!ms) return "No sensor packets yet";
  const seconds = Math.max(0, Math.round((Date.now() - ms) / 1000));
  if (seconds < 60) return `${seconds}s ago`;
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes}m ago`;
  return `${Math.floor(minutes / 60)}h ago`;
}

export default function YardView({
  batch,
  batches,
  selectedBatchId,
  onSelectBatch,
  zones,
  nodes,
  totem,
  collection,
  counts,
  gateway,
  mesh,
  history,
  updatedAt,
  live,
  onLivePing,
  livePingBusy,
  onLiveRecalibrate,
  liveRecalBusy,
  recalNotice,
  demoEnabled,
  mode,
  risk,
  selected,
  onSelect,
  onOpenExporter,
  onDemo,
  demoBusy,
  collectBusy,
  onCollect,
  onDemoCollect,
  onResetCollection,
}: Props) {
  const [layer, setLayer] = useState<Layer>("all");
  // The physical yard takes over as soon as the hub forwards a packet; the
  // plan lattice stays one click away for the configured layout.
  const [yardView, setYardView] = useState<"live" | "plan">("live");
  // Solved radio links replace the plan's neighbour lines once a mesh round
  // has placed at least one sphere; the plan drawing stays one click away.
  const [bondMode, setBondMode] = useState<"discovered" | "assigned">("discovered");
  const liveNodes = live?.nodes ?? [];
  const meshFixed = liveNodes.filter((node) => node.posSource === "mesh").length;
  const meshLinks = live && meshFixed > 0 ? meshBonds(live.nodes).length : 0;
  const liveActive = liveNodes.length > 0;
  const showLive = liveActive && yardView === "live";
  const showPlan = !showLive;
  const liveStale = liveNodes.filter((node) => node.stale).length;
  const liveCritical = liveNodes.filter((node) => !node.stale && node.latest.riskLevel === "CRITICAL");
  const liveRisky = liveNodes.filter((node) => !node.stale && node.latest.riskLevel === "RISK");
  const liveWettest = liveNodes.reduce<LiveNode | null>((best, node) => {
    const value = node.latest.moistureWetBasisPct;
    if (value == null) return best;
    const bestValue = best?.latest.moistureWetBasisPct;
    return bestValue == null || value > bestValue ? node : best;
  }, null);
  const reported = nodes.filter((n) => n.detected).length;
  const moistureReported = nodes.filter((n) => n.detected && n.telemetry?.moistureWetBasisPct != null).length;
  // The one number a judge should read first: the wettest position actually
  // reporting, not an average that hides the pocket.
  const wettest = nodes.reduce<SphereNode | null>((best, node) => {
    const value = node.telemetry?.moistureWetBasisPct;
    if (!node.detected || value == null) return best;
    const bestValue = best?.telemetry?.moistureWetBasisPct;
    return bestValue == null || value > bestValue ? node : best;
  }, null);
  const wettestValue = wettest?.telemetry?.moistureWetBasisPct ?? null;
  const simulatedCount = nodes.filter((n) => n.simulated).length;
  const waitingForHardware = reported === 0 && simulatedCount === 0;
  const waitingForMoisture = moistureReported === 0 && simulatedCount === 0;
  const critical = nodes.filter((n) => (n.detected || n.simulated) && n.riskLevel === "CRITICAL" && !n.raked);
  const risky = nodes.filter((n) => (n.detected || n.simulated) && n.riskLevel === "RISK" && !n.raked);
  const drying = nodes.filter((n) => n.raked);
  const alertZones = [...new Set([...critical, ...risky].map((n) => n.zone))];
  const liveTone = !live ? "watch" : live.totem.color === "RED" ? "red" : live.totem.color === "ORANGE" ? "watch" : "ok";
  const tone = showLive
    ? liveStale === liveNodes.length
      ? "watch"
      : liveTone
    : waitingForMoisture ? "watch" : totem.color === "RED" ? "red" : totem.color === "ORANGE" ? "watch" : "ok";
  const riskTone = risk == null ? "unknown" : risk >= 65 ? "red" : risk >= 35 ? "amber" : "green";

  const activeNode = showPlan && selected ? (nodes.find((n) => n.id === selected) ?? null) : null;
  // A projected batch keys its readings by hardware ID while the lattice keys
  // the sphere by slot, so match either one.
  const activeSeries = activeNode
    ? history?.series.find(
        (series) => series.nodeId === activeNode.id || series.nodeId === activeNode.deviceId,
      ) ?? null
    : null;
  const activeZone = (activeNode ? zones.find((z) => z.id === activeNode.zone) : null) ?? zones[0];
  const telemetry = activeNode?.telemetry ?? null;
  const activeState = activeNode ? nodeState(activeNode) : "unknown";
  const { targetLow, targetHigh } = thresholds(mode);
  const layers = layerOptions(nodes);
  // The lattice dimensions come from the nodes, so the caption follows the API.
  const gridDims = [0, 1, 2]
    .map((axis) => Math.max(0, ...nodes.map((n) => n.grid[axis] ?? 0)) + 1)
    .join(" × ");

  const visible = layer === "all" ? nodes : nodes.filter((n) => nodeLayer(n) === layer);
  const visibleZones = new Set(visible.map((n) => n.zone)).size;

  // Escape always returns to the full yard, whatever is inspected.
  useEffect(() => {
    if (!selected) return;
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") onSelect("");
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [selected, onSelect]);

  function changeLayer(next: Layer) {
    setLayer(next);
    const stillVisible = nodes.some((n) => n.id === selected && (next === "all" || nodeLayer(n) === next));
    // Never swap the inspected sphere for a different one behind the user's
    // back; if it leaves the chosen layer, go back to the full-yard view.
    if (selected && !stillVisible) onSelect("");
  }

  const bannerTitle = waitingForHardware
    ? "Waiting for the first hardware reading"
    : waitingForMoisture
      ? `${reported} device${reported === 1 ? "" : "s"} heard · waiting for moisture values`
    : critical.length
      ? `Prototype critical reading in ${alertZones.join(", ")}`
      : risky.length
        ? `${risky.length} readings in ${alertZones.join(", ")} cross the prototype watch line`
        : drying.length
          ? `${drying.length} spheres raked and drying — alerts paused`
          : `${reported} positions have reported · no reading crosses the prototype moisture lines`;

  const liveBannerTitle = !live
    ? ""
    : liveStale === liveNodes.length
      ? "Live hub packets have stopped"
      : liveCritical.length
        ? `Live critical reading in ${liveCritical.map((node) => node.nodeId).join(", ")}`
        : liveRisky.length
          ? `${liveRisky.length} live reading${liveRisky.length === 1 ? "" : "s"} cross the prototype watch line`
          : `${liveNodes.length} live sphere${liveNodes.length === 1 ? "" : "s"} inside the prototype band`;

  const liveBannerBody = !live
    ? ""
    : liveStale === liveNodes.length
      ? `No packet for more than ${Math.round(live.staleAfterMs / 1000)} seconds. Each sphere keeps its last position with a grey dashed ring; check the hub's serial bridge.`
      : `Forwarded from the hub ${timeSince(live.lastPacketMs).toLowerCase()}. ${liveStale ? `${liveStale} of ${liveNodes.length} spheres are stale. ` : ""}Positions are estimated from hub RSSI, not surveyed.`;

  const bannerBody = waitingForHardware
    ? "The API is connected, but it has received no sphere telemetry. Environmental values shown in this prototype are sample data."
    : waitingForMoisture
      ? "Packets have reached the API, but no moisture values are available. No moisture status can be calculated yet."
    : critical.length
      ? critical[0].simulated
        ? `Simulated moisture value in ${critical[0].zone}. The physical totem and siren are not connected.`
        : `${critical[0].moisture?.toFixed(1) ?? "A reading"}% wb reported in ${critical[0].zone}. This is a dashboard alert; the physical totem and siren are not connected.`
      : risky.length
        ? risky[0].simulated
          ? "Simulated moisture only. No sensor value or physical yard alert is present."
          : "A reported reading crosses the prototype watch line. Physical yard alerts are not connected; verify the reading locally."
        : drying.length
          ? "Rake actions are recorded in the dashboard. Verify heap turning and follow-up readings in the field."
          : `${reported} sensor positions have sent data. Review readings and calibration before acting on the prototype indicators.`;

  return (
    <div className="view">
      <div className="section-head">
        <div>
          <p className="eyebrow">
            {batch.yard} · {mode === "copra" ? "Copra mode" : "Coco peat mode"}
          </p>
          <h1>See which part of the heap is drying too slowly.</h1>
          <p className="lede">
            {showLive
              ? `${liveNodes.length} sphere${liveNodes.length === 1 ? " is" : "s are"} streaming from the hub. ${meshFixed > 0 ? "Positions come from the last solved radio round; low-confidence fixes are drawn as soft halos." : "Positions are estimated from hub signal strength."} A sphere silent for ${Math.round((live?.staleAfterMs ?? 10_000) / 1000)} s keeps its place with a grey dashed ring.`
              : `${nodes.length} planned slots for this batch. Spheres fill them in the order they are registered, and each slot shows that sphere's last reading; a slot with no sphere stays empty.`}
          </p>
        </div>
        <div className="head-meta">
          {batches.length ? (
            <label className="batch-picker">
              <span>Batch</span>
              <select
                value={selectedBatchId || batch.id}
                onChange={(event) => onSelectBatch(event.target.value)}
              >
                {batches.map((item) => (
                  <option key={item.id} value={item.id}>
                    {item.demo ? "Demo fixture · Pollachi" : `${item.heap} · ${item.id}`}
                  </option>
                ))}
              </select>
            </label>
          ) : (
            <span className="batch-chip">{batch.id}</span>
          )}
          <span className="muted">
            {showLive ? `${liveNodes.length} live spheres` : `${collection.detected} reported`}
            {showLive
              ? liveWettest?.latest.moistureWetBasisPct != null
                ? ` · wettest ${liveWettest.latest.moistureWetBasisPct.toFixed(1)}% wb in ${liveWettest.nodeId}`
                : ""
              : wettestValue != null && wettest
                ? ` · wettest ${wettestValue.toFixed(1)}% wb in ${wettest.id}`
                : ""}
            {showLive ? "" : ` · ${collection.collected} collected · ${collection.left} uncollected`}
          </span>
        </div>
      </div>

      <div className={`banner ${tone}`} role="status">
        <span className="banner-mark" aria-hidden="true" />
        <div className="banner-text">
          <strong>{showLive ? liveBannerTitle : bannerTitle}</strong>
          <span>{showLive ? liveBannerBody : bannerBody}</span>
        </div>
        {showLive ? (
          <span className="banner-note">Live hub · {liveNodes.length} spheres</span>
        ) : alertZones.length ? (
          <button className="btn btn-ghost light" onClick={() => onSelect([...critical, ...risky][0].id)}>
            Show {[...critical, ...risky][0].id}
          </button>
        ) : (
          <span className="banner-note">
            Target {targetLow}–{targetHigh}% wb
          </span>
        )}
      </div>

      <div className="yard-layout yard-layout--yard">
        <section className="panel zone-panel" aria-label="3D crystal lattice">
          <div className="panel-head">
            <div>
              <h2>{showLive ? "Live yard" : "Yard lattice"}</h2>
              <p>
                {showLive
                  ? `Hub at the origin · ${liveNodes.length} spheres · dashed links are radio bonds, not wire`
                  : `Planned host ${mesh.hostId} · ${(mesh.pitchM * 100).toFixed(0)} cm pitch · ${gridDims} grid · tap a sphere to inspect`}
              </p>
            </div>
          </div>
          <div className="legend legend-row">
            {showLive
              ? LIVE_LEGEND.map((item) => (
                  <span key={item.label} className="legend-item">
                    <i className="legend-dot" style={{ background: item.color }} /> {item.label}
                  </span>
                ))
              : LEGEND.map((item) => (
                  <span key={item.state} className="legend-item">
                    <i className="legend-dot" style={{ background: item.color }} /> {item.label}
                  </span>
                ))}
          </div>

          {liveActive && (
            <div className="layer-switch live-switch" role="group" aria-label="Yard source">
              <button
                className={yardView === "live" ? "active" : ""}
                onClick={() => setYardView("live")}
                aria-pressed={yardView === "live"}
              >
                Live hardware
                <small>{liveNodes.length} spheres · hub RSSI</small>
              </button>
              <button
                className={yardView === "plan" ? "active" : ""}
                onClick={() => setYardView("plan")}
                aria-pressed={yardView === "plan"}
              >
                Plan lattice
                <small>{nodes.length} planned slots</small>
              </button>
            </div>
          )}

          {showLive && meshFixed > 0 && (
            <div className="layer-switch bond-switch" role="group" aria-label="Link source">
              <button
                className={bondMode === "discovered" ? "active" : ""}
                onClick={() => setBondMode("discovered")}
                aria-pressed={bondMode === "discovered"}
              >
                Discovered links
                <small>{meshLinks} solved radio links</small>
              </button>
              <button
                className={bondMode === "assigned" ? "active" : ""}
                onClick={() => setBondMode("assigned")}
                aria-pressed={bondMode === "assigned"}
              >
                Assigned links
                <small>{live?.bonds.length ?? 0} plan neighbours</small>
              </button>
            </div>
          )}

          {!showLive && (
            <div className="layer-switch" role="group" aria-label="Depth layer">
              {layers.map((item) => (
                <button
                  key={item.id}
                  className={layer === item.id ? "active" : ""}
                  onClick={() => changeLayer(item.id)}
                  aria-pressed={layer === item.id}
                >
                  {item.label}
                  <small>{item.hint}</small>
                </button>
              ))}
            </div>
          )}

          <div
            className="yard-canvas"
            aria-label={
              showLive
                ? `Live yard with ${liveNodes.length} spheres around the hub`
                : `3D lattice with ${visibleZones} zones and ${visible.length} spheres`
            }
          >
            <Suspense fallback={<div className="lattice-fallback">Building the 3D yard…</div>}>
              <CrystalLattice
                nodes={nodes}
                zones={zones}
                totem={totem}
                selected={selected}
                onSelect={onSelect}
                layer={layer}
                pingedId={null}
                pingAt={null}
                live={showLive ? live : null}
                showPlan={showPlan}
                bondMode={bondMode}
              />
            </Suspense>
            <span className="canvas-hint">
              {showLive
                ? "Drag to orbit · positions follow the solved radio links"
                : activeNode
                  ? "Drag to look around · tap the sphere again or press Esc to go back"
                  : "Drag to orbit · tap a sphere to zoom in"}
            </span>
            {activeNode && (
              <div className={`inspect-hud ${STATE_TONE[activeState]}`} role="dialog" aria-label={`Inspecting sphere ${activeNode.id}`}>
                <div className="inspect-head">
                  <span className="inspect-id">{activeNode.id}</span>
                </div>
                <span className={`node-state-chip ${activeState}`}>{nodeWord(activeNode)}</span>
                <dl>
                  <div>
                    <dt>Moisture</dt>
                    <dd>{telemetry?.moistureWetBasisPct != null ? `${telemetry.moistureWetBasisPct.toFixed(1)}% wb` : "Not reported"}</dd>
                  </div>
                  <div>
                    <dt>From host</dt>
                    <dd>
                      {activeNode.distanceM === 0 ? "origin" : `${(activeNode.distanceM * 100).toFixed(0)} cm`}
                    </dd>
                  </div>
                  <div>
                    <dt>Layer</dt>
                    <dd>{activeNode.layer === "MID" ? "Mid-core" : activeNode.layer === "SURFACE" ? "Surface" : "Bottom"}</dd>
                  </div>
                  <div>
                    <dt>Zone</dt>
                    <dd>{activeZone.id} · {activeZone.name}</dd>
                  </div>
                </dl>
                <button className="inspect-back" onClick={() => onSelect("")}>
                  ← Back to yard
                </button>
              </div>
            )}
          </div>

          <div className="scene-caption">
            <span>
              {showLive
                ? meshFixed > 0
                  ? `${liveNodes.length} live spheres · ${meshFixed} mesh fix${meshFixed === 1 ? "" : "es"} · ${live?.localizationErrorM == null ? "no error yet" : `±${live.localizationErrorM.toFixed(2)} m`}${live?.wetPockets?.length ? ` · ${live.wetPockets.length} RF residual cell${live.wetPockets.length === 1 ? "" : "s"}` : ""}`
                  : `${liveNodes.length} live spheres · ${live?.bonds.length ?? 0} radio link${(live?.bonds.length ?? 0) === 1 ? "" : "s"}`
                : `${visible.length} spheres · ${visibleZones} zones · ${layers.find((l) => l.id === layer)?.label}`}
            </span>
            <span>
              {showLive
                ? "Green within band · amber watch · red critical · grey dashed ring = stale"
                : "Green within prototype band · orange watch · yellow rake recorded · red prototype critical"}
            </span>
            <span className="live-note">
              <i className={`status-dot ${showLive ? (liveStale ? "WATCH" : "GREEN") : waitingForMoisture ? "WATCH" : "GREEN"}`} />
              {showLive
                ? `${liveNodes.length - liveStale}/${liveNodes.length} live · ${meshFixed > 0 ? "mesh" : "assigned"} · last packet ${timeSince(live?.lastPacketMs ?? null).toLowerCase()}`
                : waitingForHardware
                  ? "No sensor packets"
                  : `${moistureReported}/${collection.expected} moisture readings`}
              {!showLive && updatedAt
                ? ` · API synced ${Math.max(0, Math.round((Date.now() - updatedAt) / 1000))}s ago`
                : ""}
            </span>
          </div>

          {activeNode && (
          <div className={`zone-detail ${STATE_TONE[activeState]}`}>
            <div>
              <p className="eyebrow">
                Selected sphere{activeNode.host ? " · planned host anchor" : ""} · {activeNode.distanceM === 0 ? "origin" : `planned ${(activeNode.distanceM * 100).toFixed(0)} cm from host`}
              </p>
              <h3>
                {activeNode.id} · {activeZone.name}
              </h3>
              <span className={`node-state-chip ${activeState}`}>{nodeWord(activeNode)}</span>
              <p>{nodeAction(activeNode, mode)}</p>
              <div className="spark-block">
                <span className="spark-label">
                  Moisture history · {activeSeries?.points.length ?? 0}{" "}
                  report{(activeSeries?.points.length ?? 0) === 1 ? "" : "s"}
                </span>
                <Sparkline points={activeSeries?.points ?? []} mode={mode} />
              </div>
            </div>
            <dl className="detail-grid">
              <div>
                <dt>Layer</dt>
                <dd>{activeNode.layer === "MID" ? "Mid-core" : activeNode.layer === "SURFACE" ? "Surface" : "Bottom"}</dd>
              </div>
              <div>
                <dt>Hardware ID</dt>
                <dd>{activeNode.deviceId ?? telemetry?.hardwareId ?? "Not reported"}</dd>
              </div>
              <div>
                <dt>Boot · sequence</dt>
                <dd>{activeNode.bootId ?? "—"} · {activeNode.seq ?? "—"}</dd>
              </div>
              <div>
                <dt>Captured</dt>
                <dd>{timeSince(activeNode.capturedAtMs)}</dd>
              </div>
              <div>
                <dt>Received by hub</dt>
                <dd>{timeSince(activeNode.receivedAtMs)}</dd>
              </div>
              <div>
                <dt>Timestamp quality</dt>
                <dd>{activeNode.timestampQuality ?? "Not reported"}</dd>
              </div>
              <div>
                <dt>Risk source</dt>
                <dd>{activeNode.riskSource === "hub" ? "Hub decision" : activeNode.riskSource === "legacy" ? "Server derived" : "Unknown"}</dd>
              </div>
              <div>
                <dt>Quality flags</dt>
                <dd>{activeNode.qualityFlags.length ? activeNode.qualityFlags.join(", ") : "None"}</dd>
              </div>
              <div>
                <dt>Calculation version</dt>
                <dd>{activeNode.calculationVersion ?? "Not reported"}</dd>
              </div>
              <div>
                <dt>Water activity</dt>
                <dd>{telemetry?.waterActivity != null ? telemetry.waterActivity.toFixed(2) : "Not reported"}</dd>
              </div>
              <div>
                <dt>Moisture</dt>
                <dd>{telemetry?.moistureWetBasisPct != null ? `${telemetry.moistureWetBasisPct.toFixed(1)}% wb` : "Awaiting telemetry"}</dd>
              </div>
              <div>
                <dt>Temperature</dt>
                <dd>{telemetry?.temperatureC != null ? `${telemetry.temperatureC.toFixed(1)} °C` : "Not reported"}</dd>
              </div>
              <div>
                <dt>Air RH</dt>
                <dd>{telemetry?.humidityPct != null ? `${telemetry.humidityPct.toFixed(1)}%` : "Not reported"}</dd>
              </div>
              <div>
                <dt>Battery</dt>
                <dd>{telemetry?.batteryV != null ? `${telemetry.batteryV.toFixed(2)} V` : "Not reported"}</dd>
              </div>
              <div>
                <dt>Signal</dt>
                <dd>{telemetry?.rssiDbm != null ? `${telemetry.rssiDbm} dBm` : "Not reported"}</dd>
              </div>
              <div>
                <dt>Pad contact</dt>
                <dd>{telemetry?.padsContact ? `${telemetry.padsContact.filter(Boolean).length} / 4 faces` : "Not reported"}</dd>
              </div>
              <div>
                <dt>Calibration</dt>
                <dd>{telemetry?.calibrationId ?? "Not reported"}</dd>
              </div>
              <div>
                <dt>Firmware</dt>
                <dd>{telemetry?.firmwareVersion ?? "Not reported"}</dd>
              </div>
              <div>
                <dt>Offset x · y · z</dt>
                <dd>
                  {activeNode.offsetM
                    .map((axis) => `${axis >= 0 ? "+" : "−"}${Math.abs(Math.round(axis * 100))}`)
                    .join(" · ")}{" "}
                  cm
                </dd>
              </div>
              <div>
                <dt>Planned from host</dt>
                <dd>{(activeNode.distanceM * 100).toFixed(0)} cm</dd>
              </div>
              <div>
                <dt>Mesh pitch</dt>
                <dd>
                  {(mesh.pitchM * 100).toFixed(0)} cm · max {(mesh.maxPairM * 100).toFixed(0)} cm
                </dd>
              </div>
              <div>
                <dt>Planned spacing target</dt>
                <dd>
                  {mesh.withinBudget ? `Within ${mesh.rangeM.toFixed(1)} m design target` : "Outside design target"}
                </dd>
              </div>
            </dl>
          </div>
          )}

        </section>

        <aside className="side">
          <LiveHardwarePanel
            live={live}
            history={history}
            mode={mode}
            onPing={onLivePing}
            busy={livePingBusy}
            onRecalibrate={onLiveRecalibrate}
            recalBusy={liveRecalBusy}
            recalNotice={recalNotice}
          />
          {showPlan && (
          <section className="panel risk-panel" aria-label="Batch risk">
            <div className="panel-head compact">
              <div>
                <h2>Reported edge risk index</h2>
                <p>From sphere telemetry · not validated</p>
              </div>
            </div>
            <div className={`risk-readout ${riskTone}`}>
              {risk == null ? (
                <strong className="risk-none">No index yet</strong>
              ) : (
                <strong>{risk}</strong>
              )}
              <span>{risk == null ? "awaiting telemetry" : "of 100 · batch mean"}</span>
            </div>
            <div
              className="risk-meter"
              role="img"
              aria-label={risk == null ? "No reported risk index" : `Reported risk index ${risk} of 100`}
            >
              <i className="risk-zone safe" />
              <i className="risk-zone watch" />
              <i className="risk-zone critical" />
              {risk != null && (
                <span className="risk-needle" style={{ left: `${Math.min(100, Math.max(0, risk))}%` }} />
              )}
            </div>
            <div className="risk-scale">
              <span>0 calm</span>
              <span>35 watch</span>
              <span>65 critical</span>
              <span>100</span>
            </div>
            <p className="risk-copy">
              {risk == null
                ? "No sphere has reported an edge risk index yet."
                : `The connected spheres report a mean edge risk index of ${risk}. Review the underlying readings and calibration before acting.`}
            </p>
            <p className="fineprint">Prototype indicator only. It is not a validated prediction of microbial growth or time to danger.</p>
          </section>
          )}

          {showPlan && (
          <RecoveryPanel
            collection={collection}
            nodes={nodes}
            busy={collectBusy}
            demoEnabled={demoEnabled}
            onCollect={onCollect}
            onDemoCollect={onDemoCollect}
            onReset={onResetCollection}
          />
          )}
        </aside>

        {showPlan && (
        <div className="yard-lower">
          <section className="panel controls" aria-label="Demo controls">
            <h2>Demo controls</h2>
            {demoEnabled ? (
              <>
                <p className="fineprint">
                  Dashboard totem preview: <b>{totem.color}</b> · re-alert setting {totem.realertSecs}s
                </p>
                <DemoPanel autoRealert={totem.autoRealert} busy={demoBusy} onDemo={onDemo} />
              </>
            ) : (
              <p className="fineprint">
                Demo actions are switched off on this deployment, so the buttons are hidden rather than failing. The
                yard still shows every reading the API has stored.
              </p>
            )}
          </section>

          <section className="panel gateway" aria-label="Gateway status">
            <div className="panel-head compact">
              <h2>Edge gateway</h2>
              <span className={gateway.receivedAtMs ? "online" : "muted"}>
                <i className={`status-dot ${gateway.receivedAtMs ? "GREEN" : "WATCH"}`} />{" "}
                {gateway.receivedAtMs ? "Upload received" : "Awaiting hub"}
              </span>
            </div>
            <dl className="gateway-grid">
              <div>
                <dt>Reporting</dt>
                <dd>{counts.reporting} / {counts.planned}</dd>
              </div>
              <div>
                <dt>Last contact</dt>
                <dd>{timeSince(gateway.receivedAtMs)}</dd>
              </div>
              <div>
                <dt>Hub</dt>
                <dd>{gateway.hubId ?? "Not reported"}</dd>
              </div>
              <div>
                <dt>Firmware</dt>
                <dd>{gateway.firmwareVersion ?? "Not reported"}</dd>
              </div>
              <div>
                <dt>Queue</dt>
                <dd>{gateway.queueDepth ?? "Not reported"}</dd>
              </div>
              <div>
                <dt>Wi-Fi · storage</dt>
                <dd>{gateway.wifiOnline == null ? "Not reported" : gateway.wifiOnline ? "online" : "offline"} ·{" "}
                  {gateway.storageHealthy == null ? "Not reported" : gateway.storageHealthy ? "healthy" : "unhealthy"}</dd>
              </div>
              <div>
                <dt>Assigned · deployed</dt>
                <dd>{counts.assigned ?? "—"} · {counts.deployed ?? "—"}</dd>
              </div>
              <div>
                <dt>Still to recover</dt>
                <dd>{counts.stillToRecover ?? "Not recorded"}</dd>
              </div>
            </dl>
            <button className="btn btn-ghost full" onClick={onOpenExporter}>
              Open exporter portal →
            </button>
          </section>
        </div>
        )}
      </div>
    </div>
  );
}

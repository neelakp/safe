import { useEffect, useRef, useState } from "react";
import {
  collectNode,
  fetchBatch,
  fetchLiveYard,
  fetchReadingHistory,
  health,
  listBatches,
  pingLiveNode,
  pingNode,
  recalibrateLiveSpheres,
  rakeNode,
  runDemo,
  type BatchResponse,
  type BatchSummary,
  type DemoAction,
} from "./api";
import type { CollectionSource, LiveYard, Mode, ReadingHistory } from "./data";
import YardView from "./components/YardView";
import WorkerView, { type PingFlash } from "./components/WorkerView";
import ExporterView from "./components/ExporterView";
import MethodView from "./components/MethodView";
import Certificate from "./components/Certificate";
import SimulationView from "./components/SimulationView";
import CustomerSetupPage from "./components/CustomerSetupPage";

type Tab = "yard" | "worker" | "exporter" | "hardware" | "simulation" | "method";
type LoadState = "loading" | "ready" | "waking" | "error";

// Three screens carry the demo: the live yard, registering hardware, and the
// printed record. The kiosk is a button, and Simulation/Method live in the
// footer, so neither competes with the yard for a judge's first click.
const PRIMARY_TABS: Array<{ id: Tab; label: string }> = [
  { id: "yard", label: "Live yard" },
  { id: "hardware", label: "Register hardware" },
  { id: "exporter", label: "Record" },
];

const POLL_MS = 4000;
/** Stored readings move slower than the latest value, so they poll slower. */
const HISTORY_POLL_MS = 15_000;
/** A sleeping free Render instance takes about a minute to answer. */
const WAKE_WINDOW_MS = 90_000;
const WAKE_RETRY_MS = 5_000;

function initialTab(): Tab {
  return window.location.hash === "#hardware" ? "hardware" : "yard";
}

export default function App() {
  const [tab, setTab] = useState<Tab>(initialTab);
  const [mode, setMode] = useState<Mode>("copra");
  // The record's illustrative curve is shown at its third-day marker.
  const frame = 72;
  const [selected, setSelected] = useState("");
  const [certOpen, setCertOpen] = useState(false);
  const [data, setData] = useState<BatchResponse | null>(null);
  const [history, setHistory] = useState<ReadingHistory | null>(null);
  // Packets a hub bridge forwards straight from the hardware. Empty until the
  // bridge posts one, which is what switches the yard from plan to live.
  const [live, setLive] = useState<LiveYard | null>(null);
  const [livePingBusy, setLivePingBusy] = useState(false);
  const [liveRecalBusy, setLiveRecalBusy] = useState(false);
  const [recalNotice, setRecalNotice] = useState("");
  const [batches, setBatches] = useState<BatchSummary[]>([]);
  const [batchId, setBatchId] = useState("");
  const knownBatchIds = useRef<Set<string>>(new Set());
  const seeded = useRef(false);
  const [storage, setStorage] = useState<"mongodb" | "local-json" | "unavailable" | "unknown">("unknown");
  // The API decides whether demo actions exist at all. Hide the controls when
  // they do not, so a production visitor never clicks a button that 404s.
  const [demoEnabled, setDemoEnabled] = useState(true);
  const [loadState, setLoadState] = useState<LoadState>("loading");
  const [error, setError] = useState("");
  const [attempt, setAttempt] = useState(0);
  const [wakeSeconds, setWakeSeconds] = useState(0);
  const [updatedAt, setUpdatedAt] = useState<number | null>(null);
  const wakeStartedAt = useRef<number | null>(null);
  const [demoBusy, setDemoBusy] = useState(false);
  const [collectBusy, setCollectBusy] = useState(false);
  const [ping, setPing] = useState<PingFlash | null>(null);

  /**
   * One yard, one selected batch. The 27-slot demo fixture is the default, so
   * an empty yard on first load shows the full board instead of the oldest test
   * batch. A batch registered while the tab is open takes over, but a batch the
   * visitor picked by hand is never replaced.
   */
  function adoptBatches(list: BatchSummary[]) {
    const firstList = !seeded.current;
    const added = list.find((batch) => !batch.demo && !knownBatchIds.current.has(batch.id));
    list.forEach((batch) => knownBatchIds.current.add(batch.id));
    seeded.current = true;
    setBatches(list);
    setBatchId((current) => {
      if (!current || !list.some((batch) => batch.id === current)) {
        return (list.find((batch) => batch.demo) ?? list[0])?.id ?? "";
      }
      // Only a batch registered during this session moves the yard; the batches
      // that already existed when the tab opened stay where they are.
      return added && !firstList ? added.id : current;
    });
  }

  // Follow a hash typed into an already-open tab (a fresh load reads it in
  // initialTab, but same-page hash changes never remount React).
  useEffect(() => {
    function syncFromHash() {
      if (window.location.hash === "#hardware") setTab("hardware");
      else if (window.location.hash === "") setTab("yard");
    }
    window.addEventListener("hashchange", syncFromHash);
    return () => window.removeEventListener("hashchange", syncFromHash);
  }, []);

  // Keep the address bar in step so the hardware workspace can be linked to.
  useEffect(() => {
    const next = tab === "hardware" ? "#hardware" : "";
    if (window.location.hash !== next) {
      window.history.replaceState(null, "", next || window.location.pathname);
    }
  }, [tab]);

  // A new view starts at its own heading, never at the previous tab's scroll
  // position (which used to drop visitors into the middle of a page).
  useEffect(() => {
    window.scrollTo(0, 0);
  }, [tab]);

  useEffect(() => {
    const controller = new AbortController();
    // Hold the waking panel while retries run, so the connecting state does not
    // flash on every attempt.
    if (wakeStartedAt.current === null) setLoadState("loading");
    setError("");

    (async () => {
      if (!batchId) {
        const list = await listBatches(controller.signal);
        if (!list.batches.length) throw new Error("The API returned no batches");
        adoptBatches(list.batches);
        // The selected id re-runs this effect with a batch to read.
        return;
      }
      const [next, status] = await Promise.all([
        fetchBatch(batchId, mode, controller.signal),
        health(controller.signal),
      ]);
      wakeStartedAt.current = null;
      setWakeSeconds(0);
      setData(next);
      setStorage(status.storage);
      setDemoEnabled(status.demoMutationsEnabled !== false);
      setUpdatedAt(Date.now());
      setLoadState("ready");
      // The crop mode belongs to the batch, so the header follows the record.
      if (next.mode !== mode) setMode(next.mode);
    })().catch((err: unknown) => {
        if (err instanceof DOMException && err.name === "AbortError") return;
        setError(err instanceof Error ? err.message : "Could not reach the API");
        // A hosted free API answers its first request after waking, which looks
        // like a network error. Treat that window as waking, not offline.
        if (wakeStartedAt.current === null) wakeStartedAt.current = Date.now();
        const elapsed = Date.now() - wakeStartedAt.current;
        setWakeSeconds(Math.round(elapsed / 1000));
        if (elapsed < WAKE_WINDOW_MS) {
          setLoadState("waking");
        } else {
          // A manual retry after this gets a fresh wake window.
          wakeStartedAt.current = null;
          setLoadState("error");
        }
      });

    return () => controller.abort();
  }, [mode, attempt, batchId]);

  // Retry on its own while the API is presumed to be waking from sleep.
  useEffect(() => {
    if (loadState !== "waking") return;
    const timer = window.setTimeout(() => setAttempt((n) => n + 1), WAKE_RETRY_MS);
    return () => window.clearTimeout(timer);
  }, [loadState, attempt]);

  useEffect(() => {
    if (loadState !== "waking") return;
    const timer = window.setInterval(() => {
      if (wakeStartedAt.current !== null) {
        setWakeSeconds(Math.round((Date.now() - wakeStartedAt.current) / 1000));
      }
    }, 1000);
    return () => window.clearInterval(timer);
  }, [loadState]);

  // The Rust watchdog can clear a stale raked flag on its own, so poll the heap.
  useEffect(() => {
    if (!batchId) return;
    const timer = window.setInterval(() => {
      fetchBatch(batchId, mode)
        .then((next) => {
          setData(next);
          setUpdatedAt(Date.now());
        })
        .catch(() => {
          // The next attempt or the polling tick retries.
        });
    }, POLL_MS);
    return () => window.clearInterval(timer);
  }, [batchId, mode]);

  // Stored readings, not just the latest value: the yard draws a sphere's
  // trend and the record exports the same rows from this one response.
  useEffect(() => {
    if (!batchId) {
      setHistory(null);
      return;
    }
    const controller = new AbortController();
    const load = () => {
      // Ask for the full stored window: a 5-second demo ball fills 200 points
      // in about 16 minutes, and the sparkline/CSV should show all of them.
      fetchReadingHistory(batchId, 200, controller.signal)
        .then(setHistory)
        .catch(() => {
          // The batch poll already reports a dead API; missing history must
          // not blank the yard.
        });
    };
    setHistory(null);
    load();
    const timer = window.setInterval(load, HISTORY_POLL_MS);
    return () => {
      controller.abort();
      window.clearInterval(timer);
    };
  }, [batchId]);

  // The live stream is small and changes every couple of seconds, so poll it
  // faster than the stored batch and keep it out of the batch request path.
  useEffect(() => {
    const controller = new AbortController();
    const load = () => {
      fetchLiveYard(controller.signal)
        .then(setLive)
        .catch(() => {
          // A dead API already shows in the connection pill; live data must not
          // blank the plan lattice.
        });
    };
    // A background tab throttles its timers, so refresh the moment the visitor
    // comes back to the yard instead of showing a minute-old packet.
    const onVisible = () => {
      if (document.visibilityState === "visible") load();
    };
    load();
    document.addEventListener("visibilitychange", onVisible);
    const timer = window.setInterval(load, 2_000);
    return () => {
      controller.abort();
      document.removeEventListener("visibilitychange", onVisible);
      window.clearInterval(timer);
    };
  }, []);

  // Returning from the Hardware tab should show a batch created there.
  useEffect(() => {
    if (tab !== "yard") return;
    const controller = new AbortController();
    listBatches(controller.signal)
      .then((list) => adoptBatches(list.batches))
      .catch(() => {
        // The polling tick retries; the load panel already reports a dead API.
      });
    return () => controller.abort();
  }, [tab]);

  useEffect(() => {
    const timer = window.setInterval(() => {
      health()
        .then((status) => {
          setStorage(status.storage);
          setDemoEnabled(status.demoMutationsEnabled !== false);
        })
        .catch(() => setStorage("unavailable"));
    }, 30_000);
    return () => window.clearInterval(timer);
  }, []);

  async function handleRake(id: string) {
    setDemoBusy(true);
    try {
      const result = await rakeNode(id, mode);
      setData((prev) =>
        prev
          ? {
              ...prev,
              nodes: prev.nodes.map((node) => (node.id === result.node.id ? result.node : node)),
              totem: result.totem,
            }
          : prev,
      );
      setSelected(id);
    } catch {
      setAttempt((n) => n + 1);
    } finally {
      setDemoBusy(false);
    }
  }

  async function handleLivePing(nodeId: string) {
    setLivePingBusy(true);
    try {
      await pingLiveNode(nodeId);
      setLive(await fetchLiveYard());
    } catch {
      setError("The find-me ping could not reach the API");
    } finally {
      setLivePingBusy(false);
    }
  }

  /** One click queues one RECAL; the bridge forwards it once by sequence. */
  async function handleLiveRecalibrate() {
    setLiveRecalBusy(true);
    try {
      await recalibrateLiveSpheres("ALL");
      setRecalNotice("Recalibrating dry baselines — keep hands clear...");
      window.setTimeout(() => setRecalNotice(""), 3000);
      setLive(await fetchLiveYard());
    } catch {
      setError("The recalibration command could not reach the API");
    } finally {
      setLiveRecalBusy(false);
    }
  }

  async function handlePing(id: string) {
    try {
      const result = await pingNode(id);
      setPing({ id, simulated: result.simulated, at: Date.now() });
    } catch {
      setPing({ id, simulated: true, at: Date.now() });
    }
  }

  async function handleCollect(id: string, source: CollectionSource) {
    setCollectBusy(true);
    try {
      const result = await collectNode(id, mode, source);
      setData((prev) =>
        prev
          ? {
              ...prev,
              nodes: prev.nodes.map((node) => (node.id === result.node.id ? result.node : node)),
              collection: result.collection,
              totem: result.totem,
            }
          : prev,
      );
      setSelected(id);
    } catch {
      setAttempt((n) => n + 1);
    } finally {
      setCollectBusy(false);
    }
  }

  async function handleCollectionDemo(action: "collect" | "reset-collection") {
    setCollectBusy(true);
    try {
      await runDemo(action, mode);
      setAttempt((n) => n + 1);
    } catch {
      setError("The collection demo could not reach the API");
    } finally {
      setCollectBusy(false);
    }
  }

  async function handleDemo(action: DemoAction) {
    setDemoBusy(true);
    try {
      await runDemo(action, mode);
      setAttempt((n) => n + 1);
    } catch {
      setError("The demo action could not reach the API");
    } finally {
      setDemoBusy(false);
    }
  }

  const selectedBatch = batches.find((batch) => batch.id === batchId);
  const modeLocked = Boolean(selectedBatch && !selectedBatch.demo);

  const statusLabel =
    loadState === "ready"
      ? storage === "mongodb"
        ? data?.collection.detected
          ? `Atlas connected · ${data.collection.detected} positions reported`
          : "Atlas connected · awaiting hub"
        : storage === "local-json"
          ? "Local demo · not Atlas"
          : storage === "unavailable"
            ? "Storage offline"
            : "API live"
      : loadState === "loading"
        ? "Syncing"
        : loadState === "waking"
          ? "Waking up"
          : "API offline";
  const statusTone =
    loadState === "loading" || loadState === "waking"
      ? "WATCH"
      : loadState === "error" || storage === "unavailable"
        ? "RED"
        : storage === "local-json"
          ? "WATCH"
          : "GREEN";

  return (
    <div className="app">
      <a className="skip" href="#main">
        Skip to content
      </a>

      <header className="topbar">
        <div className="topbar-inner">
          <button className="brand" onClick={() => setTab("yard")} aria-label="SafeHeap home">
            <svg viewBox="0 0 40 40" className="brand-mark" aria-hidden="true">
              <path d="M20 2.5 35.2 11.2v17.6L20 37.5 4.8 28.8V11.2Z" fill="none" stroke="currentColor" strokeWidth="2" />
              <circle cx="14" cy="17" r="2.1" fill="currentColor" />
              <circle cx="26" cy="17" r="2.1" fill="currentColor" />
              <circle cx="20" cy="26" r="2.1" fill="currentColor" />
            </svg>
            <span>
              <strong>SafeHeap</strong>
              <small>Copra and coco peat</small>
            </span>
          </button>

          <nav className="tabs" aria-label="Prototype views">
            {PRIMARY_TABS.map((t) => (
              <button
                key={t.id}
                className={tab === t.id ? "tab active" : "tab"}
                onClick={() => setTab(t.id)}
                aria-current={tab === t.id ? "page" : undefined}
              >
                {t.label}
              </button>
            ))}
            <button className="tab kiosk-tab" onClick={() => setTab("worker")}>
              Kiosk <span aria-hidden="true">↗</span>
            </button>
          </nav>

          <div className="top-actions">
            <span className={`demo-pill ${loadState}`} title="API and database health">
              <span
                className={`status-dot ${statusTone}`}
              />
              {statusLabel}
            </span>
            <div className="mode-switch" role="group" aria-label="Crop mode">
              <button
                className={mode === "copra" ? "active" : ""}
                onClick={() => setMode("copra")}
                disabled={modeLocked}
                title={modeLocked ? "Crop mode comes from this batch record" : undefined}
              >
                Copra
              </button>
              <button
                className={mode === "peat" ? "active" : ""}
                onClick={() => setMode("peat")}
                disabled={modeLocked}
                title={modeLocked ? "Crop mode comes from this batch record" : undefined}
              >
                Coco peat
              </button>
            </div>
          </div>
        </div>
      </header>

      <main id="main">
        {tab !== "hardware" && loadState === "error" && (
          <div className="view">
            <section className="panel state-panel" role="alert">
              <p className="eyebrow">API unavailable</p>
              <h1>The yard board cannot reach the Rust service.</h1>
              <p className="lede">
                Start the API with <code>cargo run --manifest-path server/Cargo.toml</code>, then retry. The UI reads
                batch data from <code>/api/batches/:id</code>.
              </p>
              <p className="state-error">{error}</p>
              <div className="state-actions">
                <button className="btn btn-primary" onClick={() => setAttempt((n) => n + 1)}>
                  Retry connection
                </button>
                <button className="btn btn-ghost" onClick={() => setTab("method")}>
                  Read how it works
                </button>
              </div>
            </section>
          </div>
        )}

        {tab !== "hardware" && loadState === "waking" && !data && (
          <div className="view">
            <section className="panel state-panel state-waking" aria-live="polite">
              <p className="eyebrow">Waking up</p>
              <h1>The hosted API is starting after a quiet spell.</h1>
              <p className="lede">
                The free service sleeps when nobody is using it, and the first request after that can take about a
                minute. Retrying every {WAKE_RETRY_MS / 1000} seconds — no need to reload.
              </p>
              <div className="loading-bar">
                <i />
              </div>
              <p className="state-hint">
                {wakeSeconds < 2
                  ? "Contacting the API…"
                  : `${wakeSeconds}s elapsed. If this passes a minute, the service may need to be restarted on the host.`}
              </p>
              <div className="state-actions">
                <button className="btn btn-primary" onClick={() => setAttempt((n) => n + 1)}>
                  Retry now
                </button>
                <button className="btn btn-ghost" onClick={() => setTab("method")}>
                  Read how it works
                </button>
              </div>
            </section>
          </div>
        )}

        {tab !== "hardware" && loadState === "loading" && !data && (
          <div className="view">
            <section className="panel state-panel" aria-live="polite">
              <p className="eyebrow">Connecting</p>
              <h1>Loading the batch from the edge API.</h1>
              <p className="lede">Fetching configured positions, latest sensor values and storage status from the Rust service.</p>
              <div className="loading-bar">
                <i />
              </div>
            </section>
          </div>
        )}

        {tab === "hardware" && <CustomerSetupPage embedded />}

        {data && loadState !== "error" && tab !== "hardware" && (
          <>
            {tab === "yard" && (
              <YardView
                batch={data.batch}
                batches={batches}
                selectedBatchId={batchId}
                onSelectBatch={setBatchId}
                zones={data.zones}
                nodes={data.nodes}
                totem={data.totem}
                collection={data.collection}
                counts={data.counts}
                gateway={data.gateway}
                mesh={data.mesh}
                history={history}
                updatedAt={updatedAt}
                live={live}
                onLivePing={handleLivePing}
                livePingBusy={livePingBusy}
                onLiveRecalibrate={handleLiveRecalibrate}
                liveRecalBusy={liveRecalBusy}
                recalNotice={recalNotice}
                demoEnabled={demoEnabled}
                mode={mode}
                risk={data.risk}
                selected={selected}
                onSelect={setSelected}
                onOpenExporter={() => setTab("exporter")}
                onDemo={handleDemo}
                demoBusy={demoBusy}
                collectBusy={collectBusy}
                onCollect={handleCollect}
                onDemoCollect={() => handleCollectionDemo("collect")}
                onResetCollection={() => handleCollectionDemo("reset-collection")}
              />
            )}
            {tab === "worker" && (
              <WorkerView
                nodes={data.nodes}
                zones={data.zones}
                totem={data.totem}
                selected={selected}
                onSelect={setSelected}
                onRake={handleRake}
                onPing={handlePing}
                onDemo={handleDemo}
                demoBusy={demoBusy}
                demoEnabled={demoEnabled}
                ping={ping}
                onExit={() => setTab("yard")}
              />
            )}
            {tab === "exporter" && (
              <ExporterView
                batch={data.batch}
                zones={data.zones}
                nodes={data.nodes}
                curve={data.curve}
                history={history}
                mode={mode}
                frame={frame}
                risk={data.risk}
                onOpenCertificate={() => setCertOpen(true)}
              />
            )}
            {tab === "simulation" && <SimulationView mode={mode} onMode={setMode} />}
            {tab === "method" && <MethodView mode={mode} />}
          </>
        )}
      </main>

      <footer className="footer">
        <span>SafeHeap prototype · Pollachi pilot</span>
        <span className="footer-links">
          <button className="footer-link" onClick={() => setTab("simulation")}>
            Simulation
          </button>
          <button className="footer-link" onClick={() => setTab("method")}>
            How it works
          </button>
        </span>
        <span>Rust API + TypeScript UI · process record, not a laboratory aflatoxin test</span>
      </footer>

      {certOpen && data && (
        <Certificate
          batch={data.batch}
          zones={data.zones}
          nodes={data.nodes}
          mode={mode}
          risk={data.risk}
          digest={history?.digest ?? null}
          history={history}
          onClose={() => setCertOpen(false)}
        />
      )}
    </div>
  );
}

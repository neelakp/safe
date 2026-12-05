//! Live hub telemetry.
//!
//! A totem hub on a USB serial bridge (or Wokwi) prints one flat JSON line per
//! sphere packet. This module keeps the newest packet per sphere, a short ring
//! of recent samples, and the distance estimate the live yard draws. It is a
//! process-local live view: durable readings still travel through `/api/ingest`
//! with a hub credential.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::heap::{RiskLevel, TotemColor};
use crate::mesh;

/// A sphere whose last packet is older than this reads as stale in the yard and
/// no longer drives the dashboard totem.
pub const STALE_AFTER_MS: i64 = 10_000;
/// How long a queued find-me ping stays readable by the bridge.
pub const PING_TTL_MS: i64 = 8_000;
/// A queued recalibration stays readable long enough for one bridge poll.
pub const RECAL_TTL_MS: i64 = 60_000;
const NODE_ID_MAX_LEN: usize = 64;
/// At one packet every two seconds this is about two minutes of history.
const HISTORY_LIMIT: usize = 60;
const RSSI_WINDOW: usize = 5;
/// Reference power at one metre and the indoor path-loss exponent. Both are
/// yard estimates, not a calibrated survey: RSSI distance is shown as an
/// estimate and never used for the moisture or risk decision.
const RSSI_AT_ONE_METRE_DBM: f64 = -40.0;
const PATH_LOSS_EXPONENT: f64 = 2.6;
const FALLBACK_DISTANCE_M: f64 = 1.2;
const MIN_DISTANCE_M: f64 = 0.4;
const MAX_DISTANCE_M: f64 = 4.5;
/// Bench height for a live sphere in the yard scene, in metres.
const BENCH_Y_M: f64 = 0.42;
/// A sphere-to-sphere drop above the watch limit is a wet bag eating the link.
const BOND_WATCH_DB: f64 = 10.0;
const BOND_ALERT_DB: f64 = 14.0;

/// The flat packet the reference hub firmware prints and the bridge forwards.
///
/// Both the firmware's snake_case names (`node_id`, `temp_c`, ...) and the
/// dashboard's camelCase names are accepted, so a sketch can print either.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct LivePacket {
    #[serde(alias = "node_id")]
    pub node_id: String,
    #[serde(default)]
    pub seq: Option<u64>,
    #[serde(default, alias = "temp_c")]
    pub temp_c: Option<f64>,
    #[serde(default, alias = "rh_pct")]
    pub rh_pct: Option<f64>,
    #[serde(default, alias = "moisture_wb")]
    pub moisture_wb: Option<f64>,
    #[serde(default, alias = "rssi_drop_db")]
    pub rssi_drop_db: Option<f64>,
    #[serde(default, alias = "hub_rssi")]
    pub hub_rssi: Option<i32>,
    #[serde(default, alias = "active_pads")]
    pub active_pads: Option<u8>,
    #[serde(alias = "risk_level")]
    pub risk_level: RiskLevel,
    #[serde(default, alias = "battery_v")]
    pub battery_v: Option<f64>,
    #[serde(default)]
    pub captured_at_ms: Option<i64>,
}

impl LivePacket {
    /// Reject a packet the firmware contract does not allow, with the reason
    /// the bridge will print.
    pub fn validate(&self) -> Result<(), String> {
        if !valid_node_id(&self.node_id) {
            return Err(
                "node_id must be 1-64 characters of letters, digits, '-', '_', '.' or ':'"
                    .to_string(),
            );
        }
        if !within(self.temp_c, -40.0, 125.0) {
            return Err("temp_c is outside -40 to 125 C".to_string());
        }
        if !within(self.rh_pct, 0.0, 100.0) {
            return Err("rh_pct is outside 0 to 100 %".to_string());
        }
        if !within(self.moisture_wb, 0.0, 100.0) {
            return Err("moisture_wb is outside 0 to 100 % wb".to_string());
        }
        if !within(self.rssi_drop_db, 0.0, 60.0) {
            return Err("rssi_drop_db is outside 0 to 60 dB".to_string());
        }
        if self
            .hub_rssi
            .is_some_and(|rssi| !(-127..=0).contains(&rssi))
        {
            return Err("hub_rssi must be between -127 and 0 dBm".to_string());
        }
        if self.active_pads.is_some_and(|pads| pads > 4) {
            return Err("active_pads must be 0 to 4".to_string());
        }
        if !within(self.battery_v, 0.0, 6.0) {
            return Err("battery_v is outside 0 to 6 V".to_string());
        }
        Ok(())
    }
}

/// The identity a hub may report for a sphere: a USB/serial label such as
/// `SH-01` or an ESP32 efuse-derived `SH-8B33`.
pub fn valid_node_id(value: &str) -> bool {
    let id = value.trim();
    !id.is_empty()
        && id.len() <= NODE_ID_MAX_LEN
        && id
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.' | ':'))
}

fn within(value: Option<f64>, low: f64, high: f64) -> bool {
    value.is_none_or(|value| value.is_finite() && (low..=high).contains(&value))
}

/// One accepted packet, as the dashboard reads it.
#[derive(Clone, Debug, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct LiveSample {
    pub seq: Option<u64>,
    pub temperature_c: Option<f64>,
    pub humidity_pct: Option<f64>,
    pub moisture_wet_basis_pct: Option<f64>,
    pub rssi_drop_db: Option<f64>,
    pub hub_rssi_dbm: Option<i32>,
    pub active_pads: u8,
    pub risk_level: RiskLevel,
    pub battery_v: Option<f64>,
    pub captured_at_ms: Option<i64>,
    pub at_ms: i64,
}

impl LiveSample {
    fn from_packet(packet: &LivePacket, at_ms: i64) -> Self {
        Self {
            seq: packet.seq,
            temperature_c: packet.temp_c,
            humidity_pct: packet.rh_pct,
            moisture_wet_basis_pct: packet.moisture_wb,
            rssi_drop_db: packet.rssi_drop_db,
            hub_rssi_dbm: packet.hub_rssi,
            active_pads: packet.active_pads.unwrap_or(0),
            risk_level: packet.risk_level,
            battery_v: packet.battery_v,
            captured_at_ms: packet.captured_at_ms,
            at_ms,
        }
    }
}

#[derive(Clone, Debug)]
struct LiveNode {
    /// The order this sphere was first heard, which fixes its bearing so a
    /// sphere does not jump around the yard when a new one joins.
    bearing_slot: u32,
    latest: LiveSample,
    received_at_ms: i64,
    /// Newest last, capped at `HISTORY_LIMIT`.
    history: Vec<LiveSample>,
    /// Recent hub RSSI values, newest last, for the moving average.
    rssi: Vec<i32>,
    /// Anchor-free fix from the most recent `/api/mesh-round`.
    mesh_fix: Option<mesh::MeshNode>,
}

impl LiveNode {
    fn smoothed_rssi(&self) -> Option<f64> {
        if self.rssi.is_empty() {
            return None;
        }
        let sum: f64 = self.rssi.iter().map(|value| *value as f64).sum();
        Some(sum / self.rssi.len() as f64)
    }

    fn view(&self, node_id: &str, now_ms: i64) -> LiveNodeView {
        let smoothed = self.smoothed_rssi();
        let (position, distance, bearing_deg) = match &self.mesh_fix {
            Some(fix) => (
                fix.position,
                Some(fix.distance_m),
                fix.position[2].atan2(fix.position[0]).to_degrees(),
            ),
            None => {
                let distance = smoothed.map(distance_for_rssi);
                let (position, bearing_deg) = position_for(self.bearing_slot, distance);
                (position, distance, bearing_deg)
            }
        };
        let age_ms = (now_ms - self.received_at_ms).max(0);
        let (pos_source, fix_error_m, fix_confidence, neighbors) = match &self.mesh_fix {
            Some(fix) => (
                "mesh",
                fix.fix_error_m,
                fix.fix_confidence,
                fix.neighbors.clone(),
            ),
            None => ("assigned", 0.0, 0.0, Vec::new()),
        };
        LiveNodeView {
            node_id: node_id.to_string(),
            position,
            distance_m: distance,
            bearing_deg,
            pos_source,
            fix_error_m,
            fix_confidence,
            neighbors,
            smoothed_rssi_dbm: smoothed,
            latest: self.latest.clone(),
            received_at_ms: self.received_at_ms,
            age_ms,
            stale: age_ms > STALE_AFTER_MS,
            samples: self.history.len(),
        }
    }
}

/// One live sphere, with the position the 3D yard draws.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LiveNodeView {
    pub node_id: String,
    /// Metres from the hub, in scene units: +x east, +y up, +z north.
    pub position: [f64; 3],
    /// `None` until the hub reports a signal strength.
    pub distance_m: Option<f64>,
    pub bearing_deg: f64,
    /// `mesh` when `/api/mesh-round` placed this node; `assigned` is the
    /// radial fallback until a round arrives.
    pub pos_source: &'static str,
    pub fix_error_m: f64,
    pub fix_confidence: f64,
    pub neighbors: Vec<mesh::MeshNeighbor>,
    pub smoothed_rssi_dbm: Option<f64>,
    pub latest: LiveSample,
    pub received_at_ms: i64,
    pub age_ms: i64,
    pub stale: bool,
    pub samples: usize,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LiveBondView {
    pub from: String,
    pub to: String,
    pub rssi_drop_db: Option<f64>,
    /// `ok`, `watch` or `alert`; the yard draws a dashed radio bond.
    pub tone: &'static str,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LiveTotem {
    pub color: TotemColor,
    pub alert_active: bool,
    pub alert_nodes: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingPing {
    pub node_id: String,
    pub requested_at_ms: i64,
}

/// A one-shot recalibration command. `seq` is monotonic, so the bridge can
/// ignore a command it has already written instead of re-sending it every
/// second. Reading the state does not clear it, which keeps the browser and
/// the bridge from racing for the same command.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingRecal {
    pub target: String,
    pub seq: u64,
}

/// The live yard as the browser and the USB bridge read it.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LiveYardView {
    pub nodes: Vec<LiveNodeView>,
    pub bonds: Vec<LiveBondView>,
    pub totem: LiveTotem,
    pub pending_ping: Option<PendingPing>,
    /// Pending one-shot recalibration for the USB bridge, if any.
    pub pending_recal: Option<PendingRecal>,
    pub stale_after_ms: i64,
    pub last_packet_ms: Option<i64>,
    /// RMS residual of the last mesh round, or `None` before the first one.
    pub localization_error_m: Option<f64>,
    /// Dry-pinned RF residual cells from the last round, empty without a
    /// baseline. Relative path-loss excess, not a moisture percentage.
    pub wet_pockets: Vec<mesh::WetPocket>,
    pub server_now_ms: i64,
}

/// Process-local live state. It survives no restart on purpose: the durable
/// record is the hub's authenticated `/api/ingest` upload, not this view.
#[derive(Clone, Debug, Default)]
pub struct LiveYard {
    nodes: BTreeMap<String, LiveNode>,
    pending_ping: Option<PendingPing>,
    pending_recal: Option<(PendingRecal, i64)>,
    recal_seq: u64,
    next_bearing_slot: u32,
    last_mesh_error_m: Option<f64>,
    last_mesh_pockets: Vec<mesh::WetPocket>,
}

impl LiveYard {
    /// Store a validated packet and return that sphere's new view.
    pub fn ingest(&mut self, packet: LivePacket, at_ms: i64) -> LiveNodeView {
        let node_id = packet.node_id.trim().to_string();
        let sample = LiveSample::from_packet(&packet, at_ms);
        let slot = self.next_bearing_slot;
        let node = self.nodes.entry(node_id.clone()).or_insert_with(|| {
            self.next_bearing_slot += 1;
            LiveNode {
                bearing_slot: slot,
                latest: sample.clone(),
                received_at_ms: at_ms,
                history: Vec::new(),
                rssi: Vec::new(),
                mesh_fix: None,
            }
        });
        node.latest = sample.clone();
        node.received_at_ms = at_ms;
        node.history.push(sample);
        if node.history.len() > HISTORY_LIMIT {
            node.history.remove(0);
        }
        if let Some(rssi) = packet.hub_rssi {
            node.rssi.push(rssi);
            if node.rssi.len() > RSSI_WINDOW {
                node.rssi.remove(0);
            }
        }
        node.view(&node_id, at_ms)
    }

    /// Adopt an anchor-free fix for any sphere the round named. Spheres with no
    /// telemetry yet are simply not in the live yard to move.
    pub fn apply_mesh(&mut self, solution: &mesh::MeshSolution) {
        self.last_mesh_error_m = Some(solution.localization_error_m);
        self.last_mesh_pockets = solution.wet_pockets.clone();
        for fix in &solution.positions {
            if let Some(node) = self.nodes.get_mut(&fix.label) {
                node.mesh_fix = Some(fix.clone());
            }
        }
    }

    pub fn request_ping(&mut self, node_id: &str, at_ms: i64) -> PendingPing {
        let ping = PendingPing {
            node_id: node_id.trim().to_string(),
            requested_at_ms: at_ms,
        };
        self.pending_ping = Some(ping.clone());
        ping
    }

    /// Queue a one-shot recalibration. The sequence lets the bridge send each
    /// click exactly once even though it polls the state every second.
    pub fn request_recal(&mut self, target: &str, at_ms: i64) -> PendingRecal {
        self.recal_seq = self.recal_seq.saturating_add(1);
        let recal = PendingRecal {
            target: target.trim().to_string(),
            seq: self.recal_seq,
        };
        self.pending_recal = Some((recal.clone(), at_ms));
        recal
    }

    pub fn view(&self, now_ms: i64) -> LiveYardView {
        let nodes: Vec<LiveNodeView> = self
            .nodes
            .iter()
            .map(|(node_id, node)| node.view(node_id, now_ms))
            .collect();

        let mut alert_nodes = Vec::new();
        let mut worst = RiskLevel::Normal;
        for node in &nodes {
            if node.stale {
                continue;
            }
            match node.latest.risk_level {
                RiskLevel::Critical => {
                    worst = RiskLevel::Critical;
                    alert_nodes.push(node.node_id.clone());
                }
                RiskLevel::Risk => {
                    if worst != RiskLevel::Critical {
                        worst = RiskLevel::Risk;
                    }
                    alert_nodes.push(node.node_id.clone());
                }
                RiskLevel::Normal | RiskLevel::Unknown => {}
            }
        }
        let color = match worst {
            RiskLevel::Critical => TotemColor::Red,
            RiskLevel::Risk => TotemColor::Orange,
            RiskLevel::Normal | RiskLevel::Unknown => TotemColor::Green,
        };

        let bonds = nodes
            .windows(2)
            .map(|pair| {
                let drop = pair[0]
                    .latest
                    .rssi_drop_db
                    .into_iter()
                    .chain(pair[1].latest.rssi_drop_db)
                    .fold(None, |worst: Option<f64>, value| {
                        Some(worst.map_or(value, |current| current.max(value)))
                    });
                LiveBondView {
                    from: pair[0].node_id.clone(),
                    to: pair[1].node_id.clone(),
                    rssi_drop_db: drop,
                    tone: match drop {
                        Some(drop) if drop >= BOND_ALERT_DB => "alert",
                        Some(drop) if drop > BOND_WATCH_DB => "watch",
                        _ => "ok",
                    },
                }
            })
            .collect();

        let pending_ping = self.pending_ping.clone().filter(|ping| {
            let age = now_ms - ping.requested_at_ms;
            (0..=PING_TTL_MS).contains(&age)
        });
        let pending_recal = self
            .pending_recal
            .as_ref()
            .filter(|(_, queued_at)| (0..=RECAL_TTL_MS).contains(&(now_ms - queued_at)))
            .map(|(recal, _)| recal.clone());

        LiveYardView {
            totem: LiveTotem {
                color,
                alert_active: !alert_nodes.is_empty(),
                alert_nodes,
            },
            nodes,
            bonds,
            pending_ping,
            pending_recal,
            stale_after_ms: STALE_AFTER_MS,
            last_packet_ms: self.nodes.values().map(|node| node.received_at_ms).max(),
            localization_error_m: self.last_mesh_error_m,
            wet_pockets: self.last_mesh_pockets.clone(),
            server_now_ms: now_ms,
        }
    }
}

/// Free-space-ish log-distance estimate, clamped to a believable yard radius.
pub fn distance_for_rssi(rssi_dbm: f64) -> f64 {
    let metres = 10f64.powf((RSSI_AT_ONE_METRE_DBM - rssi_dbm) / (10.0 * PATH_LOSS_EXPONENT));
    metres.clamp(MIN_DISTANCE_M, MAX_DISTANCE_M)
}

/// Place a sphere on a ring around the hub. Slots alternate to the right and
/// left of the front axis, so two spheres sit either side of the hub pillar and
/// the pair never overlaps.
fn position_for(slot: u32, distance: Option<f64>) -> ([f64; 3], f64) {
    let step = (slot / 2 + 1) as f64 * 30.0_f64.to_radians();
    let angle = if slot % 2 == 0 { step } else { -step };
    let metres = distance.unwrap_or(FALLBACK_DISTANCE_M);
    (
        [metres * angle.sin(), BENCH_Y_M, metres * angle.cos()],
        angle.to_degrees(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn packet(node_id: &str, risk: RiskLevel, moisture: f64, rssi: i32) -> LivePacket {
        LivePacket {
            node_id: node_id.to_string(),
            seq: Some(1),
            temp_c: Some(29.9),
            rh_pct: Some(86.4),
            moisture_wb: Some(moisture),
            rssi_drop_db: Some(2.0),
            hub_rssi: Some(rssi),
            active_pads: Some(1),
            risk_level: risk,
            battery_v: None,
            captured_at_ms: None,
        }
    }

    #[test]
    fn the_hub_sketch_payload_parses_with_snake_case_names() {
        let packet: LivePacket = serde_json::from_str(
            r#"{"node_id":"SH-01","seq":4,"temp_c":29.9,"rh_pct":86.4,"moisture_wb":13.9,
                "rssi_drop_db":0.0,"hub_rssi":-46,"active_pads":1,"risk_level":"RISK"}"#,
        )
        .expect("the reference hub JSON must parse");
        packet.validate().expect("and it must be in range");
        assert_eq!(packet.node_id, "SH-01");
        assert_eq!(packet.moisture_wb, Some(13.9));
        assert_eq!(packet.risk_level, RiskLevel::Risk);
    }

    #[test]
    fn unknown_fields_and_out_of_range_values_are_rejected() {
        let unknown = serde_json::from_str::<LivePacket>(
            r#"{"node_id":"SH-01","temp_c":29.9,"risk_level":"NORMAL","colour":"red"}"#,
        )
        .expect_err("a field the contract does not define must fail");
        assert!(unknown.to_string().contains("unknown field"));

        let mut wet = packet("SH-01", RiskLevel::Normal, 13.9, -46);
        wet.moisture_wb = Some(140.0);
        assert!(wet.validate().unwrap_err().contains("moisture_wb"));

        let mut pads = packet("SH-01", RiskLevel::Normal, 13.9, -46);
        pads.active_pads = Some(9);
        assert!(pads.validate().unwrap_err().contains("active_pads"));

        let mut id = packet("SH 01", RiskLevel::Normal, 13.9, -46);
        id.node_id = "SH 01".to_string();
        assert!(id.validate().unwrap_err().contains("node_id"));
    }

    #[test]
    fn a_mesh_round_moves_the_live_node_and_reports_its_source() {
        let mut yard = LiveYard::default();
        yard.ingest(packet("SH-01", RiskLevel::Normal, 13.0, -46), 1_000);
        let solution = mesh::solve(
            &serde_json::from_value(json!({
                "hubId": "HUB",
                "neighbors": [
                    {"a": "SH-01", "b": "HUB", "rssi": -46.0},
                    {"a": "SH-02", "b": "HUB", "rssi": -52.0},
                    {"a": "SH-01", "b": "SH-02", "rssi": -51.0}
                ]
            }))
            .expect("round payload"),
        )
        .expect("solve");
        yard.apply_mesh(&solution);
        let view = yard.view(2_000);
        let node = view
            .nodes
            .iter()
            .find(|node| node.node_id == "SH-01")
            .expect("live node");
        assert_eq!(node.pos_source, "mesh");
        assert!(node.fix_confidence > 0.0);
        assert_eq!(
            view.localization_error_m,
            Some(solution.localization_error_m)
        );
    }

    #[test]
    fn rssi_distance_is_monotonic_and_clamped() {
        let near = distance_for_rssi(-40.0);
        let far = distance_for_rssi(-70.0);
        assert!((near - 1.0).abs() < 0.01, "the reference power is 1 m");
        assert!(far > near);
        assert_eq!(distance_for_rssi(-10.0), MIN_DISTANCE_M);
        assert_eq!(distance_for_rssi(-120.0), MAX_DISTANCE_M);
    }

    #[test]
    fn smoothing_keeps_one_outlier_from_throwing_the_sphere() {
        let mut yard = LiveYard::default();
        for rssi in [-46, -46, -46, -46] {
            yard.ingest(packet("SH-01", RiskLevel::Normal, 6.0, rssi), 1_000);
        }
        let steady = yard.view(1_000);
        let before = steady.nodes[0].distance_m.expect("distance");

        yard.ingest(packet("SH-01", RiskLevel::Normal, 6.0, -80), 2_000);
        let after = yard.view(2_000);
        let distance = after.nodes[0].distance_m.expect("distance");
        assert!(
            distance > before && distance < distance_for_rssi(-80.0),
            "a five-sample average must land between the old and new readings"
        );
    }

    #[test]
    fn spheres_get_their_own_side_of_the_hub_and_a_bond() {
        let mut yard = LiveYard::default();
        yard.ingest(packet("SH-01", RiskLevel::Risk, 13.9, -46), 1_000);
        yard.ingest(packet("SH-02", RiskLevel::Normal, 6.2, -52), 1_000);
        let view = yard.view(1_000);
        assert_eq!(view.nodes.len(), 2);
        assert_eq!(view.bonds.len(), 1);
        assert_eq!(view.bonds[0].from, "SH-01");
        assert_eq!(view.bonds[0].to, "SH-02");
        assert!(
            view.nodes[0].position[0] > 0.0 && view.nodes[1].position[0] < 0.0,
            "the first sphere sits right of the hub and the second left"
        );
        assert!(view.nodes.iter().all(|node| node.position[1] > 0.0));
    }

    #[test]
    fn the_wettest_sphere_drives_the_totem_and_stale_packets_do_not() {
        let mut yard = LiveYard::default();
        yard.ingest(packet("SH-01", RiskLevel::Critical, 17.1, -46), 1_000);
        yard.ingest(packet("SH-02", RiskLevel::Risk, 13.4, -50), 1_000);
        let fresh = yard.view(2_000);
        assert_eq!(fresh.totem.color, TotemColor::Red);
        assert_eq!(fresh.totem.alert_nodes, vec!["SH-01", "SH-02"]);

        let later = yard.view(1_000 + STALE_AFTER_MS + 1);
        assert!(later.nodes.iter().all(|node| node.stale));
        assert_eq!(later.totem.color, TotemColor::Green);
    }

    #[test]
    fn a_wet_bag_drop_turns_the_bond_amber_then_red() {
        let mut yard = LiveYard::default();
        let mut second = packet("SH-02", RiskLevel::Normal, 6.0, -50);
        second.rssi_drop_db = Some(11.5);
        yard.ingest(packet("SH-01", RiskLevel::Normal, 6.0, -46), 1_000);
        yard.ingest(second, 1_000);
        assert_eq!(yard.view(1_000).bonds[0].tone, "watch");

        yard.ingest(
            packet("SH-02", RiskLevel::Normal, 6.0, -50).tap_drop(16.0),
            2_000,
        );
        assert_eq!(yard.view(2_000).bonds[0].tone, "alert");
    }

    #[test]
    fn a_ping_is_readable_once_and_expires() {
        let mut yard = LiveYard::default();
        let ping = yard.request_ping("SH-01", 5_000);
        assert_eq!(ping.node_id, "SH-01");
        assert!(yard.view(5_500).pending_ping.is_some());
        assert!(
            yard.view(5_000 + PING_TTL_MS + 1).pending_ping.is_none(),
            "the bridge must not replay an old find-me command forever"
        );
    }

    #[test]
    fn a_recalibration_is_one_shot_and_expires() {
        let mut yard = LiveYard::default();
        let first = yard.request_recal("ALL", 10_000);
        assert_eq!(first.target, "ALL");
        assert_eq!(
            yard.view(10_500).pending_recal.map(|recal| recal.seq),
            Some(first.seq)
        );

        let second = yard.request_recal("SH-02", 11_000);
        assert!(
            second.seq > first.seq,
            "each click gets a new sequence, so the bridge can tell them apart"
        );
        assert_eq!(
            yard.view(11_500).pending_recal.map(|recal| recal.target),
            Some("SH-02".to_string())
        );
        assert!(
            yard.view(11_000 + RECAL_TTL_MS + 1).pending_recal.is_none(),
            "a bridge that was unplugged must not replay an old recalibration"
        );
    }

    trait TapDrop {
        fn tap_drop(self, drop_db: f64) -> Self;
    }

    impl TapDrop for LivePacket {
        fn tap_drop(mut self, drop_db: f64) -> Self {
            self.rssi_drop_db = Some(drop_db);
            self
        }
    }
}

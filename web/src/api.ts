import type {
  BatchCounts,
  BatchMeta,
  CollectionSource,
  CollectionSummary,
  CustomerBatchCounts,
  CustomerBatchRecord,
  CustomerSphereRecord,
  GatewayState,
  LiveYard,
  MeshGeometry,
  Mode,
  Point,
  ReadingHistory,
  RiskLevel,
  SphereNode,
  TotemCommand,
  Zone,
} from "./data";

export interface BatchSummary {
  id: string;
  customer: string;
  heap: string;
  yard: string;
  cropMode: Mode;
  plannedSpheres: number;
  createdAtMs: number;
  demo: boolean;
}

export interface BatchResponse {
  batch: BatchMeta;
  zones: Zone[];
  nodes: SphereNode[];
  totem: TotemCommand;
  collection: CollectionSummary;
  counts: BatchCounts;
  gateway: GatewayState;
  mesh: MeshGeometry;
  curve: Point[];
  risk: number | null;
  mode: Mode;
}

export interface IngestResult {
  batchId: string;
  accepted: number;
  duplicates: number;
  stored: number;
  unmapped: number;
  rejected: number;
  schemaVersion: number;
  gateway?: { lastReceiptMs: number };
}

export interface IngestSnapshot {
  nodeId: string;
  slotId?: string | null;
  seq: number;
  bootId?: string | null;
  capturedAtEpochMs?: number | null;
  timestampQuality?: string | null;
  qualityFlags?: string[] | null;
  riskLevel?: RiskLevel | null;
  [key: string]: unknown;
}

export interface IngestGateway {
  receivedAtEpochMs: number;
  firmwareVersion?: string | null;
  wifiOnline?: boolean | null;
  storageHealthy?: boolean | null;
  queueDepth?: number | null;
}

export interface IngestRequest {
  schemaVersion: number;
  batchId: string;
  yardId?: string | null;
  hubId?: string | null;
  hubBootId?: string | null;
  cropMode?: string | null;
  gateway?: IngestGateway | null;
  snapshots: IngestSnapshot[];
}

export interface CreateCustomerBatchRequest {
  batchId: string;
  customer: string;
  heap: string;
  yard: string;
  cropMode: Mode;
  weightKg?: number | null;
  plannedSpheres: number;
}

export interface RegisterCustomerSphereRequest {
  hardwareId: string;
  label?: string | null;
}

export type CustomerCollectionSource = "QR" | "NFC" | "GATEWAY" | "MANUAL";

export interface CustomerReading {
  nodeId: string;
  seq: number;
  moistureWetBasisPct: number | null;
  temperatureC: number | null;
  humidityPct: number | null;
  riskLevel: RiskLevel | null;
  capturedAtMs: number | null;
  receivedAtMs: number;
}

export interface CustomerBatchDetail {
  batch: CustomerBatchRecord;
  spheres: CustomerSphereRecord[];
  counts: CustomerBatchCounts;
  readings?: CustomerReading[];
}

export interface CustomerSphereMutation {
  sphere: CustomerSphereRecord;
  counts: CustomerBatchCounts;
}

export interface CustomerSphereRemoval {
  removed: string;
  counts: CustomerBatchCounts;
}

export interface CustomerGateway {
  hubId: string;
  status: "active" | "revoked";
  lastSeenAtMs: number | null;
  firmwareVersion: string | null;
  queueDepth: number | null;
  online: boolean;
}

export interface CustomerGatewayList {
  gateways: CustomerGateway[];
  onlineWindowSeconds: number;
}

export interface CustomerMembership {
  customerId: string;
  status: "active" | "suspended";
}

export interface AuthenticatedUser {
  authenticated: true;
  sub: string;
  issuer: string;
  tenantIds: string[];
  memberships: CustomerMembership[];
}

export interface RakeResult {
  node: SphereNode;
  totem: TotemCommand;
}

export interface PingResult {
  ok: boolean;
  simulated: boolean;
  nodeId: string;
}

export interface CollectResult {
  node: SphereNode;
  collection: CollectionSummary;
  totem: TotemCommand;
}

export type DemoAction = "risk" | "critical" | "dry" | "auto" | "collect" | "reset-collection";

const API_BASE_URL = (import.meta.env.VITE_API_BASE_URL ?? "").trim().replace(/\/+$/, "");
const CSRF_COOKIE = "safeheap_csrf";

function apiUrl(path: string): string {
  return `${API_BASE_URL}${path}`;
}

async function parse<T>(response: Response): Promise<T> {
  if (!response.ok) {
    let message = `API returned ${response.status}`;
    try {
      const body = (await response.json()) as { error?: string };
      if (body.error) message = body.error;
    } catch {
      // keep the status message
    }
    throw new Error(message);
  }
  return (await response.json()) as T;
}

function csrfCookie(): string {
  if (typeof document === "undefined") return "";
  const prefix = `${CSRF_COOKIE}=`;
  const item = document.cookie.split(";").map((part) => part.trim()).find((part) => part.startsWith(prefix));
  if (!item) return "";
  try {
    return decodeURIComponent(item.slice(prefix.length));
  } catch {
    return item.slice(prefix.length);
  }
}

export async function fetchCurrentUser(signal?: AbortSignal): Promise<AuthenticatedUser | null> {
  const response = await fetch(apiUrl("/api/auth/me"), {
    credentials: "include",
    signal,
  });
  if (response.status === 401) return null;
  return parse<AuthenticatedUser>(response);
}

export function beginLogin(returnTo = "/customer-setup.html"): void {
  const query = new URLSearchParams({ returnTo });
  window.location.assign(apiUrl(`/api/auth/login?${query.toString()}`));
}

export async function logoutCurrentUser(): Promise<void> {
  const csrf = csrfCookie();
  const response = await fetch(apiUrl("/api/auth/logout"), {
    method: "POST",
    credentials: "include",
    headers: csrf ? { "x-csrf-token": csrf } : {},
  });
  if (!response.ok) {
    let message = `API returned ${response.status}`;
    try {
      const body = (await response.json()) as { error?: string };
      if (body.error) message = body.error;
    } catch {
      // keep the status message
    }
    throw new Error(message);
  }
}

export async function listBatches(signal?: AbortSignal): Promise<{ batches: BatchSummary[] }> {
  const response = await fetch(apiUrl("/api/batches"), { signal });
  return parse(response);
}

export async function fetchBatch(
  id: string,
  mode: Mode,
  signal?: AbortSignal,
): Promise<BatchResponse> {
  const query = new URLSearchParams({ mode });
  const response = await fetch(apiUrl(`/api/batches/${encodeURIComponent(id)}?${query}`), { signal });
  return parse<BatchResponse>(response);
}

export async function fetchReadingHistory(
  id: string,
  limit = 40,
  signal?: AbortSignal,
): Promise<ReadingHistory> {
  const query = new URLSearchParams({ limit: String(limit) });
  const response = await fetch(
    apiUrl(`/api/batches/${encodeURIComponent(id)}/readings?${query}`),
    { signal },
  );
  return parse<ReadingHistory>(response);
}

export async function rakeNode(id: string, mode: Mode): Promise<RakeResult> {
  const response = await fetch(apiUrl(`/api/heap/nodes/${encodeURIComponent(id)}/rake?mode=${mode}`), {
    method: "POST",
  });
  return parse<RakeResult>(response);
}

export async function collectNode(
  id: string,
  mode: Mode,
  source: CollectionSource = "QR",
): Promise<CollectResult> {
  const response = await fetch(apiUrl(`/api/heap/nodes/${encodeURIComponent(id)}/collect?mode=${mode}`), {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ source }),
  });
  return parse<CollectResult>(response);
}

export async function pingNode(id: string): Promise<PingResult> {
  const response = await fetch(apiUrl(`/api/heap/nodes/${encodeURIComponent(id)}/ping`), { method: "POST" });
  return parse<PingResult>(response);
}

export async function runDemo(action: DemoAction, mode: Mode): Promise<{ autoRealert: boolean }> {
  const response = await fetch(apiUrl(`/api/heap/demo/${action}?mode=${mode}`), { method: "POST" });
  return parse<{ autoRealert: boolean }>(response);
}

export async function ingest(body: IngestRequest, token?: string): Promise<IngestResult> {
  const headers: Record<string, string> = { "content-type": "application/json" };
  if (token?.trim()) headers["x-safeheap-token"] = token.trim();
  const response = await fetch(apiUrl("/api/ingest"), {
    method: "POST",
    headers,
    body: JSON.stringify(body),
  });
  return parse<IngestResult>(response);
}

function customerHeaders(customerId: string, mutating = false): Record<string, string> {
  const headers: Record<string, string> = {
    "content-type": "application/json",
  };
  // An empty id means "use the open workspace": the API resolves the tenant
  // from the session, so no membership lookup is needed in the browser.
  if (customerId.trim()) headers["x-safeheap-customer-id"] = customerId;
  // A signed-in browser echoes the CSRF cookie; the signed-out open demo
  // workspace has no cookie, and the API holds it to a same-origin check.
  if (mutating) {
    const csrf = csrfCookie();
    if (csrf) headers["x-csrf-token"] = csrf;
  }
  return headers;
}

export async function createCustomerBatch(
  body: CreateCustomerBatchRequest,
  customerId: string,
): Promise<{ batch: CustomerBatchRecord }> {
  const response = await fetch(apiUrl("/api/customer/batches"), {
    method: "POST",
    credentials: "include",
    headers: customerHeaders(customerId, true),
    body: JSON.stringify(body),
  });
  return parse(response);
}

export async function listCustomerBatches(
  customerId: string,
): Promise<{ batches: CustomerBatchRecord[] }> {
  const response = await fetch(apiUrl("/api/customer/batches"), {
    credentials: "include",
    headers: customerHeaders(customerId),
  });
  return parse(response);
}

export async function fetchCustomerBatch(
  id: string,
  customerId: string,
): Promise<CustomerBatchDetail> {
  const response = await fetch(apiUrl(`/api/customer/batches/${encodeURIComponent(id)}`), {
    credentials: "include",
    headers: customerHeaders(customerId),
  });
  return parse(response);
}

export async function registerCustomerSphere(
  batchId: string,
  body: RegisterCustomerSphereRequest,
  customerId: string,
): Promise<CustomerSphereMutation> {
  const response = await fetch(
    apiUrl(`/api/customer/batches/${encodeURIComponent(batchId)}/spheres`),
    {
      method: "POST",
      credentials: "include",
      headers: customerHeaders(customerId, true),
      body: JSON.stringify(body),
    },
  );
  return parse(response);
}

export async function collectCustomerSphere(
  batchId: string,
  hardwareId: string,
  source: CustomerCollectionSource,
  customerId: string,
): Promise<CustomerSphereMutation> {
  const response = await fetch(
    apiUrl(
      `/api/customer/batches/${encodeURIComponent(batchId)}/spheres/${encodeURIComponent(hardwareId)}/collect`,
    ),
    {
      method: "POST",
      credentials: "include",
      headers: customerHeaders(customerId, true),
      body: JSON.stringify({ source }),
    },
  );
  return parse(response);
}

export async function deployCustomerSphere(
  batchId: string,
  hardwareId: string,
  customerId: string,
): Promise<CustomerSphereMutation> {
  const response = await fetch(
    apiUrl(
      `/api/customer/batches/${encodeURIComponent(batchId)}/spheres/${encodeURIComponent(hardwareId)}/deploy`,
    ),
    { method: "POST", credentials: "include", headers: customerHeaders(customerId, true) },
  );
  return parse(response);
}

export async function removeCustomerSphere(
  batchId: string,
  hardwareId: string,
  customerId: string,
): Promise<CustomerSphereRemoval> {
  const response = await fetch(
    apiUrl(
      `/api/customer/batches/${encodeURIComponent(batchId)}/spheres/${encodeURIComponent(hardwareId)}`,
    ),
    { method: "DELETE", credentials: "include", headers: customerHeaders(customerId, true) },
  );
  return parse(response);
}

export async function listCustomerGateways(customerId: string): Promise<CustomerGatewayList> {
  const response = await fetch(apiUrl("/api/customer/gateways"), {
    credentials: "include",
    headers: customerHeaders(customerId),
  });
  return parse(response);
}

export interface EnrolledCustomerGateway {
  gateway: CustomerGateway;
  /** Returned once, on creation; the server keeps only the hash. */
  credential: string;
}

export async function enrollCustomerGateway(
  hubId: string,
  customerId: string,
): Promise<EnrolledCustomerGateway> {
  const response = await fetch(apiUrl("/api/customer/gateways"), {
    method: "POST",
    credentials: "include",
    headers: customerHeaders(customerId, true),
    body: JSON.stringify({ hubId }),
  });
  return parse(response);
}

export interface RevokedCustomerGateway {
  hubId: string;
  status: "revoked";
  revokedAtMs: number;
}

/** Retire this hub's credential; the token stops working immediately. */
export async function revokeCustomerGateway(
  hubId: string,
  customerId: string,
): Promise<RevokedCustomerGateway> {
  const response = await fetch(apiUrl(`/api/customer/gateways/${encodeURIComponent(hubId)}`), {
    method: "DELETE",
    credentials: "include",
    headers: customerHeaders(customerId, true),
  });
  return parse(response);
}

/** The live hub stream: latest packet per sphere, its position and the totem. */
export async function fetchLiveYard(signal?: AbortSignal): Promise<LiveYard> {
  // A live poll must never be served from the browser cache.
  const response = await fetch(apiUrl("/api/heap/live"), { signal, cache: "no-store" });
  return parse<LiveYard>(response);
}

export interface LivePingResult {
  ok: boolean;
  nodeId: string;
  requestedAtMs: number;
}

/** Queue a find-me ping; the serial bridge writes it to the hub. */
export async function pingLiveNode(nodeId: string): Promise<LivePingResult> {
  const response = await fetch(apiUrl("/api/heap/ping"), {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ nodeId }),
  });
  return parse<LivePingResult>(response);
}

export interface LiveRecalResult {
  ok: boolean;
  target: string;
  recalSeq: number;
}

/** Queue a one-shot recalibration; the serial bridge writes it exactly once. */
export async function recalibrateLiveSpheres(target = "ALL"): Promise<LiveRecalResult> {
  const response = await fetch(apiUrl("/api/live/recalibrate"), {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ target }),
  });
  return parse<LiveRecalResult>(response);
}

export interface HealthStatus {
  status: string;
  service: string;
  version: string;
  storage: "mongodb" | "local-json";
  /** Absent on an older server; treat a missing value as enabled. */
  demoMutationsEnabled?: boolean;
  oidcEnabled?: boolean;
}

export async function health(signal?: AbortSignal): Promise<HealthStatus> {
  const response = await fetch(apiUrl("/api/health"), { signal });
  return parse(response);
}

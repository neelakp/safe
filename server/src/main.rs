mod certificate;
mod data;
mod heap;
mod live;
mod mesh;
mod mongo_store;
mod store;

use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use axum::{
    Json, Router,
    body::Body,
    extract::{Path as AxumPath, Query, State},
    http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header},
    response::Response,
    routing::{delete, get, post},
};
use openidconnect::{
    AuthorizationCode, ClientId, ClientSecret, CsrfToken, EndpointMaybeSet, EndpointNotSet,
    EndpointSet, IssuerUrl, Nonce, PkceCodeChallenge, PkceCodeVerifier, RedirectUrl, Scope,
    TokenResponse as OidcTokenResponse,
    core::{CoreAuthenticationFlow, CoreClient, CoreProviderMetadata},
    reqwest as oidc_reqwest,
    url::Url,
};
use rand::{RngCore, rngs::OsRng};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tower_http::{
    cors::{AllowOrigin, CorsLayer},
    services::{ServeDir, ServeFile},
    trace::TraceLayer,
};
use tracing_subscriber::EnvFilter;

use data::{
    BATCH_ID, CustomerBatchCounts, CustomerBatchRecord, CustomerGatewayRecord, CustomerMembership,
    CustomerMembershipStatus, CustomerSphereRecord, GatewayStatus, Mode, TenantId,
    active_memberships_for_identity, customer_counts, reading_dedupe_key,
};
use heap::{
    CollectionSource, GatewayState, HeapRuntime, RiskLevel, SensorTelemetry, SphereNode,
    TotemCommand,
};
use mongo_store::{MongoStore, PendingAuth, SessionIdentity, SessionRecord};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RuntimeEnvironment {
    Development,
    Production,
}

impl RuntimeEnvironment {
    fn as_str(self) -> &'static str {
        match self {
            Self::Development => "development",
            Self::Production => "production",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AuthStoreMode {
    MongoDb,
    Memory,
}

impl AuthStoreMode {
    fn as_str(self) -> &'static str {
        match self {
            Self::MongoDb => "mongodb",
            Self::Memory => "memory",
        }
    }
}

#[derive(Clone)]
struct RuntimeConfig {
    environment: RuntimeEnvironment,
    require_mongodb: bool,
    mongodb_uri: Option<String>,
    mongodb_database: String,
    auth_store_mode: AuthStoreMode,
    ingest_token: Option<String>,
    admin_token: Option<String>,
    allow_shared_ingest_fallback: bool,
    demo_mutations_enabled: bool,
    oidc_issuer: Option<String>,
    oidc_client_id: Option<String>,
    oidc_client_secret: Option<String>,
    oidc_redirect_uri: Option<String>,
    oidc_scopes: Vec<String>,
    allowed_origins: Vec<String>,
    session_ttl_secs: u64,
    gateway_online_window_secs: u64,
}

fn env_non_empty(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

fn parse_bool(name: &str, value: Option<&str>, default: bool) -> Result<bool, String> {
    match value {
        None => Ok(default),
        Some(value) if value.eq_ignore_ascii_case("true") => Ok(true),
        Some(value) if value.eq_ignore_ascii_case("false") => Ok(false),
        Some(_) => Err(format!("{name} must be true or false")),
    }
}

fn parse_environment(value: Option<&str>) -> Result<RuntimeEnvironment, String> {
    match value
        .unwrap_or("development")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "development" | "dev" | "local" => Ok(RuntimeEnvironment::Development),
        "production" | "prod" => Ok(RuntimeEnvironment::Production),
        _ => Err("SAFEHEAP_ENV must be development or production".to_string()),
    }
}

fn demo_mutations_enabled(
    environment: RuntimeEnvironment,
    value: Option<&str>,
) -> Result<bool, String> {
    let default = matches!(environment, RuntimeEnvironment::Development);
    parse_bool("SAFEHEAP_ENABLE_DEMO_MUTATIONS", value, default)
}

fn parse_u64(name: &str, value: Option<&str>, default: u64) -> Result<u64, String> {
    match value {
        None => Ok(default),
        Some(value) => value
            .trim()
            .parse::<u64>()
            .map_err(|_| format!("{name} must be a positive whole number")),
    }
}

fn parse_csv(value: Option<&str>) -> Vec<String> {
    value
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .collect()
}

fn parse_scopes(value: Option<&str>) -> Vec<String> {
    value
        .unwrap_or("email profile")
        .split(|ch: char| ch.is_whitespace() || ch == ',')
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .collect()
}

fn parse_auth_store_mode(
    value: Option<&str>,
    mongodb_uri: Option<&str>,
    environment: RuntimeEnvironment,
) -> Result<AuthStoreMode, String> {
    match value.map(str::trim).filter(|value| !value.is_empty()) {
        Some("mongodb") => Ok(AuthStoreMode::MongoDb),
        Some("memory") => Ok(AuthStoreMode::Memory),
        Some(_) => Err("SAFEHEAP_AUTH_STORE must be mongodb or memory".to_string()),
        None if mongodb_uri.is_some() => Ok(AuthStoreMode::MongoDb),
        None if environment == RuntimeEnvironment::Development => Ok(AuthStoreMode::Memory),
        None => Ok(AuthStoreMode::MongoDb),
    }
}

fn normalized_origin(value: &str) -> Option<String> {
    let parsed = Url::parse(value.trim()).ok()?;
    let origin = parsed.origin();
    if parsed.origin().ascii_serialization() == "null" || parsed.path() != "/" {
        return None;
    }
    Some(origin.ascii_serialization())
}

fn parse_allowed_origins(value: Option<&str>) -> Vec<String> {
    parse_csv(value)
        .into_iter()
        .filter_map(|origin| match normalized_origin(&origin) {
            Some(origin) => Some(origin),
            None => {
                tracing::warn!(origin, "ignoring invalid allowed origin");
                None
            }
        })
        .collect()
}

impl RuntimeConfig {
    fn from_env() -> Result<Self, String> {
        let environment = parse_environment(std::env::var("SAFEHEAP_ENV").ok().as_deref())?;
        let require_mongodb = parse_bool(
            "SAFEHEAP_REQUIRE_MONGODB",
            std::env::var("SAFEHEAP_REQUIRE_MONGODB").ok().as_deref(),
            false,
        )?;
        let demo_mutations_enabled = demo_mutations_enabled(
            environment,
            std::env::var("SAFEHEAP_ENABLE_DEMO_MUTATIONS")
                .ok()
                .as_deref(),
        )?;
        let session_ttl_secs = parse_u64(
            "SAFEHEAP_SESSION_TTL_SECS",
            std::env::var("SAFEHEAP_SESSION_TTL_SECS").ok().as_deref(),
            86_400,
        )?;
        let gateway_online_window_secs = parse_u64(
            "SAFEHEAP_GATEWAY_ONLINE_WINDOW_SECS",
            std::env::var("SAFEHEAP_GATEWAY_ONLINE_WINDOW_SECS")
                .ok()
                .as_deref(),
            300,
        )?;
        let mongodb_uri = env_non_empty("MONGODB_URI");
        let auth_store_mode = parse_auth_store_mode(
            env_non_empty("SAFEHEAP_AUTH_STORE").as_deref(),
            mongodb_uri.as_deref(),
            environment,
        )?;
        let mut allowed_origins =
            parse_allowed_origins(std::env::var("SAFEHEAP_ALLOWED_ORIGINS").ok().as_deref());
        if let Some(origin) = env_non_empty("SAFEHEAP_PUBLIC_ORIGIN")
            .as_deref()
            .and_then(normalized_origin)
        {
            allowed_origins.push(origin);
        }
        allowed_origins.sort();
        allowed_origins.dedup();
        let config = Self {
            environment,
            require_mongodb,
            mongodb_uri,
            mongodb_database: env_non_empty("MONGODB_DATABASE")
                .unwrap_or_else(|| "safeheap".to_string()),
            auth_store_mode,
            ingest_token: env_non_empty("SAFEHEAP_INGEST_TOKEN"),
            admin_token: env_non_empty("SAFEHEAP_ADMIN_TOKEN"),
            allow_shared_ingest_fallback: parse_bool(
                "SAFEHEAP_ALLOW_SHARED_INGEST_FALLBACK",
                std::env::var("SAFEHEAP_ALLOW_SHARED_INGEST_FALLBACK")
                    .ok()
                    .as_deref(),
                false,
            )?,
            demo_mutations_enabled,
            oidc_issuer: env_non_empty("SAFEHEAP_OIDC_ISSUER"),
            oidc_client_id: env_non_empty("SAFEHEAP_OIDC_CLIENT_ID"),
            oidc_client_secret: env_non_empty("SAFEHEAP_OIDC_CLIENT_SECRET"),
            oidc_redirect_uri: env_non_empty("SAFEHEAP_OIDC_REDIRECT_URI"),
            oidc_scopes: parse_scopes(std::env::var("SAFEHEAP_OIDC_SCOPES").ok().as_deref()),
            allowed_origins,
            session_ttl_secs,
            gateway_online_window_secs,
        };
        config.validate()?;
        Ok(config)
    }

    fn validate(&self) -> Result<(), String> {
        if self.session_ttl_secs == 0 || self.session_ttl_secs > 604_800 {
            return Err("SAFEHEAP_SESSION_TTL_SECS must be between 1 and 604800".to_string());
        }
        if self.gateway_online_window_secs == 0 || self.gateway_online_window_secs > 86_400 {
            return Err(
                "SAFEHEAP_GATEWAY_ONLINE_WINDOW_SECS must be between 1 and 86400".to_string(),
            );
        }
        for origin in &self.allowed_origins {
            if normalized_origin(origin).as_deref() != Some(origin.as_str()) {
                return Err(format!("invalid allowed origin: {origin}"));
            }
        }
        if self.allow_shared_ingest_fallback && self.ingest_token.is_none() {
            return Err(
                "SAFEHEAP_ALLOW_SHARED_INGEST_FALLBACK requires SAFEHEAP_INGEST_TOKEN".to_string(),
            );
        }

        let oidc_fields = [
            ("SAFEHEAP_OIDC_ISSUER", self.oidc_issuer.as_deref()),
            ("SAFEHEAP_OIDC_CLIENT_ID", self.oidc_client_id.as_deref()),
            (
                "SAFEHEAP_OIDC_REDIRECT_URI",
                self.oidc_redirect_uri.as_deref(),
            ),
        ];
        if oidc_fields.iter().any(|(_, value)| value.is_some())
            && oidc_fields.iter().any(|(_, value)| value.is_none())
        {
            return Err(
                "OIDC login requires SAFEHEAP_OIDC_ISSUER, SAFEHEAP_OIDC_CLIENT_ID, and SAFEHEAP_OIDC_REDIRECT_URI together"
                    .to_string(),
            );
        }
        if self.oidc_issuer.is_some() {
            if self.oidc_scopes.is_empty() {
                return Err("SAFEHEAP_OIDC_SCOPES must not be empty".to_string());
            }
            let issuer = self.oidc_issuer.as_deref().unwrap_or_default();
            IssuerUrl::new(issuer.to_string())
                .map_err(|_| "SAFEHEAP_OIDC_ISSUER must be a valid URL".to_string())?;
            let redirect = self.oidc_redirect_uri.as_deref().unwrap_or_default();
            let redirect = Url::parse(redirect)
                .map_err(|_| "SAFEHEAP_OIDC_REDIRECT_URI must be a valid URL".to_string())?;
            if self.environment == RuntimeEnvironment::Production
                && (issuer.starts_with("http://") || !matches!(redirect.scheme(), "https"))
            {
                return Err("OIDC issuer and redirect URI must use HTTPS in production".to_string());
            }
        }

        if self.environment == RuntimeEnvironment::Production
            && self.auth_store_mode != AuthStoreMode::MongoDb
        {
            return Err("SAFEHEAP_AUTH_STORE=memory is not allowed in production".to_string());
        }
        if self.auth_store_mode == AuthStoreMode::MongoDb && self.mongodb_uri.is_none() {
            return Err("SAFEHEAP_AUTH_STORE=mongodb requires MONGODB_URI".to_string());
        }

        if self.environment != RuntimeEnvironment::Production {
            return Ok(());
        }
        if !self.require_mongodb {
            return Err("SAFEHEAP_REQUIRE_MONGODB must be true in production".to_string());
        }
        if self.mongodb_uri.is_none() {
            return Err("MONGODB_URI is required in production".to_string());
        }
        if self.ingest_token.is_none() {
            return Err("SAFEHEAP_INGEST_TOKEN is required in production".to_string());
        }
        Ok(())
    }
}

const SESSION_COOKIE: &str = "safeheap_session";
const CSRF_COOKIE: &str = "safeheap_csrf";
const CUSTOMER_ID_HEADERS: [&str; 2] = ["x-safeheap-customer-id", "x-safeheap-tenant-id"];
const GATEWAY_TOKEN_HEADER: &str = "x-safeheap-gateway-token";
const PENDING_AUTH_TTL_SECS: i64 = 600;
const RETURN_TO_MAX_LEN: usize = 512;

#[derive(Clone)]
struct OidcConfig {
    redirect_uri: String,
    scopes: Vec<String>,
}

type AuthClient = CoreClient<
    EndpointSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointMaybeSet,
    EndpointMaybeSet,
>;

#[derive(Clone)]
struct OidcRuntime {
    config: OidcConfig,
    client: AuthClient,
    http_client: oidc_reqwest::Client,
}

#[derive(Clone, Default)]
struct MemoryAuthStore {
    sessions: Arc<Mutex<HashMap<String, SessionRecord>>>,
    pending_auth: Arc<Mutex<HashMap<String, PendingAuth>>>,
    memberships: Arc<Mutex<Vec<CustomerMembership>>>,
}

#[derive(Clone)]
enum AuthStore {
    MongoDb,
    Memory(MemoryAuthStore),
}

#[derive(Clone)]
struct MemoryReading {
    tenant_id: TenantId,
    batch_id: String,
    node_id: String,
    seq: u64,
    telemetry: SensorTelemetry,
    received_at_ms: i64,
}

impl MemoryReading {
    fn history_row(&self) -> data::HistoryReading {
        data::HistoryReading {
            node_id: self.node_id.clone(),
            // Customer readings are stored under the hardware ID, so the
            // series key is already the device the hub reports.
            device_id: Some(self.node_id.clone()),
            seq: self.seq,
            received_at_ms: self.received_at_ms,
            captured_at_ms: self.telemetry.captured_at_epoch_ms,
            moisture_wet_basis_pct: self.telemetry.moisture_wet_basis_pct,
            temperature_c: self.telemetry.temperature_c,
            risk_level: self.telemetry.risk_level.map(heap::risk_level_label),
        }
    }
}

#[derive(Default)]
struct MemoryCustomerData {
    batches: HashMap<String, CustomerBatchRecord>,
    spheres: HashMap<String, CustomerSphereRecord>,
    gateways: HashMap<String, CustomerGatewayRecord>,
    readings: HashMap<String, MemoryReading>,
}

#[derive(Clone, Default)]
struct MemoryCustomerStore {
    data: Arc<Mutex<MemoryCustomerData>>,
}

#[derive(Clone)]
enum CustomerStore {
    MongoDb(MongoStore),
    Memory(MemoryCustomerStore),
}

impl CustomerStore {
    fn lock_error() -> ApiError {
        error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "customer storage lock poisoned",
        )
    }

    fn mongo_error(operation: &str) -> ApiError {
        tracing::error!(operation = operation, "MongoDB customer operation failed");
        error(
            StatusCode::SERVICE_UNAVAILABLE,
            "customer storage is temporarily unavailable",
        )
    }

    async fn tenantless_counts(&self) -> Result<(usize, usize, usize), ApiError> {
        match self {
            Self::MongoDb(database) => database
                .tenantless_counts()
                .await
                .map_err(|_| Self::mongo_error("tenant migration report")),
            Self::Memory(store) => {
                let data = store.data.lock().map_err(|_| Self::lock_error())?;
                Ok((
                    data.batches
                        .values()
                        .filter(|batch| batch.tenant_id.is_none())
                        .count(),
                    data.spheres
                        .values()
                        .filter(|sphere| sphere.tenant_id.is_none())
                        .count(),
                    0,
                ))
            }
        }
    }

    async fn create_customer_batch(
        &self,
        tenant_id: &TenantId,
        batch: &CustomerBatchRecord,
    ) -> Result<(), ApiError> {
        if batch.tenant_id.as_ref() != Some(tenant_id) {
            return Err(error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "batch tenant context is invalid",
            ));
        }
        match self {
            Self::MongoDb(database) => database
                .create_customer_batch_for_tenant(tenant_id, batch)
                .await
                .map_err(|_| Self::mongo_error("batch create")),
            Self::Memory(store) => {
                let mut data = store.data.lock().map_err(|_| Self::lock_error())?;
                if data.batches.contains_key(&batch.id) {
                    return Err(error(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "could not create batch; the batch ID may already exist",
                    ));
                }
                data.batches.insert(batch.id.clone(), batch.clone());
                Ok(())
            }
        }
    }

    async fn customer_batch(
        &self,
        tenant_id: &TenantId,
        batch_id: &str,
    ) -> Result<Option<CustomerBatchRecord>, ApiError> {
        match self {
            Self::MongoDb(database) => database
                .customer_batch_for_tenant(tenant_id, batch_id)
                .await
                .map_err(|_| Self::mongo_error("batch read")),
            Self::Memory(store) => {
                let data = store.data.lock().map_err(|_| Self::lock_error())?;
                Ok(data
                    .batches
                    .get(batch_id)
                    .filter(|batch| batch.tenant_id.as_ref() == Some(tenant_id))
                    .cloned())
            }
        }
    }

    async fn customer_batch_any(
        &self,
        batch_id: &str,
    ) -> Result<Option<CustomerBatchRecord>, ApiError> {
        match self {
            Self::MongoDb(database) => database
                .customer_batch(batch_id)
                .await
                .map_err(|_| Self::mongo_error("batch lookup")),
            Self::Memory(store) => {
                let data = store.data.lock().map_err(|_| Self::lock_error())?;
                Ok(data.batches.get(batch_id).cloned())
            }
        }
    }

    async fn customer_batches(
        &self,
        tenant_id: &TenantId,
    ) -> Result<Vec<CustomerBatchRecord>, ApiError> {
        match self {
            Self::MongoDb(database) => database
                .customer_batches_for_tenant(tenant_id)
                .await
                .map_err(|_| Self::mongo_error("batch list")),
            Self::Memory(store) => {
                let data = store.data.lock().map_err(|_| Self::lock_error())?;
                Ok(data
                    .batches
                    .values()
                    .filter(|batch| batch.tenant_id.as_ref() == Some(tenant_id))
                    .cloned()
                    .collect())
            }
        }
    }

    async fn customer_spheres(
        &self,
        tenant_id: &TenantId,
        batch_id: &str,
    ) -> Result<Vec<CustomerSphereRecord>, ApiError> {
        match self {
            Self::MongoDb(database) => database
                .customer_spheres_for_tenant(tenant_id, batch_id)
                .await
                .map_err(|_| Self::mongo_error("sphere list")),
            Self::Memory(store) => {
                let data = store.data.lock().map_err(|_| Self::lock_error())?;
                Ok(data
                    .spheres
                    .values()
                    .filter(|sphere| {
                        sphere.batch_id == batch_id && sphere.tenant_id.as_ref() == Some(tenant_id)
                    })
                    .cloned()
                    .collect())
            }
        }
    }

    async fn customer_spheres_any(
        &self,
        batch_id: &str,
    ) -> Result<Vec<CustomerSphereRecord>, ApiError> {
        match self {
            Self::MongoDb(database) => database
                .customer_spheres(batch_id)
                .await
                .map_err(|_| Self::mongo_error("sphere lookup")),
            Self::Memory(store) => {
                let data = store.data.lock().map_err(|_| Self::lock_error())?;
                Ok(data
                    .spheres
                    .values()
                    .filter(|sphere| sphere.batch_id == batch_id)
                    .cloned()
                    .collect())
            }
        }
    }

    /// Spheres registered under one hardware ID in a tenant, across batches.
    async fn customer_spheres_by_hardware(
        &self,
        tenant_id: &TenantId,
        hardware_id: &str,
    ) -> Result<Vec<CustomerSphereRecord>, ApiError> {
        match self {
            Self::MongoDb(database) => database
                .customer_spheres_by_hardware_for_tenant(tenant_id, hardware_id)
                .await
                .map_err(|_| Self::mongo_error("sphere lookup")),
            Self::Memory(store) => {
                let data = store.data.lock().map_err(|_| Self::lock_error())?;
                Ok(data
                    .spheres
                    .values()
                    .filter(|sphere| {
                        sphere.hardware_id == hardware_id
                            && sphere.tenant_id.as_ref() == Some(tenant_id)
                    })
                    .cloned()
                    .collect())
            }
        }
    }

    async fn register_customer_sphere(
        &self,
        tenant_id: &TenantId,
        sphere: &CustomerSphereRecord,
    ) -> Result<bool, ApiError> {
        if sphere.tenant_id.as_ref() != Some(tenant_id) {
            return Err(error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "sphere tenant context is invalid",
            ));
        }
        match self {
            Self::MongoDb(database) => database
                .register_customer_sphere_for_tenant(tenant_id, sphere)
                .await
                .map_err(|_| Self::mongo_error("sphere registration")),
            Self::Memory(store) => {
                let mut data = store.data.lock().map_err(|_| Self::lock_error())?;
                if data.spheres.contains_key(&sphere.id) {
                    return Ok(false);
                }
                data.spheres.insert(sphere.id.clone(), sphere.clone());
                Ok(true)
            }
        }
    }

    async fn delete_customer_sphere(
        &self,
        tenant_id: &TenantId,
        batch_id: &str,
        hardware_id: &str,
    ) -> Result<bool, ApiError> {
        match self {
            Self::MongoDb(database) => database
                .delete_customer_sphere_for_tenant(tenant_id, batch_id, hardware_id)
                .await
                .map_err(|_| Self::mongo_error("sphere delete")),
            Self::Memory(store) => {
                let mut data = store.data.lock().map_err(|_| Self::lock_error())?;
                let id = format!("{batch_id}:{hardware_id}");
                let owned = data
                    .spheres
                    .get(&id)
                    .is_some_and(|sphere| sphere.tenant_id.as_ref() == Some(tenant_id));
                if owned {
                    data.spheres.remove(&id);
                }
                Ok(owned)
            }
        }
    }

    async fn latest_customer_readings(
        &self,
        tenant_id: &TenantId,
        batch_id: &str,
    ) -> Result<Vec<CustomerReading>, ApiError> {
        match self {
            Self::MongoDb(database) => database
                .latest_customer_readings_for_tenant(tenant_id, batch_id)
                .await
                .map_err(|_| Self::mongo_error("reading query")),
            Self::Memory(store) => {
                let data = store.data.lock().map_err(|_| Self::lock_error())?;
                let mut latest: HashMap<&str, &MemoryReading> = HashMap::new();
                for reading in data.readings.values().filter(|reading| {
                    &reading.tenant_id == tenant_id && reading.batch_id == batch_id
                }) {
                    latest
                        .entry(reading.node_id.as_str())
                        .and_modify(|current| {
                            if (reading.seq, reading.received_at_ms)
                                > (current.seq, current.received_at_ms)
                            {
                                *current = reading;
                            }
                        })
                        .or_insert(reading);
                }
                let mut readings = latest
                    .into_values()
                    .map(|reading| CustomerReading {
                        node_id: reading.node_id.clone(),
                        seq: reading.seq,
                        moisture_wet_basis_pct: reading.telemetry.moisture_wet_basis_pct,
                        temperature_c: reading.telemetry.temperature_c,
                        humidity_pct: reading.telemetry.humidity_pct,
                        risk_level: reading.telemetry.risk_level.map(heap::risk_level_label),
                        risk_index: reading.telemetry.edge_risk_index,
                        captured_at_ms: reading.telemetry.captured_at_epoch_ms,
                        received_at_ms: reading.received_at_ms,
                    })
                    .collect::<Vec<_>>();
                readings.sort_by(|a, b| a.node_id.cmp(&b.node_id));
                Ok(readings)
            }
        }
    }

    /// Stored readings for one customer batch, capped at `limit` rows before
    /// grouping so a long-running batch cannot flood the response.
    async fn customer_reading_history(
        &self,
        tenant_id: &TenantId,
        batch_id: &str,
        limit: usize,
    ) -> Result<Vec<data::HistoryReading>, ApiError> {
        match self {
            Self::MongoDb(database) => database
                .customer_reading_history_for_tenant(tenant_id, batch_id, limit)
                .await
                .map_err(|_| Self::mongo_error("reading history")),
            Self::Memory(store) => {
                let data = store.data.lock().map_err(|_| Self::lock_error())?;
                Ok(data
                    .readings
                    .values()
                    .filter(|reading| {
                        &reading.tenant_id == tenant_id && reading.batch_id == batch_id
                    })
                    .map(MemoryReading::history_row)
                    .collect())
            }
        }
    }

    async fn collect_customer_sphere(
        &self,
        tenant_id: &TenantId,
        sphere_id: &str,
        collected_at_ms: i64,
        source: Option<&str>,
    ) -> Result<bool, ApiError> {
        match self {
            Self::MongoDb(database) => database
                .collect_customer_sphere_for_tenant(tenant_id, sphere_id, collected_at_ms, source)
                .await
                .map_err(|_| Self::mongo_error("sphere collection")),
            Self::Memory(store) => {
                let mut data = store.data.lock().map_err(|_| Self::lock_error())?;
                let Some(sphere) = data
                    .spheres
                    .get_mut(sphere_id)
                    .filter(|sphere| sphere.tenant_id.as_ref() == Some(tenant_id))
                else {
                    return Ok(false);
                };
                sphere.collected_at_ms = Some(collected_at_ms);
                sphere.collection_source = source.map(str::to_string);
                Ok(true)
            }
        }
    }

    async fn mark_reporting(
        &self,
        tenant_id: &TenantId,
        batch_id: &str,
        reports: &[(String, i64)],
    ) -> Result<usize, ApiError> {
        match self {
            Self::MongoDb(database) => database
                .mark_customer_spheres_reporting_for_tenant(tenant_id, batch_id, reports)
                .await
                .map_err(|_| Self::mongo_error("sphere reporting update")),
            Self::Memory(store) => {
                let mut data = store.data.lock().map_err(|_| Self::lock_error())?;
                let mut marked = 0usize;
                for (hardware_id, reported_at_ms) in reports {
                    let sphere_id = format!("{batch_id}:{hardware_id}");
                    if let Some(sphere) = data
                        .spheres
                        .get_mut(&sphere_id)
                        .filter(|sphere| sphere.tenant_id.as_ref() == Some(tenant_id))
                    {
                        if sphere
                            .last_reporting_at_ms
                            .is_none_or(|previous| *reported_at_ms > previous)
                        {
                            sphere.last_reporting_at_ms = Some(*reported_at_ms);
                        }
                        marked += 1;
                    }
                }
                Ok(marked)
            }
        }
    }

    async fn enroll_customer_gateway(
        &self,
        tenant_id: &TenantId,
        gateway: &CustomerGatewayRecord,
    ) -> Result<(), ApiError> {
        if gateway.tenant_id != *tenant_id || gateway.id != gateway.hub_id {
            return Err(error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "gateway tenant context is invalid",
            ));
        }
        match self {
            Self::MongoDb(database) => database
                .enroll_customer_gateway_for_tenant(tenant_id, gateway)
                .await
                .map_err(|err| match err.as_str() {
                    "gateway is already active" => {
                        error(StatusCode::CONFLICT, "gateway hub ID is already enrolled")
                    }
                    _ => Self::mongo_error("gateway enrollment"),
                }),
            Self::Memory(store) => {
                let mut data = store.data.lock().map_err(|_| Self::lock_error())?;
                if data
                    .gateways
                    .get(&gateway.id)
                    .is_some_and(|existing| existing.status == GatewayStatus::Active)
                {
                    return Err(error(
                        StatusCode::CONFLICT,
                        "gateway hub ID is already enrolled",
                    ));
                }
                data.gateways.insert(gateway.id.clone(), gateway.clone());
                Ok(())
            }
        }
    }

    async fn customer_gateway_by_hub(
        &self,
        hub_id: &str,
    ) -> Result<Option<CustomerGatewayRecord>, ApiError> {
        match self {
            Self::MongoDb(database) => database
                .customer_gateway_by_hub(hub_id)
                .await
                .map_err(|_| Self::mongo_error("gateway lookup")),
            Self::Memory(store) => {
                let data = store.data.lock().map_err(|_| Self::lock_error())?;
                Ok(data.gateways.get(hub_id).cloned())
            }
        }
    }

    async fn customer_gateway_by_token_hash(
        &self,
        token_hash: &str,
    ) -> Result<Option<CustomerGatewayRecord>, ApiError> {
        match self {
            Self::MongoDb(database) => database
                .customer_gateway_by_token_hash(token_hash)
                .await
                .map_err(|_| Self::mongo_error("gateway credential lookup")),
            Self::Memory(store) => {
                let data = store.data.lock().map_err(|_| Self::lock_error())?;
                Ok(data
                    .gateways
                    .values()
                    .find(|gateway| gateway.token_hash == token_hash)
                    .cloned())
            }
        }
    }

    async fn revoke_customer_gateway(
        &self,
        tenant_id: &TenantId,
        hub_id: &str,
        revoked_at_ms: i64,
    ) -> Result<bool, ApiError> {
        match self {
            Self::MongoDb(database) => database
                .revoke_customer_gateway_for_tenant(tenant_id, hub_id, revoked_at_ms)
                .await
                .map_err(|_| Self::mongo_error("gateway revoke")),
            Self::Memory(store) => {
                let mut data = store.data.lock().map_err(|_| Self::lock_error())?;
                let Some(gateway) = data
                    .gateways
                    .get_mut(hub_id)
                    .filter(|gateway| gateway.tenant_id == *tenant_id)
                else {
                    return Ok(false);
                };
                if gateway.status != GatewayStatus::Active {
                    return Ok(false);
                }
                gateway.status = GatewayStatus::Revoked;
                gateway.revoked_at_ms = Some(revoked_at_ms);
                Ok(true)
            }
        }
    }

    async fn customer_gateways(
        &self,
        tenant_id: &TenantId,
    ) -> Result<Vec<CustomerGatewayRecord>, ApiError> {
        match self {
            Self::MongoDb(database) => database
                .customer_gateways_for_tenant(tenant_id)
                .await
                .map_err(|_| Self::mongo_error("gateway list")),
            Self::Memory(store) => {
                let data = store.data.lock().map_err(|_| Self::lock_error())?;
                Ok(data
                    .gateways
                    .values()
                    .filter(|gateway| gateway.tenant_id == *tenant_id)
                    .cloned()
                    .collect())
            }
        }
    }

    async fn record_customer_heartbeat(
        &self,
        tenant_id: &TenantId,
        hub_id: &str,
        last_seen_at_ms: i64,
        firmware_version: Option<&str>,
        queue_depth: Option<u32>,
    ) -> Result<bool, ApiError> {
        match self {
            Self::MongoDb(database) => database
                .record_customer_heartbeat(
                    tenant_id,
                    hub_id,
                    last_seen_at_ms,
                    firmware_version,
                    queue_depth,
                )
                .await
                .map_err(|_| Self::mongo_error("gateway heartbeat")),
            Self::Memory(store) => {
                let mut data = store.data.lock().map_err(|_| Self::lock_error())?;
                let Some(gateway) = data.gateways.get_mut(hub_id) else {
                    return Ok(false);
                };
                if gateway.tenant_id != *tenant_id || gateway.status != GatewayStatus::Active {
                    return Ok(false);
                }
                gateway.last_seen_at_ms = Some(last_seen_at_ms);
                if let Some(version) = firmware_version {
                    gateway.firmware_version = Some(version.to_string());
                }
                gateway.queue_depth = queue_depth;
                Ok(true)
            }
        }
    }

    async fn deploy_customer_sphere(
        &self,
        tenant_id: &TenantId,
        sphere_id: &str,
        deployed_at_ms: i64,
    ) -> Result<bool, ApiError> {
        match self {
            Self::MongoDb(database) => database
                .deploy_customer_sphere_for_tenant(tenant_id, sphere_id, deployed_at_ms)
                .await
                .map_err(|_| Self::mongo_error("sphere deployment")),
            Self::Memory(store) => {
                let mut data = store.data.lock().map_err(|_| Self::lock_error())?;
                let Some(sphere) = data
                    .spheres
                    .get_mut(sphere_id)
                    .filter(|sphere| sphere.tenant_id.as_ref() == Some(tenant_id))
                else {
                    return Ok(false);
                };
                sphere.deployed_at_ms = Some(deployed_at_ms);
                Ok(true)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn store_customer_reading(
        &self,
        tenant_id: &TenantId,
        batch_id: &str,
        node_id: &str,
        device_id: &str,
        boot_id: Option<&str>,
        seq: u64,
        telemetry: SensorTelemetry,
        received_at_ms: i64,
    ) -> Result<bool, ApiError> {
        match self {
            Self::MongoDb(database) => database
                .store_customer_reading_for_tenant(
                    tenant_id,
                    batch_id,
                    node_id,
                    device_id,
                    boot_id,
                    seq,
                    telemetry,
                    received_at_ms,
                )
                .await
                .map_err(|_| Self::mongo_error("reading store")),
            Self::Memory(store) => {
                let key = format!(
                    "{}:{}",
                    tenant_id.as_str(),
                    reading_dedupe_key(batch_id, device_id, boot_id, seq)
                );
                let mut data = store.data.lock().map_err(|_| Self::lock_error())?;
                let previous = data.readings.insert(
                    key,
                    MemoryReading {
                        tenant_id: tenant_id.clone(),
                        batch_id: batch_id.to_string(),
                        node_id: node_id.to_string(),
                        seq,
                        telemetry,
                        received_at_ms,
                    },
                );
                Ok(previous.is_none())
            }
        }
    }
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CustomerReading {
    pub node_id: String,
    pub seq: u64,
    pub moisture_wet_basis_pct: Option<f64>,
    pub temperature_c: Option<f64>,
    pub humidity_pct: Option<f64>,
    pub risk_level: Option<String>,
    /// Hub risk index, kept so a projected batch can report the same one
    /// number the fixed demo batch reports.
    pub risk_index: Option<f64>,
    pub captured_at_ms: Option<i64>,
    pub received_at_ms: i64,
}

#[derive(Clone)]
struct CustomerContext {
    membership: CustomerMembership,
    /// False for the signed-out open demo workspace, where there is no session
    /// to attribute the write to.
    signed_in: bool,
}

impl CustomerContext {
    fn tenant_id(&self) -> &TenantId {
        &self.membership.customer_id
    }
}

async fn build_oidc_runtime(
    issuer: &str,
    client_id: &str,
    client_secret: Option<&str>,
    redirect_uri: &str,
    scopes: Vec<String>,
) -> Result<OidcRuntime, String> {
    let http_client = oidc_reqwest::ClientBuilder::new()
        .redirect(oidc_reqwest::redirect::Policy::none())
        .build()
        .map_err(|err| format!("could not create OIDC HTTP client: {err}"))?;
    let issuer_url = IssuerUrl::new(issuer.to_string())
        .map_err(|_| "SAFEHEAP_OIDC_ISSUER must be a valid URL".to_string())?;
    let provider_metadata = CoreProviderMetadata::discover_async(issuer_url, &http_client)
        .await
        .map_err(|err| format!("OIDC discovery failed: {err}"))?;
    let client = CoreClient::from_provider_metadata(
        provider_metadata,
        ClientId::new(client_id.to_string()),
        client_secret.map(|secret| ClientSecret::new(secret.to_string())),
    )
    .set_redirect_uri(
        RedirectUrl::new(redirect_uri.to_string())
            .map_err(|_| "SAFEHEAP_OIDC_REDIRECT_URI must be a valid URL".to_string())?,
    );
    Ok(OidcRuntime {
        config: OidcConfig {
            redirect_uri: redirect_uri.to_string(),
            scopes,
        },
        client,
        http_client,
    })
}

#[derive(Clone)]
struct AppState {
    seen: Arc<Mutex<HashSet<String>>>,
    closed: Arc<Mutex<HashMap<String, String>>>,
    heap: Arc<Mutex<HeapRuntime>>,
    /// Packets forwarded from a hub's USB serial bridge. Process-local: the
    /// durable copy is the hub's authenticated ingest upload.
    live: Arc<Mutex<live::LiveYard>>,
    /// Signs the stored-row digest so the process record can be verified
    /// offline against the JWK carried in its token.
    signer: certificate::RecordSigner,
    persist_gate: Arc<tokio::sync::Mutex<()>>,
    state_path: Arc<PathBuf>,
    mongo: Option<MongoStore>,
    customer_store: CustomerStore,
    environment: RuntimeEnvironment,
    ingest_token: Option<String>,
    admin_token: Option<String>,
    allow_shared_ingest_fallback: bool,
    demo_mutations_enabled: bool,
    allowed_origins: Vec<String>,
    session_ttl_secs: u64,
    gateway_online_window_secs: u64,
    /// Tenant used by a signed-in account that has no admin-provisioned
    /// membership, so hardware setup never needs a provisioning step.
    open_tenant: TenantId,
    oidc: Option<OidcRuntime>,
    auth_store: AuthStore,
}

impl AppState {
    async fn new(config: RuntimeConfig) -> Result<Self, String> {
        config.validate()?;
        let RuntimeConfig {
            environment,
            require_mongodb,
            mongodb_uri,
            mongodb_database,
            auth_store_mode,
            ingest_token,
            admin_token,
            allow_shared_ingest_fallback,
            demo_mutations_enabled,
            oidc_issuer,
            oidc_client_id,
            oidc_client_secret,
            oidc_redirect_uri,
            oidc_scopes,
            allowed_origins,
            session_ttl_secs,
            gateway_online_window_secs,
        } = config;
        let oidc = match (oidc_issuer, oidc_client_id, oidc_redirect_uri) {
            (Some(issuer), Some(client_id), Some(redirect_uri)) => Some(
                build_oidc_runtime(
                    &issuer,
                    &client_id,
                    oidc_client_secret.as_deref(),
                    &redirect_uri,
                    oidc_scopes,
                )
                .await?,
            ),
            _ => None,
        };
        let mongo = match mongodb_uri {
            Some(uri) => Some(MongoStore::connect(&uri, &mongodb_database).await?),
            None if require_mongodb => {
                return Err("SAFEHEAP_REQUIRE_MONGODB is true but MONGODB_URI is missing".into());
            }
            None => None,
        };
        let auth_store = match auth_store_mode {
            AuthStoreMode::MongoDb => {
                let database = mongo
                    .as_ref()
                    .ok_or_else(|| "MongoDB auth storage requires MONGODB_URI".to_string())?;
                database
                    .ensure_auth_indexes()
                    .await
                    .map_err(|err| format!("could not initialize MongoDB auth storage: {err}"))?;
                AuthStore::MongoDb
            }
            AuthStoreMode::Memory => AuthStore::Memory(MemoryAuthStore::default()),
        };
        if let Some(database) = &mongo {
            database
                .ensure_customer_indexes()
                .await
                .map_err(|err| format!("could not initialize MongoDB customer storage: {err}"))?;
        }
        let customer_store = match &mongo {
            Some(database) => CustomerStore::MongoDb(database.clone()),
            None => CustomerStore::Memory(MemoryCustomerStore::default()),
        };

        let state_path = Arc::new(store::default_path());
        let runtime = if let Some(database) = &mongo {
            let mut runtime = database.load_heap(BATCH_ID).await?.unwrap_or_default();
            database.load_readings(BATCH_ID, &mut runtime).await?;
            runtime.prune_unknown();
            tracing::info!(
                readings = runtime.readings.len(),
                collected = runtime.collected.len(),
                "restored heap state from MongoDB"
            );
            runtime
        } else {
            match store::load(&state_path) {
                Some(runtime) => {
                    tracing::info!(
                        path = %state_path.display(),
                        readings = runtime.readings.len(),
                        collected = runtime.collected.len(),
                        "restored heap state from local JSON"
                    );
                    runtime
                }
                None => HeapRuntime::default(),
            }
        };

        let open_tenant = env_non_empty("SAFEHEAP_OPEN_TENANT")
            .and_then(|value| TenantId::parse(value.as_str()).ok())
            .unwrap_or_else(|| TenantId::parse("customer-a").expect("valid open workspace id"));
        Ok(Self {
            seen: Arc::new(Mutex::new(HashSet::new())),
            closed: Arc::new(Mutex::new(HashMap::new())),
            heap: Arc::new(Mutex::new(runtime)),
            live: Arc::new(Mutex::new(live::LiveYard::default())),
            signer: certificate::RecordSigner::from_env(),
            persist_gate: Arc::new(tokio::sync::Mutex::new(())),
            state_path,
            mongo,
            customer_store,
            environment,
            ingest_token,
            admin_token,
            allow_shared_ingest_fallback,
            demo_mutations_enabled,
            allowed_origins,
            session_ttl_secs,
            gateway_online_window_secs,
            open_tenant,
            oidc,
            auth_store,
        })
    }

    fn ingest_authorized(&self, headers: &HeaderMap) -> bool {
        ingest_authorized_with(headers, self.ingest_token.as_deref())
    }

    fn shared_ingest_fallback_authorized(&self, headers: &HeaderMap) -> bool {
        self.allow_shared_ingest_fallback && self.ingest_authorized(headers)
    }

    fn admin_authorized(&self, headers: &HeaderMap) -> bool {
        admin_authorized_with(headers, self.admin_token.as_deref())
    }

    async fn upsert_customer_membership(
        &self,
        membership: &CustomerMembership,
    ) -> Result<(), ApiError> {
        match &self.auth_store {
            AuthStore::MongoDb => self
                .mongo_auth()?
                .upsert_customer_membership(membership)
                .await
                .map_err(|err| self.auth_storage_error(&err)),
            AuthStore::Memory(store) => {
                let mut memberships = store.memberships.lock().map_err(|_| {
                    error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "customer membership lock poisoned",
                    )
                })?;
                memberships.retain(|existing| {
                    existing.issuer != membership.issuer
                        || existing.oidc_sub != membership.oidc_sub
                        || existing.customer_id != membership.customer_id
                });
                memberships.push(membership.clone());
                Ok(())
            }
        }
    }

    async fn customer_memberships_for_identity(
        &self,
        issuer: &str,
        oidc_sub: &str,
    ) -> Result<Vec<CustomerMembership>, ApiError> {
        match &self.auth_store {
            AuthStore::MongoDb => self
                .mongo_auth()?
                .customer_memberships_for_identity(issuer, oidc_sub)
                .await
                .map_err(|err| self.auth_storage_error(&err)),
            AuthStore::Memory(store) => Ok(store
                .memberships
                .lock()
                .map_err(|_| {
                    error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "customer membership lock poisoned",
                    )
                })?
                .iter()
                .filter(|membership| membership.issuer == issuer && membership.oidc_sub == oidc_sub)
                .cloned()
                .collect()),
        }
    }

    async fn active_customer_memberships(
        &self,
        identity: &SessionIdentity,
    ) -> Result<Vec<CustomerMembership>, ApiError> {
        let memberships = self
            .customer_memberships_for_identity(&identity.issuer, &identity.oidc_sub)
            .await?;
        Ok(
            active_memberships_for_identity(&memberships, &identity.issuer, &identity.oidc_sub)
                .into_iter()
                .cloned()
                .collect(),
        )
    }

    fn requested_customer_id(&self, headers: &HeaderMap) -> Result<Option<TenantId>, ApiError> {
        let mut values = Vec::new();
        for name in CUSTOMER_ID_HEADERS {
            for value in headers.get_all(name).iter() {
                let value = value
                    .to_str()
                    .map_err(|_| error(StatusCode::BAD_REQUEST, "customer selection is invalid"))?
                    .trim();
                if !value.is_empty() {
                    values.push(value);
                }
            }
        }
        if values.len() > 1 && !values.iter().all(|value| *value == values[0]) {
            return Err(error(
                StatusCode::BAD_REQUEST,
                "customer selection headers disagree",
            ));
        }
        match values.first() {
            None => Ok(None),
            Some(value) => TenantId::parse(value)
                .map(Some)
                .map_err(|_| error(StatusCode::BAD_REQUEST, "customer selection is invalid")),
        }
    }

    async fn customer_context(&self, headers: &HeaderMap) -> Result<CustomerContext, ApiError> {
        let requested = self.requested_customer_id(headers)?;
        let Some(identity) = self.session_identity(headers).await? else {
            // Signed-out visitors register hardware in the open demo workspace:
            // a hackathon venue should not need an account to put a sphere on
            // the yard. The flag is the only thing keeping this from being an
            // open write path, so it stays off outside a demo deployment.
            if !self.demo_mutations_enabled {
                return Err(error(StatusCode::UNAUTHORIZED, "authentication required"));
            }
            if requested
                .as_ref()
                .is_some_and(|customer_id| customer_id != &self.open_tenant)
            {
                return Err(error(
                    StatusCode::FORBIDDEN,
                    "customer selection is not permitted for this identity",
                ));
            }
            return Ok(CustomerContext {
                membership: CustomerMembership {
                    issuer: "open-workspace".to_string(),
                    oidc_sub: "signed-out".to_string(),
                    customer_id: self.open_tenant.clone(),
                    status: CustomerMembershipStatus::Active,
                    created_at_ms: heap::now_ms(),
                },
                signed_in: false,
            });
        };
        let memberships = self.active_customer_memberships(&identity).await?;
        if memberships.is_empty() {
            // Registering hardware is the point of this workspace, so a
            // signed-in account without an admin-provisioned membership still
            // gets one: the open workspace tenant. Naming a different customer
            // is still refused.
            if requested
                .as_ref()
                .is_some_and(|customer_id| customer_id != &self.open_tenant)
            {
                return Err(error(
                    StatusCode::FORBIDDEN,
                    "customer selection is not permitted for this identity",
                ));
            }
            return Ok(CustomerContext {
                membership: CustomerMembership {
                    issuer: identity.issuer,
                    oidc_sub: identity.oidc_sub,
                    customer_id: self.open_tenant.clone(),
                    status: CustomerMembershipStatus::Active,
                    created_at_ms: heap::now_ms(),
                },
                signed_in: true,
            });
        }
        let membership = match requested {
            Some(customer_id) => memberships
                .into_iter()
                .find(|membership| membership.customer_id == customer_id)
                .ok_or_else(|| {
                    error(
                        StatusCode::FORBIDDEN,
                        "customer selection is not permitted for this identity",
                    )
                })?,
            None if memberships.len() == 1 => memberships.into_iter().next().unwrap(),
            None => {
                return Err(error(
                    StatusCode::BAD_REQUEST,
                    "customer selection is required for this identity",
                ));
            }
        };
        Ok(CustomerContext {
            membership,
            signed_in: true,
        })
    }

    /// Authorizes a customer write. A signed-in browser still has to echo the
    /// CSRF cookie; the signed-out open workspace has no cookie to echo, so it
    /// is held to a strict same-origin Origin instead, which a cross-site form
    /// cannot forge.
    async fn customer_write_context(
        &self,
        headers: &HeaderMap,
    ) -> Result<CustomerContext, ApiError> {
        let context = self.customer_context(headers).await?;
        let authorized = if context.signed_in {
            csrf_authorized_with(headers, self.environment, &self.allowed_origins)
        } else {
            strict_origin_ok_with(headers, self.environment, &self.allowed_origins)
        };
        if !authorized {
            return Err(error(StatusCode::FORBIDDEN, "CSRF check failed"));
        }
        Ok(context)
    }

    fn mongo_auth(&self) -> Result<&MongoStore, ApiError> {
        self.mongo.as_ref().ok_or_else(|| {
            error(
                StatusCode::SERVICE_UNAVAILABLE,
                "persistent auth storage unavailable",
            )
        })
    }

    fn auth_storage_error(&self, message: &str) -> ApiError {
        tracing::error!(error = message, "auth storage operation failed");
        error(
            StatusCode::SERVICE_UNAVAILABLE,
            "auth storage is temporarily unavailable",
        )
    }

    fn session_expiry(&self) -> Result<i64, ApiError> {
        let ttl_ms = i64::try_from(self.session_ttl_secs)
            .unwrap_or(i64::MAX)
            .checked_mul(1_000)
            .ok_or_else(|| error(StatusCode::INTERNAL_SERVER_ERROR, "session expiry overflow"))?;
        heap::now_ms()
            .checked_add(ttl_ms)
            .ok_or_else(|| error(StatusCode::INTERNAL_SERVER_ERROR, "session expiry overflow"))
    }

    async fn auth_session(&self, token_hash: &str) -> Result<Option<SessionRecord>, ApiError> {
        match &self.auth_store {
            AuthStore::MongoDb => self
                .mongo_auth()?
                .app_session(token_hash)
                .await
                .map_err(|err| self.auth_storage_error(&err)),
            AuthStore::Memory(store) => {
                let sessions = store.sessions.lock().map_err(|_| {
                    error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "session state lock poisoned",
                    )
                })?;
                Ok(sessions.get(token_hash).cloned())
            }
        }
    }

    async fn session_identity(
        &self,
        headers: &HeaderMap,
    ) -> Result<Option<SessionIdentity>, ApiError> {
        let Some(token) = cookie_value(headers, SESSION_COOKIE) else {
            return Ok(None);
        };
        let Some(session) = self.auth_session(&hash_token(token)).await? else {
            return Ok(None);
        };
        if session.revoked || session.expires_at_ms <= heap::now_ms() {
            return Ok(None);
        }
        Ok(Some(session.identity))
    }

    async fn revoke_session(&self, headers: &HeaderMap) -> Result<(), ApiError> {
        let Some(token) = cookie_value(headers, SESSION_COOKIE) else {
            return Ok(());
        };
        let hash = hash_token(token);
        let now = heap::now_ms();
        match &self.auth_store {
            AuthStore::MongoDb => self
                .mongo_auth()?
                .revoke_app_session(&hash, now)
                .await
                .map_err(|err| self.auth_storage_error(&err)),
            AuthStore::Memory(store) => {
                let mut sessions = store.sessions.lock().map_err(|_| {
                    error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "session state lock poisoned",
                    )
                })?;
                if let Some(session) = sessions.get_mut(&hash) {
                    session.revoked = true;
                    session.expires_at_ms = session.expires_at_ms.min(now);
                }
                Ok(())
            }
        }
    }

    async fn create_session(
        &self,
        identity: SessionIdentity,
    ) -> Result<(String, String), ApiError> {
        let session_token = random_token();
        let csrf_token = random_token();
        let hash = hash_token(&session_token);
        let expires_at_ms = self.session_expiry()?;
        match &self.auth_store {
            AuthStore::MongoDb => self
                .mongo_auth()?
                .insert_app_session(&hash, &identity, expires_at_ms)
                .await
                .map_err(|err| self.auth_storage_error(&err))?,
            AuthStore::Memory(store) => {
                let mut sessions = store.sessions.lock().map_err(|_| {
                    error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "session state lock poisoned",
                    )
                })?;
                sessions.retain(|_, session| {
                    session.expires_at_ms > heap::now_ms() && !session.revoked
                });
                sessions.insert(
                    hash,
                    SessionRecord {
                        identity,
                        expires_at_ms,
                        revoked: false,
                    },
                );
            }
        }
        Ok((session_token, csrf_token))
    }

    async fn store_pending_auth(
        &self,
        state_value: &str,
        pending: &PendingAuth,
    ) -> Result<(), ApiError> {
        match &self.auth_store {
            AuthStore::MongoDb => self
                .mongo_auth()?
                .insert_pending_auth(state_value, pending, pending.expires_at_ms)
                .await
                .map_err(|err| self.auth_storage_error(&err)),
            AuthStore::Memory(store) => {
                let mut pending_auth = store.pending_auth.lock().map_err(|_| {
                    error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "auth state lock poisoned",
                    )
                })?;
                let now = heap::now_ms();
                pending_auth.retain(|_, value| value.expires_at_ms > now);
                pending_auth.insert(state_value.to_string(), pending.clone());
                Ok(())
            }
        }
    }

    async fn consume_pending_auth(
        &self,
        state_value: &str,
    ) -> Result<Option<PendingAuth>, ApiError> {
        match &self.auth_store {
            AuthStore::MongoDb => self
                .mongo_auth()?
                .consume_pending_auth(state_value, heap::now_ms())
                .await
                .map_err(|err| self.auth_storage_error(&err)),
            AuthStore::Memory(store) => {
                let mut pending = store.pending_auth.lock().map_err(|_| {
                    error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "auth state lock poisoned",
                    )
                })?;
                Ok(pending.remove(state_value))
            }
        }
    }

    #[cfg(test)]
    async fn pending_auth_for_test(
        &self,
        state_value: &str,
    ) -> Result<Option<PendingAuth>, ApiError> {
        match &self.auth_store {
            AuthStore::MongoDb => self
                .mongo_auth()?
                .find_pending_auth(state_value)
                .await
                .map_err(|err| self.auth_storage_error(&err)),
            AuthStore::Memory(store) => Ok(store
                .pending_auth
                .lock()
                .map_err(|_| {
                    error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "auth state lock poisoned",
                    )
                })?
                .get(state_value)
                .cloned()),
        }
    }

    #[cfg(test)]
    async fn expire_session_for_test(
        &self,
        token_hash: &str,
        expires_at_ms: i64,
    ) -> Result<(), ApiError> {
        match &self.auth_store {
            AuthStore::MongoDb => self
                .mongo_auth()?
                .set_app_session_expiry(token_hash, expires_at_ms)
                .await
                .map_err(|err| self.auth_storage_error(&err)),
            AuthStore::Memory(store) => {
                let mut sessions = store.sessions.lock().map_err(|_| {
                    error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "session state lock poisoned",
                    )
                })?;
                if let Some(session) = sessions.get_mut(token_hash) {
                    session.expires_at_ms = expires_at_ms;
                }
                Ok(())
            }
        }
    }

    #[cfg(test)]
    async fn expire_pending_auth_for_test(
        &self,
        state_value: &str,
        expires_at_ms: i64,
    ) -> Result<(), ApiError> {
        match &self.auth_store {
            AuthStore::MongoDb => self
                .mongo_auth()?
                .set_pending_auth_expiry(state_value, expires_at_ms)
                .await
                .map_err(|err| self.auth_storage_error(&err)),
            AuthStore::Memory(store) => {
                let mut pending_auth = store.pending_auth.lock().map_err(|_| {
                    error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "auth state lock poisoned",
                    )
                })?;
                if let Some(pending) = pending_auth.get_mut(state_value) {
                    pending.expires_at_ms = expires_at_ms;
                }
                Ok(())
            }
        }
    }

    fn heap(&self) -> Result<std::sync::MutexGuard<'_, HeapRuntime>, ApiError> {
        self.heap.lock().map_err(|_| {
            error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "heap state lock poisoned",
            )
        })
    }

    fn live(&self) -> Result<std::sync::MutexGuard<'_, live::LiveYard>, ApiError> {
        self.live
            .lock()
            .map_err(|_| error(StatusCode::INTERNAL_SERVER_ERROR, "live yard lock poisoned"))
    }

    /// Keep a local recovery copy and write the active heap state to Atlas.
    async fn persist(&self) -> Result<(), ApiError> {
        let _serial = self.persist_gate.lock().await;
        // Always persist the newest heap snapshot. A request can wait on this
        // gate after another request has already changed the live heap.
        let snapshot = { self.heap()?.clone() };
        let local_saved = store::save(&self.state_path, &snapshot);
        if !local_saved && self.mongo.is_none() {
            return Err(error(
                StatusCode::SERVICE_UNAVAILABLE,
                "could not save batch state",
            ));
        }
        if let Some(database) = &self.mongo {
            database
                .save_heap(BATCH_ID, &snapshot)
                .await
                .map_err(|err| {
                    tracing::error!(error = %err, "MongoDB state persistence failed");
                    error(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "could not save batch state",
                    )
                })?;
        }
        Ok(())
    }

    fn storage_name(&self) -> &'static str {
        if self.mongo.is_some() {
            "mongodb"
        } else {
            "local-json"
        }
    }

    fn customer_store(&self) -> &CustomerStore {
        &self.customer_store
    }
}

type ApiError = (StatusCode, Json<Value>);

fn error(code: StatusCode, message: impl Into<String>) -> ApiError {
    (code, Json(json!({ "error": message.into() })))
}

#[derive(Deserialize)]
struct BatchQuery {
    mode: Option<Mode>,
    wet: Option<bool>,
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GatewayMeta {
    received_at_epoch_ms: i64,
    #[serde(default)]
    firmware_version: Option<String>,
    #[serde(default)]
    wifi_online: Option<bool>,
    #[serde(default)]
    storage_healthy: Option<bool>,
    #[serde(default)]
    queue_depth: Option<u32>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Snapshot {
    #[serde(alias = "node_id")]
    node_id: String,
    #[serde(default, alias = "slot_id", alias = "position_id")]
    slot_id: Option<String>,
    /// The locked document contract has no sequence counter; a packet without
    /// one falls back to its capture time (or receipt time) in `ingest`.
    #[serde(default)]
    seq: u64,
    #[serde(flatten)]
    telemetry: SensorTelemetry,
}

// Hub payloads may still carry `yardId` and `cropMode`. Both are dropped rather
// than trusted: the tenant comes from the hub credential and the crop mode from
// the stored batch, so a body-supplied value never decides where a reading lands.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BatchIngestRequest {
    #[serde(default = "default_schema_version", alias = "schema_version")]
    schema_version: u32,
    #[serde(alias = "batch_id")]
    batch_id: String,
    #[serde(default, alias = "hub_id")]
    hub_id: Option<String>,
    #[serde(default, alias = "hub_boot_id")]
    hub_boot_id: Option<String>,
    #[serde(default)]
    gateway: Option<GatewayMeta>,
    snapshots: Vec<Snapshot>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SingleIngestRequest {
    #[serde(default = "default_schema_version", alias = "schema_version")]
    schema_version: u32,
    #[serde(alias = "batch_id")]
    batch_id: String,
    #[serde(default, alias = "hub_id")]
    hub_id: Option<String>,
    #[serde(default, alias = "hub_boot_id")]
    hub_boot_id: Option<String>,
    #[serde(default)]
    gateway: Option<GatewayMeta>,
    #[serde(flatten)]
    snapshot: Snapshot,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum IngestPayload {
    Batch(BatchIngestRequest),
    Single(SingleIngestRequest),
}

impl IngestPayload {
    fn into_batch(self) -> BatchIngestRequest {
        match self {
            Self::Batch(payload) => payload,
            Self::Single(payload) => BatchIngestRequest {
                schema_version: payload.schema_version,
                batch_id: payload.batch_id,
                hub_id: payload.hub_id,
                hub_boot_id: payload.hub_boot_id,
                gateway: payload.gateway,
                snapshots: vec![payload.snapshot],
            },
        }
    }
}

async fn health(State(state): State<AppState>) -> Result<Json<Value>, ApiError> {
    if let Some(database) = &state.mongo {
        database.ping().await.map_err(|err| {
            tracing::error!(error = %err, "MongoDB health check failed");
            error(
                StatusCode::SERVICE_UNAVAILABLE,
                "MongoDB Atlas is unavailable",
            )
        })?;
    }
    Ok(Json(json!({
        "status": "ok",
        "service": "safeheap-api",
        "version": env!("CARGO_PKG_VERSION"),
        "storage": state.storage_name(),
        "environment": state.environment.as_str(),
        "demoMutationsEnabled": state.demo_mutations_enabled,
        "oidcEnabled": state.oidc.is_some()
    })))
}

async fn get_batch(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
    Query(query): Query<BatchQuery>,
) -> Result<Json<data::BatchResponse>, ApiError> {
    if id != BATCH_ID {
        // One batch, one yard: a customer batch is projected into the same
        // response shape rather than giving the frontend a second reader.
        return project_customer_batch(&state, &id).await.map(Json);
    }
    let mode = query.mode.unwrap_or_default();
    let wet = query.wet.unwrap_or(false);
    let response = {
        let mut runtime = state.heap()?;
        runtime.record_request(mode, wet);
        let nodes = heap::build_nodes(mode, wet, &runtime);
        let totem = heap::totem(
            &nodes,
            heap::realert_timeout(&runtime),
            runtime.auto_realert_demo,
        );
        let collection = heap::collection_summary(&nodes);
        let gateway = runtime.gateway.clone();
        data::response(mode, nodes, totem, collection, gateway)
    };
    Ok(Json(response))
}

#[derive(Deserialize)]
struct ReadingsQuery {
    /// Points kept per sphere. Bounded so a caller cannot ask for everything.
    limit: Option<usize>,
}

/// Stored readings for one batch, grouped per sphere. The yard draws a
/// selected sphere's trend from this and the exporter writes the same rows as
/// CSV, so both read one server-side source rather than a client-side guess.
async fn get_batch_readings(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
    Query(query): Query<ReadingsQuery>,
) -> Result<Json<data::ReadingHistory>, ApiError> {
    let per_node = query.limit.unwrap_or(40).clamp(1, 200);
    // Cap the raw window before grouping: 4,000 newest rows is well past a
    // useful chart and keeps the query bounded on a busy hub.
    let rows: Vec<data::HistoryReading> = if id == BATCH_ID {
        match &state.mongo {
            Some(database) => database
                .demo_reading_history(&id, 4_000)
                .await
                .map_err(|err| {
                    tracing::error!(error = %err, "MongoDB reading history failed");
                    error(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "could not read sensor history",
                    )
                })?,
            None => {
                let runtime = state.heap()?;
                // The local fallback keeps a bounded ring of received rows, so
                // the trend and the CSV match what this process accepted rather
                // than only the newest value per sphere.
                runtime
                    .history
                    .iter()
                    .map(|reading| data::HistoryReading {
                        node_id: reading.id.clone(),
                        device_id: reading.device_id.clone(),
                        seq: reading.seq,
                        received_at_ms: reading.at_ms,
                        captured_at_ms: reading.captured_at_ms,
                        moisture_wet_basis_pct: reading.moisture,
                        temperature_c: reading.temperature,
                        risk_level: reading.risk_level.map(heap::risk_level_label),
                    })
                    .collect()
            }
        }
    } else {
        let store = state.customer_store();
        store
            .customer_batch_any(&id)
            .await?
            .filter(|batch| batch.tenant_id.as_ref() == Some(&state.open_tenant))
            .ok_or_else(|| error(StatusCode::NOT_FOUND, "batch not found"))?;
        store
            .customer_reading_history(&state.open_tenant, &id, 4_000)
            .await?
    };

    let series = data::reading_history(rows, per_node);
    let digest = data::readings_digest(&id, &series);
    let rows = series.iter().map(|item| item.points.len()).sum::<usize>();
    let signed_record = (rows > 0).then(|| state.signer.sign(&id, &digest, rows, heap::now_ms()));
    Ok(Json(data::ReadingHistory {
        batch_id: id,
        series,
        digest,
        signed_record,
    }))
}

/// Project one customer batch into the yard's single response type.
///
/// Customer records are keyed by hardware ID; the yard is keyed by lattice
/// slot. Registered spheres therefore take slots in registration order and
/// the latest reading is looked up by hardware ID at read time, so nothing is
/// copied or migrated. Public, but scoped to the open workspace tenant: another
/// tenant's batch is indistinguishable from a missing one here.
async fn project_customer_batch(
    state: &AppState,
    id: &str,
) -> Result<data::BatchResponse, ApiError> {
    let store = state.customer_store();
    let batch = store
        .customer_batch_any(id)
        .await?
        .filter(|batch| batch.tenant_id.as_ref() == Some(&state.open_tenant))
        .ok_or_else(|| error(StatusCode::NOT_FOUND, "batch not found"))?;
    let tenant_id = state.open_tenant.clone();
    let mut spheres = store.customer_spheres(&tenant_id, id).await?;
    // Registration order, not storage order, so a reload never moves a sphere
    // to a different lattice slot.
    spheres.sort_by(|left, right| {
        (left.registered_at_ms, left.hardware_id.as_str())
            .cmp(&(right.registered_at_ms, right.hardware_id.as_str()))
    });
    let readings = store.latest_customer_readings(&tenant_id, id).await?;
    let by_device: HashMap<&str, &CustomerReading> = readings
        .iter()
        .map(|reading| (reading.node_id.as_str(), reading))
        .collect();

    let nodes: Vec<SphereNode> = heap::layout()
        .iter()
        .enumerate()
        .map(|(slot, spec)| {
            let sphere = spheres.get(slot);
            let reading =
                sphere.and_then(|sphere| by_device.get(sphere.hardware_id.as_str()).copied());
            projected_node(spec, sphere, reading)
        })
        .collect();

    let mode = batch.crop_mode;
    let deployed = spheres
        .iter()
        .filter(|sphere| sphere.deployed_at_ms.is_some())
        .count();
    let counts = data::BatchCounts {
        planned: batch.planned_spheres as usize,
        assigned: Some(spheres.len()),
        deployed: Some(deployed),
        reporting: nodes.iter().filter(|node| node.detected).count(),
        collected: nodes.iter().filter(|node| node.collected).count(),
        still_to_recover: Some(
            spheres
                .iter()
                .filter(|sphere| {
                    sphere.deployed_at_ms.is_some() && sphere.collected_at_ms.is_none()
                })
                .count(),
        ),
    };
    let reported_risk: Vec<f64> = readings
        .iter()
        .filter_map(|reading| reading.risk_index)
        .filter(|value| value.is_finite())
        .collect();
    let risk = if reported_risk.is_empty() {
        None
    } else {
        let mean = reported_risk.iter().sum::<f64>() / reported_risk.len() as f64;
        Some(mean.round().clamp(0.0, 100.0) as u32)
    };

    // No physical totem or recovery flow is wired to a customer batch yet, so
    // the totem reports the projected readings and never a demo transition.
    let totem = heap::totem(
        &nodes,
        heap::realert_timeout(&HeapRuntime::default()),
        false,
    );
    let collection = heap::collection_summary(&nodes);

    Ok(data::BatchResponse {
        batch: data::Batch {
            id: batch.id.clone(),
            yard: batch.yard.clone(),
            crop: data::band(mode).label.clone(),
            started: format_utc_ms(batch.created_at_ms),
            weight_kg: batch.weight_kg.unwrap_or(0),
            nodes: batch.planned_spheres,
            hash: "Not generated".to_string(),
            calibration: "Not reported by hardware".to_string(),
        },
        zones: data::zones(),
        nodes,
        totem,
        collection,
        counts,
        gateway: projected_gateway(state, &tenant_id).await?,
        mesh: heap::mesh(),
        // No measured history exists for a customer batch yet; an empty series
        // is honest, a synthetic decay curve would not be.
        curve: Vec::new(),
        risk,
        mode: mode.as_str(),
    })
}

fn projected_node(
    spec: &heap::NodeSpec,
    sphere: Option<&CustomerSphereRecord>,
    reading: Option<&CustomerReading>,
) -> SphereNode {
    let offset = heap::offset_m(spec.grid);
    let distance = (offset[0].powi(2) + offset[1].powi(2) + offset[2].powi(2)).sqrt();
    let moisture = reading.and_then(|reading| reading.moisture_wet_basis_pct);
    let risk_level = reading
        .and_then(|reading| reading.risk_level.as_deref())
        .map(risk_level_from_label)
        .unwrap_or(RiskLevel::Unknown);
    let telemetry = sphere.map(|sphere| SensorTelemetry {
        hardware_id: Some(sphere.hardware_id.clone()),
        moisture_wet_basis_pct: moisture,
        temperature_c: reading.and_then(|reading| reading.temperature_c),
        humidity_pct: reading.and_then(|reading| reading.humidity_pct),
        risk_level: (risk_level != RiskLevel::Unknown).then_some(risk_level),
        captured_at_epoch_ms: reading.and_then(|reading| reading.captured_at_ms),
        ..SensorTelemetry::default()
    });
    let collected_at_ms = sphere.and_then(|sphere| sphere.collected_at_ms);
    SphereNode {
        id: spec.id.clone(),
        zone: spec.zone,
        layer: spec.layer,
        grid: spec.grid,
        position: spec.position,
        offset_m: offset,
        distance_m: distance,
        host: spec.grid == heap::HOST_GRID,
        moisture,
        temperature: reading.and_then(|reading| reading.temperature_c),
        telemetry,
        risk_level,
        risk_source: if reading.is_some_and(|reading| reading.risk_level.is_some()) {
            heap::RiskSource::Hub
        } else if moisture.is_some() {
            heap::RiskSource::Legacy
        } else {
            heap::RiskSource::Unknown
        },
        device_id: sphere.map(|sphere| sphere.hardware_id.clone()),
        boot_id: None,
        seq: reading.map(|reading| reading.seq),
        captured_at_ms: reading.and_then(|reading| reading.captured_at_ms),
        received_at_ms: reading.map(|reading| reading.received_at_ms),
        timestamp_quality: None,
        quality_flags: Vec::new(),
        calculation_version: None,
        simulated: false,
        raked: false,
        raked_at_ms: None,
        moisture_at_rake: None,
        detected: reading.is_some(),
        last_seen_ms: reading
            .map(|reading| reading.received_at_ms)
            .or_else(|| sphere.and_then(|sphere| sphere.last_reporting_at_ms)),
        collected: collected_at_ms.is_some(),
        collected_at_ms,
        collection_source: sphere
            .and_then(|sphere| collection_source_from(sphere.collection_source.as_deref())),
    }
}

async fn projected_gateway(
    state: &AppState,
    tenant_id: &TenantId,
) -> Result<GatewayState, ApiError> {
    let gateways = state.customer_store().customer_gateways(tenant_id).await?;
    let latest = gateways
        .iter()
        .filter(|gateway| gateway.status == GatewayStatus::Active)
        .max_by_key(|gateway| gateway.last_seen_at_ms.unwrap_or(i64::MIN));
    Ok(match latest {
        Some(gateway) => GatewayState {
            hub_id: Some(gateway.hub_id.clone()),
            hub_boot_id: None,
            received_at_ms: gateway.last_seen_at_ms,
            firmware_version: gateway.firmware_version.clone(),
            wifi_online: None,
            storage_healthy: None,
            queue_depth: gateway.queue_depth,
        },
        None => GatewayState::default(),
    })
}

fn risk_level_from_label(label: &str) -> RiskLevel {
    match label.trim().to_ascii_uppercase().as_str() {
        "NORMAL" => RiskLevel::Normal,
        "RISK" => RiskLevel::Risk,
        "CRITICAL" => RiskLevel::Critical,
        _ => RiskLevel::Unknown,
    }
}

fn collection_source_from(label: Option<&str>) -> Option<CollectionSource> {
    match label?.trim().to_ascii_uppercase().as_str() {
        "QR" => Some(CollectionSource::Qr),
        "NFC" => Some(CollectionSource::Nfc),
        "GATEWAY" => Some(CollectionSource::Gateway),
        "DEMO" => Some(CollectionSource::Demo),
        "MANUAL" => Some(CollectionSource::Manual),
        _ => None,
    }
}

/// Civil UTC time (`20 Nov 2026, 06:40`) from epoch milliseconds. Kept local so
/// the API binary does not grow a date-time dependency for one label.
fn format_utc_ms(ms: i64) -> String {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let seconds = ms.div_euclid(1_000);
    let days = seconds.div_euclid(86_400);
    let into_day = seconds.rem_euclid(86_400);
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let day_of_era = z.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = if month_prime < 10 {
        month_prime + 3
    } else {
        month_prime - 9
    };
    let year = if month <= 2 { year + 1 } else { year };
    format!(
        "{day} {} {year}, {:02}:{:02}",
        MONTHS[(month - 1) as usize],
        into_day / 3_600,
        (into_day % 3_600) / 60
    )
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct RakeResponse {
    node: SphereNode,
    totem: TotemCommand,
}

async fn rake_node(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
    Query(query): Query<BatchQuery>,
) -> Result<Json<RakeResponse>, ApiError> {
    let mode = query.mode.unwrap_or_default();
    let wet = query.wet.unwrap_or(false);

    let (node, totem) = {
        let mut runtime = state.heap()?;
        runtime.record_request(mode, wet);
        let node = heap::rake(&mut runtime, mode, wet, &id)
            .ok_or_else(|| error(StatusCode::NOT_FOUND, "sphere not found"))?;
        let nodes = heap::build_nodes(mode, wet, &runtime);
        let totem = heap::totem(
            &nodes,
            heap::realert_timeout(&runtime),
            runtime.auto_realert_demo,
        );
        (node, totem)
    };

    heap::dispatch_totem(&totem);
    state.persist().await?;
    tracing::info!(node = %id, raked = node.raked, color = ?totem.color, "heap raked");

    Ok(Json(RakeResponse { node, totem }))
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct PingResponse {
    ok: bool,
    simulated: bool,
    node_id: String,
}

async fn ping_node(AxumPath(id): AxumPath<String>) -> Result<Json<PingResponse>, ApiError> {
    if !heap::node_exists(&id) {
        return Err(error(StatusCode::NOT_FOUND, "sphere not found"));
    }
    let zone = heap::layout()
        .into_iter()
        .find(|spec| spec.id == id)
        .map(|spec| spec.zone)
        .unwrap_or("C2");
    let delivered = heap::dispatch_ping(&id, zone).await;
    if !delivered {
        tracing::info!(node = %id, "gateway offline; ping simulated");
    }
    Ok(Json(PingResponse {
        ok: true,
        simulated: !delivered,
        node_id: id,
    }))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CollectRequest {
    source: Option<CollectionSource>,
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct CollectResponse {
    node: SphereNode,
    collection: heap::CollectionSummary,
    totem: TotemCommand,
}

async fn collect_node(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
    Query(query): Query<BatchQuery>,
    Json(body): Json<CollectRequest>,
) -> Result<Json<CollectResponse>, ApiError> {
    let mode = query.mode.unwrap_or_default();
    let wet = query.wet.unwrap_or(false);
    let source = body.source.unwrap_or(CollectionSource::Qr);

    let (node, collection, totem) = {
        let mut runtime = state.heap()?;
        runtime.record_request(mode, wet);
        let node = heap::collect(&mut runtime, mode, wet, &id, source)
            .ok_or_else(|| error(StatusCode::NOT_FOUND, "sphere not found"))?;
        let nodes = heap::build_nodes(mode, wet, &runtime);
        let totem = heap::totem(
            &nodes,
            heap::realert_timeout(&runtime),
            runtime.auto_realert_demo,
        );
        (node, heap::collection_summary(&nodes), totem)
    };

    state.persist().await?;
    tracing::info!(node = %id, source = ?source, "sphere collected");
    Ok(Json(CollectResponse {
        node,
        collection,
        totem,
    }))
}

#[derive(Deserialize)]
struct DemoQuery {
    mode: Option<Mode>,
    wet: Option<bool>,
}

async fn demo_action(
    State(state): State<AppState>,
    AxumPath(action): AxumPath<String>,
    Query(query): Query<DemoQuery>,
) -> Result<Json<Value>, ApiError> {
    let mode = query.mode.unwrap_or_default();
    let wet = query.wet.unwrap_or(false);

    let (affected, auto_realert) = {
        let mut runtime = state.heap()?;
        runtime.record_request(mode, wet);
        let affected = match action.as_str() {
            "risk" => heap::trigger_demo(&mut runtime, mode, RiskLevel::Risk),
            "critical" => heap::trigger_demo(&mut runtime, mode, RiskLevel::Critical),
            "dry" => heap::step_dry(&mut runtime, mode),
            "auto" => {
                runtime.auto_realert_demo = !runtime.auto_realert_demo;
                1
            }
            "collect" => heap::collect_demo(&mut runtime, 3).len(),
            "reset-collection" => {
                runtime.collected.clear();
                0
            }
            _ => return Err(error(StatusCode::BAD_REQUEST, "unknown demo action")),
        };
        (affected, runtime.auto_realert_demo)
    };
    state.persist().await?;

    let totem = {
        let runtime = state.heap()?;
        let nodes = heap::build_nodes(mode, wet, &runtime);
        heap::totem(
            &nodes,
            heap::realert_timeout(&runtime),
            runtime.auto_realert_demo,
        )
    };
    heap::dispatch_totem(&totem);

    Ok(Json(json!({
        "ok": true,
        "action": action,
        "affected": affected,
        "autoRealert": auto_realert,
        "totem": totem,
    })))
}

/// v2 dedupe includes bootId, so a rebooted sphere cannot collide with an
/// earlier sequence number. v1 keys keep their original shape.
fn dedupe_key(batch: &str, device_id: &str, boot_id: Option<&str>, seq: u64) -> String {
    reading_dedupe_key(batch, device_id, boot_id, seq)
}

fn required(value: Option<&str>) -> bool {
    value.is_some_and(|value| !value.trim().is_empty())
}

fn valid_planned_sphere_count(value: u32) -> bool {
    (1..=500).contains(&value)
}

fn report_time(telemetry: &SensorTelemetry, received_at_ms: i64) -> i64 {
    telemetry.captured_at_epoch_ms.unwrap_or(received_at_ms)
}

fn note_reported_device(reports: &mut HashMap<String, i64>, device_id: &str, reported_at_ms: i64) {
    let latest = reports
        .entry(device_id.to_string())
        .or_insert(reported_at_ms);
    if reported_at_ms > *latest {
        *latest = reported_at_ms;
    }
}

enum IngestTarget {
    Demo,
    Customer {
        tenant_id: TenantId,
        tenant_by_device: HashMap<String, TenantId>,
    },
}

impl IngestTarget {
    fn is_customer(&self) -> bool {
        matches!(self, Self::Customer { .. })
    }
}

fn customer_ingest_tenants(
    batch: &CustomerBatchRecord,
    spheres: &[CustomerSphereRecord],
) -> Result<(TenantId, HashMap<String, TenantId>), ApiError> {
    let Some(batch_tenant) = batch.tenant_id.as_ref() else {
        return Err(error(
            StatusCode::FORBIDDEN,
            "customer batch has no tenant assignment",
        ));
    };
    let mut tenant_by_device = HashMap::new();
    for sphere in spheres {
        let Some(sphere_tenant) = sphere.tenant_id.as_ref() else {
            return Err(error(
                StatusCode::FORBIDDEN,
                "customer sphere has no tenant assignment",
            ));
        };
        if sphere_tenant != batch_tenant {
            return Err(error(
                StatusCode::FORBIDDEN,
                "customer sphere belongs to a different tenant",
            ));
        }
        tenant_by_device.insert(sphere.hardware_id.clone(), sphere_tenant.clone());
    }
    Ok((batch_tenant.clone(), tenant_by_device))
}

async fn ingest_target(state: &AppState, batch_id: &str) -> Result<IngestTarget, ApiError> {
    if batch_id == BATCH_ID {
        return Ok(IngestTarget::Demo);
    }
    let store = state.customer_store();
    let batch = store
        .customer_batch_any(batch_id)
        .await?
        .ok_or_else(|| error(StatusCode::NOT_FOUND, "batch not found"))?;
    let spheres = store.customer_spheres_any(batch_id).await?;
    let (tenant_id, tenant_by_device) = customer_ingest_tenants(&batch, &spheres)?;
    Ok(IngestTarget::Customer {
        tenant_id,
        tenant_by_device,
    })
}

/// The original handover schema predates `schemaVersion`; treat a bare packet
/// as the v1 contract rather than rejecting it.
fn default_schema_version() -> u32 {
    1
}

/// Map the locked document's `status_color` onto the server's risk levels when
/// a packet does not carry `riskLevel` directly.
fn risk_from_status_color(value: &str) -> Option<RiskLevel> {
    match value.trim().to_ascii_uppercase().as_str() {
        "GREEN" | "NORMAL" => Some(RiskLevel::Normal),
        "YELLOW" | "AMBER" | "RISK" => Some(RiskLevel::Risk),
        "RED" | "CRITICAL" => Some(RiskLevel::Critical),
        "UNKNOWN" => Some(RiskLevel::Unknown),
        _ => None,
    }
}

fn document_seq(telemetry: &SensorTelemetry, received_at_ms: i64, index: usize) -> u64 {
    telemetry
        .captured_at_epoch_ms
        .filter(|value| *value > 0)
        .map(|value| value as u64)
        .or_else(|| {
            telemetry
                .timestamp_epoch
                .filter(|value| *value > 0)
                .map(|value| value.saturating_mul(1000) as u64)
        })
        .unwrap_or_else(|| (received_at_ms.max(1) as u64) + index as u64)
}

fn unregistered_devices(payload: &BatchIngestRequest, registered: &HashSet<String>) -> Vec<String> {
    let mut missing: Vec<String> = payload
        .snapshots
        .iter()
        .map(|snapshot| snapshot.node_id.trim().to_string())
        .filter(|device| !registered.contains(device))
        .collect();
    missing.sort();
    missing.dedup();
    missing
}

fn validate_ingest(payload: &BatchIngestRequest, is_customer: bool) -> Result<(), ApiError> {
    if !matches!(payload.schema_version, 1 | 2) {
        return Err(error(StatusCode::BAD_REQUEST, "unsupported schema_version"));
    }
    if !is_customer && payload.batch_id != BATCH_ID {
        return Err(error(StatusCode::NOT_FOUND, "batch not found"));
    }
    if payload.snapshots.is_empty() || payload.snapshots.len() > 500 {
        return Err(error(
            StatusCode::BAD_REQUEST,
            "snapshots must contain between 1 and 500 items",
        ));
    }

    let v2 = payload.schema_version == 2;
    if v2 {
        if payload.gateway.is_none() || !required(payload.hub_id.as_deref()) {
            return Err(error(
                StatusCode::BAD_REQUEST,
                "schemaVersion 2 requires hubId and gateway metadata",
            ));
        }
        if payload.snapshots.iter().any(|snapshot| {
            (!is_customer
                && snapshot
                    .slot_id
                    .as_deref()
                    .is_none_or(|slot| slot.trim().is_empty()))
                || snapshot
                    .telemetry
                    .boot_id
                    .as_deref()
                    .is_none_or(|boot| boot.trim().is_empty())
                || snapshot.telemetry.risk_level.is_none()
                || snapshot
                    .telemetry
                    .timestamp_quality
                    .as_deref()
                    .is_none_or(|quality| quality.trim().is_empty())
        }) {
            return Err(error(
                StatusCode::BAD_REQUEST,
                if is_customer {
                    "schemaVersion 2 requires bootId, riskLevel and timestampQuality"
                } else {
                    "schemaVersion 2 requires slotId, bootId, riskLevel and timestampQuality"
                },
            ));
        }
    }

    if payload.snapshots.iter().any(|snapshot| {
        snapshot.node_id.trim().is_empty()
            || snapshot.node_id.len() > 128
            || snapshot
                .slot_id
                .as_deref()
                .is_some_and(|slot| slot.trim().is_empty() || slot.len() > 64)
            || snapshot
                .telemetry
                .boot_id
                .as_deref()
                .is_some_and(|boot| boot.len() > 128)
    }) {
        return Err(error(
            StatusCode::BAD_REQUEST,
            "nodeId, slotId and bootId must be valid non-empty identities",
        ));
    }
    if v2
        && payload
            .snapshots
            .iter()
            .any(|snapshot| snapshot.telemetry.clock_hours_remaining.is_some())
    {
        return Err(error(
            StatusCode::BAD_REQUEST,
            "clockHoursRemaining must stay null until the model is validated",
        ));
    }

    if payload.snapshots.iter().any(|snapshot| {
        let telemetry = &snapshot.telemetry;
        !within(telemetry.temperature_c, -40.0, 125.0)
            || !within(telemetry.humidity_pct, 0.0, 100.0)
            || !within(telemetry.moisture_wet_basis_pct, 0.0, 100.0)
            || !within(telemetry.moisture_dry_basis_pct, 0.0, 100.0)
            || !within(telemetry.water_activity, 0.0, 1.0)
            || !within(telemetry.battery_v, 0.0, 6.0)
            || !within(telemetry.edge_risk_index, 0.0, 100.0)
            || telemetry
                .rssi_dbm
                .is_some_and(|value| !(-127..=0).contains(&value))
    }) {
        return Err(error(
            StatusCode::BAD_REQUEST,
            "telemetry value is outside the accepted range",
        ));
    }

    // The original document schema carries derived values without calibration
    // metadata, so only the strict v2 contract enforces that pairing.
    if v2
        && payload.snapshots.iter().any(|snapshot| {
            let telemetry = &snapshot.telemetry;
            let derived = telemetry.moisture_wet_basis_pct.is_some()
                || telemetry.moisture_dry_basis_pct.is_some()
                || telemetry.water_activity.is_some()
                || telemetry
                    .risk_level
                    .is_some_and(|level| level != RiskLevel::Unknown);
            derived
                && (!required(telemetry.calibration_id.as_deref())
                    || !required(telemetry.calculation_version.as_deref()))
        })
    {
        return Err(error(
            StatusCode::BAD_REQUEST,
            "derived values require calibrationId and calculationVersion",
        ));
    }

    if payload.snapshots.iter().any(|snapshot| {
        let telemetry = &snapshot.telemetry;
        telemetry
            .quality_flags
            .as_ref()
            .is_some_and(|flags| flags.iter().any(|flag| flag == "CALIBRATION_MISSING"))
            && (telemetry.moisture_wet_basis_pct.is_some()
                || telemetry.moisture_dry_basis_pct.is_some()
                || telemetry.water_activity.is_some())
    }) {
        return Err(error(
            StatusCode::BAD_REQUEST,
            "CALIBRATION_MISSING snapshots must not report derived moisture",
        ));
    }

    Ok(())
}

async fn authorize_customer_gateway(
    state: &AppState,
    headers: &HeaderMap,
    hub_id: &str,
) -> Result<CustomerGatewayRecord, ApiError> {
    let provided = match headers.get(GATEWAY_TOKEN_HEADER) {
        Some(value) => Some(
            value
                .to_str()
                .map_err(|_| error(StatusCode::UNAUTHORIZED, "invalid gateway credential"))?,
        ),
        None => None,
    };
    let gateway = if let Some(credential) = provided
        .map(str::trim)
        .filter(|credential| !credential.is_empty())
    {
        let token_hash = hash_token(credential);
        state
            .customer_store()
            .customer_gateway_by_token_hash(&token_hash)
            .await?
            .ok_or_else(|| error(StatusCode::UNAUTHORIZED, "invalid gateway credential"))?
    } else if state.shared_ingest_fallback_authorized(headers) {
        state
            .customer_store()
            .customer_gateway_by_hub(hub_id)
            .await?
            .ok_or_else(|| error(StatusCode::UNAUTHORIZED, "invalid gateway credential"))?
    } else {
        return Err(error(
            StatusCode::UNAUTHORIZED,
            "missing gateway credential",
        ));
    };
    if gateway.status != GatewayStatus::Active {
        return Err(error(
            StatusCode::UNAUTHORIZED,
            "invalid gateway credential",
        ));
    }
    if gateway.hub_id != hub_id {
        return Err(error(
            StatusCode::FORBIDDEN,
            "gateway credential does not match this hub",
        ));
    }
    Ok(gateway)
}

async fn ingest(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<IngestPayload>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let payload = payload.into_batch();
    let is_demo = payload.batch_id == BATCH_ID;
    let gateway = if is_demo {
        if !state.ingest_authorized(&headers) {
            return Err(error(
                StatusCode::UNAUTHORIZED,
                "invalid sensor gateway token",
            ));
        }
        None
    } else {
        let hub_id = payload
            .hub_id
            .as_deref()
            .map(str::trim)
            .filter(|hub_id| required(Some(hub_id)))
            .ok_or_else(|| error(StatusCode::BAD_REQUEST, "customer ingest requires a hubId"))?;
        Some(authorize_customer_gateway(&state, &headers, hub_id).await?)
    };
    let target = ingest_target(&state, &payload.batch_id).await?;
    let is_customer = target.is_customer();
    if let (
        IngestTarget::Customer {
            tenant_id: target_tenant,
            ..
        },
        Some(gateway),
    ) = (&target, &gateway)
    {
        if gateway.tenant_id != *target_tenant {
            return Err(error(
                StatusCode::FORBIDDEN,
                "gateway belongs to a different tenant",
            ));
        }
    }
    let customer_tenant = match &target {
        IngestTarget::Customer { tenant_id, .. } => Some(tenant_id.clone()),
        IngestTarget::Demo => None,
    };
    let tenant_by_device = match &target {
        IngestTarget::Customer {
            tenant_by_device, ..
        } => tenant_by_device.clone(),
        IngestTarget::Demo => HashMap::new(),
    };
    validate_ingest(&payload, is_customer)?;
    if is_customer {
        let hardware_ids = tenant_by_device.keys().cloned().collect();
        let missing = unregistered_devices(&payload, &hardware_ids);
        if !missing.is_empty() {
            return Err(error(
                StatusCode::FORBIDDEN,
                format!("unregistered hardware IDs: {}", missing.join(", ")),
            ));
        }
    }
    let demo_database = if is_customer {
        None
    } else {
        state.mongo.as_ref()
    };

    // A hub without a synced clock sends 0. Storing that would place the
    // reading in 1970 and push it out of the newest-rows window, so fall back to
    // server receipt time instead of trusting a meaningless timestamp.
    let received_at_ms = payload
        .gateway
        .as_ref()
        .map(|gateway| gateway.received_at_epoch_ms)
        .filter(|received| *received > 0)
        .unwrap_or_else(heap::now_ms);
    tracing::info!(
        batch_id = %payload.batch_id,
        batch_kind = if is_customer { "customer" } else { "demo" },
        schema_version = payload.schema_version,
        snapshots = payload.snapshots.len(),
        "received gateway ingest batch"
    );

    let mut accepted = 0usize;
    let mut duplicates = 0usize;
    let mut unmapped = 0usize;
    let mut rejected = 0usize;
    let mut stored = 0usize;
    let mut accepted_snapshots = Vec::new();
    // Readings whose node id is not a planned lattice slot. The anchor-free
    // document contract has no slot assignment, so these are kept as stored
    // history rows instead of being counted as dropped.
    let mut offlattice_snapshots = Vec::new();
    let mut accepted_reports: HashMap<String, i64> = HashMap::new();
    for (index, snapshot) in payload.snapshots.iter().enumerate() {
        let device_id = snapshot.node_id.as_str();
        let position_id = if is_customer {
            device_id
        } else {
            snapshot.slot_id.as_deref().unwrap_or(device_id)
        };
        let mut telemetry = snapshot.telemetry.clone();
        telemetry.hardware_id = Some(snapshot.node_id.clone());
        if telemetry.risk_level.is_none() {
            telemetry.risk_level = telemetry
                .status_color
                .as_deref()
                .and_then(risk_from_status_color);
        }
        if telemetry.captured_at_epoch_ms.is_none() {
            telemetry.captured_at_epoch_ms = telemetry
                .timestamp_epoch
                .filter(|value| *value > 0)
                .map(|value| value.saturating_mul(1000));
        }
        let seq = if snapshot.seq > 0 {
            snapshot.seq
        } else {
            document_seq(&snapshot.telemetry, received_at_ms, index)
        };
        let boot_id = telemetry.boot_id.clone();
        let key = dedupe_key(&payload.batch_id, device_id, boot_id.as_deref(), seq);
        let inserted = if is_customer {
            let tenant_id = tenant_by_device.get(device_id).ok_or_else(|| {
                error(
                    StatusCode::FORBIDDEN,
                    "hardware is not registered to a tenant",
                )
            })?;
            state
                .customer_store()
                .store_customer_reading(
                    tenant_id,
                    &payload.batch_id,
                    position_id,
                    device_id,
                    boot_id.as_deref(),
                    seq,
                    telemetry.clone(),
                    received_at_ms,
                )
                .await?
        } else if let Some(database) = demo_database {
            database
                .store_reading(
                    &payload.batch_id,
                    "demo",
                    position_id,
                    device_id,
                    boot_id.as_deref(),
                    seq,
                    telemetry.clone(),
                    received_at_ms,
                )
                .await
                .map_err(|err| {
                    tracing::error!(error = %err, "MongoDB reading persistence failed");
                    error(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "could not save sensor reading",
                    )
                })?
        } else {
            state
                .seen
                .lock()
                .map_err(|_| error(StatusCode::INTERNAL_SERVER_ERROR, "state lock poisoned"))?
                .insert(key)
        };

        if !inserted {
            duplicates += 1;
        } else if is_customer {
            accepted += 1;
            note_reported_device(
                &mut accepted_reports,
                device_id,
                report_time(&telemetry, received_at_ms),
            );
            stored += 1;
        } else if heap::node_exists(position_id) {
            // A demo report is only accepted once the heap store takes it; an
            // out-of-order sequence must not be reported as accepted.
            accepted_snapshots.push((seq, position_id.to_string(), telemetry));
        } else {
            // Not a planned position, but still a real report. Keep it in the
            // stored history so the Record view, CSV and digest see it.
            offlattice_snapshots.push((seq, position_id.to_string(), telemetry));
            unmapped += 1;
        }
    }

    if is_customer {
        if !accepted_reports.is_empty() {
            let reports: Vec<(String, i64)> = accepted_reports.into_iter().collect();
            let tenant_id = customer_tenant
                .as_ref()
                .expect("customer tenant was derived");
            state
                .customer_store()
                .mark_reporting(tenant_id, &payload.batch_id, &reports)
                .await?;
        }
    } else {
        {
            let mut runtime = state.heap()?;
            if let Some(gateway) = &payload.gateway {
                runtime.gateway = GatewayState {
                    hub_id: payload.hub_id.clone(),
                    hub_boot_id: payload.hub_boot_id.clone(),
                    received_at_ms: Some(received_at_ms),
                    firmware_version: gateway.firmware_version.clone(),
                    wifi_online: gateway.wifi_online,
                    storage_healthy: gateway.storage_healthy,
                    queue_depth: gateway.queue_depth,
                };
            }
            for (seq, position_id, telemetry) in accepted_snapshots {
                if heap::record_reading_with(
                    &mut runtime,
                    &position_id,
                    seq,
                    telemetry,
                    received_at_ms,
                ) {
                    stored += 1;
                } else {
                    rejected += 1;
                    tracing::warn!(
                        batch_id = %payload.batch_id,
                        node_id = %position_id,
                        seq,
                        "rejected an out-of-order demo reading"
                    );
                }
            }
            for (seq, node_id, telemetry) in offlattice_snapshots {
                heap::record_live_reading(&mut runtime, &node_id, seq, telemetry, received_at_ms);
                stored += 1;
            }
        }
        accepted = stored;
        if stored > 0 || payload.gateway.is_some() {
            state.persist().await?;
        }
    }

    Ok((
        StatusCode::ACCEPTED,
        Json(json!({
            "batchId": payload.batch_id,
            "accepted": accepted,
            "duplicates": duplicates,
            "stored": stored,
            "unmapped": unmapped,
            "rejected": rejected,
            "schemaVersion": payload.schema_version,
            "gateway": { "lastReceiptMs": received_at_ms }
        })),
    ))
}

fn ingest_authorized_with(headers: &HeaderMap, expected: Option<&str>) -> bool {
    let Some(expected) = expected.map(str::trim).filter(|value| !value.is_empty()) else {
        return true;
    };
    headers
        .get("x-safeheap-token")
        .and_then(|value| value.to_str().ok())
        .is_some_and(|provided| provided == expected)
}

fn admin_authorized_with(headers: &HeaderMap, expected: Option<&str>) -> bool {
    let Some(expected) = expected.map(str::trim).filter(|value| !value.is_empty()) else {
        return false;
    };
    headers
        .get("x-safeheap-admin-token")
        .and_then(|value| value.to_str().ok())
        .is_some_and(|provided| provided == expected)
}

fn random_token() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

fn hash_token(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

fn cookie_value<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|cookies| cookies.split(';'))
        .filter_map(|cookie| cookie.trim().split_once('='))
        .find_map(|(key, value)| (key.trim() == name).then_some(value.trim()))
}

fn cookie_header(name: &str, value: &str, max_age: u64, http_only: bool) -> HeaderValue {
    let http_only = if http_only { "; HttpOnly" } else { "" };
    HeaderValue::from_str(&format!(
        "{name}={value}; Path=/; Max-Age={max_age}; Secure; SameSite=Lax{http_only}"
    ))
    .expect("cookie value is valid")
}

fn clear_cookie_header(name: &str) -> HeaderValue {
    HeaderValue::from_str(&format!("{name}=; Path=/; Max-Age=0; Secure; SameSite=Lax"))
        .expect("cookie value is valid")
}

fn safe_return_to(value: Option<String>) -> String {
    let Some(value) = value else {
        return "/".to_string();
    };
    if value.is_empty()
        || value.len() > RETURN_TO_MAX_LEN
        || !value.starts_with('/')
        || value.starts_with("//")
        || value.contains('\\')
        || value.chars().any(char::is_control)
    {
        return "/".to_string();
    }
    value
}

fn strict_origin_ok_with(
    headers: &HeaderMap,
    environment: RuntimeEnvironment,
    allowed_origins: &[String],
) -> bool {
    let Some(origin) = headers
        .get(header::ORIGIN)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
    else {
        return false;
    };
    let Ok(parsed) = Url::parse(origin) else {
        return false;
    };
    if parsed.path() != "/"
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || parsed.username() != ""
        || parsed.password().is_some()
    {
        return false;
    }
    let canonical = parsed.origin().ascii_serialization();
    if canonical != origin.trim_end_matches('/') {
        return false;
    }
    if !allowed_origins.is_empty() {
        return allowed_origins.iter().any(|value| value == &canonical);
    }
    let scheme = headers
        .get("x-forwarded-proto")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(',').next())
        .map(str::trim)
        .filter(|value| *value == "http" || *value == "https")
        .unwrap_or_else(|| {
            if environment == RuntimeEnvironment::Production {
                "https"
            } else {
                "http"
            }
        });
    let Some(host) = headers
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
    else {
        return false;
    };
    canonical == format!("{scheme}://{host}")
}

fn csrf_authorized_with(
    headers: &HeaderMap,
    environment: RuntimeEnvironment,
    allowed_origins: &[String],
) -> bool {
    if !strict_origin_ok_with(headers, environment, allowed_origins) {
        return false;
    }
    let Some(cookie) = cookie_value(headers, CSRF_COOKIE) else {
        return false;
    };
    let Some(provided) = headers
        .get("x-csrf-token")
        .and_then(|value| value.to_str().ok())
    else {
        return false;
    };
    hash_token(cookie) == hash_token(provided)
}

#[derive(Deserialize)]
struct AuthLoginQuery {
    #[serde(default, alias = "returnTo")]
    return_to: Option<String>,
}

#[derive(Deserialize)]
struct AuthCallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

async fn auth_login(
    State(state): State<AppState>,
    Query(query): Query<AuthLoginQuery>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let oidc = state.oidc.clone().ok_or_else(|| {
        error(
            StatusCode::SERVICE_UNAVAILABLE,
            "OIDC login is not configured",
        )
    })?;
    state.revoke_session(&headers).await?;

    let (pkce_challenge, pkce_verifier) = PkceCodeChallenge::new_random_sha256();
    let (auth_url, csrf_token, nonce) = oidc
        .client
        .authorize_url(
            CoreAuthenticationFlow::AuthorizationCode,
            CsrfToken::new_random,
            Nonce::new_random,
        )
        .add_scopes(oidc.config.scopes.iter().cloned().map(Scope::new))
        .set_pkce_challenge(pkce_challenge)
        .url();

    let now = heap::now_ms();
    let pending = PendingAuth {
        nonce: nonce.secret().clone(),
        pkce_verifier: pkce_verifier.secret().clone(),
        return_to: safe_return_to(query.return_to),
        created_at_ms: now,
        expires_at_ms: now + PENDING_AUTH_TTL_SECS * 1_000,
    };
    state
        .store_pending_auth(csrf_token.secret(), &pending)
        .await?;

    Ok(Response::builder()
        .status(StatusCode::SEE_OTHER)
        .header(header::LOCATION, auth_url.to_string())
        .header(header::SET_COOKIE, clear_cookie_header(SESSION_COOKIE))
        .header(header::SET_COOKIE, clear_cookie_header(CSRF_COOKIE))
        .body(Body::empty())
        .expect("auth redirect is valid"))
}

async fn auth_callback(
    State(state): State<AppState>,
    Query(query): Query<AuthCallbackQuery>,
) -> Result<Response, ApiError> {
    let oidc = state.oidc.clone().ok_or_else(|| {
        error(
            StatusCode::SERVICE_UNAVAILABLE,
            "OIDC login is not configured",
        )
    })?;
    if let Some(provider_error) = query.error {
        tracing::warn!(provider_error = %provider_error, "OIDC provider returned an error");
        return Err(error(StatusCode::BAD_REQUEST, "OIDC login was denied"));
    }
    let code = query
        .code
        .ok_or_else(|| error(StatusCode::BAD_REQUEST, "OIDC callback is missing code"))?;
    let state_value = query
        .state
        .ok_or_else(|| error(StatusCode::BAD_REQUEST, "OIDC callback is missing state"))?;

    let pending = state
        .consume_pending_auth(&state_value)
        .await?
        .ok_or_else(|| error(StatusCode::BAD_REQUEST, "OIDC state is invalid or expired"))?;
    if pending.expires_at_ms <= heap::now_ms() {
        return Err(error(
            StatusCode::BAD_REQUEST,
            "OIDC state is invalid or expired",
        ));
    }

    let redirect_url = RedirectUrl::new(oidc.config.redirect_uri.clone()).map_err(|_| {
        error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "OIDC redirect URI is invalid",
        )
    })?;
    let token_response = oidc
        .client
        .exchange_code(AuthorizationCode::new(code))
        .map_err(|err| {
            tracing::error!(error = ?err, "OIDC token exchange could not start");
            error(StatusCode::BAD_GATEWAY, "OIDC token exchange failed")
        })?
        .set_pkce_verifier(PkceCodeVerifier::new(pending.pkce_verifier))
        .set_redirect_uri(Cow::Owned(redirect_url))
        .request_async(&oidc.http_client)
        .await
        .map_err(|err| {
            tracing::error!(error = ?err, "OIDC token exchange failed");
            error(StatusCode::BAD_GATEWAY, "OIDC token exchange failed")
        })?;
    let id_token = token_response.id_token().ok_or_else(|| {
        error(
            StatusCode::BAD_GATEWAY,
            "OIDC token response is missing ID token",
        )
    })?;
    let verifier = oidc.client.id_token_verifier();
    let nonce = Nonce::new(pending.nonce);
    let identity = {
        let claims = id_token.claims(&verifier, &nonce).map_err(|err| {
            tracing::error!(error = %err, "OIDC ID token validation failed");
            error(StatusCode::BAD_GATEWAY, "OIDC ID token validation failed")
        })?;
        SessionIdentity {
            oidc_sub: claims.subject().as_str().to_string(),
            issuer: claims.issuer().to_string(),
        }
    };
    let (session_token, csrf_token) = state.create_session(identity).await?;

    Ok(Response::builder()
        .status(StatusCode::SEE_OTHER)
        .header(header::LOCATION, pending.return_to)
        .header(
            header::SET_COOKIE,
            cookie_header(SESSION_COOKIE, &session_token, state.session_ttl_secs, true),
        )
        .header(
            header::SET_COOKIE,
            cookie_header(CSRF_COOKIE, &csrf_token, state.session_ttl_secs, false),
        )
        .body(Body::empty())
        .expect("auth redirect is valid"))
}

async fn auth_logout(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    if !csrf_authorized_with(&headers, state.environment, &state.allowed_origins) {
        return Err(error(StatusCode::FORBIDDEN, "CSRF check failed"));
    }
    state.revoke_session(&headers).await?;
    Ok(Response::builder()
        .status(StatusCode::NO_CONTENT)
        .header(header::SET_COOKIE, clear_cookie_header(SESSION_COOKIE))
        .header(header::SET_COOKIE, clear_cookie_header(CSRF_COOKIE))
        .body(Body::empty())
        .expect("logout response is valid"))
}

async fn auth_me(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let identity = state
        .session_identity(&headers)
        .await?
        .ok_or_else(|| error(StatusCode::UNAUTHORIZED, "authentication required"))?;
    let memberships = state.active_customer_memberships(&identity).await?;
    let permitted = memberships
        .iter()
        .map(|membership| {
            json!({
                "customerId": membership.customer_id.as_str(),
                "status": membership.status.as_str(),
            })
        })
        .collect::<Vec<_>>();
    let tenant_ids = memberships
        .iter()
        .map(|membership| membership.customer_id.as_str())
        .collect::<Vec<_>>();
    Ok(Json(json!({
        "authenticated": true,
        "sub": identity.oidc_sub,
        "issuer": identity.issuer,
        "tenantIds": tenant_ids,
        "memberships": permitted
    })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ProvisionCustomerMembershipRequest {
    issuer: String,
    oidc_sub: String,
    customer_id: String,
    status: Option<CustomerMembershipStatus>,
}

#[derive(Deserialize)]
struct CustomerMembershipQuery {
    issuer: String,
    #[serde(alias = "oidcSub")]
    sub: String,
}

async fn provision_customer_membership(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<ProvisionCustomerMembershipRequest>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    if !state.admin_authorized(&headers) {
        return Err(error(
            StatusCode::UNAUTHORIZED,
            "invalid customer admin token",
        ));
    }
    let issuer = body.issuer.trim();
    IssuerUrl::new(issuer.to_string())
        .map_err(|_| error(StatusCode::BAD_REQUEST, "issuer must be a valid URL"))?;
    let oidc_sub = customer_text(&body.oidc_sub, 256)
        .ok_or_else(|| error(StatusCode::BAD_REQUEST, "sub must be a non-empty identity"))?;
    let customer_id = TenantId::parse(&body.customer_id).map_err(|_| {
        error(
            StatusCode::BAD_REQUEST,
            "customerId must be a stable simple ID",
        )
    })?;
    let membership = CustomerMembership {
        issuer: issuer.to_string(),
        oidc_sub,
        customer_id,
        status: body.status.unwrap_or_default(),
        created_at_ms: heap::now_ms(),
    };
    state.upsert_customer_membership(&membership).await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({ "membership": membership })),
    ))
}

async fn list_customer_memberships(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<CustomerMembershipQuery>,
) -> Result<Json<Value>, ApiError> {
    if !state.admin_authorized(&headers) {
        return Err(error(
            StatusCode::UNAUTHORIZED,
            "invalid customer admin token",
        ));
    }
    let memberships = state
        .customer_memberships_for_identity(query.issuer.trim(), query.sub.trim())
        .await?;
    Ok(Json(json!({
        "issuer": query.issuer,
        "sub": query.sub,
        "memberships": memberships
    })))
}

async fn tenant_migration_report(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    if !state.admin_authorized(&headers) {
        return Err(error(
            StatusCode::UNAUTHORIZED,
            "invalid customer admin token",
        ));
    }
    let (customer_batches, customer_spheres, readings) =
        state.customer_store().tenantless_counts().await?;
    Ok(Json(json!({
        "customerBatchesWithoutTenantId": customer_batches,
        "customerSpheresWithoutTenantId": customer_spheres,
        "readingsWithoutTenantId": readings,
        "assignmentPerformed": false
    })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct EnrollCustomerGatewayRequest {
    tenant_id: String,
    hub_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RevokeCustomerGatewayRequest {
    tenant_id: String,
    hub_id: String,
}

fn customer_gateway_view(gateway: &CustomerGatewayRecord) -> Value {
    let mut value = json!(gateway);
    if let Some(map) = value.as_object_mut() {
        map.remove("tokenHash");
        if let Some(id) = map.remove("_id") {
            map.insert("id".to_string(), id);
        }
    }
    value
}

async fn enroll_customer_gateway(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<EnrollCustomerGatewayRequest>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    if !state.admin_authorized(&headers) {
        return Err(error(
            StatusCode::UNAUTHORIZED,
            "invalid customer admin token",
        ));
    }
    let tenant_id = TenantId::parse(&body.tenant_id).map_err(|_| {
        error(
            StatusCode::BAD_REQUEST,
            "tenantId must be a stable simple ID",
        )
    })?;
    let hub_id = customer_text(&body.hub_id, 128)
        .ok_or_else(|| error(StatusCode::BAD_REQUEST, "hubId must be a stable simple ID"))?;
    let credential = random_token();
    let gateway = CustomerGatewayRecord {
        id: hub_id.clone(),
        tenant_id: tenant_id.clone(),
        hub_id,
        token_hash: hash_token(&credential),
        status: GatewayStatus::Active,
        created_at_ms: heap::now_ms(),
        revoked_at_ms: None,
        last_seen_at_ms: None,
        firmware_version: None,
        queue_depth: None,
    };
    state
        .customer_store()
        .enroll_customer_gateway(&tenant_id, &gateway)
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "gateway": customer_gateway_view(&gateway),
            "credential": credential
        })),
    ))
}

async fn revoke_customer_gateway(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<RevokeCustomerGatewayRequest>,
) -> Result<Json<Value>, ApiError> {
    if !state.admin_authorized(&headers) {
        return Err(error(
            StatusCode::UNAUTHORIZED,
            "invalid customer admin token",
        ));
    }
    let tenant_id = TenantId::parse(&body.tenant_id).map_err(|_| {
        error(
            StatusCode::BAD_REQUEST,
            "tenantId must be a stable simple ID",
        )
    })?;
    let hub_id = customer_text(&body.hub_id, 128)
        .ok_or_else(|| error(StatusCode::BAD_REQUEST, "hubId must be a stable simple ID"))?;
    let gateway = state
        .customer_store()
        .customer_gateway_by_hub(&hub_id)
        .await?
        .filter(|gateway| gateway.tenant_id == tenant_id)
        .ok_or_else(|| error(StatusCode::NOT_FOUND, "active gateway not found"))?;
    let revoked_at_ms = heap::now_ms();
    let revoked = state
        .customer_store()
        .revoke_customer_gateway(&tenant_id, &hub_id, revoked_at_ms)
        .await?;
    if !revoked {
        return Err(error(StatusCode::NOT_FOUND, "active gateway not found"));
    }
    let mut revoked_view = customer_gateway_view(&gateway);
    if let Some(map) = revoked_view.as_object_mut() {
        map.insert("status".to_string(), json!(GatewayStatus::Revoked.as_str()));
        map.insert("revokedAtMs".to_string(), json!(revoked_at_ms));
    }
    Ok(Json(json!({ "gateway": revoked_view })))
}

fn within(value: Option<f64>, min: f64, max: f64) -> bool {
    value.is_none_or(|value| value.is_finite() && (min..=max).contains(&value))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CreateCustomerBatchRequest {
    batch_id: String,
    customer: String,
    heap: String,
    yard: String,
    crop_mode: Mode,
    weight_kg: Option<u32>,
    planned_spheres: u32,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RegisterCustomerSphereRequest {
    hardware_id: String,
    label: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CollectCustomerSphereRequest {
    source: Option<String>,
}

fn customer_text(value: &str, max: usize) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.len() > max {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn customer_id(value: &str, max: usize) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty()
        || trimmed.len() > max
        || !trimmed
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.' | ':'))
    {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn customer_batch_id(value: &str) -> Option<String> {
    customer_id(value, 64).filter(|id| id != BATCH_ID)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct GatewayHeartbeatRequest {
    hub_id: String,
    #[serde(default)]
    firmware_version: Option<String>,
    #[serde(default)]
    queue_depth: Option<u32>,
}

fn gateway_is_online(last_seen_at_ms: Option<i64>, now_ms: i64, window_secs: u64) -> bool {
    // The window is validated to 1..=86400 seconds, so this cannot overflow.
    let window_ms = window_secs as i64 * 1000;
    last_seen_at_ms.is_some_and(|seen| now_ms.saturating_sub(seen) <= window_ms)
}

fn gateway_status_view(gateway: &CustomerGatewayRecord, now_ms: i64, window_secs: u64) -> Value {
    json!({
        "hubId": gateway.hub_id,
        "status": gateway.status.as_str(),
        "lastSeenAtMs": gateway.last_seen_at_ms,
        "firmwareVersion": gateway.firmware_version,
        "queueDepth": gateway.queue_depth,
        // A retired credential is never online, even if the hub reported
        // seconds before it was revoked.
        "online": gateway.status == GatewayStatus::Active
            && gateway_is_online(gateway.last_seen_at_ms, now_ms, window_secs),
    })
}

async fn gateway_heartbeat(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<GatewayHeartbeatRequest>,
) -> Result<Json<Value>, ApiError> {
    let hub_id = customer_text(&body.hub_id, 128)
        .ok_or_else(|| error(StatusCode::BAD_REQUEST, "hubId must be a stable simple ID"))?;
    let firmware_version = match body.firmware_version.as_deref() {
        Some(version) => Some(customer_text(version, 64).ok_or_else(|| {
            error(
                StatusCode::BAD_REQUEST,
                "firmwareVersion must be at most 64 characters",
            )
        })?),
        None => None,
    };
    let gateway = authorize_customer_gateway(&state, &headers, &hub_id).await?;
    let seen_at_ms = heap::now_ms();
    let updated = state
        .customer_store()
        .record_customer_heartbeat(
            &gateway.tenant_id,
            &gateway.hub_id,
            seen_at_ms,
            firmware_version.as_deref(),
            body.queue_depth,
        )
        .await?;
    if !updated {
        return Err(error(StatusCode::CONFLICT, "gateway is not active"));
    }
    Ok(Json(json!({
        "hubId": gateway.hub_id,
        "accepted": true,
        "serverTimeMs": seen_at_ms,
    })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CreateCustomerGatewayRequest {
    hub_id: String,
}

/// Enroll a hub for the caller's own workspace and return its credential once.
/// A tenant can only create hubs for itself: the tenant ID comes from the
/// session/open workspace, never from the request body. The store keeps only
/// the token hash, so this response is the one chance to copy the token.
async fn create_customer_gateway(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<CreateCustomerGatewayRequest>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let context = state.customer_write_context(&headers).await?;
    let hub_id = customer_text(&body.hub_id, 128)
        .ok_or_else(|| error(StatusCode::BAD_REQUEST, "hubId must be a stable simple ID"))?;
    let credential = random_token();
    let gateway = CustomerGatewayRecord {
        id: hub_id.clone(),
        tenant_id: context.tenant_id().clone(),
        hub_id,
        token_hash: hash_token(&credential),
        status: GatewayStatus::Active,
        created_at_ms: heap::now_ms(),
        revoked_at_ms: None,
        last_seen_at_ms: None,
        firmware_version: None,
        queue_depth: None,
    };
    state
        .customer_store()
        .enroll_customer_gateway(context.tenant_id(), &gateway)
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "gateway": customer_gateway_view(&gateway),
            "credential": credential
        })),
    ))
}

async fn list_customer_gateways(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let context = state.customer_context(&headers).await?;
    let mut gateways = state
        .customer_store()
        .customer_gateways(context.tenant_id())
        .await?;
    gateways.sort_by(|left, right| left.hub_id.cmp(&right.hub_id));
    let now_ms = heap::now_ms();
    let window_secs = state.gateway_online_window_secs;
    Ok(Json(json!({
        "gateways": gateways
            .iter()
            .map(|gateway| gateway_status_view(gateway, now_ms, window_secs))
            .collect::<Vec<_>>(),
        "onlineWindowSeconds": window_secs,
    })))
}

/// Retire a hub credential for the caller's own workspace. This is the path
/// that does not need the admin token: the tenant comes from the session or
/// open workspace, and a revoked hash stops matching ingest and heartbeats.
/// The hub may be enrolled again to receive a fresh token.
async fn revoke_workspace_gateway(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(hub_id): AxumPath<String>,
) -> Result<Json<Value>, ApiError> {
    let context = state.customer_write_context(&headers).await?;
    let hub_id = customer_text(&hub_id, 128)
        .ok_or_else(|| error(StatusCode::BAD_REQUEST, "hubId must be a stable simple ID"))?;
    let gateway = state
        .customer_store()
        .customer_gateway_by_hub(&hub_id)
        .await?
        .filter(|gateway| gateway.tenant_id == *context.tenant_id())
        .ok_or_else(|| error(StatusCode::NOT_FOUND, "active hub not found"))?;
    let revoked_at_ms = heap::now_ms();
    let revoked = state
        .customer_store()
        .revoke_customer_gateway(context.tenant_id(), &hub_id, revoked_at_ms)
        .await?;
    if !revoked {
        return Err(error(StatusCode::NOT_FOUND, "active hub not found"));
    }
    Ok(Json(json!({
        "hubId": gateway.hub_id,
        "status": GatewayStatus::Revoked.as_str(),
        "revokedAtMs": revoked_at_ms,
    })))
}

fn api_customer_record<T: Serialize>(record: &T) -> Value {
    let mut value = serde_json::to_value(record).expect("customer records are serializable");
    if let Value::Object(object) = &mut value {
        if let Some(id) = object.remove("_id") {
            object.insert("id".to_string(), id);
        }
    }
    value
}

fn collection_source(value: Option<String>) -> Result<Option<String>, ApiError> {
    let Some(value) = value else {
        return Ok(Some("MANUAL".to_string()));
    };
    let source = value.trim().to_ascii_uppercase();
    if matches!(source.as_str(), "QR" | "NFC" | "GATEWAY" | "MANUAL") {
        Ok(Some(source))
    } else {
        Err(error(
            StatusCode::BAD_REQUEST,
            "source must be QR, NFC, GATEWAY or MANUAL",
        ))
    }
}

async fn create_customer_batch(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<CreateCustomerBatchRequest>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let context = state.customer_write_context(&headers).await?;
    let batch_id = customer_batch_id(&body.batch_id).ok_or_else(|| {
        error(
            StatusCode::BAD_REQUEST,
            "batchId must be a stable non-demo ID",
        )
    })?;
    let customer = customer_text(&body.customer, 120)
        .ok_or_else(|| error(StatusCode::BAD_REQUEST, "customer must be a non-empty name"))?;
    let heap_name = customer_text(&body.heap, 120)
        .ok_or_else(|| error(StatusCode::BAD_REQUEST, "heap must be a non-empty name"))?;
    let yard = customer_text(&body.yard, 120)
        .ok_or_else(|| error(StatusCode::BAD_REQUEST, "yard must be a non-empty location"))?;
    if !valid_planned_sphere_count(body.planned_spheres) {
        return Err(error(
            StatusCode::BAD_REQUEST,
            "plannedSpheres must be between 1 and 500",
        ));
    }
    if body
        .weight_kg
        .is_some_and(|weight| weight == 0 || weight > 1_000_000)
    {
        return Err(error(
            StatusCode::BAD_REQUEST,
            "weightKg must be positive and below 1000000",
        ));
    }

    let batch = CustomerBatchRecord {
        id: batch_id,
        tenant_id: Some(context.tenant_id().clone()),
        customer,
        heap: heap_name,
        yard,
        crop_mode: body.crop_mode,
        weight_kg: body.weight_kg,
        planned_spheres: body.planned_spheres,
        created_at_ms: heap::now_ms(),
    };
    state
        .customer_store()
        .create_customer_batch(context.tenant_id(), &batch)
        .await?;

    Ok((
        StatusCode::CREATED,
        Json(json!({ "batch": api_customer_record(&batch) })),
    ))
}

async fn list_customer_batches(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let context = state.customer_context(&headers).await?;
    let batches = state
        .customer_store()
        .customer_batches(context.tenant_id())
        .await?;
    Ok(Json(json!({
        "batches": batches.iter().map(api_customer_record).collect::<Vec<_>>()
    })))
}

/// Public list of the one yard's batches: the open workspace tenant, newest
/// first, plus the demo fixture so the yard always has something to read.
/// Another tenant's batches never appear here.
async fn list_batches(State(state): State<AppState>) -> Result<Json<Value>, ApiError> {
    let mut batches = state
        .customer_store()
        .customer_batches(&state.open_tenant)
        .await?;
    batches.sort_by(|left, right| right.created_at_ms.cmp(&left.created_at_ms));
    let mut listed: Vec<Value> = batches
        .iter()
        .map(|batch| {
            json!({
                "id": batch.id.clone(),
                "customer": batch.customer.clone(),
                "heap": batch.heap.clone(),
                "yard": batch.yard.clone(),
                "cropMode": batch.crop_mode.as_str(),
                "plannedSpheres": batch.planned_spheres,
                "createdAtMs": batch.created_at_ms,
                "demo": false,
            })
        })
        .collect();
    let demo = data::batch(Mode::Copra);
    listed.push(json!({
        "id": BATCH_ID,
        "customer": "Demo fixture",
        "heap": "Pollachi heap",
        "yard": demo.yard,
        "cropMode": Mode::Copra.as_str(),
        "plannedSpheres": demo.nodes,
        "createdAtMs": 0,
        "demo": true,
    }));
    Ok(Json(json!({ "batches": listed })))
}

async fn get_customer_batch(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Result<Json<Value>, ApiError> {
    let context = state.customer_context(&headers).await?;
    let store = state.customer_store();
    let batch = store
        .customer_batch(context.tenant_id(), &id)
        .await?
        .ok_or_else(|| error(StatusCode::NOT_FOUND, "customer batch not found"))?;
    let spheres = store.customer_spheres(context.tenant_id(), &id).await?;
    let counts: CustomerBatchCounts = customer_counts(&batch, &spheres);
    let readings = store
        .latest_customer_readings(context.tenant_id(), &id)
        .await?;
    Ok(Json(json!({
        "batch": api_customer_record(&batch),
        "spheres": spheres.iter().map(api_customer_record).collect::<Vec<_>>(),
        "counts": counts,
        "readings": readings,
    })))
}

async fn register_customer_sphere(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<RegisterCustomerSphereRequest>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let context = state.customer_write_context(&headers).await?;
    let hardware_id = customer_id(&body.hardware_id, 128).ok_or_else(|| {
        error(
            StatusCode::BAD_REQUEST,
            "hardwareId must be a stable simple ID",
        )
    })?;
    let label = match body.label {
        Some(label) => Some(customer_text(&label, 120).ok_or_else(|| {
            error(
                StatusCode::BAD_REQUEST,
                "label must be at most 120 characters",
            )
        })?),
        None => None,
    };
    let store = state.customer_store();
    let batch = store
        .customer_batch(context.tenant_id(), &id)
        .await?
        .ok_or_else(|| error(StatusCode::NOT_FOUND, "customer batch not found"))?;
    let spheres = store.customer_spheres(context.tenant_id(), &id).await?;
    if spheres.len() >= batch.planned_spheres as usize {
        return Err(error(
            StatusCode::CONFLICT,
            "planned sphere count has been reached",
        ));
    }

    let sphere = CustomerSphereRecord {
        id: format!("{id}:{hardware_id}"),
        tenant_id: Some(context.tenant_id().clone()),
        batch_id: id.clone(),
        hardware_id,
        label,
        registered_at_ms: heap::now_ms(),
        deployed_at_ms: None,
        last_reporting_at_ms: None,
        collected_at_ms: None,
        collection_source: None,
    };
    let inserted = store
        .register_customer_sphere(context.tenant_id(), &sphere)
        .await?;
    if !inserted {
        return Err(error(
            StatusCode::CONFLICT,
            "hardwareId is already registered in this batch",
        ));
    }

    let saved_spheres = store.customer_spheres(context.tenant_id(), &id).await?;
    let counts = customer_counts(&batch, &saved_spheres);
    Ok((
        StatusCode::CREATED,
        Json(json!({ "sphere": api_customer_record(&sphere), "counts": counts })),
    ))
}

async fn remove_customer_sphere(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath((id, hardware_id)): AxumPath<(String, String)>,
) -> Result<Json<Value>, ApiError> {
    let context = state.customer_write_context(&headers).await?;
    let hardware_id = customer_id(&hardware_id, 128).ok_or_else(|| {
        error(
            StatusCode::BAD_REQUEST,
            "hardwareId must be a stable simple ID",
        )
    })?;
    let store = state.customer_store();
    let batch = store
        .customer_batch(context.tenant_id(), &id)
        .await?
        .ok_or_else(|| error(StatusCode::NOT_FOUND, "customer batch not found"))?;
    let spheres = store.customer_spheres(context.tenant_id(), &id).await?;
    let registered = spheres
        .iter()
        .find(|sphere| sphere.hardware_id == hardware_id)
        .ok_or_else(|| error(StatusCode::NOT_FOUND, "sphere not registered"))?;
    if registered.last_reporting_at_ms.is_some() {
        // The stored readings belong to this sphere, so a registration that has
        // already reported keeps its record instead of orphaning those packets.
        return Err(error(
            StatusCode::CONFLICT,
            "sphere has reported readings and cannot be removed",
        ));
    }
    let removed = store
        .delete_customer_sphere(context.tenant_id(), &id, &hardware_id)
        .await?;
    if !removed {
        return Err(error(StatusCode::NOT_FOUND, "sphere not registered"));
    }
    let remaining = store.customer_spheres(context.tenant_id(), &id).await?;
    let counts = customer_counts(&batch, &remaining);
    Ok(Json(json!({ "removed": hardware_id, "counts": counts })))
}

async fn collect_customer_sphere(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath((id, hardware_id)): AxumPath<(String, String)>,
    Json(body): Json<CollectCustomerSphereRequest>,
) -> Result<Json<Value>, ApiError> {
    let context = state.customer_write_context(&headers).await?;
    let hardware_id = customer_id(&hardware_id, 128).ok_or_else(|| {
        error(
            StatusCode::BAD_REQUEST,
            "hardwareId must be a stable simple ID",
        )
    })?;
    let source = collection_source(body.source)?;
    let store = state.customer_store();
    let batch = store
        .customer_batch(context.tenant_id(), &id)
        .await?
        .ok_or_else(|| error(StatusCode::NOT_FOUND, "customer batch not found"))?;
    let sphere_id = format!("{id}:{hardware_id}");
    let updated = store
        .collect_customer_sphere(
            context.tenant_id(),
            &sphere_id,
            heap::now_ms(),
            source.as_deref(),
        )
        .await?;
    if !updated {
        return Err(error(StatusCode::NOT_FOUND, "sphere not registered"));
    }
    let spheres = store.customer_spheres(context.tenant_id(), &id).await?;
    let sphere = spheres
        .iter()
        .find(|sphere| sphere.id == sphere_id)
        .expect("collected sphere remains listed");
    let counts = customer_counts(&batch, &spheres);
    Ok(Json(
        json!({ "sphere": api_customer_record(sphere), "counts": counts }),
    ))
}

async fn deploy_customer_sphere(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath((id, hardware_id)): AxumPath<(String, String)>,
) -> Result<Json<Value>, ApiError> {
    let context = state.customer_write_context(&headers).await?;
    let hardware_id = customer_id(&hardware_id, 128).ok_or_else(|| {
        error(
            StatusCode::BAD_REQUEST,
            "hardwareId must be a stable simple ID",
        )
    })?;
    let store = state.customer_store();
    let batch = store
        .customer_batch(context.tenant_id(), &id)
        .await?
        .ok_or_else(|| error(StatusCode::NOT_FOUND, "customer batch not found"))?;
    let sphere_id = format!("{id}:{hardware_id}");
    let existing = store
        .customer_spheres(context.tenant_id(), &id)
        .await?
        .into_iter()
        .find(|sphere| sphere.id == sphere_id)
        .ok_or_else(|| error(StatusCode::NOT_FOUND, "sphere not registered"))?;
    if existing.collected_at_ms.is_some() {
        return Err(error(
            StatusCode::CONFLICT,
            "a recovered sphere cannot be recorded as deployed",
        ));
    }
    store
        .deploy_customer_sphere(context.tenant_id(), &sphere_id, heap::now_ms())
        .await?;
    let spheres = store.customer_spheres(context.tenant_id(), &id).await?;
    let sphere = spheres
        .iter()
        .find(|sphere| sphere.id == sphere_id)
        .expect("deployed sphere remains listed");
    let counts = customer_counts(&batch, &spheres);
    Ok(Json(
        json!({ "sphere": api_customer_record(sphere), "counts": counts }),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Form, body::Body, extract::Request};
    use chrono::{Duration as ChronoDuration, Utc};
    use heap::{RiskSource, build_nodes, record_reading_with};
    use openidconnect::{
        Audience, AuthUrl, EmptyAdditionalClaims, EmptyAdditionalProviderMetadata, IdTokenClaims,
        JsonWebKeySetUrl, ResponseTypes, StandardClaims, SubjectIdentifier, TokenUrl,
        core::{
            CoreHmacKey, CoreIdToken, CoreJwsSigningAlgorithm, CoreResponseType,
            CoreSubjectIdentifierType,
        },
    };
    use tokio::net::TcpListener;
    use tower::ServiceExt;

    const V2_FIXTURE: &str = include_str!("../../shared/sample-ingest-v2.json");

    fn v2_fixture() -> BatchIngestRequest {
        serde_json::from_str(V2_FIXTURE).expect("v2 fixture parses")
    }

    #[test]
    fn v2_fixture_validates() {
        let payload = v2_fixture();
        validate_ingest(&payload, false).expect("fixture passes validation");
        assert_eq!(payload.schema_version, 2);
        assert_eq!(
            payload
                .gateway
                .as_ref()
                .map(|gateway| gateway.received_at_epoch_ms),
            Some(1_764_057_600_000)
        );
        // The fixture uses the hardware field names; both must survive parsing
        // or a hub upload would look valid while silently dropping temperature.
        let telemetry = &payload.snapshots[0].telemetry;
        assert_eq!(telemetry.temperature_c, Some(34.8));
        assert_eq!(telemetry.humidity_pct, Some(61.2));
    }

    #[test]
    fn v2_same_sequence_new_boot_validates_and_changes_dedupe_key() {
        let base = v2_fixture();
        let mut value: Value = serde_json::from_str(V2_FIXTURE).unwrap();
        value["gateway"]["receivedAtEpochMs"] = json!(1_764_057_660_000_i64);
        value["snapshots"][0]["bootId"] = json!("sphere-a1-boot-2");
        value["snapshots"][0]["capturedAtEpochMs"] = json!(1_764_057_655_000_i64);
        let reboot: BatchIngestRequest = serde_json::from_value(value).unwrap();

        validate_ingest(&reboot, false).expect("reboot payload passes validation");
        assert_eq!(reboot.snapshots[0].seq, base.snapshots[0].seq);
        assert_ne!(
            dedupe_key(
                &base.batch_id,
                "DEV-A1-1",
                Some("sphere-a1-boot-1"),
                base.snapshots[0].seq
            ),
            dedupe_key(
                &base.batch_id,
                "DEV-A1-1",
                Some("sphere-a1-boot-2"),
                reboot.snapshots[0].seq
            )
        );
    }

    #[test]
    fn v2_dedupe_key_includes_boot_id() {
        assert_ne!(
            dedupe_key("B", "DEV-1", Some("boot-a"), 7),
            dedupe_key("B", "DEV-1", Some("boot-b"), 7)
        );
        assert_eq!(
            dedupe_key("B", "DEV-1", None, 7),
            dedupe_key("B", "DEV-1", Some("  "), 7)
        );
    }

    #[test]
    fn v2_rejects_missing_risk_and_unvalidated_clock() {
        let mut value: Value = serde_json::from_str(V2_FIXTURE).unwrap();
        value["snapshots"][0]
            .as_object_mut()
            .unwrap()
            .remove("riskLevel");
        let payload: BatchIngestRequest = serde_json::from_value(value).unwrap();
        assert!(validate_ingest(&payload, false).is_err());

        let mut value: Value = serde_json::from_str(V2_FIXTURE).unwrap();
        value["snapshots"][0]["clockHoursRemaining"] = json!(12.0);
        let payload: BatchIngestRequest = serde_json::from_value(value).unwrap();
        assert!(validate_ingest(&payload, false).is_err());
    }

    #[test]
    fn hub_risk_is_authoritative_and_receipt_time_is_preserved() {
        let mut runtime = HeapRuntime::default();
        let telemetry = SensorTelemetry {
            moisture_wet_basis_pct: Some(9.0),
            risk_level: Some(RiskLevel::Critical),
            ..SensorTelemetry::default()
        };
        assert!(record_reading_with(
            &mut runtime,
            "A1-1",
            1,
            telemetry,
            1_764_057_600_000
        ));

        let node = build_nodes(Mode::Copra, false, &runtime)
            .into_iter()
            .find(|node| node.id == "A1-1")
            .unwrap();
        assert_eq!(node.risk_level, RiskLevel::Critical);
        assert_eq!(node.risk_source, RiskSource::Hub);
        assert_eq!(node.received_at_ms, Some(1_764_057_600_000));
    }

    #[test]
    fn customer_admin_token_is_required() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-safeheap-admin-token",
            HeaderValue::from_static("admin-secret"),
        );
        assert!(admin_authorized_with(&headers, Some("admin-secret")));
        assert!(!admin_authorized_with(&headers, Some("other-secret")));
        assert!(!admin_authorized_with(&headers, None));
        assert!(!admin_authorized_with(
            &HeaderMap::new(),
            Some("admin-secret")
        ));
    }

    #[test]
    fn ingest_token_is_required_when_configured() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-safeheap-token",
            HeaderValue::from_static("gateway-secret"),
        );
        assert!(ingest_authorized_with(&headers, Some("gateway-secret")));
        assert!(!ingest_authorized_with(&headers, Some("other-secret")));
        assert!(!ingest_authorized_with(
            &HeaderMap::new(),
            Some("gateway-secret")
        ));
        assert!(ingest_authorized_with(&HeaderMap::new(), None));
        assert!(ingest_authorized_with(&HeaderMap::new(), Some("  ")));
    }

    #[test]
    fn planned_sphere_count_bounds_are_explicit() {
        assert!(valid_planned_sphere_count(1));
        assert!(valid_planned_sphere_count(500));
        assert!(!valid_planned_sphere_count(0));
        assert!(!valid_planned_sphere_count(501));
    }

    #[test]
    fn customer_last_report_prefers_capture_time_and_keeps_latest() {
        let mut reports = HashMap::new();
        let captured = SensorTelemetry {
            captured_at_epoch_ms: Some(100),
            ..SensorTelemetry::default()
        };
        note_reported_device(&mut reports, "SPH-1", report_time(&captured, 200));
        assert_eq!(reports.get("SPH-1"), Some(&100));

        let uncaptured = SensorTelemetry::default();
        note_reported_device(&mut reports, "SPH-1", report_time(&uncaptured, 150));
        assert_eq!(reports.get("SPH-1"), Some(&150));

        let later = SensorTelemetry {
            captured_at_epoch_ms: Some(300),
            ..SensorTelemetry::default()
        };
        note_reported_device(&mut reports, "SPH-1", report_time(&later, 400));
        assert_eq!(reports.get("SPH-1"), Some(&300));

        let older = SensorTelemetry {
            captured_at_epoch_ms: Some(90),
            ..SensorTelemetry::default()
        };
        note_reported_device(&mut reports, "SPH-1", report_time(&older, 120));
        assert_eq!(reports.get("SPH-1"), Some(&300));

        note_reported_device(&mut reports, "SPH-2", report_time(&uncaptured, 150));
        assert_eq!(reports.get("SPH-2"), Some(&150));
    }

    #[test]
    fn customer_ids_reject_unsafe_values() {
        assert_eq!(customer_id("HEAP-001", 64).as_deref(), Some("HEAP-001"));
        assert!(customer_id("bad id", 64).is_none());
        assert!(customer_id("../etc", 64).is_none());
        assert!(customer_id("a/b", 64).is_none());
    }

    #[test]
    fn customer_collection_source_is_explicit() {
        assert_eq!(collection_source(None).unwrap().as_deref(), Some("MANUAL"));
        assert_eq!(
            collection_source(Some(" nfc ".to_string()))
                .unwrap()
                .as_deref(),
            Some("NFC")
        );
        assert!(collection_source(Some("DEMO".to_string())).is_err());
    }

    #[test]
    fn customer_counts_come_from_saved_records() {
        let batch = CustomerBatchRecord {
            id: "HEAP-1".to_string(),
            tenant_id: None,
            customer: "Customer".to_string(),
            heap: "Heap".to_string(),
            yard: "Yard".to_string(),
            crop_mode: Mode::Copra,
            weight_kg: None,
            planned_spheres: 3,
            created_at_ms: 1,
        };
        let spheres = vec![
            CustomerSphereRecord {
                id: "HEAP-1:SPH-1".to_string(),
                tenant_id: None,
                batch_id: "HEAP-1".to_string(),
                hardware_id: "SPH-1".to_string(),
                label: None,
                registered_at_ms: 2,
                deployed_at_ms: Some(2),
                last_reporting_at_ms: Some(3),
                collected_at_ms: None,
                collection_source: None,
            },
            CustomerSphereRecord {
                id: "HEAP-1:SPH-2".to_string(),
                tenant_id: None,
                batch_id: "HEAP-1".to_string(),
                hardware_id: "SPH-2".to_string(),
                label: None,
                registered_at_ms: 4,
                deployed_at_ms: Some(4),
                last_reporting_at_ms: None,
                collected_at_ms: Some(5),
                collection_source: Some("QR".to_string()),
            },
        ];
        let counts = customer_counts(&batch, &spheres);
        assert_eq!(counts.planned, 3);
        assert_eq!(counts.registered, 2);
        assert_eq!(counts.reporting, 1);
        assert_eq!(counts.collected, 1);
        assert_eq!(counts.deployed, 2);
        assert_eq!(counts.still_to_recover, 1);
    }

    fn customer_payload() -> BatchIngestRequest {
        let mut value: Value = serde_json::from_str(V2_FIXTURE).unwrap();
        value["batchId"] = json!("HEAP-1");
        value["snapshots"][0]["nodeId"] = json!("SPH-1");
        value["snapshots"][0]
            .as_object_mut()
            .unwrap()
            .remove("slotId");
        serde_json::from_value(value).unwrap()
    }

    #[test]
    fn demo_ingest_keeps_demo_batch_and_slot() {
        let payload = v2_fixture();
        validate_ingest(&payload, false).expect("demo fixture passes validation");
        assert_eq!(payload.batch_id, BATCH_ID);
        assert!(
            payload
                .snapshots
                .iter()
                .all(|snapshot| snapshot.slot_id.is_some())
        );
    }

    #[test]
    fn customer_ingest_allows_registered_hardware_without_demo_position() {
        let payload = customer_payload();
        validate_ingest(&payload, true).expect("customer payload passes validation");
        assert!(payload.snapshots[0].slot_id.is_none());
        assert!(unregistered_devices(&payload, &HashSet::from(["SPH-1".to_string()])).is_empty());
        assert!(validate_ingest(&payload, false).is_err());
    }

    #[test]
    fn customer_ingest_rejects_unregistered_hardware() {
        let payload = customer_payload();
        let missing = unregistered_devices(&payload, &HashSet::from(["SPH-OTHER".to_string()]));
        assert_eq!(missing, vec!["SPH-1".to_string()]);
    }

    #[test]
    fn customer_dedupe_key_is_batch_hardware_boot_and_sequence() {
        let base = reading_dedupe_key("HEAP-1", "SPH-1", Some("boot-a"), 7);
        assert_eq!(base, "HEAP-1:SPH-1:boot-a:7");
        assert_eq!(base, dedupe_key("HEAP-1", "SPH-1", Some("boot-a"), 7));
        assert_ne!(
            base,
            reading_dedupe_key("HEAP-1", "SPH-1", Some("boot-b"), 7)
        );
        assert_ne!(
            base,
            reading_dedupe_key("HEAP-1", "SPH-1", Some("boot-a"), 8)
        );
        assert_ne!(
            base,
            reading_dedupe_key("HEAP-1", "SPH-2", Some("boot-a"), 7)
        );
    }

    #[test]
    fn customer_reporting_count_requires_packet_time() {
        let batch = CustomerBatchRecord {
            id: "HEAP-1".to_string(),
            tenant_id: None,
            customer: "Customer".to_string(),
            heap: "Heap".to_string(),
            yard: "Yard".to_string(),
            crop_mode: Mode::Copra,
            weight_kg: None,
            planned_spheres: 2,
            created_at_ms: 1,
        };
        let mut spheres = vec![CustomerSphereRecord {
            id: "HEAP-1:SPH-1".to_string(),
            tenant_id: None,
            batch_id: "HEAP-1".to_string(),
            hardware_id: "SPH-1".to_string(),
            label: None,
            registered_at_ms: 2,
            deployed_at_ms: None,
            last_reporting_at_ms: None,
            collected_at_ms: None,
            collection_source: None,
        }];
        assert_eq!(customer_counts(&batch, &spheres).reporting, 0);
        spheres[0].last_reporting_at_ms = Some(9);
        assert_eq!(customer_counts(&batch, &spheres).reporting, 1);
    }

    #[test]
    fn customer_batch_id_reserves_demo_id() {
        assert_eq!(customer_batch_id("HEAP-1").as_deref(), Some("HEAP-1"));
        assert!(customer_batch_id(BATCH_ID).is_none());
    }

    fn production_config() -> RuntimeConfig {
        RuntimeConfig {
            environment: RuntimeEnvironment::Production,
            require_mongodb: true,
            mongodb_uri: Some("mongodb://example.invalid:27017".to_string()),
            mongodb_database: "safeheap".to_string(),
            auth_store_mode: AuthStoreMode::MongoDb,
            ingest_token: Some("gateway-secret".to_string()),
            admin_token: None,
            allow_shared_ingest_fallback: false,
            demo_mutations_enabled: false,
            oidc_issuer: None,
            oidc_client_id: None,
            oidc_client_secret: None,
            oidc_redirect_uri: None,
            oidc_scopes: vec!["email".to_string(), "profile".to_string()],
            allowed_origins: Vec::new(),
            session_ttl_secs: 86_400,
            gateway_online_window_secs: 300,
        }
    }

    /// Each router test writes its own snapshot file. A shared path made
    /// parallel tests race on the atomic rename and fail intermittently.
    static NEXT_STATE_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    fn test_state(
        demo_mutations_enabled: bool,
        ingest_token: Option<&str>,
        admin_token: Option<&str>,
    ) -> AppState {
        let state_id = NEXT_STATE_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        AppState {
            seen: Arc::new(Mutex::new(HashSet::new())),
            closed: Arc::new(Mutex::new(HashMap::new())),
            heap: Arc::new(Mutex::new(HeapRuntime::default())),
            live: Arc::new(Mutex::new(live::LiveYard::default())),
            signer: certificate::RecordSigner::random(),
            persist_gate: Arc::new(tokio::sync::Mutex::new(())),
            state_path: Arc::new(std::env::temp_dir().join(format!(
                "safeheap-router-test-{}-{state_id}.json",
                std::process::id()
            ))),
            mongo: None,
            customer_store: CustomerStore::Memory(MemoryCustomerStore::default()),
            environment: RuntimeEnvironment::Development,
            ingest_token: ingest_token.map(str::to_string),
            admin_token: admin_token.map(str::to_string),
            allow_shared_ingest_fallback: false,
            demo_mutations_enabled,
            allowed_origins: Vec::new(),
            session_ttl_secs: 86_400,
            gateway_online_window_secs: 300,
            open_tenant: TenantId::parse("customer-a").unwrap(),
            oidc: None,
            auth_store: AuthStore::Memory(MemoryAuthStore::default()),
        }
    }

    fn stored_customer_batch(id: &str, tenant_id: Option<&str>) -> CustomerBatchRecord {
        CustomerBatchRecord {
            id: id.to_string(),
            tenant_id: tenant_id.map(|value| TenantId::parse(value).unwrap()),
            customer: format!("Customer {id}"),
            heap: format!("Heap {id}"),
            yard: "Test yard".to_string(),
            crop_mode: Mode::Copra,
            weight_kg: None,
            planned_spheres: 4,
            created_at_ms: heap::now_ms(),
        }
    }

    fn stored_customer_sphere(
        batch_id: &str,
        hardware_id: &str,
        tenant_id: Option<&str>,
    ) -> CustomerSphereRecord {
        CustomerSphereRecord {
            id: format!("{batch_id}:{hardware_id}"),
            tenant_id: tenant_id.map(|value| TenantId::parse(value).unwrap()),
            batch_id: batch_id.to_string(),
            hardware_id: hardware_id.to_string(),
            label: None,
            registered_at_ms: heap::now_ms(),
            deployed_at_ms: None,
            last_reporting_at_ms: None,
            collected_at_ms: None,
            collection_source: None,
        }
    }

    async fn route_status(app: &Router, method: Method, uri: &str) -> StatusCode {
        app.clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(uri)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
            .status()
    }

    #[derive(Clone)]
    struct FakeCode {
        verifier: String,
        nonce: String,
    }

    #[derive(Clone, Copy, PartialEq)]
    enum TokenFault {
        None,
        BadIssuer,
        BadAudience,
        Expired,
        BadSignature,
    }

    #[derive(Clone)]
    struct FakeOidc {
        issuer: String,
        client_id: String,
        client_secret: String,
        signing_secret: Vec<u8>,
        codes: Arc<Mutex<HashMap<String, FakeCode>>>,
        fault: Arc<Mutex<TokenFault>>,
    }

    #[derive(Deserialize)]
    struct FakeTokenForm {
        grant_type: String,
        code: String,
        code_verifier: String,
        redirect_uri: String,
        #[serde(default)]
        client_id: Option<String>,
        #[serde(default)]
        client_secret: Option<String>,
    }

    async fn fake_discovery(State(provider): State<FakeOidc>) -> Json<Value> {
        let metadata = CoreProviderMetadata::new(
            IssuerUrl::new(provider.issuer.clone()).unwrap(),
            AuthUrl::new(format!("{}/authorize", provider.issuer)).unwrap(),
            JsonWebKeySetUrl::new(format!("{}/jwks", provider.issuer)).unwrap(),
            vec![ResponseTypes::new(vec![CoreResponseType::Code])],
            vec![CoreSubjectIdentifierType::Public],
            vec![CoreJwsSigningAlgorithm::HmacSha256],
            EmptyAdditionalProviderMetadata {},
        )
        .set_token_endpoint(Some(
            TokenUrl::new(format!("{}/token", provider.issuer)).unwrap(),
        ))
        .set_scopes_supported(Some(vec![
            Scope::new("openid".to_string()),
            Scope::new("email".to_string()),
        ]));
        Json(serde_json::to_value(metadata).unwrap())
    }

    async fn fake_jwks() -> Json<Value> {
        Json(json!({ "keys": [] }))
    }

    async fn fake_token(
        State(provider): State<FakeOidc>,
        Form(form): Form<FakeTokenForm>,
    ) -> Result<Json<Value>, ApiError> {
        if form.grant_type != "authorization_code"
            || form.redirect_uri != format!("{}/api/auth/callback", provider.issuer)
            || form
                .client_id
                .as_deref()
                .is_some_and(|client_id| client_id != provider.client_id)
            || form
                .client_secret
                .as_deref()
                .is_some_and(|secret| secret != provider.client_secret)
        {
            return Err(error(StatusCode::BAD_REQUEST, "invalid token request"));
        }
        let code = provider
            .codes
            .lock()
            .unwrap()
            .remove(&form.code)
            .ok_or_else(|| error(StatusCode::BAD_REQUEST, "invalid authorization code"))?;
        if code.verifier != form.code_verifier {
            return Err(error(StatusCode::BAD_REQUEST, "PKCE verification failed"));
        }
        let fault = *provider.fault.lock().unwrap();
        let issuer = match fault {
            TokenFault::BadIssuer => "https://issuer.invalid".to_string(),
            _ => provider.issuer.clone(),
        };
        let audience = match fault {
            TokenFault::BadAudience => "other-client".to_string(),
            _ => provider.client_id.clone(),
        };
        let expiry = if fault == TokenFault::Expired {
            Utc::now() - ChronoDuration::hours(1)
        } else {
            Utc::now() + ChronoDuration::minutes(10)
        };
        let signing_secret = if fault == TokenFault::BadSignature {
            b"wrong-signing-secret".to_vec()
        } else {
            provider.signing_secret.clone()
        };
        let claims = IdTokenClaims::new(
            IssuerUrl::new(issuer).unwrap(),
            vec![Audience::new(audience)],
            expiry,
            Utc::now(),
            StandardClaims::new(SubjectIdentifier::new("user-123".to_string())),
            EmptyAdditionalClaims::default(),
        )
        .set_nonce(Some(Nonce::new(code.nonce)));
        let id_token = CoreIdToken::new(
            claims,
            &CoreHmacKey::new(signing_secret),
            CoreJwsSigningAlgorithm::HmacSha256,
            None,
            None,
        )
        .unwrap();
        Ok(Json(json!({
            "access_token": "fake-access-token",
            "token_type": "Bearer",
            "expires_in": 600,
            "id_token": serde_json::to_value(id_token).unwrap()
        })))
    }

    async fn spawn_fake_provider() -> (FakeOidc, String) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let issuer = format!("http://{}", listener.local_addr().unwrap());
        let provider = FakeOidc {
            issuer: issuer.clone(),
            client_id: "client-123".to_string(),
            client_secret: "secret-123".to_string(),
            signing_secret: b"secret-123".to_vec(),
            codes: Arc::new(Mutex::new(HashMap::new())),
            fault: Arc::new(Mutex::new(TokenFault::None)),
        };
        let app = Router::new()
            .route("/.well-known/openid-configuration", get(fake_discovery))
            .route("/jwks", get(fake_jwks))
            .route("/token", post(fake_token))
            .with_state(provider.clone());
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (provider, issuer)
    }

    async fn oidc_test_state() -> (AppState, FakeOidc, String) {
        let (provider, issuer) = spawn_fake_provider().await;
        let redirect_uri = format!("{issuer}/api/auth/callback");
        let mut state = test_state(false, None, None);
        state.oidc = Some(
            build_oidc_runtime(
                &issuer,
                &provider.client_id,
                Some(&provider.client_secret),
                &redirect_uri,
                vec!["openid".to_string(), "email".to_string()],
            )
            .await
            .unwrap(),
        );
        state.allowed_origins = vec![Url::parse(&issuer).unwrap().origin().ascii_serialization()];
        (state, provider, issuer)
    }

    async fn auth_request(app: &Router, method: Method, uri: &str, headers: HeaderMap) -> Response {
        let mut builder = Request::builder().method(method).uri(uri);
        for (name, value) in headers.iter() {
            builder = builder.header(name.clone(), value.clone());
        }
        app.clone()
            .oneshot(builder.body(Body::empty()).unwrap())
            .await
            .unwrap()
    }

    fn response_cookie(response: &Response, name: &str) -> Option<String> {
        response
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .filter_map(|value| value.split(';').next())
            .filter_map(|pair| pair.split_once('='))
            .find_map(|(key, value)| (key == name).then(|| value.to_string()))
    }

    struct StartedAuth {
        state_value: String,
        pending: PendingAuth,
    }

    async fn begin_login(app: &Router, state: &AppState) -> StartedAuth {
        let response = auth_request(
            app,
            Method::GET,
            "/api/auth/login?returnTo=/dashboard",
            HeaderMap::new(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let location = response
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap();
        let parsed = Url::parse(location).unwrap();
        let state_value = parsed
            .query_pairs()
            .find_map(|(key, value)| (key == "state").then(|| value.into_owned()))
            .unwrap();
        assert!(parsed.query_pairs().any(|(key, _)| key == "code_challenge"));
        let pending = state
            .pending_auth_for_test(&state_value)
            .await
            .unwrap()
            .unwrap();
        StartedAuth {
            state_value,
            pending,
        }
    }

    fn callback_uri(state_value: &str, code: &str) -> String {
        let mut url = Url::parse("http://test/api/auth/callback").unwrap();
        url.query_pairs_mut()
            .append_pair("code", code)
            .append_pair("state", state_value);
        format!("{}?{}", url.path(), url.query().unwrap())
    }

    fn auth_headers(session: &str, csrf: &str, origin: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            HeaderValue::from_str(&format!("{SESSION_COOKIE}={session}; {CSRF_COOKIE}={csrf}"))
                .unwrap(),
        );
        headers.insert("x-csrf-token", HeaderValue::from_str(csrf).unwrap());
        headers.insert(header::ORIGIN, HeaderValue::from_str(origin).unwrap());
        headers.insert(
            header::HOST,
            HeaderValue::from_str("app.example.test").unwrap(),
        );
        headers
    }

    fn selected_tenant_headers(session: &str, csrf: &str, tenant_id: &str) -> HeaderMap {
        let mut headers = auth_headers(session, csrf, "https://app.example.test");
        headers.insert(
            "x-safeheap-customer-id",
            HeaderValue::from_str(tenant_id).unwrap(),
        );
        headers
    }

    async fn provisioned_test_identity(
        tenants: &[&str],
    ) -> (AppState, String, String, String, String) {
        let mut state = test_state(false, Some("gateway-secret"), Some("admin-secret"));
        let issuer = "https://issuer.test".to_string();
        let oidc_sub = "user-123".to_string();
        state.allowed_origins = vec!["https://app.example.test".to_string()];
        for tenant in tenants {
            state
                .upsert_customer_membership(&CustomerMembership {
                    issuer: issuer.clone(),
                    oidc_sub: oidc_sub.clone(),
                    customer_id: TenantId::parse(tenant).unwrap(),
                    status: CustomerMembershipStatus::Active,
                    created_at_ms: heap::now_ms(),
                })
                .await
                .unwrap();
        }
        let (session, csrf) = state
            .create_session(SessionIdentity {
                oidc_sub: oidc_sub.clone(),
                issuer: issuer.clone(),
            })
            .await
            .unwrap();
        (state, session, csrf, issuer, oidc_sub)
    }

    async fn customer_json_request(
        app: &Router,
        method: Method,
        uri: &str,
        mut headers: HeaderMap,
        body: Value,
    ) -> Response {
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        let mut builder = Request::builder().method(method).uri(uri);
        for (name, value) in headers.iter() {
            builder = builder.header(name.clone(), value.clone());
        }
        app.clone()
            .oneshot(
                builder
                    .body(Body::from(serde_json::to_vec(&body).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap()
    }

    async fn response_json(response: Response) -> Value {
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    #[test]
    fn production_configuration_fails_closed() {
        let base = production_config();
        assert!(base.validate().is_ok());
        assert!(!base.allow_shared_ingest_fallback);

        let mut config = base.clone();
        config.allow_shared_ingest_fallback = true;
        config.ingest_token = None;
        assert!(
            config
                .validate()
                .unwrap_err()
                .contains("SAFEHEAP_ALLOW_SHARED_INGEST_FALLBACK")
        );

        let mut config = base.clone();
        config.auth_store_mode = AuthStoreMode::Memory;
        assert!(
            config
                .validate()
                .unwrap_err()
                .contains("SAFEHEAP_AUTH_STORE=memory")
        );

        let mut config = base.clone();
        config.require_mongodb = false;
        assert!(
            config
                .validate()
                .unwrap_err()
                .contains("SAFEHEAP_REQUIRE_MONGODB")
        );

        let mut config = base.clone();
        config.mongodb_uri = None;
        assert!(config.validate().unwrap_err().contains("MONGODB_URI"));

        let mut config = base;
        config.ingest_token = None;
        assert!(
            config
                .validate()
                .unwrap_err()
                .contains("SAFEHEAP_INGEST_TOKEN")
        );
    }

    #[test]
    fn environment_and_demo_defaults_are_explicit() {
        assert_eq!(
            parse_environment(None).unwrap(),
            RuntimeEnvironment::Development
        );
        assert_eq!(
            parse_environment(Some("PRODUCTION")).unwrap(),
            RuntimeEnvironment::Production
        );
        assert!(parse_environment(Some("staging")).is_err());
        assert!(demo_mutations_enabled(RuntimeEnvironment::Development, None).unwrap());
        assert!(!demo_mutations_enabled(RuntimeEnvironment::Production, None).unwrap());
        assert!(demo_mutations_enabled(RuntimeEnvironment::Production, Some("TRUE")).unwrap());
        assert!(!demo_mutations_enabled(RuntimeEnvironment::Development, Some("false")).unwrap());
        assert!(demo_mutations_enabled(RuntimeEnvironment::Development, Some("maybe")).is_err());

        let local = RuntimeConfig {
            environment: RuntimeEnvironment::Development,
            require_mongodb: false,
            mongodb_uri: None,
            mongodb_database: "safeheap".to_string(),
            auth_store_mode: AuthStoreMode::Memory,
            ingest_token: None,
            admin_token: None,
            allow_shared_ingest_fallback: false,
            demo_mutations_enabled: true,
            oidc_issuer: None,
            oidc_client_id: None,
            oidc_client_secret: None,
            oidc_redirect_uri: None,
            oidc_scopes: vec!["email".to_string(), "profile".to_string()],
            allowed_origins: Vec::new(),
            session_ttl_secs: 86_400,
            gateway_online_window_secs: 300,
        };
        assert!(local.validate().is_ok());

        assert_eq!(
            parse_auth_store_mode(
                None,
                Some("mongodb://host"),
                RuntimeEnvironment::Development
            )
            .unwrap(),
            AuthStoreMode::MongoDb
        );
        assert_eq!(
            parse_auth_store_mode(None, None, RuntimeEnvironment::Development).unwrap(),
            AuthStoreMode::Memory
        );
        assert_eq!(
            parse_auth_store_mode(None, None, RuntimeEnvironment::Production).unwrap(),
            AuthStoreMode::MongoDb
        );
        assert_eq!(
            parse_auth_store_mode(Some("memory"), None, RuntimeEnvironment::Development).unwrap(),
            AuthStoreMode::Memory
        );
        assert!(
            parse_auth_store_mode(Some("sqlite"), None, RuntimeEnvironment::Development).is_err()
        );
    }

    #[tokio::test]
    async fn production_startup_rejects_missing_required_config() {
        let mut config = production_config();
        config.ingest_token = None;
        let err = match AppState::new(config).await {
            Ok(_) => panic!("startup must fail without SAFEHEAP_INGEST_TOKEN"),
            Err(err) => err,
        };
        assert!(err.contains("SAFEHEAP_INGEST_TOKEN"));

        let mut config = production_config();
        config.mongodb_uri = None;
        let err = match AppState::new(config).await {
            Ok(_) => panic!("startup must fail without MONGODB_URI"),
            Err(err) => err,
        };
        assert!(err.contains("MONGODB_URI"));
    }

    #[test]
    fn state_authorization_uses_startup_configuration() {
        let state = test_state(false, Some("gateway-secret"), Some("admin-secret"));
        let mut ingest_headers = HeaderMap::new();
        ingest_headers.insert(
            "x-safeheap-token",
            HeaderValue::from_static("gateway-secret"),
        );
        let mut admin_headers = HeaderMap::new();
        admin_headers.insert(
            "x-safeheap-admin-token",
            HeaderValue::from_static("admin-secret"),
        );
        assert!(state.ingest_authorized(&ingest_headers));
        assert!(!state.ingest_authorized(&HeaderMap::new()));
        assert!(state.admin_authorized(&admin_headers));
        assert!(!state.admin_authorized(&HeaderMap::new()));

        let local = test_state(true, None, None);
        assert!(local.ingest_authorized(&HeaderMap::new()));
        assert!(!local.admin_authorized(&HeaderMap::new()));
    }

    #[tokio::test]
    async fn production_router_disables_demo_mutation_routes() {
        let app = Router::new().nest(
            "/api",
            api_router(test_state(false, Some("gateway-secret"), None)),
        );
        assert_eq!(
            route_status(&app, Method::GET, "/api/heap/demo/risk").await,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            route_status(&app, Method::GET, "/api/batches/POLLACHI-2026-11-B04/close").await,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            route_status(&app, Method::GET, "/api/heap/nodes/A1-1/rake").await,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            route_status(&app, Method::GET, "/api/customer/batches").await,
            StatusCode::UNAUTHORIZED
        );
    }

    #[tokio::test]
    async fn development_router_keeps_demo_mutation_routes() {
        let app = Router::new().nest("/api", api_router(test_state(true, None, None)));
        assert_eq!(
            route_status(&app, Method::GET, "/api/heap/demo/risk").await,
            StatusCode::METHOD_NOT_ALLOWED
        );
        assert_eq!(
            route_status(&app, Method::GET, "/api/batches/POLLACHI-2026-11-B04/close").await,
            StatusCode::METHOD_NOT_ALLOWED
        );
        assert_eq!(
            route_status(&app, Method::GET, "/api/heap/nodes/A1-1/rake").await,
            StatusCode::METHOD_NOT_ALLOWED
        );
    }

    #[tokio::test]
    async fn customer_routes_require_session_and_scope_to_one_tenant() {
        let no_session = Router::new().nest(
            "/api",
            api_router(test_state(
                false,
                Some("gateway-secret"),
                Some("admin-secret"),
            )),
        );
        assert_eq!(
            route_status(&no_session, Method::GET, "/api/customer/batches").await,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            route_status(&no_session, Method::GET, "/api/customer/gateways").await,
            StatusCode::UNAUTHORIZED
        );

        // Registering hardware must not need an admin-provisioned membership: a
        // signed-in account lands in the open workspace tenant instead.
        let (state, session, csrf, _, _) = provisioned_test_identity(&[]).await;
        assert_eq!(state.open_tenant.as_str(), "customer-a");
        let app = Router::new().nest("/api", api_router(state));
        assert_eq!(
            auth_request(
                &app,
                Method::GET,
                "/api/customer/batches",
                auth_headers(&session, &csrf, "https://app.example.test"),
            )
            .await
            .status(),
            StatusCode::OK,
            "an account without membership uses the open workspace"
        );
        assert_eq!(
            auth_request(
                &app,
                Method::GET,
                "/api/customer/gateways",
                auth_headers(&session, &csrf, "https://app.example.test"),
            )
            .await
            .status(),
            StatusCode::OK,
            "the hub list follows the same open workspace"
        );
        assert_eq!(
            auth_request(
                &app,
                Method::GET,
                "/api/customer/batches",
                selected_tenant_headers(&session, &csrf, "customer-b"),
            )
            .await
            .status(),
            StatusCode::FORBIDDEN,
            "naming another tenant is still refused"
        );
    }

    #[tokio::test]
    async fn customer_batch_detail_returns_latest_reading_per_sphere() {
        let (state, session, csrf, _, _) = provisioned_test_identity(&["customer-a"]).await;
        let app = Router::new().nest("/api", api_router(state.clone()));
        let headers = selected_tenant_headers(&session, &csrf, "customer-a");

        assert_eq!(
            customer_json_request(
                &app,
                Method::POST,
                "/api/customer/batches",
                headers.clone(),
                json!({
                    "batchId": "READ-BATCH",
                    "customer": "Customer A",
                    "heap": "Heap A",
                    "yard": "Yard A",
                    "cropMode": "copra",
                    "plannedSpheres": 2
                }),
            )
            .await
            .status(),
            StatusCode::CREATED
        );

        let store = state.customer_store();
        let tenant = TenantId::parse("customer-a").unwrap();
        for (seq, moisture) in [(1u64, 11.0), (2u64, 12.5)] {
            let telemetry: SensorTelemetry = serde_json::from_value(json!({
                "moistureWetBasisPct": moisture,
                "temperatureC": 34.0,
                "riskLevel": "NORMAL",
                "capturedAtEpochMs": heap::now_ms()
            }))
            .unwrap();
            store
                .store_customer_reading(
                    &tenant,
                    "READ-BATCH",
                    "SPHERE-R1",
                    "SPHERE-R1",
                    Some("boot-1"),
                    seq,
                    telemetry,
                    heap::now_ms(),
                )
                .await
                .unwrap();
        }

        let detail = response_json(
            auth_request(
                &app,
                Method::GET,
                "/api/customer/batches/READ-BATCH",
                headers,
            )
            .await,
        )
        .await;
        let readings = detail["readings"].as_array().expect("readings array");
        assert_eq!(
            readings.len(),
            1,
            "only the latest reading per sphere is kept"
        );
        assert_eq!(readings[0]["nodeId"], "SPHERE-R1");
        assert_eq!(readings[0]["moistureWetBasisPct"], json!(12.5));
        assert_eq!(readings[0]["riskLevel"], "NORMAL");
    }

    #[tokio::test]
    async fn customer_sphere_registration_can_be_removed_until_it_reports() {
        let (state, session, csrf, _, _) = provisioned_test_identity(&["customer-a"]).await;
        let app = Router::new().nest("/api", api_router(state.clone()));
        let headers = selected_tenant_headers(&session, &csrf, "customer-a");

        assert_eq!(
            customer_json_request(
                &app,
                Method::POST,
                "/api/customer/batches",
                headers.clone(),
                json!({
                    "batchId": "NEW-BATCH-REMOVE",
                    "customer": "Customer A",
                    "heap": "Heap A",
                    "yard": "Yard A",
                    "cropMode": "copra",
                    "plannedSpheres": 2
                }),
            )
            .await
            .status(),
            StatusCode::CREATED
        );
        for hardware_id in ["SPHERE-A-0001", "SPHERE-A-0002"] {
            assert_eq!(
                customer_json_request(
                    &app,
                    Method::POST,
                    "/api/customer/batches/NEW-BATCH-REMOVE/spheres",
                    headers.clone(),
                    json!({ "hardwareId": hardware_id, "label": null }),
                )
                .await
                .status(),
                StatusCode::CREATED
            );
        }

        assert_eq!(
            auth_request(
                &app,
                Method::DELETE,
                "/api/customer/batches/NEW-BATCH-REMOVE/spheres/SPHERE-A-0001",
                headers.clone(),
            )
            .await
            .status(),
            StatusCode::OK
        );
        assert_eq!(
            auth_request(
                &app,
                Method::DELETE,
                "/api/customer/batches/NEW-BATCH-REMOVE/spheres/SPHERE-A-0001",
                headers.clone(),
            )
            .await
            .status(),
            StatusCode::NOT_FOUND,
            "removing an unknown registration must not look like success"
        );

        // A sphere that has already reported keeps its record: the stored
        // readings belong to it.
        if let CustomerStore::Memory(store) = state.customer_store() {
            let mut data = store.data.lock().unwrap();
            data.spheres
                .get_mut("NEW-BATCH-REMOVE:SPHERE-A-0002")
                .expect("the second sphere is registered")
                .last_reporting_at_ms = Some(heap::now_ms());
        }
        assert_eq!(
            auth_request(
                &app,
                Method::DELETE,
                "/api/customer/batches/NEW-BATCH-REMOVE/spheres/SPHERE-A-0002",
                headers,
            )
            .await
            .status(),
            StatusCode::CONFLICT
        );
    }

    #[tokio::test]
    async fn customer_tenant_selection_requires_active_membership() {
        let (state, session, csrf, _, _) =
            provisioned_test_identity(&["customer-a", "customer-b"]).await;
        let app = Router::new().nest("/api", api_router(state));

        assert_eq!(
            auth_request(
                &app,
                Method::GET,
                "/api/customer/batches",
                auth_headers(&session, &csrf, "https://app.example.test"),
            )
            .await
            .status(),
            StatusCode::BAD_REQUEST,
            "a user with multiple memberships must select one"
        );

        let mut conflicting = selected_tenant_headers(&session, &csrf, "customer-a");
        conflicting.insert(
            "x-safeheap-tenant-id",
            HeaderValue::from_static("customer-b"),
        );
        assert_eq!(
            auth_request(&app, Method::GET, "/api/customer/batches", conflicting)
                .await
                .status(),
            StatusCode::BAD_REQUEST,
            "conflicting tenant selectors must be rejected"
        );

        let mut duplicate = selected_tenant_headers(&session, &csrf, "customer-a");
        duplicate.append(
            "x-safeheap-customer-id",
            HeaderValue::from_static("customer-b"),
        );
        assert_eq!(
            auth_request(&app, Method::GET, "/api/customer/batches", duplicate)
                .await
                .status(),
            StatusCode::BAD_REQUEST,
            "duplicate selectors must not be silently interpreted differently by proxies"
        );

        let forbidden = selected_tenant_headers(&session, &csrf, "customer-c");
        assert_eq!(
            auth_request(&app, Method::GET, "/api/customer/batches", forbidden)
                .await
                .status(),
            StatusCode::FORBIDDEN
        );

        let allowed = selected_tenant_headers(&session, &csrf, "customer-a");
        assert_eq!(
            auth_request(&app, Method::GET, "/api/customer/batches", allowed)
                .await
                .status(),
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn customer_batch_and_sphere_reads_are_tenant_scoped() {
        let (state, session, csrf, _, _) = provisioned_test_identity(&["customer-a"]).await;
        let store = state.customer_store().clone();
        let tenant_a = TenantId::parse("customer-a").unwrap();
        let tenant_b = TenantId::parse("customer-b").unwrap();
        store
            .create_customer_batch(
                &tenant_a,
                &stored_customer_batch("BATCH-A", Some("customer-a")),
            )
            .await
            .unwrap();
        store
            .create_customer_batch(
                &tenant_b,
                &stored_customer_batch("BATCH-B", Some("customer-b")),
            )
            .await
            .unwrap();
        store
            .register_customer_sphere(
                &tenant_a,
                &stored_customer_sphere("BATCH-A", "SPHERE-A", Some("customer-a")),
            )
            .await
            .unwrap();
        store
            .register_customer_sphere(
                &tenant_b,
                &stored_customer_sphere("BATCH-B", "SPHERE-B", Some("customer-b")),
            )
            .await
            .unwrap();
        if let CustomerStore::Memory(memory) = &store {
            memory.data.lock().unwrap().batches.insert(
                "LEGACY-BATCH".to_string(),
                stored_customer_batch("LEGACY-BATCH", None),
            );
        }

        let app = Router::new().nest("/api", api_router(state));
        let headers = selected_tenant_headers(&session, &csrf, "customer-a");
        let list = auth_request(&app, Method::GET, "/api/customer/batches", headers.clone()).await;
        assert_eq!(list.status(), StatusCode::OK);
        let list = response_json(list).await;
        assert_eq!(list["batches"].as_array().unwrap().len(), 1);
        assert_eq!(list["batches"][0]["id"], "BATCH-A");
        assert!(list["batches"][0].get("_id").is_none());

        assert_eq!(
            auth_request(
                &app,
                Method::GET,
                "/api/customer/batches/BATCH-B",
                headers.clone(),
            )
            .await
            .status(),
            StatusCode::NOT_FOUND,
            "foreign tenant batches are indistinguishable from missing records"
        );
        assert_eq!(
            auth_request(
                &app,
                Method::GET,
                "/api/customer/batches/LEGACY-BATCH",
                headers,
            )
            .await
            .status(),
            StatusCode::NOT_FOUND,
            "unassigned legacy records must remain inaccessible"
        );

        let mut collect_headers = selected_tenant_headers(&session, &csrf, "customer-a");
        collect_headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        let collect = customer_json_request(
            &app,
            Method::POST,
            "/api/customer/batches/BATCH-B/spheres/SPHERE-B/collect",
            collect_headers,
            json!({ "source": "MANUAL" }),
        )
        .await;
        assert_eq!(collect.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn customer_mutations_require_csrf_and_assign_tenant_server_side() {
        let (state, session, csrf, _, _) = provisioned_test_identity(&["customer-a"]).await;
        let app = Router::new().nest("/api", api_router(state));
        let batch_body = json!({
            "batchId": "NEW-BATCH-A",
            "customer": "Customer A",
            "heap": "Heap A",
            "yard": "Yard A",
            "cropMode": "copra",
            "plannedSpheres": 2
        });

        let mut no_csrf = auth_headers(&session, &csrf, "https://app.example.test");
        no_csrf.insert(
            "x-safeheap-customer-id",
            HeaderValue::from_static("customer-a"),
        );
        no_csrf.remove("x-csrf-token");
        assert_eq!(
            customer_json_request(
                &app,
                Method::POST,
                "/api/customer/batches",
                no_csrf,
                batch_body.clone(),
            )
            .await
            .status(),
            StatusCode::FORBIDDEN
        );

        let mut forged_body = batch_body.clone();
        forged_body["tenantId"] = json!("customer-b");
        assert_eq!(
            customer_json_request(
                &app,
                Method::POST,
                "/api/customer/batches",
                selected_tenant_headers(&session, &csrf, "customer-a"),
                forged_body,
            )
            .await
            .status(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "clients cannot supply a tenant assignment in the body"
        );

        let created = customer_json_request(
            &app,
            Method::POST,
            "/api/customer/batches",
            selected_tenant_headers(&session, &csrf, "customer-a"),
            batch_body,
        )
        .await;
        assert_eq!(created.status(), StatusCode::CREATED);
        let created = response_json(created).await;
        assert_eq!(created["batch"]["id"], "NEW-BATCH-A");
        assert!(created["batch"].get("_id").is_none());
        assert_eq!(created["batch"]["tenantId"], "customer-a");

        let mut forged_sphere = json!({ "hardwareId": "SPHERE-A" });
        forged_sphere["tenantId"] = json!("customer-b");
        assert_eq!(
            customer_json_request(
                &app,
                Method::POST,
                "/api/customer/batches/NEW-BATCH-A/spheres",
                selected_tenant_headers(&session, &csrf, "customer-a"),
                forged_sphere,
            )
            .await
            .status(),
            StatusCode::UNPROCESSABLE_ENTITY
        );

        let registered = customer_json_request(
            &app,
            Method::POST,
            "/api/customer/batches/NEW-BATCH-A/spheres",
            selected_tenant_headers(&session, &csrf, "customer-a"),
            json!({ "hardwareId": "SPHERE-A" }),
        )
        .await;
        assert_eq!(registered.status(), StatusCode::CREATED);
        let registered = response_json(registered).await;
        assert_eq!(registered["sphere"]["id"], "NEW-BATCH-A:SPHERE-A");
        assert!(registered["sphere"].get("_id").is_none());
        assert_eq!(registered["sphere"]["tenantId"], "customer-a");
    }

    #[tokio::test]
    async fn customer_ingest_derives_tenant_from_registered_batch_and_sphere() {
        let state = test_state(false, Some("gateway-secret"), None);
        let store = state.customer_store().clone();
        let tenant_a = TenantId::parse("customer-a").unwrap();
        let tenant_b = TenantId::parse("customer-b").unwrap();
        store
            .create_customer_batch(
                &tenant_a,
                &stored_customer_batch("INGEST-A", Some("customer-a")),
            )
            .await
            .unwrap();
        store
            .create_customer_batch(
                &tenant_b,
                &stored_customer_batch("INGEST-B", Some("customer-b")),
            )
            .await
            .unwrap();
        store
            .register_customer_sphere(
                &tenant_a,
                &stored_customer_sphere("INGEST-A", "SPHERE-1", Some("customer-a")),
            )
            .await
            .unwrap();
        store
            .register_customer_sphere(
                &tenant_b,
                &stored_customer_sphere("INGEST-B", "SPHERE-1", Some("customer-b")),
            )
            .await
            .unwrap();

        let target = ingest_target(&state, "INGEST-A").await.unwrap();
        match target {
            IngestTarget::Customer {
                tenant_id,
                tenant_by_device,
            } => {
                assert_eq!(tenant_id, tenant_a);
                assert_eq!(tenant_by_device.get("SPHERE-1"), Some(&tenant_a));
            }
            IngestTarget::Demo => panic!("customer batch must remain customer-scoped"),
        }

        let mut wire: Value = serde_json::from_str(V2_FIXTURE).unwrap();
        wire["batchId"] = json!("INGEST-A");
        wire["snapshots"][0]["nodeId"] = json!("SPHERE-1");
        wire["tenantId"] = json!("customer-b");
        let parsed: BatchIngestRequest = serde_json::from_value(wire).unwrap();
        validate_ingest(&parsed, true).expect("customer packet remains valid");
        assert!(unregistered_devices(&parsed, &HashSet::from(["SPHERE-1".to_string()])).is_empty());

        let reported_at_ms = 1_800_000_000_000;
        state
            .customer_store()
            .mark_reporting(
                &tenant_a,
                "INGEST-A",
                &[("SPHERE-1".to_string(), reported_at_ms)],
            )
            .await
            .unwrap();
        let tenant_a_spheres = store.customer_spheres(&tenant_a, "INGEST-A").await.unwrap();
        let tenant_b_spheres = store.customer_spheres(&tenant_b, "INGEST-B").await.unwrap();
        assert_eq!(
            tenant_a_spheres[0].last_reporting_at_ms,
            Some(reported_at_ms)
        );
        assert_eq!(tenant_b_spheres[0].last_reporting_at_ms, None);

        let legacy = stored_customer_batch("LEGACY-INGEST", None);
        if let CustomerStore::Memory(memory) = &store {
            memory
                .data
                .lock()
                .unwrap()
                .batches
                .insert(legacy.id.clone(), legacy);
        }
        match ingest_target(&state, "LEGACY-INGEST").await {
            Err((status, _)) => assert_eq!(status, StatusCode::FORBIDDEN),
            Ok(_) => panic!("unassigned legacy batches must not accept customer ingest"),
        }
    }

    #[tokio::test]
    async fn oidc_login_is_optional() {
        let app = Router::new().nest(
            "/api",
            api_router(test_state(false, Some("gateway-secret"), None)),
        );
        assert_eq!(
            route_status(&app, Method::GET, "/api/auth/login").await,
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(
            route_status(&app, Method::GET, "/api/auth/callback?code=x&state=y").await,
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(
            route_status(&app, Method::GET, "/api/auth/me").await,
            StatusCode::UNAUTHORIZED
        );
    }

    #[test]
    fn oidc_configuration_requires_complete_https_settings() {
        let mut config = production_config();
        config.oidc_client_id = Some("client-123".to_string());
        assert!(config.validate().unwrap_err().contains("requires"));

        let mut config = production_config();
        config.oidc_issuer = Some("http://issuer.test".to_string());
        config.oidc_client_id = Some("client-123".to_string());
        config.oidc_redirect_uri = Some("http://app.test/api/auth/callback".to_string());
        assert!(config.validate().unwrap_err().contains("HTTPS"));

        let mut config = production_config();
        config.oidc_issuer = Some("https://issuer.test".to_string());
        config.oidc_client_id = Some("client-123".to_string());
        config.oidc_redirect_uri = Some("https://app.test/api/auth/callback".to_string());
        assert!(config.validate().is_ok());
    }

    #[test]
    fn safe_return_to_only_allows_relative_paths() {
        assert_eq!(safe_return_to(Some("/dashboard".to_string())), "/dashboard");
        assert_eq!(safe_return_to(None), "/");
        assert_eq!(safe_return_to(Some("//evil.test".to_string())), "/");
        assert_eq!(safe_return_to(Some("https://evil.test".to_string())), "/");
        assert_eq!(safe_return_to(Some("/\\evil".to_string())), "/");
    }

    #[tokio::test]
    async fn session_tokens_are_hashed_expired_and_revocable() {
        let state = test_state(false, None, None);
        let (session_token, _) = state
            .create_session(SessionIdentity {
                oidc_sub: "user-123".to_string(),
                issuer: "https://issuer.test".to_string(),
            })
            .await
            .unwrap();
        let hash = hash_token(&session_token);
        assert!(state.auth_session(&hash).await.unwrap().is_some());
        match &state.auth_store {
            AuthStore::Memory(store) => {
                assert!(!store.sessions.lock().unwrap().contains_key(&session_token));
            }
            AuthStore::MongoDb => panic!("expected memory auth store"),
        }

        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            HeaderValue::from_str(&format!("{SESSION_COOKIE}={session_token}")).unwrap(),
        );
        assert_eq!(
            state
                .session_identity(&headers)
                .await
                .unwrap()
                .unwrap()
                .oidc_sub,
            "user-123"
        );

        state
            .expire_session_for_test(&hash, heap::now_ms() - 1)
            .await
            .unwrap();
        assert!(state.session_identity(&headers).await.unwrap().is_none());

        let (second_session, _) = state
            .create_session(SessionIdentity {
                oidc_sub: "user-123".to_string(),
                issuer: "https://issuer.test".to_string(),
            })
            .await
            .unwrap();
        headers.insert(
            header::COOKIE,
            HeaderValue::from_str(&format!("{SESSION_COOKIE}={second_session}")).unwrap(),
        );
        assert!(state.session_identity(&headers).await.unwrap().is_some());
        state.revoke_session(&headers).await.unwrap();
        assert!(state.session_identity(&headers).await.unwrap().is_none());
    }

    #[test]
    fn csrf_requires_origin_cookie_and_header() {
        let csrf = "csrf-token";
        let allowed = vec!["https://app.example.test".to_string()];
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            HeaderValue::from_str(&format!("{CSRF_COOKIE}={csrf}")).unwrap(),
        );
        headers.insert("x-csrf-token", HeaderValue::from_str(csrf).unwrap());
        headers.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://app.example.test"),
        );
        assert!(csrf_authorized_with(
            &headers,
            RuntimeEnvironment::Production,
            &allowed
        ));

        headers.remove(header::ORIGIN);
        assert!(!csrf_authorized_with(
            &headers,
            RuntimeEnvironment::Production,
            &allowed
        ));
        headers.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://evil.example.test"),
        );
        assert!(!csrf_authorized_with(
            &headers,
            RuntimeEnvironment::Production,
            &allowed
        ));
        headers.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://app.example.test"),
        );
        headers.insert("x-csrf-token", HeaderValue::from_static("wrong"));
        assert!(!csrf_authorized_with(
            &headers,
            RuntimeEnvironment::Production,
            &allowed
        ));
    }

    #[tokio::test]
    async fn oidc_login_callback_me_and_logout_work_together() {
        let (state, provider, issuer) = oidc_test_state().await;
        let app = Router::new().nest("/api", api_router(state.clone()));
        let started = begin_login(&app, &state).await;
        provider.codes.lock().unwrap().insert(
            "code-ok".to_string(),
            FakeCode {
                verifier: started.pending.pkce_verifier.clone(),
                nonce: started.pending.nonce.clone(),
            },
        );

        let response = auth_request(
            &app,
            Method::GET,
            &callback_uri(&started.state_value, "code-ok"),
            HeaderMap::new(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        assert_eq!(response.headers()[header::LOCATION], "/dashboard");
        let session = response_cookie(&response, SESSION_COOKIE).unwrap();
        let csrf = response_cookie(&response, CSRF_COOKIE).unwrap();

        let mut me_headers = HeaderMap::new();
        me_headers.insert(
            header::COOKIE,
            HeaderValue::from_str(&format!("{SESSION_COOKIE}={session}")).unwrap(),
        );
        let me = auth_request(&app, Method::GET, "/api/auth/me", me_headers.clone()).await;
        assert_eq!(me.status(), StatusCode::OK);
        let body = axum::body::to_bytes(me.into_body(), usize::MAX)
            .await
            .unwrap();
        let body: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["sub"], "user-123");
        assert_eq!(body["tenantIds"], json!([]));

        let logout = auth_request(
            &app,
            Method::POST,
            "/api/auth/logout",
            auth_headers(&session, &csrf, &issuer),
        )
        .await;
        assert_eq!(logout.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            auth_request(&app, Method::GET, "/api/auth/me", me_headers)
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );
    }

    #[tokio::test]
    async fn oidc_callback_rejects_replayed_state() {
        let (state, provider, _) = oidc_test_state().await;
        let app = Router::new().nest("/api", api_router(state.clone()));
        let started = begin_login(&app, &state).await;
        provider.codes.lock().unwrap().insert(
            "code-once".to_string(),
            FakeCode {
                verifier: started.pending.pkce_verifier.clone(),
                nonce: started.pending.nonce.clone(),
            },
        );
        let uri = callback_uri(&started.state_value, "code-once");
        assert_eq!(
            auth_request(&app, Method::GET, &uri, HeaderMap::new())
                .await
                .status(),
            StatusCode::SEE_OTHER
        );
        assert_eq!(
            auth_request(&app, Method::GET, &uri, HeaderMap::new())
                .await
                .status(),
            StatusCode::BAD_REQUEST
        );
    }

    #[tokio::test]
    async fn oidc_callback_rejects_expired_pending_auth() {
        let (state, provider, _) = oidc_test_state().await;
        let app = Router::new().nest("/api", api_router(state.clone()));
        let started = begin_login(&app, &state).await;
        provider.codes.lock().unwrap().insert(
            "code-expired-state".to_string(),
            FakeCode {
                verifier: started.pending.pkce_verifier.clone(),
                nonce: started.pending.nonce.clone(),
            },
        );
        state
            .expire_pending_auth_for_test(&started.state_value, heap::now_ms() - 1)
            .await
            .unwrap();
        assert_eq!(
            auth_request(
                &app,
                Method::GET,
                &callback_uri(&started.state_value, "code-expired-state"),
                HeaderMap::new()
            )
            .await
            .status(),
            StatusCode::BAD_REQUEST
        );
        assert!(
            state
                .pending_auth_for_test(&started.state_value)
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn oidc_callback_rejects_pkce_failure() {
        let (state, provider, _) = oidc_test_state().await;
        let app = Router::new().nest("/api", api_router(state.clone()));
        let started = begin_login(&app, &state).await;
        provider.codes.lock().unwrap().insert(
            "code-pkce".to_string(),
            FakeCode {
                verifier: "wrong-verifier".to_string(),
                nonce: started.pending.nonce.clone(),
            },
        );
        assert_eq!(
            auth_request(
                &app,
                Method::GET,
                &callback_uri(&started.state_value, "code-pkce"),
                HeaderMap::new()
            )
            .await
            .status(),
            StatusCode::BAD_GATEWAY
        );
    }

    #[tokio::test]
    async fn oidc_callback_rejects_invalid_id_tokens() {
        for fault in [
            TokenFault::BadIssuer,
            TokenFault::BadAudience,
            TokenFault::Expired,
            TokenFault::BadSignature,
        ] {
            let (state, provider, _) = oidc_test_state().await;
            let app = Router::new().nest("/api", api_router(state.clone()));
            let started = begin_login(&app, &state).await;
            provider.codes.lock().unwrap().insert(
                "code-invalid".to_string(),
                FakeCode {
                    verifier: started.pending.pkce_verifier.clone(),
                    nonce: started.pending.nonce.clone(),
                },
            );
            *provider.fault.lock().unwrap() = fault;
            assert_eq!(
                auth_request(
                    &app,
                    Method::GET,
                    &callback_uri(&started.state_value, "code-invalid"),
                    HeaderMap::new()
                )
                .await
                .status(),
                StatusCode::BAD_GATEWAY
            );
        }
    }

    fn dedicated_test_mongo_uri() -> Option<String> {
        let Some(uri) = env_non_empty("SAFEHEAP_TEST_MONGODB_URI") else {
            eprintln!(
                "SKIPPED: SAFEHEAP_TEST_MONGODB_URI is unset, so this test never touched MongoDB"
            );
            return None;
        };
        assert!(
            !uri.starts_with("mongodb+srv://"),
            "SAFEHEAP_TEST_MONGODB_URI must be a dedicated non-Atlas test URI"
        );
        assert!(
            !uri.contains("mongodb.net"),
            "SAFEHEAP_TEST_MONGODB_URI must not point at Atlas"
        );
        if let Some(live) = env_non_empty("MONGODB_URI") {
            assert_ne!(
                uri, live,
                "SAFEHEAP_TEST_MONGODB_URI must not reuse the live MONGODB_URI"
            );
        }
        Some(uri)
    }

    fn mongo_test_config(uri: &str, database: &str) -> RuntimeConfig {
        RuntimeConfig {
            environment: RuntimeEnvironment::Development,
            require_mongodb: true,
            mongodb_uri: Some(uri.to_string()),
            mongodb_database: database.to_string(),
            auth_store_mode: AuthStoreMode::MongoDb,
            ingest_token: None,
            admin_token: None,
            allow_shared_ingest_fallback: false,
            demo_mutations_enabled: true,
            oidc_issuer: None,
            oidc_client_id: None,
            oidc_client_secret: None,
            oidc_redirect_uri: None,
            oidc_scopes: vec!["email".to_string(), "profile".to_string()],
            allowed_origins: Vec::new(),
            session_ttl_secs: 86_400,
            gateway_online_window_secs: 300,
        }
    }

    #[tokio::test]
    async fn mongo_gateway_heartbeat_and_deploy_round_trip() {
        let Some(uri) = dedicated_test_mongo_uri() else {
            return;
        };
        let database = format!(
            "safeheap_gateway_test_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let state = AppState::new(mongo_test_config(&uri, &database))
            .await
            .expect("dedicated MongoDB test storage must be reachable");
        let store = state.customer_store();
        let tenant = TenantId::parse("customer-a").unwrap();
        let other = TenantId::parse("customer-b").unwrap();

        let credential = random_token();
        store
            .enroll_customer_gateway(
                &tenant,
                &CustomerGatewayRecord {
                    id: "HUB-MONGO".to_string(),
                    tenant_id: tenant.clone(),
                    hub_id: "HUB-MONGO".to_string(),
                    token_hash: hash_token(&credential),
                    status: GatewayStatus::Active,
                    created_at_ms: heap::now_ms(),
                    revoked_at_ms: None,
                    last_seen_at_ms: None,
                    firmware_version: None,
                    queue_depth: None,
                },
            )
            .await
            .unwrap();

        assert!(
            !store
                .record_customer_heartbeat(&other, "HUB-MONGO", 1, None, None)
                .await
                .unwrap(),
            "a heartbeat must not update another tenant's hub"
        );
        assert!(
            store
                .record_customer_heartbeat(
                    &tenant,
                    "HUB-MONGO",
                    1_790_000_000_000,
                    Some("1.4.2"),
                    Some(12)
                )
                .await
                .unwrap()
        );
        let listed = store.customer_gateways(&tenant).await.unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].last_seen_at_ms, Some(1_790_000_000_000));
        assert_eq!(listed[0].firmware_version.as_deref(), Some("1.4.2"));
        assert_eq!(listed[0].queue_depth, Some(12));
        assert!(store.customer_gateways(&other).await.unwrap().is_empty());

        store
            .record_customer_heartbeat(&tenant, "HUB-MONGO", 1_790_000_001_000, None, None)
            .await
            .unwrap();
        let listed = store.customer_gateways(&tenant).await.unwrap();
        assert_eq!(listed[0].queue_depth, None, "an omitted depth clears");
        assert_eq!(
            listed[0].firmware_version.as_deref(),
            Some("1.4.2"),
            "an omitted firmware version does not clear"
        );

        store
            .create_customer_batch(
                &tenant,
                &stored_customer_batch("HEAP-M", Some("customer-a")),
            )
            .await
            .unwrap();
        store
            .register_customer_sphere(
                &tenant,
                &stored_customer_sphere("HEAP-M", "SPH-1", Some("customer-a")),
            )
            .await
            .unwrap();
        assert!(
            store
                .deploy_customer_sphere(&tenant, "HEAP-M:SPH-1", 1_790_000_002_000)
                .await
                .unwrap()
        );
        let spheres = store.customer_spheres(&tenant, "HEAP-M").await.unwrap();
        assert_eq!(spheres[0].deployed_at_ms, Some(1_790_000_002_000));
        assert!(
            !store
                .deploy_customer_sphere(&other, "HEAP-M:SPH-1", 1)
                .await
                .unwrap(),
            "another tenant must not record a deployment"
        );
    }

    /// The Mongo-backed routes, not just the Mongo-backed store: a hub credential
    /// arriving over HTTP has to authorize against a gateway document that really
    /// lives in MongoDB, and the ingest write has to land there.
    #[tokio::test]
    async fn mongo_hub_routes_authorize_and_write_over_http() {
        let Some(uri) = dedicated_test_mongo_uri() else {
            return;
        };
        let database = format!(
            "safeheap_http_test_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let state = AppState::new(mongo_test_config(&uri, &database))
            .await
            .expect("dedicated MongoDB test storage must be reachable");
        let store = state.customer_store();
        let tenant = TenantId::parse("customer-a").unwrap();
        let credential = random_token();
        store
            .enroll_customer_gateway(
                &tenant,
                &CustomerGatewayRecord {
                    id: "HUB-HTTP".to_string(),
                    tenant_id: tenant.clone(),
                    hub_id: "HUB-HTTP".to_string(),
                    token_hash: hash_token(&credential),
                    status: GatewayStatus::Active,
                    created_at_ms: heap::now_ms(),
                    revoked_at_ms: None,
                    last_seen_at_ms: None,
                    firmware_version: None,
                    queue_depth: None,
                },
            )
            .await
            .unwrap();
        store
            .create_customer_batch(
                &tenant,
                &stored_customer_batch("HEAP-H", Some("customer-a")),
            )
            .await
            .unwrap();
        store
            .register_customer_sphere(
                &tenant,
                &stored_customer_sphere("HEAP-H", "SPH-1", Some("customer-a")),
            )
            .await
            .unwrap();
        let app = Router::new().nest("/api", api_router(state.clone()));

        let response = customer_json_request(
            &app,
            Method::POST,
            "/api/gateway/heartbeat",
            gateway_headers(&credential),
            json!({ "hubId": "HUB-HTTP", "firmwareVersion": "1.4.2", "queueDepth": 12 }),
        )
        .await;
        assert_eq!(
            response.status(),
            StatusCode::OK,
            "an enrolled MongoDB gateway must authorize a heartbeat"
        );
        let listed = store.customer_gateways(&tenant).await.unwrap();
        assert_eq!(listed[0].queue_depth, Some(12));
        assert_eq!(listed[0].firmware_version.as_deref(), Some("1.4.2"));
        assert!(
            listed[0].last_seen_at_ms.is_some(),
            "the heartbeat must be persisted, not just acknowledged"
        );

        let response = customer_json_request(
            &app,
            Method::POST,
            "/api/ingest",
            HeaderMap::new(),
            customer_ingest_body("HEAP-H", "HUB-HTTP", "SPH-1", 3),
        )
        .await;
        assert_eq!(
            response.status(),
            StatusCode::UNAUTHORIZED,
            "a MongoDB-backed gateway must still refuse a credential-less upload"
        );

        let response = customer_json_request(
            &app,
            Method::POST,
            "/api/ingest",
            gateway_headers(&credential),
            customer_ingest_body("HEAP-H", "HUB-HTTP", "SPH-1", 3),
        )
        .await;
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        let stored = response_json(response).await;
        assert_eq!(stored["accepted"], 1, "the reading must land in MongoDB");

        let response = customer_json_request(
            &app,
            Method::POST,
            "/api/ingest",
            gateway_headers(&credential),
            customer_ingest_body("HEAP-H", "HUB-HTTP", "SPH-1", 3),
        )
        .await;
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        let duplicate = response_json(response).await;
        assert_eq!(duplicate["accepted"], 0);
        assert_eq!(
            duplicate["duplicates"], 1,
            "the unique reading key must deduplicate a resend in MongoDB"
        );
    }

    #[tokio::test]
    async fn mongo_auth_storage_persists_sessions_and_state_across_app_states() {
        let Some(uri) = dedicated_test_mongo_uri() else {
            return;
        };
        let database = format!(
            "safeheap_auth_test_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let config = mongo_test_config(&uri, &database);
        let first = AppState::new(config.clone())
            .await
            .expect("dedicated MongoDB test storage must be reachable");
        let second = AppState::new(config)
            .await
            .expect("dedicated MongoDB test storage must be reachable");

        let (session_token, _) = first
            .create_session(SessionIdentity {
                oidc_sub: "user-123".to_string(),
                issuer: "https://issuer.test".to_string(),
            })
            .await
            .unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            HeaderValue::from_str(&format!("{SESSION_COOKIE}={session_token}")).unwrap(),
        );
        assert_eq!(
            second
                .session_identity(&headers)
                .await
                .unwrap()
                .unwrap()
                .oidc_sub,
            "user-123"
        );
        second.revoke_session(&headers).await.unwrap();
        assert!(first.session_identity(&headers).await.unwrap().is_none());

        let now = heap::now_ms();
        let pending = PendingAuth {
            nonce: "nonce-once".to_string(),
            pkce_verifier: "verifier-once".to_string(),
            return_to: "/dashboard".to_string(),
            created_at_ms: now,
            expires_at_ms: now + 60_000,
        };
        first
            .store_pending_auth("state-once", &pending)
            .await
            .unwrap();
        let consumed = second
            .consume_pending_auth("state-once")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(consumed.nonce, "nonce-once");
        assert!(
            first
                .consume_pending_auth("state-once")
                .await
                .unwrap()
                .is_none()
        );

        first
            .mongo
            .as_ref()
            .unwrap()
            .drop_database_for_test()
            .await
            .expect("dedicated MongoDB test database cleanup must succeed");
    }

    fn customer_ingest_body(batch_id: &str, hub_id: &str, hardware_id: &str, seq: u64) -> Value {
        let mut value: Value = serde_json::from_str(V2_FIXTURE).unwrap();
        value["batchId"] = json!(batch_id);
        value["hubId"] = json!(hub_id);
        value["snapshots"][0]["nodeId"] = json!(hardware_id);
        value["snapshots"][0]["seq"] = json!(seq);
        value["snapshots"][0]
            .as_object_mut()
            .unwrap()
            .remove("slotId");
        value
    }

    fn gateway_headers(credential: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-safeheap-gateway-token",
            HeaderValue::from_str(credential).unwrap(),
        );
        headers
    }

    fn shared_ingest_headers(token: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert("x-safeheap-token", HeaderValue::from_str(token).unwrap());
        headers
    }

    fn admin_token_headers() -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-safeheap-admin-token",
            HeaderValue::from_static("admin-secret"),
        );
        headers
    }

    async fn seeded_gateway_state(
        gateway_tenant: &str,
        batch_tenant: &str,
        sphere_tenant: &str,
    ) -> (AppState, String) {
        let state = test_state(false, Some("gateway-secret"), Some("admin-secret"));
        let batch_tenant_id = TenantId::parse(batch_tenant).unwrap();
        state
            .customer_store()
            .create_customer_batch(
                &batch_tenant_id,
                &stored_customer_batch("HEAP-1", Some(batch_tenant)),
            )
            .await
            .unwrap();
        let sphere_tenant_id = TenantId::parse(sphere_tenant).unwrap();
        state
            .customer_store()
            .register_customer_sphere(
                &sphere_tenant_id,
                &stored_customer_sphere("HEAP-1", "SPH-1", Some(sphere_tenant)),
            )
            .await
            .unwrap();
        let gateway_tenant_id = TenantId::parse(gateway_tenant).unwrap();
        let credential = random_token();
        let gateway = CustomerGatewayRecord {
            id: "FIXTURE-HUB-01".to_string(),
            tenant_id: gateway_tenant_id.clone(),
            hub_id: "FIXTURE-HUB-01".to_string(),
            token_hash: hash_token(&credential),
            status: GatewayStatus::Active,
            created_at_ms: heap::now_ms(),
            revoked_at_ms: None,
            last_seen_at_ms: None,
            firmware_version: None,
            queue_depth: None,
        };
        state
            .customer_store()
            .enroll_customer_gateway(&gateway_tenant_id, &gateway)
            .await
            .unwrap();
        (state, credential)
    }

    async fn public_get(app: &Router, uri: &str) -> Response {
        app.clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(uri)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn registered_sphere_is_projected_onto_the_yard() {
        let (state, _credential) =
            seeded_gateway_state("customer-a", "customer-a", "customer-a").await;
        let tenant = TenantId::parse("customer-a").unwrap();
        state
            .customer_store()
            .store_customer_reading(
                &tenant,
                "HEAP-1",
                "SPH-1",
                "SPH-1",
                None,
                9,
                SensorTelemetry {
                    hardware_id: Some("SPH-1".to_string()),
                    moisture_wet_basis_pct: Some(13.4),
                    temperature_c: Some(33.5),
                    humidity_pct: Some(78.0),
                    risk_level: Some(RiskLevel::Risk),
                    edge_risk_index: Some(61.0),
                    captured_at_epoch_ms: Some(1_000),
                    ..SensorTelemetry::default()
                },
                2_000,
            )
            .await
            .unwrap();

        let app = Router::new().nest("/api", api_router(state));
        let response = public_get(&app, "/api/batches/HEAP-1").await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = response_json(response).await;

        assert_eq!(body["batch"]["id"], "HEAP-1");
        assert_eq!(body["mode"], "copra");
        assert_eq!(body["risk"], 61);
        assert_eq!(
            body["nodes"].as_array().unwrap().len(),
            heap::layout().len()
        );

        let seated = &body["nodes"][0];
        assert_eq!(seated["id"], "A1-1");
        assert_eq!(seated["detected"], true);
        assert_eq!(seated["deviceId"], "SPH-1");
        assert_eq!(seated["moisture"], 13.4);
        assert_eq!(seated["riskLevel"], "RISK");
        assert_eq!(seated["riskSource"], "hub");
        assert_eq!(body["nodes"][1]["detected"], false);

        assert_eq!(body["counts"]["assigned"], 1);
        assert_eq!(body["counts"]["reporting"], 1);
        assert_eq!(body["collection"]["detected"], 1);
        // Plan cells are geometry only. With no aggregate, a cell holding no
        // reporting sphere cannot read as measured, let alone healthy.
        assert_eq!(body["zones"].as_array().unwrap().len(), 9);
        assert_eq!(body["zones"][0]["id"], "A1");
        assert_eq!(body["zones"][0]["name"], "North apron");
        assert!(body["zones"][0].get("status").is_none());
        assert!(body["zones"][0].get("emc").is_none());
    }

    #[tokio::test]
    async fn another_tenants_batch_is_not_projected_publicly() {
        let (state, _credential) =
            seeded_gateway_state("customer-b", "customer-b", "customer-b").await;
        let app = Router::new().nest("/api", api_router(state));
        assert_eq!(
            route_status(&app, Method::GET, "/api/batches/HEAP-1").await,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            route_status(&app, Method::GET, "/api/batches/DOES-NOT-EXIST").await,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            response_json(public_get(&app, "/api/batches").await).await["batches"],
            json!([{
                "id": BATCH_ID,
                "customer": "Demo fixture",
                "heap": "Pollachi heap",
                "yard": "Pollachi · Yard 03",
                "cropMode": "copra",
                "plannedSpheres": 27,
                "createdAtMs": 0,
                "demo": true,
            }]),
            "a foreign tenant's batches never appear in the public list"
        );
    }

    fn same_origin_headers(origin: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(header::ORIGIN, HeaderValue::from_str(origin).unwrap());
        headers.insert(header::HOST, HeaderValue::from_static("app.example.test"));
        headers
    }

    fn open_batch_body() -> Value {
        json!({
            "batchId": "OPEN-BATCH",
            "customer": "Venue",
            "heap": "Pilot heap",
            "yard": "Pollachi · Yard 03",
            "cropMode": "copra",
            "plannedSpheres": 3
        })
    }

    #[tokio::test]
    async fn signed_out_visitors_register_in_the_open_workspace() {
        let mut state = test_state(true, None, None);
        state.allowed_origins = vec!["https://app.example.test".to_string()];
        let app = Router::new().nest("/api", api_router(state));
        let headers = same_origin_headers("https://app.example.test");

        let created = customer_json_request(
            &app,
            Method::POST,
            "/api/customer/batches",
            headers.clone(),
            open_batch_body(),
        )
        .await;
        assert_eq!(created.status(), StatusCode::CREATED);

        let registered = customer_json_request(
            &app,
            Method::POST,
            "/api/customer/batches/OPEN-BATCH/spheres",
            headers,
            json!({ "hardwareId": "SPH-OPEN" }),
        )
        .await;
        assert_eq!(registered.status(), StatusCode::CREATED);

        let list = response_json(public_get(&app, "/api/batches").await).await;
        let ids: Vec<&str> = list["batches"]
            .as_array()
            .unwrap()
            .iter()
            .map(|batch| batch["id"].as_str().unwrap())
            .collect();
        assert_eq!(ids, vec!["OPEN-BATCH", BATCH_ID], "newest first, demo last");
        assert_eq!(list["batches"][0]["demo"], false);
        assert_eq!(list["batches"][1]["demo"], true);

        let body = response_json(public_get(&app, "/api/batches/OPEN-BATCH").await).await;
        assert_eq!(body["batch"]["id"], "OPEN-BATCH");
        assert_eq!(body["nodes"][0]["deviceId"], "SPH-OPEN");
        assert_eq!(body["nodes"][0]["detected"], false);
        assert_eq!(body["counts"]["assigned"], 1);
    }

    #[tokio::test]
    async fn signed_out_visitors_enroll_a_hub_in_the_open_workspace() {
        let mut state = test_state(true, None, None);
        state.allowed_origins = vec!["https://app.example.test".to_string()];
        let app = Router::new().nest("/api", api_router(state));
        let headers = same_origin_headers("https://app.example.test");

        let created = customer_json_request(
            &app,
            Method::POST,
            "/api/customer/gateways",
            headers.clone(),
            json!({ "hubId": "OPEN-HUB-01" }),
        )
        .await;
        assert_eq!(created.status(), StatusCode::CREATED);
        let body = response_json(created).await;
        assert_eq!(body["gateway"]["hubId"], "OPEN-HUB-01");
        assert!(
            body["gateway"].get("tokenHash").is_none(),
            "the stored hash must never leave the server"
        );
        let credential = body["credential"]
            .as_str()
            .expect("the plaintext credential is returned once")
            .to_string();

        // The issued token is a working hub credential.
        let heartbeat = customer_json_request(
            &app,
            Method::POST,
            "/api/gateway/heartbeat",
            gateway_headers(&credential),
            json!({ "hubId": "OPEN-HUB-01" }),
        )
        .await;
        assert_eq!(heartbeat.status(), StatusCode::OK);

        // The same hub ID cannot be enrolled twice in the workspace.
        let duplicate = customer_json_request(
            &app,
            Method::POST,
            "/api/customer/gateways",
            headers,
            json!({ "hubId": "OPEN-HUB-01" }),
        )
        .await;
        assert_eq!(duplicate.status(), StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn a_leaked_hub_credential_can_be_revoked_from_the_workspace() {
        let mut state = test_state(true, None, None);
        state.allowed_origins = vec!["https://app.example.test".to_string()];
        let app = Router::new().nest("/api", api_router(state));
        let headers = same_origin_headers("https://app.example.test");

        let created = customer_json_request(
            &app,
            Method::POST,
            "/api/customer/gateways",
            headers.clone(),
            json!({ "hubId": "LEAKED-HUB-01" }),
        )
        .await;
        assert_eq!(created.status(), StatusCode::CREATED);
        let credential = response_json(created).await["credential"]
            .as_str()
            .expect("the plaintext credential is returned once")
            .to_string();
        assert_eq!(
            customer_json_request(
                &app,
                Method::POST,
                "/api/gateway/heartbeat",
                gateway_headers(&credential),
                json!({ "hubId": "LEAKED-HUB-01" }),
            )
            .await
            .status(),
            StatusCode::OK,
            "the fresh credential works before it is retired"
        );

        // A workspace retires its own hub without an admin token.
        let revoked = customer_json_request(
            &app,
            Method::DELETE,
            "/api/customer/gateways/LEAKED-HUB-01",
            headers.clone(),
            json!({}),
        )
        .await;
        assert_eq!(revoked.status(), StatusCode::OK);
        assert_eq!(response_json(revoked).await["status"], "revoked");

        // The leaked token is dead for heartbeats, not merely hidden in the UI.
        assert_eq!(
            customer_json_request(
                &app,
                Method::POST,
                "/api/gateway/heartbeat",
                gateway_headers(&credential),
                json!({ "hubId": "LEAKED-HUB-01" }),
            )
            .await
            .status(),
            StatusCode::UNAUTHORIZED
        );

        let listed = response_json(
            customer_json_request(
                &app,
                Method::GET,
                "/api/customer/gateways",
                headers.clone(),
                json!({}),
            )
            .await,
        )
        .await;
        assert_eq!(listed["gateways"][0]["status"], "revoked");
        assert_eq!(
            listed["gateways"][0]["online"], false,
            "a retired hub is never shown as online"
        );

        // Revoking again reports that no active credential is left.
        assert_eq!(
            customer_json_request(
                &app,
                Method::DELETE,
                "/api/customer/gateways/LEAKED-HUB-01",
                headers,
                json!({}),
            )
            .await
            .status(),
            StatusCode::NOT_FOUND
        );
    }

    #[tokio::test]
    async fn signed_out_writes_stay_in_the_open_workspace() {
        let mut state = test_state(true, None, None);
        state.allowed_origins = vec!["https://app.example.test".to_string()];
        let app = Router::new().nest("/api", api_router(state));

        // No Origin header: a browser always sends one on a write.
        assert_eq!(
            customer_json_request(
                &app,
                Method::POST,
                "/api/customer/batches",
                HeaderMap::new(),
                open_batch_body(),
            )
            .await
            .status(),
            StatusCode::FORBIDDEN
        );
        // Another origin is not this app, even though no cookie is involved.
        assert_eq!(
            customer_json_request(
                &app,
                Method::POST,
                "/api/customer/batches",
                same_origin_headers("https://evil.example"),
                open_batch_body(),
            )
            .await
            .status(),
            StatusCode::FORBIDDEN
        );
        // Naming another tenant is refused even in the open workspace.
        let mut other_tenant = same_origin_headers("https://app.example.test");
        other_tenant.insert(
            "x-safeheap-customer-id",
            HeaderValue::from_static("customer-b"),
        );
        assert_eq!(
            auth_request(&app, Method::GET, "/api/customer/batches", other_tenant)
                .await
                .status(),
            StatusCode::FORBIDDEN
        );
        // Without the demo flag the same write is unauthenticated.
        let closed = Router::new().nest("/api", api_router(test_state(false, None, None)));
        assert_eq!(
            customer_json_request(
                &closed,
                Method::POST,
                "/api/customer/batches",
                same_origin_headers("https://app.example.test"),
                open_batch_body(),
            )
            .await
            .status(),
            StatusCode::UNAUTHORIZED
        );
    }

    #[test]
    fn batch_timestamps_render_as_civil_utc() {
        assert_eq!(format_utc_ms(0), "1 Jan 1970, 00:00");
        assert_eq!(format_utc_ms(1_795_000_000_000), "18 Nov 2026, 11:06");
    }

    #[test]
    fn gateway_online_window_boundary_is_inclusive() {
        let now = 1_000_000i64;
        assert!(gateway_is_online(Some(now - 300_000), now, 300));
        assert!(!gateway_is_online(Some(now - 300_001), now, 300));
        assert!(!gateway_is_online(None, now, 300));
        assert!(
            gateway_is_online(Some(now + 5_000), now, 300),
            "clock skew into the future must not read as offline"
        );
    }

    #[test]
    fn gateway_records_without_heartbeat_fields_still_load() {
        let record: CustomerGatewayRecord = serde_json::from_value(json!({
            "_id": "HUB-OLD",
            "tenantId": "customer-a",
            "hubId": "HUB-OLD",
            "tokenHash": "stored-hash",
            "status": "active",
            "createdAtMs": 1_700_000_000_000i64
        }))
        .unwrap();
        assert!(record.last_seen_at_ms.is_none());
        assert!(record.firmware_version.is_none());
        assert!(!gateway_is_online(
            record.last_seen_at_ms,
            heap::now_ms(),
            300
        ));
    }

    #[tokio::test]
    async fn recording_a_deployment_moves_the_deployed_and_recovery_counts() {
        let (state, session, csrf, _, _) = provisioned_test_identity(&["customer-a"]).await;
        let tenant = TenantId::parse("customer-a").unwrap();
        let store = state.customer_store();
        store
            .create_customer_batch(
                &tenant,
                &stored_customer_batch("HEAP-1", Some("customer-a")),
            )
            .await
            .unwrap();
        store
            .register_customer_sphere(
                &tenant,
                &stored_customer_sphere("HEAP-1", "SPH-1", Some("customer-a")),
            )
            .await
            .unwrap();
        let app = Router::new().nest("/api", api_router(state));
        let headers = selected_tenant_headers(&session, &csrf, "customer-a");

        let response = auth_request(
            &app,
            Method::POST,
            "/api/customer/batches/HEAP-1/spheres/SPH-1/deploy",
            headers.clone(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = response_json(response).await;
        assert!(body["sphere"]["deployedAtMs"].as_i64().is_some());
        assert_eq!(body["counts"]["deployed"], 1);
        assert_eq!(body["counts"]["stillToRecover"], 1);

        let response = auth_request(
            &app,
            Method::POST,
            "/api/customer/batches/HEAP-1/spheres/SPH-404/deploy",
            headers,
        )
        .await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn a_recovered_sphere_cannot_be_recorded_as_deployed() {
        let (state, session, csrf, _, _) = provisioned_test_identity(&["customer-a"]).await;
        let tenant = TenantId::parse("customer-a").unwrap();
        let store = state.customer_store();
        store
            .create_customer_batch(
                &tenant,
                &stored_customer_batch("HEAP-1", Some("customer-a")),
            )
            .await
            .unwrap();
        store
            .register_customer_sphere(
                &tenant,
                &stored_customer_sphere("HEAP-1", "SPH-1", Some("customer-a")),
            )
            .await
            .unwrap();
        store
            .collect_customer_sphere(&tenant, "HEAP-1:SPH-1", heap::now_ms(), Some("QR"))
            .await
            .unwrap();
        let app = Router::new().nest("/api", api_router(state));

        let response = auth_request(
            &app,
            Method::POST,
            "/api/customer/batches/HEAP-1/spheres/SPH-1/deploy",
            selected_tenant_headers(&session, &csrf, "customer-a"),
        )
        .await;
        assert_eq!(response.status(), StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn gateway_heartbeat_records_last_seen_without_leaking_secrets() {
        let (state, credential) =
            seeded_gateway_state("customer-a", "customer-a", "customer-a").await;
        let app = Router::new().nest("/api", api_router(state.clone()));

        let response = customer_json_request(
            &app,
            Method::POST,
            "/api/gateway/heartbeat",
            gateway_headers(&credential),
            json!({
                "hubId": "FIXTURE-HUB-01",
                "firmwareVersion": "1.4.2",
                "queueDepth": 12
            }),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = response_json(response).await;
        assert_eq!(body["hubId"], "FIXTURE-HUB-01");
        assert_eq!(body["accepted"], true);
        assert!(body["serverTimeMs"].as_i64().is_some());
        assert!(body.get("tokenHash").is_none());
        assert!(body.get("credential").is_none());

        let stored = state
            .customer_store()
            .customer_gateway_by_hub("FIXTURE-HUB-01")
            .await
            .unwrap()
            .unwrap();
        assert!(stored.last_seen_at_ms.is_some());
        assert_eq!(stored.firmware_version.as_deref(), Some("1.4.2"));
        assert_eq!(stored.queue_depth, Some(12));

        // A hub that stops reporting a queue must not keep showing the old depth.
        let response = customer_json_request(
            &app,
            Method::POST,
            "/api/gateway/heartbeat",
            gateway_headers(&credential),
            json!({ "hubId": "FIXTURE-HUB-01" }),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let stored = state
            .customer_store()
            .customer_gateway_by_hub("FIXTURE-HUB-01")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.queue_depth, None);
        assert_eq!(
            stored.firmware_version.as_deref(),
            Some("1.4.2"),
            "omitting the firmware version must not erase the last one sent"
        );
    }

    #[tokio::test]
    async fn gateway_heartbeat_requires_credential_matching_hub_and_active_status() {
        let (state, credential) =
            seeded_gateway_state("customer-a", "customer-a", "customer-a").await;
        let app = Router::new().nest("/api", api_router(state.clone()));

        let response = customer_json_request(
            &app,
            Method::POST,
            "/api/gateway/heartbeat",
            HeaderMap::new(),
            json!({ "hubId": "FIXTURE-HUB-01" }),
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        let response = customer_json_request(
            &app,
            Method::POST,
            "/api/gateway/heartbeat",
            gateway_headers(&credential),
            json!({ "hubId": "FIXTURE-HUB-02" }),
        )
        .await;
        assert_eq!(
            response.status(),
            StatusCode::FORBIDDEN,
            "a credential must not heartbeat for another hub"
        );

        state
            .customer_store()
            .revoke_customer_gateway(
                &TenantId::parse("customer-a").unwrap(),
                "FIXTURE-HUB-01",
                heap::now_ms(),
            )
            .await
            .unwrap();
        let response = customer_json_request(
            &app,
            Method::POST,
            "/api/gateway/heartbeat",
            gateway_headers(&credential),
            json!({ "hubId": "FIXTURE-HUB-01" }),
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        let stored = state
            .customer_store()
            .customer_gateway_by_hub("FIXTURE-HUB-01")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.status, GatewayStatus::Revoked);
        assert!(
            stored.last_seen_at_ms.is_none(),
            "a rejected heartbeat must not reactivate or update a revoked gateway"
        );
    }

    #[tokio::test]
    async fn customer_gateway_list_is_tenant_scoped() {
        let (state, session, csrf, _, _) = provisioned_test_identity(&["customer-a"]).await;
        for (tenant, hub) in [("customer-a", "HUB-A"), ("customer-b", "HUB-B")] {
            let tenant_id = TenantId::parse(tenant).unwrap();
            let gateway = CustomerGatewayRecord {
                id: hub.to_string(),
                tenant_id: tenant_id.clone(),
                hub_id: hub.to_string(),
                token_hash: hash_token(hub),
                status: GatewayStatus::Active,
                created_at_ms: heap::now_ms(),
                revoked_at_ms: None,
                last_seen_at_ms: Some(heap::now_ms()),
                firmware_version: Some("1.0.0".to_string()),
                queue_depth: Some(4),
            };
            state
                .customer_store()
                .enroll_customer_gateway(&tenant_id, &gateway)
                .await
                .unwrap();
        }
        let app = Router::new().nest("/api", api_router(state));
        let response = auth_request(
            &app,
            Method::GET,
            "/api/customer/gateways",
            auth_headers(&session, &csrf, "https://app.example.test"),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = response_json(response).await;
        let gateways = body["gateways"].as_array().unwrap();
        assert_eq!(gateways.len(), 1, "only the caller's tenant is listed");
        assert_eq!(gateways[0]["hubId"], "HUB-A");
        assert_eq!(gateways[0]["online"], true);
        assert_eq!(gateways[0]["firmwareVersion"], "1.0.0");
        assert_eq!(gateways[0]["queueDepth"], 4);
        assert!(gateways[0].get("tokenHash").is_none());
        assert_eq!(body["onlineWindowSeconds"], 300);
    }

    #[tokio::test]
    async fn customer_ingest_requires_enrolled_gateway_credential() {
        let (state, credential) =
            seeded_gateway_state("customer-a", "customer-a", "customer-a").await;
        let app = Router::new().nest("/api", api_router(state));

        let mut body = customer_ingest_body("HEAP-1", "FIXTURE-HUB-01", "SPH-1", 7);
        body["tenantId"] = json!("customer-b");

        let response = customer_json_request(
            &app,
            Method::POST,
            "/api/ingest",
            HeaderMap::new(),
            body.clone(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        let response = customer_json_request(
            &app,
            Method::POST,
            "/api/ingest",
            shared_ingest_headers("gateway-secret"),
            body.clone(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        let response = customer_json_request(
            &app,
            Method::POST,
            "/api/ingest",
            gateway_headers("not-the-credential"),
            body.clone(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        let response = customer_json_request(
            &app,
            Method::POST,
            "/api/ingest",
            gateway_headers(&credential),
            body,
        )
        .await;
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        let body = response_json(response).await;
        assert_eq!(body["accepted"], 1);
        assert_eq!(body["duplicates"], 0);
        assert_eq!(body["stored"], 1);
    }

    #[tokio::test]
    async fn legacy_yard_and_crop_fields_are_accepted_and_ignored() {
        let (state, credential) =
            seeded_gateway_state("customer-a", "customer-a", "customer-a").await;
        let app = Router::new().nest("/api", api_router(state.clone()));

        let mut body = customer_ingest_body("HEAP-1", "FIXTURE-HUB-01", "SPH-1", 7);
        body["yardId"] = json!("SOMEONE-ELSES-YARD");
        body["cropMode"] = json!("MODE_COCO_PEAT");

        let response = customer_json_request(
            &app,
            Method::POST,
            "/api/ingest",
            gateway_headers(&credential),
            body,
        )
        .await;
        assert_eq!(
            response.status(),
            StatusCode::ACCEPTED,
            "a hub that still sends yardId and cropMode must not be rejected"
        );
        let stored = response_json(response).await;
        assert_eq!(stored["accepted"], 1);
        assert_eq!(stored["duplicates"], 0);

        let tenant = TenantId::parse("customer-a").unwrap();
        let batch = state
            .customer_store()
            .customer_batch(&tenant, "HEAP-1")
            .await
            .unwrap()
            .expect("the seeded batch must still exist");
        assert!(
            matches!(batch.crop_mode, Mode::Copra),
            "the payload's cropMode must not overwrite the stored batch"
        );
        assert_eq!(
            batch.tenant_id.as_ref(),
            Some(&tenant),
            "the payload's yardId must not move the reading to another tenant"
        );
        assert_eq!(
            batch.yard, "Test yard",
            "the payload's yardId must not overwrite the stored batch"
        );
    }

    #[tokio::test]
    async fn revoked_gateway_credential_is_rejected() {
        let (state, credential) =
            seeded_gateway_state("customer-a", "customer-a", "customer-a").await;
        state
            .customer_store()
            .revoke_customer_gateway(
                &TenantId::parse("customer-a").unwrap(),
                "FIXTURE-HUB-01",
                heap::now_ms(),
            )
            .await
            .unwrap();
        let app = Router::new().nest("/api", api_router(state));
        let response = customer_json_request(
            &app,
            Method::POST,
            "/api/ingest",
            gateway_headers(&credential),
            customer_ingest_body("HEAP-1", "FIXTURE-HUB-01", "SPH-1", 7),
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn gateway_hub_must_match_packet_hub() {
        let (state, credential) =
            seeded_gateway_state("customer-a", "customer-a", "customer-a").await;
        let app = Router::new().nest("/api", api_router(state));
        let response = customer_json_request(
            &app,
            Method::POST,
            "/api/ingest",
            gateway_headers(&credential),
            customer_ingest_body("HEAP-1", "OTHER-HUB", "SPH-1", 7),
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn gateway_tenant_must_match_batch_tenant() {
        let (state, credential) =
            seeded_gateway_state("customer-b", "customer-a", "customer-a").await;
        let app = Router::new().nest("/api", api_router(state));
        let response = customer_json_request(
            &app,
            Method::POST,
            "/api/ingest",
            gateway_headers(&credential),
            customer_ingest_body("HEAP-1", "FIXTURE-HUB-01", "SPH-1", 7),
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn sphere_tenant_must_match_batch_tenant() {
        let (state, credential) =
            seeded_gateway_state("customer-a", "customer-a", "customer-b").await;
        let app = Router::new().nest("/api", api_router(state));
        let response = customer_json_request(
            &app,
            Method::POST,
            "/api/ingest",
            gateway_headers(&credential),
            customer_ingest_body("HEAP-1", "FIXTURE-HUB-01", "SPH-1", 7),
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn duplicate_customer_packets_are_still_deduplicated() {
        let (state, credential) =
            seeded_gateway_state("customer-a", "customer-a", "customer-a").await;
        let app = Router::new().nest("/api", api_router(state));
        let body = customer_ingest_body("HEAP-1", "FIXTURE-HUB-01", "SPH-1", 7);

        let response = customer_json_request(
            &app,
            Method::POST,
            "/api/ingest",
            gateway_headers(&credential),
            body.clone(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        let first = response_json(response).await;
        assert_eq!(first["accepted"], 1);
        assert_eq!(first["duplicates"], 0);

        let response = customer_json_request(
            &app,
            Method::POST,
            "/api/ingest",
            gateway_headers(&credential),
            body,
        )
        .await;
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        let second = response_json(response).await;
        assert_eq!(second["accepted"], 0);
        assert_eq!(second["duplicates"], 1);
    }

    #[tokio::test]
    async fn demo_ingest_still_uses_shared_ingest_token() {
        let state = test_state(false, Some("gateway-secret"), Some("admin-secret"));
        let app = Router::new().nest("/api", api_router(state));
        let response = customer_json_request(
            &app,
            Method::POST,
            "/api/ingest",
            shared_ingest_headers("gateway-secret"),
            serde_json::from_str(V2_FIXTURE).unwrap(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        let body = response_json(response).await;
        assert_eq!(body["batchId"], BATCH_ID);
        assert_eq!(body["accepted"], 1);
        assert_eq!(body["rejected"], 0);
    }

    #[tokio::test]
    async fn the_locked_document_packet_is_accepted_without_a_sequence_or_schema() {
        let state = test_state(false, None, None);
        let app = Router::new().nest("/api", api_router(state));
        // The handover's "shared JSON payload schema": a flat snake_case object,
        // no schemaVersion, seq, hubId or gateway envelope.
        let response = customer_json_request(
            &app,
            Method::POST,
            "/api/ingest",
            HeaderMap::new(),
            json!({
                "batch_id": BATCH_ID,
                "crop_mode": "MODE_COPRA",
                "node_id": "SH-NODE-14",
                "zone": "ZONE_B_BOTTOM",
                "timestamp_epoch": 1_763_971_200,
                "sht4x_temp_c": 33.4,
                "sht4x_rh_pct": 81.2,
                "cap_pads_raw": [18, 64, 62, 19],
                "dielectric_est_er": 6.85,
                "emc_dry_basis_pct": 14.92,
                "emc_wet_basis_pct": 12.98,
                "clock_hours_remaining": 4.5,
                "status_color": "RED",
                "find_me_active": true,
                "battery_v": 3.24,
                "batch_sha256_chain": "8f3c-a91e"
            }),
        )
        .await;
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        let body = response_json(response).await;
        assert_eq!(body["accepted"], 1);
        assert_eq!(body["stored"], 1);
        assert_eq!(body["schemaVersion"], 1);

        let response = public_get(&app, &format!("/api/batches/{BATCH_ID}/readings?limit=5")).await;
        let readings = response_json(response).await;
        let series = readings["series"]
            .as_array()
            .expect("series array")
            .iter()
            .find(|item| item["nodeId"] == "SH-NODE-14")
            .expect("the off-lattice node is stored");
        assert_eq!(series["points"][0]["moistureWetBasisPct"], json!(12.98));
        assert_eq!(series["points"][0]["riskLevel"], "CRITICAL");
    }

    #[tokio::test]
    async fn demo_ingest_uses_server_time_when_the_hub_clock_is_unsynced() {
        let state = test_state(false, Some("gateway-secret"), Some("admin-secret"));
        let app = Router::new().nest("/api", api_router(state.clone()));
        let mut value: Value = serde_json::from_str(V2_FIXTURE).unwrap();
        value["gateway"]["receivedAtEpochMs"] = json!(0);
        let response = customer_json_request(
            &app,
            Method::POST,
            "/api/ingest",
            shared_ingest_headers("gateway-secret"),
            value,
        )
        .await;
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        let runtime = state.heap().unwrap();
        let reading = runtime.readings.get("A1-1").expect("reading stored");
        assert!(
            reading.at_ms > 1_700_000_000_000,
            "a zero hub clock must fall back to server time"
        );
    }

    #[tokio::test]
    async fn demo_ingest_counts_a_stale_sequence_as_rejected() {
        let state = test_state(false, Some("gateway-secret"), Some("admin-secret"));
        let app = Router::new().nest("/api", api_router(state));
        let response = customer_json_request(
            &app,
            Method::POST,
            "/api/ingest",
            shared_ingest_headers("gateway-secret"),
            serde_json::from_str(V2_FIXTURE).unwrap(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        assert_eq!(response_json(response).await["accepted"], 1);

        // Same boot, lower sequence: the store refuses it, so the response must
        // not call it accepted. A hub that sees accepted would drop its queue.
        let mut stale: Value = serde_json::from_str(V2_FIXTURE).unwrap();
        stale["snapshots"][0]["seq"] = json!(3);
        let response = customer_json_request(
            &app,
            Method::POST,
            "/api/ingest",
            shared_ingest_headers("gateway-secret"),
            stale,
        )
        .await;
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        let body = response_json(response).await;
        assert_eq!(body["accepted"], 0);
        assert_eq!(body["stored"], 0);
        assert_eq!(body["rejected"], 1);
    }

    #[tokio::test]
    async fn shared_ingest_fallback_is_opt_in() {
        let (mut state, _) = seeded_gateway_state("customer-a", "customer-a", "customer-a").await;
        state.allow_shared_ingest_fallback = true;
        let app = Router::new().nest("/api", api_router(state));
        let response = customer_json_request(
            &app,
            Method::POST,
            "/api/ingest",
            shared_ingest_headers("gateway-secret"),
            customer_ingest_body("HEAP-1", "FIXTURE-HUB-01", "SPH-1", 7),
        )
        .await;
        assert_eq!(response.status(), StatusCode::ACCEPTED);
    }

    #[tokio::test]
    async fn admin_gateway_enrollment_and_revocation_return_no_stored_secret() {
        let state = test_state(false, Some("gateway-secret"), Some("admin-secret"));
        let tenant_id = TenantId::parse("customer-a").unwrap();
        state
            .customer_store()
            .create_customer_batch(
                &tenant_id,
                &stored_customer_batch("HEAP-1", Some("customer-a")),
            )
            .await
            .unwrap();
        state
            .customer_store()
            .register_customer_sphere(
                &tenant_id,
                &stored_customer_sphere("HEAP-1", "SPH-1", Some("customer-a")),
            )
            .await
            .unwrap();
        let app = Router::new().nest("/api", api_router(state.clone()));
        let enroll_body = json!({ "tenantId": "customer-a", "hubId": "ADMIN-HUB" });

        let response = customer_json_request(
            &app,
            Method::POST,
            "/api/admin/gateways",
            HeaderMap::new(),
            enroll_body.clone(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        let response = customer_json_request(
            &app,
            Method::POST,
            "/api/admin/gateways",
            admin_token_headers(),
            enroll_body,
        )
        .await;
        assert_eq!(response.status(), StatusCode::CREATED);
        let enrolled = response_json(response).await;
        let credential = enrolled["credential"].as_str().unwrap().to_string();
        assert_eq!(credential.len(), 64);
        assert_eq!(enrolled["gateway"]["status"], "active");
        assert_eq!(enrolled["gateway"]["id"], "ADMIN-HUB");
        assert!(enrolled["gateway"].get("_id").is_none());
        assert!(enrolled["gateway"]["tokenHash"].is_null());

        let response = customer_json_request(
            &app,
            Method::POST,
            "/api/ingest",
            gateway_headers(&credential),
            customer_ingest_body("HEAP-1", "ADMIN-HUB", "SPH-1", 7),
        )
        .await;
        assert_eq!(response.status(), StatusCode::ACCEPTED);

        let response = customer_json_request(
            &app,
            Method::POST,
            "/api/admin/gateways/revoke",
            admin_token_headers(),
            json!({ "tenantId": "customer-a", "hubId": "ADMIN-HUB" }),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let revoked = response_json(response).await;
        assert_eq!(revoked["gateway"]["status"], "revoked");
        assert!(revoked["gateway"]["tokenHash"].is_null());

        let response = customer_json_request(
            &app,
            Method::POST,
            "/api/ingest",
            gateway_headers(&credential),
            customer_ingest_body("HEAP-1", "ADMIN-HUB", "SPH-1", 8),
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        let response = customer_json_request(
            &app,
            Method::POST,
            "/api/admin/gateways",
            admin_token_headers(),
            json!({ "tenantId": "customer-a", "hubId": "ADMIN-HUB" }),
        )
        .await;
        assert_eq!(response.status(), StatusCode::CREATED);
        let reenrolled = response_json(response).await;
        let replacement_credential = reenrolled["credential"].as_str().unwrap();
        assert_ne!(replacement_credential, credential);

        let response = customer_json_request(
            &app,
            Method::POST,
            "/api/ingest",
            gateway_headers(replacement_credential),
            customer_ingest_body("HEAP-1", "ADMIN-HUB", "SPH-1", 8),
        )
        .await;
        assert_eq!(response.status(), StatusCode::ACCEPTED);
    }

    #[tokio::test]
    async fn batch_history_returns_stored_readings_for_the_open_workspace() {
        let state = test_state(false, None, None);
        let open = TenantId::parse("customer-a").unwrap();
        let store = state.customer_store();
        store
            .create_customer_batch(&open, &stored_customer_batch("HIST-1", Some("customer-a")))
            .await
            .unwrap();
        for (seq, moisture) in [(1u64, 10.0), (2, 11.5), (3, 12.5)] {
            let telemetry: SensorTelemetry = serde_json::from_value(json!({
                "moistureWetBasisPct": moisture,
                "temperatureC": 33.0,
                "riskLevel": "NORMAL"
            }))
            .unwrap();
            store
                .store_customer_reading(
                    &open,
                    "HIST-1",
                    "SPH-1",
                    "SPH-1",
                    Some("boot-1"),
                    seq,
                    telemetry,
                    1_000 + seq as i64,
                )
                .await
                .unwrap();
        }
        let other = TenantId::parse("customer-b").unwrap();
        store
            .create_customer_batch(&other, &stored_customer_batch("HIST-2", Some("customer-b")))
            .await
            .unwrap();
        let app = Router::new().nest("/api", api_router(state.clone()));

        let response = public_get(&app, "/api/batches/HIST-1/readings?limit=2").await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = response_json(response).await;
        assert_eq!(body["batchId"], "HIST-1");
        let series = body["series"].as_array().expect("series array");
        assert_eq!(series.len(), 1);
        assert_eq!(series[0]["nodeId"], "SPH-1");
        assert_eq!(series[0]["hardwareId"], "SPH-1");
        let points = series[0]["points"].as_array().expect("points array");
        assert_eq!(points.len(), 2, "the per-node cap keeps the newest rows");
        assert_eq!(points[1]["moistureWetBasisPct"], json!(12.5));
        assert_eq!(points[1]["riskLevel"], "NORMAL");

        let response = public_get(&app, "/api/batches/HIST-2/readings").await;
        assert_eq!(
            response.status(),
            StatusCode::NOT_FOUND,
            "another tenant's history is indistinguishable from a missing batch"
        );
        let response = public_get(&app, "/api/batches/UNKNOWN/readings").await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn demo_batch_history_reads_the_runtime_reading() {
        let state = test_state(false, None, None);
        {
            let mut runtime = state.heap().unwrap();
            assert!(record_reading_with(
                &mut runtime,
                "A1-1",
                4,
                SensorTelemetry {
                    moisture_wet_basis_pct: Some(13.2),
                    ..SensorTelemetry::default()
                },
                1_700_000_000_000,
            ));
        }
        let app = Router::new().nest("/api", api_router(state));

        let response = public_get(&app, &format!("/api/batches/{BATCH_ID}/readings")).await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = response_json(response).await;
        assert_eq!(body["batchId"], BATCH_ID);
        let series = body["series"].as_array().expect("series array");
        assert_eq!(series.len(), 1);
        assert_eq!(series[0]["nodeId"], "A1-1");
        assert_eq!(series[0]["points"][0]["moistureWetBasisPct"], json!(13.2));
        assert_eq!(body["digest"].as_str().map(str::len), Some(64));
    }

    /// The document's hub sketch prints one flat JSON line per sphere. The
    /// website must show it live without pretending it is the demo batch.
    #[tokio::test]
    async fn a_hub_serial_bridge_streams_packets_into_the_live_yard() {
        let state = test_state(false, None, None);
        let app = Router::new().nest("/api", api_router(state.clone()));

        let packet = json!({
            "node_id": "SH-01",
            "seq": 4,
            "temp_c": 29.9,
            "rh_pct": 86.4,
            "moisture_wb": 13.9,
            "rssi_drop_db": 0.0,
            "hub_rssi": -46,
            "active_pads": 1,
            "risk_level": "RISK"
        });
        let response = customer_json_request(
            &app,
            Method::POST,
            "/api/heap/telemetry",
            HeaderMap::new(),
            packet.clone(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        let stored = response_json(response).await;
        assert_eq!(stored["node"]["nodeId"], "SH-01");
        assert_eq!(stored["node"]["latest"]["moistureWetBasisPct"], json!(13.9));
        let distance = stored["node"]["distanceM"]
            .as_f64()
            .expect("a hub RSSI value yields a distance estimate");
        assert!(
            (1.0..3.0).contains(&distance),
            "-46 dBm should read about 1.7 m, got {distance}"
        );

        let response = public_get(&app, "/api/heap/live").await;
        assert_eq!(response.status(), StatusCode::OK);
        let live = response_json(response).await;
        assert_eq!(live["nodes"].as_array().map(Vec::len), Some(1));
        assert_eq!(live["totem"]["color"], "ORANGE");
        assert_eq!(live["totem"]["alertNodes"], json!(["SH-01"]));
        assert_eq!(live["staleAfterMs"], json!(10_000));
        assert_eq!(live["nodes"][0]["stale"], false);

        let response = customer_json_request(
            &app,
            Method::POST,
            "/api/heap/telemetry",
            HeaderMap::new(),
            json!({
                "node_id": "SH-02",
                "temp_c": 31.2,
                "rh_pct": 90.0,
                "moisture_wb": 17.4,
                "hub_rssi": -58,
                "risk_level": "CRITICAL"
            }),
        )
        .await;
        assert_eq!(response.status(), StatusCode::ACCEPTED);

        let response = public_get(&app, "/api/heap/state").await;
        let state_body = response_json(response).await;
        assert_eq!(state_body["totem"]["color"], "RED");
        assert_eq!(
            state_body["bonds"].as_array().map(Vec::len),
            Some(1),
            "two live spheres share one radio bond"
        );

        // A command queued on the page is what the physical bridge writes back.
        let response = customer_json_request(
            &app,
            Method::POST,
            "/api/heap/ping",
            HeaderMap::new(),
            json!({ "nodeId": "SH-01" }),
        )
        .await;
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        let response = public_get(&app, "/api/heap/state").await;
        assert_eq!(
            response_json(response).await["pendingPing"]["nodeId"],
            "SH-01"
        );

        // Live packets are a separate stream: the demo batch is untouched, so
        // the yard never claims these spheres are its planned positions.
        let response = public_get(&app, &format!("/api/batches/{BATCH_ID}")).await;
        let demo = response_json(response).await;
        assert_eq!(demo["collection"]["detected"], 0);

        // The same packets are stored reports, so the Record view, the
        // sparkline and the process record read exactly what the hub sent.
        let response = public_get(&app, &format!("/api/batches/{BATCH_ID}/readings?limit=5")).await;
        assert_eq!(response.status(), StatusCode::OK);
        let readings = response_json(response).await;
        let series = readings["series"].as_array().expect("series array");
        let sh01 = series
            .iter()
            .find(|item| item["nodeId"] == "SH-01")
            .expect("SH-01 is a stored series");
        let sh02 = series
            .iter()
            .find(|item| item["nodeId"] == "SH-02")
            .expect("SH-02 is a stored series");
        assert_eq!(sh01["points"][0]["moistureWetBasisPct"], json!(13.9));
        assert_eq!(sh02["points"][0]["moistureWetBasisPct"], json!(17.4));
        assert_eq!(sh02["points"][0]["riskLevel"], "CRITICAL");
        assert_eq!(readings["digest"].as_str().map(str::len), Some(64));

        let response = customer_json_request(
            &app,
            Method::POST,
            "/api/heap/telemetry",
            HeaderMap::new(),
            json!({ "node_id": "SH-01", "temp_c": 300.0, "risk_level": "NORMAL" }),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn a_token_protected_deployment_refuses_bridge_packets_until_signed() {
        let state = test_state(false, Some("bridge-secret"), None);
        let app = Router::new().nest("/api", api_router(state));
        let packet = json!({ "node_id": "SH-01", "moisture_wb": 13.9, "risk_level": "RISK" });

        let response = customer_json_request(
            &app,
            Method::POST,
            "/api/heap/telemetry",
            HeaderMap::new(),
            packet.clone(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        let mut headers = HeaderMap::new();
        headers.insert(
            "x-safeheap-token",
            HeaderValue::from_static("bridge-secret"),
        );
        let response =
            customer_json_request(&app, Method::POST, "/api/heap/telemetry", headers, packet).await;
        assert_eq!(response.status(), StatusCode::ACCEPTED);

        let response = customer_json_request(
            &app,
            Method::POST,
            "/api/heap/ping",
            HeaderMap::new(),
            json!({ "nodeId": "SH-01" }),
        )
        .await;
        assert_eq!(
            response.status(),
            StatusCode::UNAUTHORIZED,
            "a command to hardware must need the same token as telemetry"
        );

        let response = customer_json_request(
            &app,
            Method::POST,
            "/api/live/recalibrate",
            HeaderMap::new(),
            json!({ "target": "ALL" }),
        )
        .await;
        assert_eq!(
            response.status(),
            StatusCode::UNAUTHORIZED,
            "recalibration drives the spheres, so it needs the bridge token too"
        );
    }

    /// The public live page has no token. With demo mutations on it may queue a
    /// find-me ping, but it still cannot inject telemetry.
    #[tokio::test]
    async fn a_demo_deployment_queues_a_ping_without_the_bridge_token() {
        let state = test_state(true, Some("bridge-secret"), None);
        let app = Router::new().nest("/api", api_router(state.clone()));

        let response = customer_json_request(
            &app,
            Method::POST,
            "/api/heap/telemetry",
            HeaderMap::new(),
            json!({ "node_id": "SH-01", "risk_level": "NORMAL" }),
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        let response = customer_json_request(
            &app,
            Method::POST,
            "/api/heap/ping",
            HeaderMap::new(),
            json!({ "nodeId": "SH-01" }),
        )
        .await;
        assert_eq!(response.status(), StatusCode::ACCEPTED);

        let response = customer_json_request(
            &app,
            Method::POST,
            "/api/live/recalibrate",
            HeaderMap::new(),
            json!({ "target": "ALL" }),
        )
        .await;
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        let response = public_get(&app, "/api/heap/state").await;
        let state = response_json(response).await;
        assert_eq!(state["pendingRecal"]["target"], "ALL");
        assert_eq!(state["pendingRecal"]["seq"], json!(1));
    }
}

async fn close_batch(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<Value>,
) -> Result<Json<Value>, ApiError> {
    if id != BATCH_ID {
        return Err(error(StatusCode::NOT_FOUND, "batch not found"));
    }

    let bytes = serde_json::to_vec(&body)
        .map_err(|_| error(StatusCode::BAD_REQUEST, "body is not valid JSON"))?;
    let digest = Sha256::digest(&bytes);
    let sha256 = hex::encode(digest);
    let closed_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default();

    state
        .closed
        .lock()
        .map_err(|_| error(StatusCode::INTERNAL_SERVER_ERROR, "state lock poisoned"))?
        .insert(id.clone(), sha256.clone());

    if let Some(database) = &state.mongo {
        database
            .save_closed_batch(&id, &sha256, closed_at)
            .await
            .map_err(|err| {
                tracing::error!(error = %err, "MongoDB certificate persistence failed");
                error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "could not save certificate record",
                )
            })?;
    }

    Ok(Json(json!({
        "batchId": id,
        "sha256": sha256,
        "closedAtEpoch": closed_at
    })))
}

fn static_dir() -> Option<String> {
    let candidates = [
        std::env::var("WEB_DIST").ok(),
        Some("../web/dist".to_string()),
        Some("web/dist".to_string()),
    ];
    candidates
        .into_iter()
        .flatten()
        .find(|dir| Path::new(dir).join("index.html").exists())
}

/// Auto re-alert watchdog: clears stale raked flags and re-pushes the totem.
fn spawn_realert_watchdog(state: AppState) {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_millis(1_000));
        loop {
            ticker.tick().await;
            let re_alert = {
                let Ok(mut runtime) = state.heap.lock() else {
                    break;
                };
                let mode = runtime.last_mode;
                let wet = runtime.last_wet;
                let timeout = heap::realert_timeout(&runtime);
                if !heap::release_stale(&mut runtime, mode, wet, timeout) {
                    None
                } else {
                    let nodes = heap::build_nodes(mode, wet, &runtime);
                    let totem = heap::totem(&nodes, timeout, runtime.auto_realert_demo);
                    Some(totem)
                }
            };
            if let Some(totem) = re_alert {
                tracing::warn!(color = ?totem.color, "auto re-alert: pocket still wet after raking");
                if let Err(err) = state.persist().await {
                    tracing::error!(?err, "could not persist auto re-alert state");
                }
                heap::dispatch_totem(&totem);
            }
        }
    });
}

/// A live packet names only a hardware ID. If that ID is registered in the open
/// workspace, store the packet against each matching batch and mark the sphere
/// as reporting, which is what fills the Hardware screen's table. Scoped to the
/// open workspace: the serial route has no session, so it must never write into
/// a real customer tenant's batch.
async fn record_live_for_open_spheres(
    state: &AppState,
    hardware_id: &str,
    seq: u64,
    telemetry: heap::SensorTelemetry,
    received_at_ms: i64,
) -> Result<(), ApiError> {
    let store = state.customer_store();
    let spheres = store
        .customer_spheres_by_hardware(&state.open_tenant, hardware_id)
        .await?;
    for sphere in spheres {
        store
            .store_customer_reading(
                &state.open_tenant,
                &sphere.batch_id,
                hardware_id,
                hardware_id,
                None,
                seq,
                telemetry.clone(),
                received_at_ms,
            )
            .await?;
        store
            .mark_reporting(
                &state.open_tenant,
                &sphere.batch_id,
                &[(hardware_id.to_string(), received_at_ms)],
            )
            .await?;
    }
    Ok(())
}

/// One flat packet from a hub's USB serial bridge. The bridge forwards the
/// line the hub firmware prints, so the firmware contract and this route stay
/// the same shape (`node_id`, `temp_c`, `hub_rssi`, ...).
async fn live_telemetry(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(packet): Json<live::LivePacket>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    if !state.ingest_authorized(&headers) {
        return Err(error(
            StatusCode::UNAUTHORIZED,
            "invalid sensor gateway token",
        ));
    }
    packet
        .validate()
        .map_err(|message| error(StatusCode::BAD_REQUEST, message))?;
    let node_id = packet.node_id.trim().to_string();
    // A hub that omits `seq` still needs a unique row, or every Mongo upsert
    // would collapse onto the first packet.
    let now_ms = heap::now_ms();
    let seq = packet.seq.unwrap_or(now_ms as u64);
    let telemetry = heap::SensorTelemetry {
        hardware_id: Some(node_id.clone()),
        temperature_c: packet.temp_c,
        humidity_pct: packet.rh_pct,
        moisture_wet_basis_pct: packet.moisture_wb,
        battery_v: packet.battery_v,
        rssi_dbm: packet.hub_rssi,
        captured_at_epoch_ms: packet.captured_at_ms,
        risk_level: Some(packet.risk_level),
        ..heap::SensorTelemetry::default()
    };
    let node = state.live()?.ingest(packet, now_ms);

    // The same packet is a stored report, so the process record, the trend and
    // the certificate read it rather than only the demo batch's rows.
    {
        let mut runtime = state.heap()?;
        heap::record_live_reading(&mut runtime, &node_id, seq, telemetry.clone(), now_ms);
    }
    // A registered sphere shows the same packet in its batch table. A failure
    // here is logged, not returned: the live yard already has the packet.
    if let Err(_err) =
        record_live_for_open_spheres(&state, &node_id, seq, telemetry.clone(), now_ms).await
    {
        tracing::warn!(node_id = %node_id, "could not link live packet to a registered sphere");
    }
    if let Some(database) = &state.mongo {
        if let Err(err) = database
            .store_reading(
                BATCH_ID, "demo", &node_id, &node_id, None, seq, telemetry, now_ms,
            )
            .await
        {
            tracing::warn!(error = %err, node_id = %node_id, "could not store live packet in MongoDB");
        }
    }
    // The yard already has the packet, so a failed snapshot write must not make
    // the bridge resend it.
    if let Err(err) = state.persist().await {
        tracing::warn!(?err, node_id = %node_id, "could not persist live hub packet");
    }
    tracing::info!(node_id = %node.node_id, stale = node.stale, "received live hub packet");
    Ok((
        StatusCode::ACCEPTED,
        Json(json!({
            "accepted": true,
            "node": node,
            "staleAfterMs": live::STALE_AFTER_MS,
            "serverTimeMs": now_ms,
        })),
    ))
}

async fn live_yard(State(state): State<AppState>) -> Result<Json<live::LiveYardView>, ApiError> {
    Ok(Json(state.live()?.view(heap::now_ms())))
}

/// Solve one anchor-free neighbour round and move the live yard onto the fix.
/// The USB bridge posts the hub's `neighbors` line here; the ingest token is
/// the same shared credential the bridge already uses for telemetry.
async fn mesh_round(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<mesh::MeshRoundRequest>,
) -> Result<Json<mesh::MeshSolution>, ApiError> {
    if !state.ingest_authorized(&headers) {
        return Err(error(
            StatusCode::UNAUTHORIZED,
            "invalid sensor gateway token",
        ));
    }
    let solution =
        mesh::solve(&payload).map_err(|message| error(StatusCode::BAD_REQUEST, message))?;
    state.live()?.apply_mesh(&solution);
    Ok(Json(solution))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LivePingRequest {
    #[serde(alias = "node_id")]
    node_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LiveRecalRequest {
    #[serde(default)]
    target: Option<String>,
}

/// Queue a find-me ping for the bridge to write to the hub's serial port. It
/// is readable for a few seconds and then expires.
async fn live_ping(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<LivePingRequest>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    // The live page is a public demo surface: it has no ingest token in the
    // browser. Allow a find-me ping when demo mutations are explicitly enabled,
    // and keep the token requirement everywhere else.
    if !(state.demo_mutations_enabled || state.ingest_authorized(&headers)) {
        return Err(error(
            StatusCode::UNAUTHORIZED,
            "invalid sensor gateway token",
        ));
    }
    if !live::valid_node_id(&body.node_id) {
        return Err(error(
            StatusCode::BAD_REQUEST,
            "nodeId is not a valid sphere id",
        ));
    }
    let ping = state.live()?.request_ping(&body.node_id, heap::now_ms());
    Ok((
        StatusCode::ACCEPTED,
        Json(json!({
            "ok": true,
            "nodeId": ping.node_id,
            "requestedAtMs": ping.requested_at_ms,
        })),
    ))
}

/// Queue a one-shot recalibration for the bridge to write to the hub. The
/// bridge polls the state every second, so the monotonic `recalSeq` is what
/// prevents the same click from being re-sent forever.
async fn live_recalibrate(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<LiveRecalRequest>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    // Same rule as the find-me ping: the public live page has no token, so a
    // demo deployment may queue this command. Telemetry still needs the token.
    if !(state.demo_mutations_enabled || state.ingest_authorized(&headers)) {
        return Err(error(
            StatusCode::UNAUTHORIZED,
            "invalid sensor gateway token",
        ));
    }
    let requested = body.target.unwrap_or_else(|| "ALL".to_string());
    let target = if requested.trim().eq_ignore_ascii_case("ALL") {
        "ALL".to_string()
    } else {
        requested.trim().to_string()
    };
    if target != "ALL" && !live::valid_node_id(&target) {
        return Err(error(
            StatusCode::BAD_REQUEST,
            "target must be ALL or a valid sphere id",
        ));
    }
    let recal = state.live()?.request_recal(&target, heap::now_ms());
    Ok((
        StatusCode::ACCEPTED,
        Json(json!({
            "ok": true,
            "target": recal.target,
            "recalSeq": recal.seq,
        })),
    ))
}

fn api_router(state: AppState) -> Router {
    let mut api = Router::new()
        .route("/health", get(health))
        .route("/auth/login", get(auth_login))
        .route("/auth/callback", get(auth_callback))
        .route("/auth/logout", post(auth_logout))
        .route("/auth/me", get(auth_me))
        .route("/admin/memberships", post(provision_customer_membership))
        .route("/admin/memberships/lookup", get(list_customer_memberships))
        .route("/admin/gateways", post(enroll_customer_gateway))
        .route("/admin/gateways/revoke", post(revoke_customer_gateway))
        .route(
            "/admin/tenant-migration-report",
            get(tenant_migration_report),
        )
        .route("/batches", get(list_batches))
        .route("/batches/{id}", get(get_batch))
        .route("/batches/{id}/readings", get(get_batch_readings))
        .route("/ingest", post(ingest))
        .route("/heap/telemetry", post(live_telemetry))
        .route("/mesh-round", post(mesh_round))
        .route("/heap/live", get(live_yard))
        // The USB bridge polls this for the physical totem and a pending ping.
        .route("/heap/state", get(live_yard))
        .route("/heap/ping", post(live_ping))
        .route("/live/recalibrate", post(live_recalibrate))
        .route("/gateway/heartbeat", post(gateway_heartbeat))
        .route(
            "/customer/gateways",
            get(list_customer_gateways).post(create_customer_gateway),
        )
        .route(
            "/customer/gateways/{hubId}",
            delete(revoke_workspace_gateway),
        )
        .route(
            "/customer/batches",
            get(list_customer_batches).post(create_customer_batch),
        )
        .route("/customer/batches/{id}", get(get_customer_batch))
        .route(
            "/customer/batches/{id}/spheres",
            post(register_customer_sphere),
        )
        .route(
            "/customer/batches/{id}/spheres/{hardwareId}",
            delete(remove_customer_sphere),
        )
        .route(
            "/customer/batches/{id}/spheres/{hardwareId}/collect",
            post(collect_customer_sphere),
        )
        .route(
            "/customer/batches/{id}/spheres/{hardwareId}/deploy",
            post(deploy_customer_sphere),
        );

    if state.demo_mutations_enabled {
        api = api
            .route("/batches/{id}/close", post(close_batch))
            .route("/heap/nodes/{id}/rake", post(rake_node))
            .route("/heap/nodes/{id}/ping", post(ping_node))
            .route("/heap/nodes/{id}/collect", post(collect_node))
            .route("/heap/demo/{action}", post(demo_action));
    }

    api.with_state(state)
}

#[tokio::main]
async fn main() {
    dotenvy::dotenv().ok();
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();

    let config = match RuntimeConfig::from_env() {
        Ok(config) => config,
        Err(err) => {
            tracing::error!(error = %err, "SafeHeap configuration is invalid");
            std::process::exit(1);
        }
    };
    tracing::info!(
        environment = config.environment.as_str(),
        demo_mutations = config.demo_mutations_enabled,
        auth_store = config.auth_store_mode.as_str(),
        "loaded SafeHeap configuration"
    );
    let state = match AppState::new(config).await {
        Ok(state) => state,
        Err(err) => {
            tracing::error!(error = %err, "SafeHeap startup failed");
            std::process::exit(1);
        }
    };
    spawn_realert_watchdog(state.clone());

    let allowed_origins = state
        .allowed_origins
        .iter()
        .filter_map(|origin| HeaderValue::from_str(origin).ok())
        .collect::<Vec<_>>();
    let api = api_router(state.clone());
    let mut app = Router::new().nest("/api", api);

    if let Some(dir) = static_dir() {
        let index = Path::new(&dir).join("index.html");
        tracing::info!("serving frontend from {dir}");
        app = app.fallback_service(ServeDir::new(dir).not_found_service(ServeFile::new(index)));
    } else {
        tracing::info!(
            "frontend build not found; run `bun run build` in web/ for single-process serving"
        );
    }

    // Same-origin hosting works without CORS. For a separate Vercel frontend,
    // allow only its exact origin(s), supplied as comma-separated values.
    let app = app
        .layer(
            CorsLayer::new()
                .allow_origin(AllowOrigin::list(allowed_origins))
                .allow_credentials(true)
                .allow_methods([Method::GET, Method::POST])
                .allow_headers([
                    header::CONTENT_TYPE,
                    HeaderName::from_static("x-safeheap-token"),
                    HeaderName::from_static("x-safeheap-gateway-token"),
                    HeaderName::from_static("x-safeheap-admin-token"),
                    HeaderName::from_static("x-safeheap-customer-id"),
                    HeaderName::from_static("x-safeheap-tenant-id"),
                    HeaderName::from_static("x-csrf-token"),
                ]),
        )
        .layer(TraceLayer::new_for_http());

    let port = std::env::var("SAFEHEAP_PORT")
        .or_else(|_| std::env::var("PORT"))
        .ok()
        .filter(|value| !value.is_empty() && value != "0")
        .unwrap_or_else(|| "8080".into());
    let host = std::env::var("SAFEHEAP_HOST").unwrap_or_else(|_| "0.0.0.0".into());
    let addr: SocketAddr = format!("{host}:{port}")
        .parse()
        .expect("valid bind address");
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("bind configured host and port");
    tracing::info!("SafeHeap API listening on http://{addr}");
    axum::serve(listener, app).await.expect("server error");
}

#[cfg(test)]
mod auth0_claim_regression {
    /// Auth0 returns `updated_at` as an RFC 3339 string. `openidconnect` only
    /// accepts that form when the `accept-rfc3339-timestamps` feature is
    /// enabled; without it every token exchange fails with "did not match any
    /// variant of untagged enum Timestamp".
    #[test]
    fn rfc3339_updated_at_claim_is_accepted() {
        let claims: openidconnect::core::CoreIdTokenClaims = serde_json::from_str(
            r#"{
                "iss": "https://example.auth0.com/",
                "sub": "auth0|regression",
                "aud": "client-id",
                "exp": 4102444800,
                "iat": 1700000000,
                "updated_at": "2026-11-29T13:45:51.377Z"
            }"#,
        )
        .expect("Auth0's RFC 3339 updated_at claim must deserialize");
        assert_eq!(claims.subject().as_str(), "auth0|regression");
    }
}

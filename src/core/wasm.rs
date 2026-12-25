use crate::core::audit::AuditService;
use crate::core::telemetry::KeywardMetrics;
use crate::domain::audit::AuditLogEntry;
use crate::domain::error::DomainError;
use crate::domain::hook::{HookType, WasmHook};
use crate::domain::ids::{OrgId, WasmHookId};
use crate::storage::traits::WasmHookRepository;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use wasmtime::{Config, Engine, Instance, Module, Store, StoreLimits, StoreLimitsBuilder, Trap};

const MAX_COMPILED_CACHE_ENTRIES: usize = 256;

pub const DEFAULT_FUEL_LIMIT: u64 = 1_000_000;
pub const DEFAULT_TIMEOUT_MS: u32 = 50;
const MAX_MEMORY_BYTES: usize = 4 * 1024 * 1024; // 4 MiB linear memory cap
const MAX_IO_BYTES: usize = 256 * 1024; // 256 KiB JSON payload cap
const EPOCH_TICK_MS: u64 = 5;

const RESERVED_JWT_CLAIMS: &[&str] = &[
    "iss",
    "sub",
    "aud",
    "exp",
    "iat",
    "nbf",
    "jti",
    "token_use",
    "org_id",
    "client_id",
    "scope",
    "act",
];

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct HookOutput {
    #[serde(default = "default_allow")]
    pub allow: bool,
    #[serde(default)]
    pub deny_reason: Option<String>,
    #[serde(default)]
    pub add_claims: Map<String, Value>,
}

fn default_allow() -> bool {
    true
}

struct EpochTickerGuard {
    stop: Arc<AtomicBool>,
}

impl Drop for EpochTickerGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

struct SandboxState {
    limits: StoreLimits,
}

#[derive(Clone)]
pub struct WasmRunner {
    engine: Engine,
    repo: Arc<dyn WasmHookRepository>,
    audit: AuditService,
    metrics: KeywardMetrics,
    compiled_cache: Arc<RwLock<HashMap<(WasmHookId, i64), Module>>>,
    _ticker: Arc<EpochTickerGuard>,
}

impl WasmRunner {
    pub fn new(
        repo: Arc<dyn WasmHookRepository>,
        audit: AuditService,
        metrics: KeywardMetrics,
    ) -> Result<Self> {
        let mut config = Config::new();
        config.consume_fuel(true);
        config.epoch_interruption(true);

        let engine = Engine::new(&config).context("failed to initialize Wasmtime engine")?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();
        let engine_bg = engine.clone();

        std::thread::Builder::new()
            .name("keyward-wasm-epoch".to_string())
            .spawn(move || {
                while !stop_bg.load(Ordering::Relaxed) {
                    std::thread::sleep(Duration::from_millis(EPOCH_TICK_MS));
                    engine_bg.increment_epoch();
                }
            })
            .context("failed to spawn Wasmtime epoch ticker thread")?;

        Ok(Self {
            engine,
            repo,
            audit,
            metrics,
            compiled_cache: Arc::new(RwLock::new(HashMap::new())),
            _ticker: Arc::new(EpochTickerGuard { stop }),
        })
    }

    /// Validate uploaded `.wasm` bytecode enforces zero imports (no filesystem/network)
    /// and exports the required `memory`, `alloc`, and `handle` ABI symbols.
    pub fn validate_module(&self, wasm_bytes: &[u8]) -> Result<(), DomainError> {
        if wasm_bytes.is_empty() || wasm_bytes.len() > 2 * 1024 * 1024 {
            return Err(DomainError::InvalidRequest(
                "wasm module must be between 1 byte and 2 MiB".to_string(),
            ));
        }

        let module = Module::new(&self.engine, wasm_bytes).map_err(|e| {
            DomainError::InvalidRequest(format!("invalid WebAssembly module: {e}"))
        })?;

        if let Some(imp) = module.imports().next() {
            return Err(DomainError::InvalidRequest(format!(
                "sandboxed hooks cannot import host functions (found '{}::{}')",
                imp.module(),
                imp.name()
            )));
        }

        if module.get_export("memory").is_none() {
            return Err(DomainError::InvalidRequest(
                "wasm hook must export linear 'memory'".to_string(),
            ));
        }
        if module.get_export("alloc").is_none() {
            return Err(DomainError::InvalidRequest(
                "wasm hook must export 'alloc(len: i32) -> i32'".to_string(),
            ));
        }
        if module.get_export("handle").is_none() {
            return Err(DomainError::InvalidRequest(
                "wasm hook must export 'handle(ptr: i32, len: i32) -> i64'".to_string(),
            ));
        }

        Ok(())
    }

    /// Execute a single `.wasm` module with strict fuel, memory, and epoch-timeout limits.
    pub async fn execute_raw(
        &self,
        wasm_bytes: Vec<u8>,
        input: Value,
        fuel_limit: u64,
        timeout_ms: u32,
    ) -> Result<HookOutput, DomainError> {
        let engine = self.engine.clone();
        let input_bytes = serde_json::to_vec(&input)
            .map_err(|e| DomainError::Internal(format!("failed to serialize hook input: {e}")))?;

        if input_bytes.len() > MAX_IO_BYTES {
            return Err(DomainError::InvalidRequest(
                "hook input payload exceeds maximum size".to_string(),
            ));
        }

        let module = Module::new(&self.engine, &wasm_bytes)
            .map_err(|e| DomainError::InvalidRequest(format!("invalid wasm module: {e}")))?;

        tokio::task::spawn_blocking(move || {
            run_compiled_module(&engine, &module, &input_bytes, fuel_limit, timeout_ms)
        })
        .await
        .map_err(|e| DomainError::Internal(format!("wasm worker panicked: {e}")))?
    }

    /// Look up or compile-and-cache a `wasmtime::Module` for a persisted hook version.
    fn get_or_compile_module(&self, hook: &WasmHook) -> Result<Module, DomainError> {
        let key = (hook.id, hook.updated_at.timestamp_nanos_opt().unwrap_or(0));
        if let Ok(guard) = self.compiled_cache.read() {
            if let Some(m) = guard.get(&key) {
                return Ok(m.clone());
            }
        }
        let compiled = Module::new(&self.engine, &hook.wasm_bytes)
            .map_err(|e| DomainError::InvalidRequest(format!("invalid wasm module: {e}")))?;
        if let Ok(mut guard) = self.compiled_cache.write() {
            if guard.len() >= MAX_COMPILED_CACHE_ENTRIES {
                guard.clear();
            }
            guard.insert(key, compiled.clone());
        }
        Ok(compiled)
    }

    /// Run all enabled `pre_token_issue` hooks for an org and return sanitized custom claims.
    pub async fn run_pre_token_issue(
        &self,
        org_id: OrgId,
        context: Value,
    ) -> Result<Map<String, Value>, DomainError> {
        let hooks = self
            .repo
            .list_enabled_by_org_and_type(org_id, HookType::PreTokenIssue)
            .await?;

        let mut merged_claims = Map::new();

        for hook in hooks {
            let output = self
                .execute_hook(&hook, context.clone())
                .await?;

            if !output.allow {
                let reason = output
                    .deny_reason
                    .unwrap_or_else(|| "token issuance denied by hook".to_string());
                self.audit
                    .record(AuditLogEntry::new(
                        Some(org_id),
                        None,
                        "wasm_hook.denied",
                        json!({
                            "hook_id": hook.id,
                            "hook_name": hook.name,
                            "hook_type": "pre_token_issue",
                            "reason": reason,
                        }),
                    ))
                    .await;
                return Err(DomainError::AccessDenied(reason));
            }

            for (key, val) in output.add_claims {
                if !RESERVED_JWT_CLAIMS.contains(&key.as_str()) {
                    merged_claims.insert(key, val);
                }
            }
        }

        Ok(merged_claims)
    }

    /// Run all enabled `post_login` hooks for an org. Any hook returning `allow: false` blocks login.
    pub async fn run_post_login(&self, org_id: OrgId, context: Value) -> Result<(), DomainError> {
        let hooks = self
            .repo
            .list_enabled_by_org_and_type(org_id, HookType::PostLogin)
            .await?;

        for hook in hooks {
            let output = self.execute_hook(&hook, context.clone()).await?;
            if !output.allow {
                let reason = output
                    .deny_reason
                    .unwrap_or_else(|| "login denied by policy hook".to_string());
                self.audit
                    .record(AuditLogEntry::new(
                        Some(org_id),
                        None,
                        "wasm_hook.denied",
                        json!({
                            "hook_id": hook.id,
                            "hook_name": hook.name,
                            "hook_type": "post_login",
                            "reason": reason,
                        }),
                    ))
                    .await;
                return Err(DomainError::AccessDenied(reason));
            }
        }

        Ok(())
    }

    /// Run all enabled `on_user_created` hooks for an org (best-effort with audit trail).
    pub async fn run_on_user_created(&self, org_id: OrgId, context: Value) {
        let Ok(hooks) = self
            .repo
            .list_enabled_by_org_and_type(org_id, HookType::OnUserCreated)
            .await
        else {
            return;
        };

        for hook in hooks {
            match self.execute_hook(&hook, context.clone()).await {
                Ok(_) => {
                    self.audit
                        .record(AuditLogEntry::new(
                            Some(org_id),
                            Some("system".to_string()),
                            "wasm_hook.executed",
                            json!({
                                "hook_id": hook.id,
                                "hook_name": hook.name,
                                "hook_type": "on_user_created",
                            }),
                        ))
                        .await;
                }
                Err(err) => {
                    tracing::warn!(
                        hook_id = %hook.id,
                        error = %err,
                        "on_user_created hook failed"
                    );
                }
            }
        }
    }

    #[tracing::instrument(
        name = "wasm.execute_hook",
        skip(self, hook, input),
        fields(hook_id = %hook.id, hook_type = %hook.hook_type)
    )]
    async fn execute_hook(&self, hook: &WasmHook, input: Value) -> Result<HookOutput, DomainError> {
        let start = Instant::now();
        let res = match self.get_or_compile_module(hook) {
            Ok(module) => {
                let engine = self.engine.clone();
                let fuel_limit = hook.fuel_limit;
                let timeout_ms = hook.timeout_ms;
                let input_bytes = serde_json::to_vec(&input).map_err(|e| {
                    DomainError::Internal(format!("failed to serialize hook input: {e}"))
                })?;
                if input_bytes.len() > MAX_IO_BYTES {
                    Err(DomainError::InvalidRequest(
                        "hook input payload exceeds maximum size".to_string(),
                    ))
                } else {
                    tokio::task::spawn_blocking(move || {
                        run_compiled_module(&engine, &module, &input_bytes, fuel_limit, timeout_ms)
                    })
                    .await
                    .map_err(|e| DomainError::Internal(format!("wasm worker panicked: {e}")))?
                }
            }
            Err(e) => Err(e),
        };
        let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
        let outcome = match &res {
            Ok(out) if out.allow => "allow",
            Ok(_) => "deny",
            Err(_) => "error",
        };
        self.metrics
            .record_wasm_hook_duration(hook.hook_type.as_str(), outcome, elapsed_ms);
        res
    }
}

fn run_compiled_module(
    engine: &Engine,
    module: &Module,
    input_bytes: &[u8],
    fuel_limit: u64,
    timeout_ms: u32,
) -> Result<HookOutput, DomainError> {
    if let Some(imp) = module.imports().next() {
        return Err(DomainError::AccessDenied(format!(
            "disallowed wasm import '{}::{}'",
            imp.module(),
            imp.name()
        )));
    }

    let limits = StoreLimitsBuilder::new()
        .memory_size(MAX_MEMORY_BYTES)
        .tables(4)
        .instances(1)
        .build();

    let mut store = Store::new(engine, SandboxState { limits });
    store.limiter(|state| &mut state.limits);
    store
        .set_fuel(fuel_limit.max(1))
        .map_err(|e| DomainError::Internal(format!("failed to set wasm fuel: {e}")))?;

    let deadline_ticks = ((timeout_ms as u64).div_ceil(EPOCH_TICK_MS)).max(1);
    store.set_epoch_deadline(deadline_ticks);

    // Zero host imports: no filesystem, no network, no ambient capabilities.
    let instance = Instance::new(&mut store, module, &[])
        .map_err(|e| map_wasm_err("wasm instantiation failed", e))?;

    let memory = instance
        .get_memory(&mut store, "memory")
        .ok_or_else(|| DomainError::InvalidRequest("wasm hook missing 'memory' export".to_string()))?;

    let alloc = instance
        .get_typed_func::<i32, i32>(&mut store, "alloc")
        .map_err(|e| DomainError::InvalidRequest(format!("wasm hook missing 'alloc': {e}")))?;

    let handle = instance
        .get_typed_func::<(i32, i32), i64>(&mut store, "handle")
        .map_err(|e| DomainError::InvalidRequest(format!("wasm hook missing 'handle': {e}")))?;

    let in_len = i32::try_from(input_bytes.len())
        .map_err(|_| DomainError::InvalidRequest("input too large".to_string()))?;

    let in_ptr = alloc
        .call(&mut store, in_len)
        .map_err(|e| map_wasm_err("wasm alloc failed", e))?;

    let in_start = usize::try_from(in_ptr)
        .map_err(|_| DomainError::Internal("wasm alloc returned negative pointer".to_string()))?;
    let in_end = in_start
        .checked_add(input_bytes.len())
        .ok_or_else(|| DomainError::Internal("wasm input pointer overflow".to_string()))?;

    {
        let mem_data = memory.data_mut(&mut store);
        if in_end > mem_data.len() {
            return Err(DomainError::Internal(
                "wasm alloc pointer out of memory bounds".to_string(),
            ));
        }
        mem_data[in_start..in_end].copy_from_slice(input_bytes);
    }

    let packed = handle
        .call(&mut store, (in_ptr, in_len))
        .map_err(|e| map_wasm_err("wasm handle execution failed", e))?;

    let out_ptr = ((packed as u64) >> 32) as usize;
    let out_len = ((packed as u64) & 0xFFFF_FFFF) as usize;

    if out_len > MAX_IO_BYTES {
        return Err(DomainError::Internal(
            "wasm hook output exceeds maximum allowed size".to_string(),
        ));
    }

    let out_end = out_ptr
        .checked_add(out_len)
        .ok_or_else(|| DomainError::Internal("wasm output pointer overflow".to_string()))?;

    let mem_data = memory.data(&store);
    if out_end > mem_data.len() {
        return Err(DomainError::Internal(
            "wasm hook output pointer out of memory bounds".to_string(),
        ));
    }

    let out_slice = &mem_data[out_ptr..out_end];
    serde_json::from_slice::<HookOutput>(out_slice)
        .map_err(|e| DomainError::Internal(format!("wasm hook returned invalid JSON: {e}")))
}

fn map_wasm_err(prefix: &str, err: wasmtime::Error) -> DomainError {
    if let Some(trap) = err.downcast_ref::<Trap>() {
        match trap {
            Trap::OutOfFuel => {
                return DomainError::AccessDenied(
                    "wasm hook exceeded CPU fuel limit".to_string(),
                );
            }
            Trap::Interrupt => {
                return DomainError::AccessDenied(
                    "wasm hook exceeded execution timeout".to_string(),
                );
            }
            _ => {}
        }
    }
    DomainError::Internal(format!("{prefix}: {err}"))
}

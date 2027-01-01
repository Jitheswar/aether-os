use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicU64;
use std::sync::Arc;
use std::time::Duration;

use aether_kernel::cap::validate_model_name;
use aether_kernel::infer::{
    CassetteProvider, DeterministicProvider, InferenceProvider, InferenceRequest,
    InferenceResponse, ModelChoice,
};
use aether_kernel::KernelError;
use aether_proto::{AgentId, Effort, ProviderHealth, ProviderProfileInfo};
use aether_sandbox::{CgroupMode, SeccompMode};
use tokio_util::sync::CancellationToken;

use crate::audit::AuditActor;
use crate::cli_provider::{ActiveSupervisors, CliInferenceProvider, CliPreset};
use crate::daemon::{DaemonError, MonotonicClock};
use crate::metrics::Metrics;
use crate::openai::OpenAiCompatProvider;
use crate::{
    FileCassetteStore, ProviderConfig, ProviderProfileSpec, ProviderRegistryConfig,
    ProviderResilienceConfig,
};

/// Maximum number of configured provider profiles in a [`ProviderRegistry`].
pub const MAX_PROVIDERS: usize = 16;
/// Maximum byte length of a provider profile name.
pub const MAX_PROVIDER_NAME_LEN: usize = 64;

/// The parts of the daemon that `kind: "cli"` inference providers use.
#[derive(Clone)]
pub struct SandboxRuntime {
    pub state_dir: PathBuf,
    pub socket_path: PathBuf,
    pub real_home: Option<PathBuf>,
    pub bwrap_bin: PathBuf,
    pub systemd_run_bin: PathBuf,
    pub seccomp_mode: SeccompMode,
    pub effective_cgroup_mode: CgroupMode,
    pub metrics: Arc<Metrics>,
    pub clock: Arc<MonotonicClock>,
    pub audit: AuditActor,
    pub active_supervisors: Arc<ActiveSupervisors>,
}

/// On whose behalf an inference request is made.
#[derive(Debug, Clone, Copy)]
pub struct InferenceCaller {
    pub agent_id: AgentId,
    pub actor_uid: u32,
    /// Goldfish agents may not use profiles with `unverified_tool_isolation`.
    pub is_goldfish: bool,
}

/// Metadata describing which provider profile and model actually answered a routed request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoutedMeta {
    pub provider_name: String,
    pub provider_kind: &'static str,
    pub model: String,
    pub used_fallback: bool,
}

/// Error returned by [`ProviderRegistry::complete_routed`].
#[derive(Debug)]
pub struct RoutedError {
    pub err: KernelError,
    /// How many vendor CLIs were given the prompt and then failed. The caller charges the agent
    /// for each, because the vendor may have spent quota on it. Those that the caller's
    /// `authorize_fallback` was told about are not among them.
    pub failed_cli_runs: u32,
}

impl From<KernelError> for RoutedError {
    fn from(err: KernelError) -> Self {
        Self {
            err,
            failed_cli_runs: 0,
        }
    }
}

/// Capability authorization returned by the caller's `authorize_fallback` closure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FallbackAuth {
    pub max_tokens_per_turn: u32,
}

/// Internal backend allowing `ProviderRegistry` to forward cancellation and Goldfish
/// checks directly to CLI profiles without altering `InferenceProvider`.
pub enum ProviderBackend {
    Standard(Arc<dyn InferenceProvider>),
    Cli(Arc<CliInferenceProvider>),
}

impl ProviderBackend {
    pub fn name(&self) -> &'static str {
        match self {
            Self::Standard(p) => p.name(),
            Self::Cli(p) => p.name(),
        }
    }

    async fn complete(
        &self,
        req: InferenceRequest,
        cancel: &CancellationToken,
        caller: InferenceCaller,
    ) -> Result<InferenceResponse, RoutedError> {
        match self {
            Self::Standard(p) => Ok(p.complete(req).await?),
            Self::Cli(p) => p.complete(req, cancel, caller).await,
        }
    }

    pub fn is_circuit_open(&self) -> bool {
        match self {
            Self::Standard(p) => p.is_circuit_open(),
            Self::Cli(p) => p.is_circuit_open(),
        }
    }

    pub fn last_error_class(&self) -> Option<&'static str> {
        match self {
            Self::Standard(_) => None,
            Self::Cli(p) => p.last_error_class(),
        }
    }

    pub fn canonical_auth_home(&self) -> Option<&Path> {
        match self {
            Self::Standard(_) => None,
            Self::Cli(p) => p.canonical_auth_home(),
        }
    }
}

struct ProviderProfile {
    name: String,
    provider: ProviderBackend,
    default_model: String,
    default_effort: Option<Effort>,
    efforts: &'static [Effort],
    models: Vec<String>,
    model_aliases: BTreeMap<String, String>,
    unverified_tool_isolation: bool,
    fallback_provider: Option<String>,
    fallback_model: Option<String>,
}

impl ProviderProfile {
    fn authorize_caller(&self, caller: InferenceCaller) -> Result<(), KernelError> {
        if caller.is_goldfish && self.unverified_tool_isolation {
            return Err(KernelError::CapabilityDenied(
                "Goldfish agents cannot use CLI profiles with unverified tool isolation".into(),
            ));
        }
        Ok(())
    }

    /// Sends `req` under the name that the provider knows `model` by.
    async fn dispatch(
        &self,
        mut req: InferenceRequest,
        model: &str,
        cancel: &CancellationToken,
        caller: InferenceCaller,
    ) -> Result<InferenceResponse, RoutedError> {
        req.model = match self.model_aliases.get(model) {
            Some(upstream) => upstream.clone(),
            None => model.to_string(),
        };
        self.provider.complete(req, cancel, caller).await
    }
}

/// Multi-provider router with fail-closed fallback authorization.
///
/// Intentionally does **not** implement `InferenceProvider` so callers cannot bypass
/// `authorize_fallback` via an unrouted `complete(req)` call.
pub struct ProviderRegistry {
    default_provider: String,
    profiles: BTreeMap<String, ProviderProfile>,
    model_to_profile: BTreeMap<String, String>,
}

/// Validates a provider profile name against `[A-Za-z0-9._-]{1,64}`.
pub fn validate_provider_name(name: &str) -> Result<(), DaemonError> {
    if name.is_empty() || name.len() > MAX_PROVIDER_NAME_LEN {
        return Err(DaemonError::InvalidConfig(format!(
            "provider name must be 1..={MAX_PROVIDER_NAME_LEN} bytes, got {}",
            name.len()
        )));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(DaemonError::InvalidConfig(format!(
            "provider name '{name}' contains invalid characters (allowed: [A-Za-z0-9._-])"
        )));
    }
    Ok(())
}

/// The levels of effort that a question may ask for. The providers in the daemon ignore them, and an
/// HTTP API deals itself with those that the model doesn't have.
fn known_efforts(provider: &ProviderConfig) -> &'static [Effort] {
    match provider {
        ProviderConfig::Cli(cli) => cli.efforts(),
        _ => &Effort::ALL,
    }
}

fn join_efforts(efforts: &[Effort]) -> String {
    let names: Vec<&str> = efforts.iter().map(|effort| effort.as_str()).collect();
    names.join(", ")
}

/// Constructs a single [`ProviderBackend`] and its resolved default model string.
pub fn build_provider(
    cfg: ProviderConfig,
    retries_counter: Arc<AtomicU64>,
    resilience: Option<&ProviderResilienceConfig>,
    sandbox: Option<&SandboxRuntime>,
    profile_name: &str,
) -> Result<(ProviderBackend, String), DaemonError> {
    match cfg {
        ProviderConfig::Deterministic => Ok((
            ProviderBackend::Standard(Arc::new(DeterministicProvider::new())),
            "deterministic".into(),
        )),
        ProviderConfig::OpenAi {
            base_url,
            api_key,
            model,
        } => {
            let mut p = OpenAiCompatProvider::new(base_url, api_key, model)?
                .with_retries_counter(retries_counter);
            if let Some(r) = resilience {
                p = p.with_resilience_config(
                    r.max_retries,
                    Duration::from_millis(r.base_backoff_ms),
                    r.failure_threshold,
                    Duration::from_millis(r.circuit_cooldown_ms),
                );
            }
            let m = p.model().to_string();
            Ok((ProviderBackend::Standard(Arc::new(p)), m))
        }
        ProviderConfig::Cassette { dir, mode, inner } => {
            if matches!(inner.as_ref(), ProviderConfig::Cli(_)) {
                return Err(DaemonError::InvalidConfig(format!(
                    "cassette provider '{profile_name}' forbids cli wrapping in v5.0"
                )));
            }
            let (inner_backend, model) =
                build_provider(*inner, retries_counter, resilience, sandbox, profile_name)?;
            let ProviderBackend::Standard(inner_p) = inner_backend else {
                return Err(DaemonError::InvalidConfig(format!(
                    "cassette provider '{profile_name}' forbids cli wrapping in v5.0"
                )));
            };
            let store = FileCassetteStore::new(dir)?;
            Ok((
                ProviderBackend::Standard(Arc::new(CassetteProvider::new(
                    inner_p,
                    Arc::new(store),
                    mode,
                ))),
                model,
            ))
        }
        ProviderConfig::Cli(cli_cfg) => {
            let Some(rt) = sandbox else {
                return Err(DaemonError::InvalidConfig(format!(
                    "cli provider '{profile_name}' requires SandboxRuntime"
                )));
            };
            let cli_p = CliInferenceProvider::new(profile_name.to_string(), cli_cfg, rt.clone())?;
            Ok((ProviderBackend::Cli(Arc::new(cli_p)), String::new()))
        }
    }
}

impl ProviderRegistry {
    /// Validates and builds a [`ProviderRegistry`] from a [`ProviderRegistryConfig`].
    pub fn build(
        cfg: ProviderRegistryConfig,
        _state_dir: &Path,
        retries_counter: Arc<AtomicU64>,
        sandbox: Option<&SandboxRuntime>,
    ) -> Result<Self, DaemonError> {
        let ProviderRegistryConfig {
            default_provider,
            profiles: specs,
        } = cfg;

        if specs.is_empty() {
            return Err(DaemonError::InvalidConfig(
                "provider registry must configure at least 1 profile".to_string(),
            ));
        }
        if specs.len() > MAX_PROVIDERS {
            return Err(DaemonError::InvalidConfig(format!(
                "provider registry supports at most {MAX_PROVIDERS} profiles, got {}",
                specs.len()
            )));
        }

        // First pass: validate names, model ownership, aliases, and build provider instances.
        let mut model_to_profile: BTreeMap<String, String> = BTreeMap::new();
        let mut profiles: BTreeMap<String, ProviderProfile> = BTreeMap::new();
        let mut seen_auth_homes: Vec<(String, PathBuf)> = Vec::new();

        for (name, spec) in specs {
            validate_provider_name(&name)?;
            validate_provider_spec_models_and_kind(&name, &spec, &mut model_to_profile)?;

            let ProviderProfileSpec {
                provider,
                default_model,
                default_effort,
                models,
                model_aliases,
                fallback_provider,
                fallback_model,
                resilience,
            } = spec;

            let unverified_tool_isolation = match &provider {
                ProviderConfig::Cli(c) => c.allow_unverified_tool_isolation,
                _ => false,
            };
            let efforts = known_efforts(&provider);

            let mut dedup_models = Vec::with_capacity(models.len() + model_aliases.len() + 1);
            dedup_models.push(default_model.clone());
            for m in models {
                if !dedup_models.contains(&m) {
                    dedup_models.push(m);
                }
            }
            for alias in model_aliases.keys() {
                if !dedup_models.contains(alias) {
                    dedup_models.push(alias.clone());
                }
            }

            let (built, _) = build_provider(
                provider,
                retries_counter.clone(),
                resilience.as_ref(),
                sandbox,
                &name,
            )
            .map_err(|e| match e {
                DaemonError::Kernel(ke) => DaemonError::InvalidConfig(format!(
                    "provider '{name}' configuration invalid: {ke}"
                )),
                other => other,
            })?;

            // Reject overlapping canonical auth_home paths across CLI profiles.
            if let Some(auth_path) = built.canonical_auth_home() {
                for (other_name, other_path) in &seen_auth_homes {
                    if auth_path.starts_with(other_path) || other_path.starts_with(auth_path) {
                        return Err(DaemonError::InvalidConfig(format!(
                            "CLI profiles '{other_name}' and '{name}' have overlapping auth_home paths"
                        )));
                    }
                }
                seen_auth_homes.push((name.clone(), auth_path.to_path_buf()));
            }

            profiles.insert(
                name.clone(),
                ProviderProfile {
                    name,
                    provider: built,
                    default_model,
                    default_effort,
                    efforts,
                    models: dedup_models,
                    model_aliases,
                    unverified_tool_isolation,
                    fallback_provider,
                    fallback_model,
                },
            );
        }

        if !profiles.contains_key(&default_provider) {
            return Err(DaemonError::InvalidConfig(format!(
                "default_provider '{default_provider}' does not match any configured profile"
            )));
        }

        // Second pass: validate fallback references now that all profiles & model claims exist.
        for (name, profile) in &profiles {
            if let Some(fb_model) = &profile.fallback_model {
                let Some(fb_name) = &profile.fallback_provider else {
                    return Err(DaemonError::InvalidConfig(format!(
                        "provider '{name}' sets fallback_model '{fb_model}' without fallback_provider"
                    )));
                };
                validate_model_name(fb_model).map_err(|e| {
                    DaemonError::InvalidConfig(format!(
                        "provider '{name}' has invalid fallback_model '{fb_model}': {e}"
                    ))
                })?;
                if let Some(owner) = model_to_profile.get(fb_model) {
                    if owner != fb_name {
                        return Err(DaemonError::InvalidConfig(format!(
                            "provider '{name}' fallback_model '{fb_model}' is claimed by '{owner}', not fallback_provider '{fb_name}'"
                        )));
                    }
                }
            }
            if let Some(fb_name) = &profile.fallback_provider {
                if fb_name == name {
                    return Err(DaemonError::InvalidConfig(format!(
                        "provider '{name}' cannot configure itself as fallback_provider"
                    )));
                }
                if !profiles.contains_key(fb_name) {
                    return Err(DaemonError::InvalidConfig(format!(
                        "provider '{name}' fallback_provider '{fb_name}' does not exist"
                    )));
                }
            }
        }

        Ok(Self {
            default_provider,
            profiles,
            model_to_profile,
        })
    }

    /// Wraps a single v3 [`ProviderConfig`] into a single-profile registry named `"default"`.
    pub fn from_single(
        cfg: ProviderConfig,
        default_effort: Option<Effort>,
        retries_counter: Arc<AtomicU64>,
    ) -> Result<Self, DaemonError> {
        let name = "default".to_string();
        if matches!(cfg, ProviderConfig::Cli(_)) {
            return Err(DaemonError::InvalidConfig(
                "a cli provider needs a named profile with a default_model".into(),
            ));
        }
        let efforts = known_efforts(&cfg);
        let (provider, default_model) = build_provider(cfg, retries_counter, None, None, &name)?;
        let mut profiles = BTreeMap::new();
        let mut model_to_profile = BTreeMap::new();
        model_to_profile.insert(default_model.clone(), name.clone());
        profiles.insert(
            name.clone(),
            ProviderProfile {
                name: name.clone(),
                provider,
                default_model: default_model.clone(),
                default_effort,
                efforts,
                models: vec![default_model],
                model_aliases: BTreeMap::new(),
                unverified_tool_isolation: false,
                fallback_provider: None,
                fallback_model: None,
            },
        );
        Ok(Self {
            default_provider: name,
            profiles,
            model_to_profile,
        })
    }

    /// Test helper constructing a registry from arbitrary pre-built `InferenceProvider`s.
    #[cfg(test)]
    #[allow(clippy::type_complexity)]
    pub(crate) fn from_test_profiles(
        default_provider: String,
        entries: Vec<(
            String,
            Arc<dyn InferenceProvider>,
            String,
            Vec<String>,
            Option<String>,
            Option<String>,
        )>,
    ) -> Self {
        let mut profiles = BTreeMap::new();
        let mut model_to_profile = BTreeMap::new();
        for (name, provider, default_model, models, fallback_provider, fallback_model) in entries {
            let mut dedup_models = Vec::with_capacity(models.len() + 1);
            dedup_models.push(default_model.clone());
            model_to_profile.insert(default_model.clone(), name.clone());
            for m in models {
                model_to_profile.insert(m.clone(), name.clone());
                if !dedup_models.contains(&m) {
                    dedup_models.push(m);
                }
            }
            profiles.insert(
                name.clone(),
                ProviderProfile {
                    name,
                    provider: ProviderBackend::Standard(provider),
                    default_model,
                    default_effort: None,
                    efforts: &Effort::ALL,
                    models: dedup_models,
                    model_aliases: BTreeMap::new(),
                    unverified_tool_isolation: false,
                    fallback_provider,
                    fallback_model,
                },
            );
        }
        Self {
            default_provider,
            profiles,
            model_to_profile,
        }
    }

    pub fn default_provider_kind(&self) -> &'static str {
        self.profiles[&self.default_provider].provider.name()
    }

    pub fn default_model(&self) -> &str {
        &self.profiles[&self.default_provider].default_model
    }

    pub fn knows_model(&self, model: &str) -> bool {
        self.model_to_profile.contains_key(model)
    }

    /// The profile that claims `model`, or the default one.
    fn profile_for(&self, model: &str) -> &ProviderProfile {
        let claimed = self.model_to_profile.get(model);
        &self.profiles[claimed.unwrap_or(&self.default_provider)]
    }

    /// Turns a choice into the model and effort that a request gets, with the defaults for what was
    /// left open. Refuses a level that the profile's provider doesn't know.
    pub fn resolve(&self, choice: &ModelChoice) -> Result<(String, Option<Effort>), KernelError> {
        let model = choice.model.as_deref().unwrap_or(self.default_model());
        let profile = self.profile_for(model);
        let effort = choice.effort.or(profile.default_effort);
        if let Some(unknown) = effort.filter(|effort| !profile.efforts.contains(effort)) {
            return Err(KernelError::InvalidInput(match profile.efforts {
                [] => format!(
                    "provider profile '{}' has no levels of effort to choose from",
                    profile.name
                ),
                known => format!(
                    "effort '{unknown}' is unknown to provider profile '{}' (it has: {})",
                    profile.name,
                    join_efforts(known)
                ),
            }));
        }
        Ok((model.to_string(), effort))
    }

    pub fn list_profiles(&self) -> Vec<ProviderProfileInfo> {
        // BTreeMap iterates in ascending profile name order.
        self.profiles
            .values()
            .map(|p| ProviderProfileInfo {
                name: p.name.clone(),
                kind: p.provider.name().to_string(),
                default_model: p.default_model.clone(),
                models: p.models.clone(),
                is_default: p.name == self.default_provider,
                circuit_open: p.provider.is_circuit_open(),
                fallback_provider: p.fallback_provider.clone(),
                fallback_model: p.fallback_model.clone(),
                unverified_tool_isolation: p.unverified_tool_isolation,
                last_error_class: p.provider.last_error_class().map(String::from),
                default_effort: p.default_effort,
                efforts: p.efforts.to_vec(),
            })
            .collect()
    }

    pub fn health_circuits(&self) -> Vec<ProviderHealth> {
        self.profiles
            .values()
            .map(|p| ProviderHealth {
                name: p.name.clone(),
                kind: p.provider.name().to_string(),
                circuit_open: p.provider.is_circuit_open(),
            })
            .collect()
    }

    /// Returns `true` only when the default profile's circuit is open AND (it has no fallback
    /// OR its fallback profile's circuit is also open), OR when every configured profile's
    /// circuit is open.
    pub fn is_default_serving_degraded(&self) -> bool {
        if self.profiles.values().all(|p| p.provider.is_circuit_open()) {
            return true;
        }
        let default = &self.profiles[&self.default_provider];
        if !default.provider.is_circuit_open() {
            return false;
        }
        match &default.fallback_provider {
            None => true,
            Some(fb_name) => self
                .profiles
                .get(fb_name)
                .is_none_or(|fb| fb.provider.is_circuit_open()),
        }
    }

    /// Routes `req` to the profile claiming `req.model` (or the default profile if unknown).
    ///
    /// On primary outage (`KernelError::InferenceUnavailable` or open circuit breaker), executes
    /// at most one fallback hop if configured and `authorize_fallback(&fb_model, failed_cli_runs)`
    /// returns `Ok`. It has to charge the agent for the failed runs there and then, because the
    /// turn can end before the fallback answers. Non-outage errors propagate immediately without
    /// fallback.
    ///
    /// A Goldfish is refused any profile with `unverified_tool_isolation`, on both hops.
    pub async fn complete_routed<F>(
        &self,
        req: InferenceRequest,
        cancel: &CancellationToken,
        caller: InferenceCaller,
        authorize_fallback: F,
    ) -> Result<(InferenceResponse, RoutedMeta), RoutedError>
    where
        F: FnOnce(&str, u32) -> Result<FallbackAuth, KernelError>,
    {
        let primary = self.profile_for(&req.model);
        primary.authorize_caller(caller)?;

        let (primary_err, mut fallback_req) = if primary.provider.is_circuit_open() {
            let err = KernelError::InferenceUnavailable(format!(
                "provider '{}' circuit breaker is open",
                primary.name
            ));
            (RoutedError::from(err), req)
        } else {
            let saved_req = primary.fallback_provider.is_some().then(|| req.clone());
            let model = if req.model.trim().is_empty() {
                primary.default_model.clone()
            } else {
                req.model.clone()
            };
            match primary.dispatch(req, &model, cancel, caller).await {
                Ok(resp) => {
                    return Ok((
                        resp,
                        RoutedMeta {
                            provider_name: primary.name.clone(),
                            provider_kind: primary.provider.name(),
                            model,
                            used_fallback: false,
                        },
                    ));
                }
                Err(e) => match saved_req {
                    Some(r) if matches!(e.err, KernelError::InferenceUnavailable(_)) => (e, r),
                    _ => return Err(e),
                },
            }
        };

        let fallback = primary.fallback_provider.as_ref();
        let Some(fb) = fallback.and_then(|name| self.profiles.get(name)) else {
            return Err(primary_err);
        };
        let failed_cli_runs = primary_err.failed_cli_runs;
        fb.authorize_caller(caller).map_err(|err| RoutedError {
            err,
            failed_cli_runs,
        })?;
        let fb_model = primary
            .fallback_model
            .clone()
            .unwrap_or_else(|| fb.default_model.clone());
        let auth = authorize_fallback(&fb_model, failed_cli_runs)?;

        fallback_req.max_tokens = fallback_req.max_tokens.min(auth.max_tokens_per_turn);
        // The chosen effort belongs to the other model.
        fallback_req.effort = fb.default_effort;
        let resp = fb.dispatch(fallback_req, &fb_model, cancel, caller).await?;
        let meta = RoutedMeta {
            provider_name: fb.name.clone(),
            provider_kind: fb.provider.name(),
            model: fb_model,
            used_fallback: true,
        };
        Ok((resp, meta))
    }
}

fn validate_provider_spec_models_and_kind(
    name: &str,
    spec: &ProviderProfileSpec,
    model_to_profile: &mut BTreeMap<String, String>,
) -> Result<(), DaemonError> {
    validate_model_name(&spec.default_model).map_err(|e| {
        DaemonError::InvalidConfig(format!(
            "provider '{name}' has invalid default_model '{}': {e}",
            spec.default_model
        ))
    })?;
    claim_model(name, &spec.default_model, model_to_profile)?;
    for m in &spec.models {
        validate_model_name(m).map_err(|e| {
            DaemonError::InvalidConfig(format!("provider '{name}' has invalid model '{m}': {e}"))
        })?;
        claim_model(name, m, model_to_profile)?;
    }
    for (alias, target) in &spec.model_aliases {
        validate_model_name(alias).map_err(|e| {
            DaemonError::InvalidConfig(format!(
                "provider '{name}' has invalid model_aliases key '{alias}': {e}"
            ))
        })?;
        validate_model_name(target).map_err(|e| {
            DaemonError::InvalidConfig(format!(
                "provider '{name}' has invalid model_aliases target '{target}' for '{alias}': {e}"
            ))
        })?;
        claim_model(name, alias, model_to_profile)?;
    }

    let efforts = known_efforts(&spec.provider);
    match (spec.default_effort, &spec.provider) {
        (Some(effort), _) if !efforts.contains(&effort) => {
            return Err(DaemonError::InvalidConfig(format!(
                "provider '{name}' can't have default_effort '{effort}' (it knows: {})",
                join_efforts(efforts)
            )));
        }
        (None, ProviderConfig::Cli(cli))
            if cli.preset == CliPreset::Custom && !efforts.is_empty() =>
        {
            return Err(DaemonError::InvalidConfig(format!(
                "cli provider '{name}' needs a default_effort to put in place of '{{effort}}'"
            )));
        }
        _ => {}
    }

    match &spec.provider {
        ProviderConfig::Deterministic | ProviderConfig::Cli(_) => {}
        ProviderConfig::OpenAi { base_url, .. } => {
            if base_url.trim().is_empty() {
                return Err(DaemonError::InvalidConfig(format!(
                    "openai provider '{name}' requires non-empty base_url"
                )));
            }
        }
        ProviderConfig::Cassette { inner, .. } => {
            if matches!(inner.as_ref(), ProviderConfig::Cli(_)) {
                return Err(DaemonError::InvalidConfig(format!(
                    "cassette provider '{name}' forbids cli wrapping in v5.0"
                )));
            }
            if let ProviderConfig::OpenAi { base_url, .. } = inner.as_ref() {
                if base_url.trim().is_empty() {
                    return Err(DaemonError::InvalidConfig(format!(
                        "cassette provider '{name}' with openai inner requires non-empty base_url"
                    )));
                }
            }
        }
    }
    Ok(())
}

fn claim_model(
    profile_name: &str,
    model: &str,
    model_to_profile: &mut BTreeMap<String, String>,
) -> Result<(), DaemonError> {
    if let Some(existing) = model_to_profile.get(model) {
        if existing != profile_name {
            return Err(DaemonError::InvalidConfig(format!(
                "model '{model}' is claimed by both '{existing}' and '{profile_name}'"
            )));
        }
        return Ok(());
    }
    model_to_profile.insert(model.to_string(), profile_name.to_string());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli_provider::CliProviderConfig;
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::atomic::AtomicBool;
    use std::sync::Mutex;

    use aether_kernel::infer::{CassetteMode, FinishReason, InferenceMessage};
    use aether_proto::MessageRole;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn sample_req(model: &str, max_tokens: u32) -> InferenceRequest {
        InferenceRequest {
            model: model.to_string(),
            effort: None,
            messages: vec![InferenceMessage {
                role: MessageRole::User,
                content: "hello".to_string(),
                tool_calls: None,
                tool_call_id: None,
            }],
            tools: vec![],
            max_tokens,
            temperature: 0.0,
        }
    }

    fn caller() -> InferenceCaller {
        InferenceCaller {
            agent_id: AgentId::new(),
            actor_uid: 0,
            is_goldfish: false,
        }
    }

    struct MockProvider {
        kind: &'static str,
        open: AtomicBool,
        mode: Mutex<MockMode>,
        seen_reqs: Mutex<Vec<InferenceRequest>>,
    }

    enum MockMode {
        Ok(String),
        Err(KernelError),
    }

    impl MockProvider {
        fn ok(kind: &'static str, text: &str) -> Arc<Self> {
            Arc::new(Self {
                kind,
                open: AtomicBool::new(false),
                mode: Mutex::new(MockMode::Ok(text.to_string())),
                seen_reqs: Mutex::new(vec![]),
            })
        }

        fn failing(kind: &'static str, err: KernelError, open: bool) -> Arc<Self> {
            Arc::new(Self {
                kind,
                open: AtomicBool::new(open),
                mode: Mutex::new(MockMode::Err(err)),
                seen_reqs: Mutex::new(vec![]),
            })
        }

        fn set_open(&self, v: bool) {
            self.open.store(v, std::sync::atomic::Ordering::Relaxed);
        }

        fn seen(&self) -> Vec<InferenceRequest> {
            self.seen_reqs.lock().unwrap().clone()
        }
    }

    impl InferenceProvider for MockProvider {
        fn name(&self) -> &'static str {
            self.kind
        }

        fn is_circuit_open(&self) -> bool {
            self.open.load(std::sync::atomic::Ordering::Relaxed)
        }

        fn complete<'a>(
            &'a self,
            req: InferenceRequest,
        ) -> Pin<Box<dyn Future<Output = Result<InferenceResponse, KernelError>> + Send + 'a>>
        {
            self.seen_reqs.lock().unwrap().push(req);
            let mode = match &*self.mode.lock().unwrap() {
                MockMode::Ok(s) => Ok(s.clone()),
                MockMode::Err(e) => Err(match e {
                    KernelError::InferenceUnavailable(m) => {
                        KernelError::InferenceUnavailable(m.clone())
                    }
                    KernelError::InferenceFailed(m) => KernelError::InferenceFailed(m.clone()),
                    KernelError::CapabilityDenied(m) => KernelError::CapabilityDenied(m.clone()),
                    other => KernelError::InferenceFailed(other.to_string()),
                }),
            };
            Box::pin(async move {
                match mode {
                    Ok(text) => Ok(InferenceResponse {
                        content: Some(text),
                        tool_calls: vec![],
                        prompt_tokens: 1,
                        completion_tokens: 1,
                        finish_reason: FinishReason::Stop,
                    }),
                    Err(e) => Err(e),
                }
            })
        }
    }

    fn det_spec(default_model: &str, models: Vec<&str>) -> ProviderProfileSpec {
        ProviderProfileSpec {
            provider: ProviderConfig::Deterministic,
            default_model: default_model.to_string(),
            default_effort: None,
            models: models.into_iter().map(String::from).collect(),
            model_aliases: BTreeMap::new(),
            fallback_provider: None,
            fallback_model: None,
            resilience: None,
        }
    }

    #[tokio::test]
    async fn from_single_preserves_deterministic_and_openai_defaults() {
        let retries = Arc::new(AtomicU64::new(0));
        let cancel = CancellationToken::new();
        let reg =
            ProviderRegistry::from_single(ProviderConfig::Deterministic, None, retries.clone())
                .unwrap();
        assert_eq!(reg.default_provider_kind(), "deterministic");
        assert_eq!(reg.default_model(), "deterministic");
        assert!(reg.knows_model("deterministic"));
        assert!(!reg.knows_model("unknown"));
        assert!(!reg.is_default_serving_degraded());

        let (resp, meta) = reg
            .complete_routed(
                sample_req("deterministic", 64),
                &cancel,
                caller(),
                |_, _| panic!("fallback must not be called"),
            )
            .await
            .unwrap();
        assert!(resp.content.is_some());
        assert_eq!(meta.provider_name, "default");
        assert_eq!(meta.provider_kind, "deterministic");
        assert_eq!(meta.model, "deterministic");
        assert!(!meta.used_fallback);
    }

    #[tokio::test]
    async fn routes_by_model_and_unknown_to_default() {
        let p_fast = MockProvider::ok("deterministic", "from-fast");
        let p_smart = MockProvider::ok("openai", "from-smart");
        let reg = ProviderRegistry::from_test_profiles(
            "fast".into(),
            vec![
                (
                    "fast".into(),
                    p_fast.clone(),
                    "fast-1".into(),
                    vec!["fast-1".into()],
                    None,
                    None,
                ),
                (
                    "smart".into(),
                    p_smart.clone(),
                    "smart-1".into(),
                    vec!["smart-1".into(), "smart-2".into()],
                    None,
                    None,
                ),
            ],
        );

        let cancel = CancellationToken::new();
        let (r1, m1) = reg
            .complete_routed(sample_req("smart-2", 100), &cancel, caller(), |_, _| {
                panic!("no fallback")
            })
            .await
            .unwrap();
        assert_eq!(r1.content.as_deref(), Some("from-smart"));
        assert_eq!(m1.provider_name, "smart");
        assert_eq!(m1.provider_kind, "openai");
        assert_eq!(m1.model, "smart-2");
        assert!(!m1.used_fallback);

        let (r2, m2) = reg
            .complete_routed(
                sample_req("totally-unknown", 100),
                &cancel,
                caller(),
                |_, _| panic!("no fallback"),
            )
            .await
            .unwrap();
        assert_eq!(r2.content.as_deref(), Some("from-fast"));
        assert_eq!(m2.provider_name, "fast");
        assert_eq!(m2.model, "totally-unknown");
        assert!(!m2.used_fallback);
    }

    #[tokio::test]
    async fn fallback_success_clamps_max_tokens_and_denial_propagates() {
        let primary = MockProvider::failing(
            "openai",
            KernelError::InferenceUnavailable("503".into()),
            false,
        );
        let backup = MockProvider::ok("deterministic", "from-backup");
        let reg = ProviderRegistry::from_test_profiles(
            "primary".into(),
            vec![
                (
                    "primary".into(),
                    primary.clone(),
                    "smart-1".into(),
                    vec!["smart-1".into()],
                    Some("backup".into()),
                    Some("backup-1".into()),
                ),
                (
                    "backup".into(),
                    backup.clone(),
                    "backup-1".into(),
                    vec!["backup-1".into()],
                    None,
                    None,
                ),
            ],
        );

        let cancel = CancellationToken::new();
        let req = InferenceRequest {
            effort: Some(Effort::Max),
            ..sample_req("smart-1", 256)
        };
        let (resp, meta) = reg
            .complete_routed(req, &cancel, caller(), |fb_model, _| {
                assert_eq!(fb_model, "backup-1");
                Ok(FallbackAuth {
                    max_tokens_per_turn: 64,
                })
            })
            .await
            .unwrap();
        assert_eq!(resp.content.as_deref(), Some("from-backup"));
        assert_eq!(meta.provider_name, "backup");
        assert_eq!(meta.provider_kind, "deterministic");
        assert_eq!(meta.model, "backup-1");
        assert!(meta.used_fallback);
        assert_eq!(backup.seen()[0].max_tokens, 64);
        assert_eq!(backup.seen()[0].model, "backup-1");
        // The effort was for the other model, and this profile has no default.
        assert_eq!(backup.seen()[0].effort, None);

        // Denial propagates directly without invoking backup again.
        let err = reg
            .complete_routed(sample_req("smart-1", 256), &cancel, caller(), |_, _| {
                Err(KernelError::CapabilityDenied("denied".into()))
            })
            .await
            .unwrap_err()
            .err;
        assert!(matches!(err, KernelError::CapabilityDenied(_)));
        assert_eq!(backup.seen().len(), 1);
    }

    #[tokio::test]
    async fn no_fallback_on_non_outage_error_and_single_hop_only() {
        let primary_4xx = MockProvider::failing(
            "openai",
            KernelError::InferenceFailed("400 bad request".into()),
            false,
        );
        let backup = MockProvider::failing(
            "openai",
            KernelError::InferenceUnavailable("backup down".into()),
            false,
        );
        let backup2 = MockProvider::ok("deterministic", "hop2");
        let reg = ProviderRegistry::from_test_profiles(
            "p".into(),
            vec![
                (
                    "p".into(),
                    primary_4xx,
                    "m1".into(),
                    vec![],
                    Some("b1".into()),
                    None,
                ),
                (
                    "b1".into(),
                    backup.clone(),
                    "m2".into(),
                    vec![],
                    Some("b2".into()),
                    None,
                ),
                (
                    "b2".into(),
                    backup2.clone(),
                    "m3".into(),
                    vec![],
                    None,
                    None,
                ),
            ],
        );
        let cancel = CancellationToken::new();
        let err = reg
            .complete_routed(sample_req("m1", 32), &cancel, caller(), |_, _| {
                panic!("must not authorize fallback on InferenceFailed")
            })
            .await
            .unwrap_err()
            .err;
        assert!(matches!(err, KernelError::InferenceFailed(_)));

        // Single hop: b1 -> b2 does NOT trigger when p already hopped to b1.
        let primary_out = MockProvider::failing(
            "openai",
            KernelError::InferenceUnavailable("down".into()),
            false,
        );
        let reg2 = ProviderRegistry::from_test_profiles(
            "p".into(),
            vec![
                (
                    "p".into(),
                    primary_out,
                    "m1".into(),
                    vec![],
                    Some("b1".into()),
                    None,
                ),
                (
                    "b1".into(),
                    backup,
                    "m2".into(),
                    vec![],
                    Some("b2".into()),
                    None,
                ),
                (
                    "b2".into(),
                    backup2.clone(),
                    "m3".into(),
                    vec![],
                    None,
                    None,
                ),
            ],
        );
        let err2 = reg2
            .complete_routed(sample_req("m1", 32), &cancel, caller(), |fb_model, _| {
                assert_eq!(fb_model, "m2");
                Ok(FallbackAuth {
                    max_tokens_per_turn: 32,
                })
            })
            .await
            .unwrap_err()
            .err;
        assert!(matches!(err2, KernelError::InferenceUnavailable(_)));
        assert!(backup2.seen().is_empty());
    }

    #[tokio::test]
    async fn circuit_open_primary_skips_directly_to_fallback() {
        let primary = MockProvider::failing(
            "openai",
            KernelError::InferenceUnavailable("should not be called".into()),
            true,
        );
        let backup = MockProvider::ok("deterministic", "from-backup");
        let reg = ProviderRegistry::from_test_profiles(
            "primary".into(),
            vec![
                (
                    "primary".into(),
                    primary.clone(),
                    "smart-1".into(),
                    vec![],
                    Some("backup".into()),
                    None,
                ),
                (
                    "backup".into(),
                    backup,
                    "backup-1".into(),
                    vec![],
                    None,
                    None,
                ),
            ],
        );
        let cancel = CancellationToken::new();
        let (resp, meta) = reg
            .complete_routed(
                sample_req("smart-1", 100),
                &cancel,
                caller(),
                |fb_model, _| {
                    assert_eq!(fb_model, "backup-1");
                    Ok(FallbackAuth {
                        max_tokens_per_turn: 80,
                    })
                },
            )
            .await
            .unwrap();
        assert_eq!(resp.content.as_deref(), Some("from-backup"));
        assert!(meta.used_fallback);
        assert!(primary.seen().is_empty());
    }

    #[test]
    fn degraded_truth_table_and_sorted_metadata() {
        let p_def = MockProvider::ok("openai", "ok");
        let p_fb = MockProvider::ok("deterministic", "ok");
        let p_other = MockProvider::ok("deterministic", "ok");
        let reg = ProviderRegistry::from_test_profiles(
            "b_default".into(),
            vec![
                (
                    "c_other".into(),
                    p_other.clone(),
                    "o-1".into(),
                    vec![],
                    None,
                    None,
                ),
                (
                    "b_default".into(),
                    p_def.clone(),
                    "d-1".into(),
                    vec![],
                    Some("a_fb".into()),
                    None,
                ),
                (
                    "a_fb".into(),
                    p_fb.clone(),
                    "f-1".into(),
                    vec![],
                    None,
                    None,
                ),
            ],
        );

        let profiles = reg.list_profiles();
        let names: Vec<&str> = profiles.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, vec!["a_fb", "b_default", "c_other"]);
        assert!(profiles[1].is_default);
        assert!(!profiles[0].is_default);
        let health = reg.health_circuits();
        let hnames: Vec<&str> = health.iter().map(|h| h.name.as_str()).collect();
        assert_eq!(hnames, vec!["a_fb", "b_default", "c_other"]);

        // Closed default -> not degraded.
        assert!(!reg.is_default_serving_degraded());
        // Open default, healthy fallback -> not degraded.
        p_def.set_open(true);
        assert!(!reg.is_default_serving_degraded());
        // Open default, open fallback -> degraded.
        p_fb.set_open(true);
        assert!(reg.is_default_serving_degraded());
        // Closed default, open other + fb -> not degraded.
        p_def.set_open(false);
        p_other.set_open(true);
        assert!(!reg.is_default_serving_degraded());
        // All open -> degraded.
        p_def.set_open(true);
        assert!(reg.is_default_serving_degraded());

        // Default with no fallback: open default -> degraded even when other is healthy.
        let p_def2 = MockProvider::failing(
            "openai",
            KernelError::InferenceUnavailable("x".into()),
            true,
        );
        let reg_no_fb = ProviderRegistry::from_test_profiles(
            "def".into(),
            vec![
                ("def".into(), p_def2, "d".into(), vec![], None, None),
                (
                    "other".into(),
                    MockProvider::ok("deterministic", "ok"),
                    "o".into(),
                    vec![],
                    None,
                    None,
                ),
            ],
        );
        assert!(reg_no_fb.is_default_serving_degraded());
    }

    #[test]
    fn validation_rejects_invalid_registry_configs() {
        let dir = tempfile::TempDir::new().unwrap();
        let retries = Arc::new(AtomicU64::new(0));

        let build = |cfg| ProviderRegistry::build(cfg, dir.path(), retries.clone(), None);

        // Empty profiles.
        assert!(matches!(
            build(ProviderRegistryConfig {
                default_provider: "a".into(),
                profiles: BTreeMap::new(),
            }),
            Err(DaemonError::InvalidConfig(_))
        ));

        // > 16 profiles.
        let mut too_many = BTreeMap::new();
        for i in 0..=MAX_PROVIDERS {
            too_many.insert(format!("p{i}"), det_spec(&format!("m{i}"), vec![]));
        }
        assert!(matches!(
            build(ProviderRegistryConfig {
                default_provider: "p0".into(),
                profiles: too_many,
            }),
            Err(DaemonError::InvalidConfig(_))
        ));

        // Bad profile name charset and length.
        for bad in [
            "",
            "bad name",
            "a/b",
            &"x".repeat(MAX_PROVIDER_NAME_LEN + 1),
        ] {
            let mut m = BTreeMap::new();
            m.insert(bad.to_string(), det_spec("m1", vec![]));
            assert!(
                matches!(
                    build(ProviderRegistryConfig {
                        default_provider: bad.to_string(),
                        profiles: m,
                    }),
                    Err(DaemonError::InvalidConfig(_))
                ),
                "expected InvalidConfig for name '{bad}'"
            );
        }

        // Duplicate model claims across profiles.
        let mut dup = BTreeMap::new();
        dup.insert("a".into(), det_spec("shared", vec![]));
        dup.insert("b".into(), det_spec("b-default", vec!["shared"]));
        assert!(matches!(
            build(ProviderRegistryConfig {
                default_provider: "a".into(),
                profiles: dup,
            }),
            Err(DaemonError::InvalidConfig(_))
        ));

        // Aliases with a bad name on either side, and one that is another profile's model.
        for (alias, target) in [("bad name", "x"), ("ok", "-x"), ("mb", "x")] {
            let mut spec = det_spec("ma", vec![]);
            spec.model_aliases.insert(alias.into(), target.into());
            let built = build(ProviderRegistryConfig {
                default_provider: "a".into(),
                profiles: [
                    ("a".to_string(), spec),
                    ("b".to_string(), det_spec("mb", vec![])),
                ]
                .into(),
            });
            assert!(
                matches!(built, Err(DaemonError::InvalidConfig(_))),
                "{alias} -> {target}"
            );
        }

        // Missing default_provider.
        let mut m = BTreeMap::new();
        m.insert("a".into(), det_spec("m1", vec![]));
        assert!(matches!(
            build(ProviderRegistryConfig {
                default_provider: "missing".into(),
                profiles: m,
            }),
            Err(DaemonError::InvalidConfig(_))
        ));

        // Fallback self.
        let mut m = BTreeMap::new();
        let mut s = det_spec("m1", vec![]);
        s.fallback_provider = Some("a".into());
        m.insert("a".into(), s);
        assert!(matches!(
            build(ProviderRegistryConfig {
                default_provider: "a".into(),
                profiles: m,
            }),
            Err(DaemonError::InvalidConfig(_))
        ));

        // Fallback missing.
        let mut m = BTreeMap::new();
        let mut s = det_spec("m1", vec![]);
        s.fallback_provider = Some("ghost".into());
        m.insert("a".into(), s);
        assert!(matches!(
            build(ProviderRegistryConfig {
                default_provider: "a".into(),
                profiles: m,
            }),
            Err(DaemonError::InvalidConfig(_))
        ));

        // fallback_model without fallback_provider.
        let mut m = BTreeMap::new();
        let mut s = det_spec("m1", vec![]);
        s.fallback_model = Some("m2".into());
        m.insert("a".into(), s);
        assert!(matches!(
            build(ProviderRegistryConfig {
                default_provider: "a".into(),
                profiles: m,
            }),
            Err(DaemonError::InvalidConfig(_))
        ));

        // fallback_model claimed by a different profile than fallback_provider.
        let mut m = BTreeMap::new();
        let mut sa = det_spec("ma", vec![]);
        sa.fallback_provider = Some("b".into());
        sa.fallback_model = Some("mc".into());
        m.insert("a".into(), sa);
        m.insert("b".into(), det_spec("mb", vec![]));
        m.insert("c".into(), det_spec("mc", vec![]));
        assert!(matches!(
            build(ProviderRegistryConfig {
                default_provider: "a".into(),
                profiles: m,
            }),
            Err(DaemonError::InvalidConfig(_))
        ));

        // OpenAI empty base_url rejected.
        let mut m = BTreeMap::new();
        m.insert(
            "oa".into(),
            ProviderProfileSpec {
                provider: ProviderConfig::OpenAi {
                    base_url: "   ".into(),
                    api_key: None,
                    model: "m1".into(),
                },
                default_model: "m1".into(),
                default_effort: None,
                models: vec![],
                model_aliases: BTreeMap::new(),
                fallback_provider: None,
                fallback_model: None,
                resilience: None,
            },
        );
        assert!(matches!(
            build(ProviderRegistryConfig {
                default_provider: "oa".into(),
                profiles: m,
            }),
            Err(DaemonError::InvalidConfig(_))
        ));
    }

    #[test]
    fn cli_provider_needs_a_profile_of_its_own() {
        let dir = tempfile::TempDir::new().unwrap();
        let retries = Arc::new(AtomicU64::new(0));
        let cli = || ProviderConfig::Cli(CliProviderConfig::default());
        let cassette = ProviderConfig::Cassette {
            dir: dir.path().join("cassettes"),
            mode: CassetteMode::Replay,
            inner: Box::new(cli()),
        };
        // Recorded and replayed runs would skip its sandbox, its audit entry and its breaker.
        let wrapped = build_provider(cassette, retries.clone(), None, None, "rec");
        let single = ProviderRegistry::from_single(cli(), None, retries);
        for err in [wrapped.err(), single.err()] {
            assert!(matches!(err, Some(DaemonError::InvalidConfig(_))));
        }
    }

    #[test]
    fn default_effort_must_suit_the_provider() {
        let check = |preset, args: &[&str], default_effort| {
            let cli = CliProviderConfig {
                preset,
                args: args.iter().map(|arg| arg.to_string()).collect(),
                ..CliProviderConfig::default()
            };
            let spec = ProviderProfileSpec {
                provider: ProviderConfig::Cli(cli),
                default_effort,
                ..det_spec("m", vec![])
            };
            validate_provider_spec_models_and_kind("p", &spec, &mut BTreeMap::new())
                .map_err(|e| e.to_string())
        };
        let low = Some(Effort::Low);
        for preset in [CliPreset::Claude, CliPreset::Codex, CliPreset::Agy] {
            assert_eq!(check(preset, &[], low), Ok(()));
            assert_eq!(check(preset, &[], None), Ok(()));
        }
        assert_eq!(check(CliPreset::Custom, &["{effort}"], low), Ok(()));
        assert_eq!(check(CliPreset::Custom, &[], None), Ok(()));

        // `claude` would ignore it.
        let err = check(CliPreset::Claude, &[], Some(Effort::Minimal)).unwrap_err();
        assert!(err.contains("low, medium, high, xhigh, max"), "{err}");
        // Nothing would tell this CLI about it.
        check(CliPreset::Custom, &[], low).unwrap_err();
        // A question without a level would leave nothing to put there.
        check(CliPreset::Custom, &["{effort}"], None).unwrap_err();
    }

    #[test]
    fn resolve_fills_in_the_defaults_of_the_models_profile() {
        let dir = tempfile::TempDir::new().unwrap();
        let mut profiles = BTreeMap::new();
        let thrifty = ProviderProfileSpec {
            default_effort: Some(Effort::Low),
            ..det_spec("a1", vec!["a2"])
        };
        profiles.insert("a".into(), thrifty);
        profiles.insert("b".into(), det_spec("b1", vec![]));
        let config = ProviderRegistryConfig {
            default_provider: "a".into(),
            profiles,
        };
        let retries = Arc::new(AtomicU64::new(0));
        let reg = ProviderRegistry::build(config, dir.path(), retries, None).unwrap();

        let (low, max) = (Some(Effort::Low), Some(Effort::Max));
        for (model, effort, expected) in [
            (None, None, ("a1", low)),
            (None, max, ("a1", max)),
            (Some("a2"), None, ("a2", low)),
            (Some("b1"), None, ("b1", None)),
            (Some("b1"), max, ("b1", max)),
            // No profile claims it, so it goes to the default one.
            (Some("new"), None, ("new", low)),
        ] {
            let choice = ModelChoice {
                model: model.map(String::from),
                effort,
            };
            let (model, effort) = reg.resolve(&choice).unwrap();
            assert_eq!((model.as_str(), effort), expected);
        }
    }

    #[test]
    fn cassette_profile_reports_cassette_kind() {
        let dir = tempfile::TempDir::new().unwrap();
        let mut profiles = BTreeMap::new();
        profiles.insert(
            "rec".into(),
            ProviderProfileSpec {
                provider: ProviderConfig::Cassette {
                    dir: dir.path().join("cassettes"),
                    mode: CassetteMode::Replay,
                    inner: Box::new(ProviderConfig::Deterministic),
                },
                default_model: "cas-1".into(),
                default_effort: None,
                models: vec![],
                model_aliases: BTreeMap::new(),
                fallback_provider: None,
                fallback_model: None,
                resilience: None,
            },
        );
        let reg = ProviderRegistry::build(
            ProviderRegistryConfig {
                default_provider: "rec".into(),
                profiles,
            },
            dir.path(),
            Arc::new(AtomicU64::new(0)),
            None,
        )
        .unwrap();
        assert_eq!(reg.default_provider_kind(), "cassette");
        assert_eq!(reg.list_profiles()[0].kind, "cassette");
        assert_eq!(reg.health_circuits()[0].kind, "cassette");
    }

    #[tokio::test]
    async fn loopback_openai_503_trips_breaker_and_triggers_fallback() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf).await.unwrap();
            let body = "upstream unavailable";
            let resp = format!(
                "HTTP/1.1 503 Service Unavailable\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
        });

        let dir = tempfile::TempDir::new().unwrap();
        let mut profiles = BTreeMap::new();
        profiles.insert(
            "primary_http".into(),
            ProviderProfileSpec {
                provider: ProviderConfig::OpenAi {
                    base_url: format!("http://{addr}/v1"),
                    api_key: None,
                    model: "smart-1".into(),
                },
                default_model: "smart-1".into(),
                default_effort: None,
                models: vec!["smart-1".into()],
                model_aliases: BTreeMap::new(),
                fallback_provider: Some("backup_det".into()),
                fallback_model: Some("backup-1".into()),
                resilience: Some(ProviderResilienceConfig {
                    max_retries: 0,
                    base_backoff_ms: 1,
                    failure_threshold: 1,
                    circuit_cooldown_ms: 60_000,
                }),
            },
        );
        profiles.insert("backup_det".into(), det_spec("backup-1", vec!["backup-1"]));
        profiles.insert("fast".into(), det_spec("fast-1", vec!["fast-1"]));

        let reg = ProviderRegistry::build(
            ProviderRegistryConfig {
                default_provider: "fast".into(),
                profiles,
            },
            dir.path(),
            Arc::new(AtomicU64::new(0)),
            None,
        )
        .unwrap();

        let cancel = CancellationToken::new();
        let (_resp, meta) = reg
            .complete_routed(
                sample_req("smart-1", 256),
                &cancel,
                caller(),
                |fb_model, _| {
                    assert_eq!(fb_model, "backup-1");
                    Ok(FallbackAuth {
                        max_tokens_per_turn: 64,
                    })
                },
            )
            .await
            .unwrap();
        assert!(meta.used_fallback);
        assert_eq!(meta.provider_name, "backup_det");
        assert_eq!(meta.provider_kind, "deterministic");
        assert_eq!(meta.model, "backup-1");

        // Primary breaker is tripped; default serving path ("fast") stays healthy.
        assert!(!reg.is_default_serving_degraded());
        let circuits = reg.health_circuits();
        let primary_h = circuits.iter().find(|h| h.name == "primary_http").unwrap();
        let backup_h = circuits.iter().find(|h| h.name == "backup_det").unwrap();
        assert!(primary_h.circuit_open);
        assert!(!backup_h.circuit_open);

        server.await.unwrap();
    }
}

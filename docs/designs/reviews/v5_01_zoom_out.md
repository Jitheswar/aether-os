# AetherOS v5.0 Goldfish Review — Stage 1: Zoom Out

- **Target:** `docs/designs/aether-os-v5.md`
- **Standard:** Zoom Out Standard (`zoom-out-standard.md`)
- **Findings:** 3 🔴 Blocker, 6 🟡 Major, 3 🟢 Nit

## Overall Verdict

**Needs Revision.** The high-level architecture (ephemeral sandboxed CLI execution with a separate `CliSandboxSpec` keeping agent `Exec` networkless, zero new external crates, zero DB migration, shared `breaker.rs`, and explicit Goldfish isolation gating) is sound and aligns with AetherOS's containment philosophy. However, the draft contains three blockers: a broken reuse of `O_PATH` file descriptors for `flock`, a broken cancellation/wrapping design for `cassette` + `cli`, and dangling conversational references (`#13`) alongside an unverified `agy` mount layout that weakens synthetic-`$HOME` isolation.

---

## Findings

### 🔴 Blocker

#### 1. `open_dir_path_nosymlink` returns `O_PATH` fds, which cannot be locked with `flock`, and §3A/§3C reinvent existing helpers
- **Affected Scope:** `docs/designs/aether-os-v5.md` (lines 270–283 §3A, lines 304–318 §3C)
- **Simplicity / Correctness Rationale:** Both §3A (`validate_auth_home`) and §3C (cross-process locking) specify calling `open_dir_path_nosymlink(path)` and then `flock(fd, LOCK_EX | LOCK_NB)`. In `crates/aether-sandbox/src/openat2.rs:90-103`, `open_dir_path_nosymlink` opens with `O_PATH | O_DIRECTORY | O_CLOEXEC`. On Linux, `flock()` on an `O_PATH` fd fails with `EBADF` (the same `O_PATH` limitation already documented in `crates/aetherd/src/backup.rs:324` and `crates/aetherd/src/daemon/backup_rpc.rs:62`). In addition:
  - `crates/aether-sandbox/src/openat2.rs:75-87` already exports `open_confined_dir` (`O_RDONLY | O_DIRECTORY | O_CLOEXEC` with `RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS`), which supports both `fstat` and `flock`.
  - `crates/aetherd/src/daemon/mod.rs:327-379` (`ensure_dir_0700`) already implements non-symlink directory + `euid` + `mode & 0o077 == 0` validation.
  - `crates/aetherd/src/lock.rs:23-83` (`InstanceLock`) already encapsulates `flock(LOCK_EX | LOCK_NB)` and **explicit `flock(LOCK_UN)` in `Drop`** so a forked child inheriting the fd before `exec` cannot keep the lock held. §3C omits explicit `LOCK_UN` on drop, creating a fork-inheritance hazard in a provider whose entire purpose is spawning children.
- **Recommendation:** Reuse `open_confined_dir` for the lockable directory fd, extract the non-creating check from `ensure_dir_0700` into a shared helper, and reuse `InstanceLock`'s explicit `LOCK_UN` discipline on drop.

#### 2. `cassette` + `cli` wrapping breaks the proposed `Arc<CliInferenceProvider>` / downcast cancellation side-channel
- **Affected Scope:** `docs/designs/aether-os-v5.md` (lines 367 §4B, lines 401 §4C)
- **Simplicity / Architectural Rationale:** §4B enables `kind: "cassette"` wrapping `ProviderConfig::Cli`, while §4C avoids adding cancellation to `aether-kernel::infer::InferenceProvider` by putting a concrete downcast or `Arc<CliInferenceProvider>` field on `ProviderProfile`. In `crates/aetherd/src/providers.rs:106-114`, `build_provider` erases the inner provider behind `Arc<CassetteProvider>`, so:
  - Downcasting `profile.provider` fails for `cassette`-wrapped CLI profiles, silently losing cancellation and drop-safe reaping coordination.
  - Holding a side-channel `Arc<CliInferenceProvider>` either bypasses `CassetteProvider` (breaking record/replay) or leaves the wrapped call un-cancellable.
  - No CUJ (`v5_cuj26`–`v5_cuj33`) requires `cassette` wrapping `cli`.
- **Recommendation:** Either drop `cassette` + `cli` from v5.0 (simplest; YAGNI), or add an explicit cancellation-aware method directly on the small internal `InferenceProvider` trait in `crates/aether-kernel/src/infer.rs:78-88` (defaulting to calling `complete(req)`), removing the downcast/side-channel hack entirely.

#### 3. Context insufficiency (`#13` dangling reference), draft prose, and unverified `agy` mount layout
- **Affected Scope:** `docs/designs/aether-os-v5.md` (lines 285–302 §3B, line 282 §3A)
- **Simplicity / Context Rationale:**
  - Lines 287 and 298 cite `#13`, an external swarm message unavailable to a fresh reader. Under the Zoom-Out Standard (§0 Context Sufficiency), the spec must be self-contained.
  - Lines 282 and 298 leave unresolved scratchpad thinking inline (`allow_tmp_auth_home_for_tests? No — never add test-only bypasses...`; `wait: check if agy honors HOME only...`).
  - Line 301 mounts `auth_home` directly at `/home/aether` for `agy`. Unlike `claude` (`/home/aether/.claude`) and `codex` (`/home/aether/.codex`), this removes the synthetic `tmpfs /home/aether` buffer so any cache, history, config, or lock file `agy` writes under `$HOME` persists into the host credential directory—contradicting §2B's rationale for mounting `--tmpfs /home/aether`.
- **Recommendation:** Replace `#13` with self-contained facts, remove inline draft monologue, and either document a verified subdirectory/env layout for `agy` or defer the `agy` preset (alongside Grok and Muse) until its layout is verified locally.

---

### 🟡 Major

#### 4. `cli_bwrap.rs` duplicates `bwrap.rs` execution plumbing instead of sharing internals
- **Affected Scope:** `docs/designs/aether-os-v5.md` (lines 194–266 §2B, line 617 Wave 1)
- **Simplicity / Reuse Rationale:** Keeping `CliSandboxSpec` distinct from `BwrapSpec` at the public API boundary is the right containment choice (Alternative B). However, §2B only mentions reusing `is_executable_file`, leaving `cli_bwrap.rs` to duplicate `crates/aether-sandbox/src/bwrap.rs`'s `push_bwrap_base_args` (lines 95–146), `read_capped` (lines 285–311), `systemd-run` wrapping via `cgroup::build_systemd_scope_args` (lines 369–376), `pre_exec` rlimits (lines 389–416), and the `tokio::select!` drain/timeout/cancel loop (lines 436–494). Moreover, `ChildScopeGuard` (stopping the systemd scope on cancel/timeout) is a structural improvement missing from `bwrap.rs` itself.
- **Recommendation:** Keep the two public specs separate, but extract shared internal helpers (`read_capped`, cgroup mode resolution, `pre_exec` rlimit setup, `ChildScopeGuard`, and parameterized system-bind setup) inside `aether-sandbox` so `cli_bwrap.rs` only encodes what differs (`--share-net`, CLI seccomp filter, minimal `/etc`, synthetic `$HOME`, `src != dst` binds, and stdin piping).

#### 5. CUJ 30 contradicts the spec's own `model_aliases` uniqueness rule
- **Affected Scope:** `docs/designs/aether-os-v5.md` (lines 106–110 CUJ 30, line 368 §4B)
- **Root Problem Rationale:** CUJ 30 says: *"Two CLI profiles (`acct-a` and `acct-b`) both declare `model_aliases: { "sonnet-main": "claude-sonnet-4-6" }` (or distinct local aliases pointing to the same upstream model)"*. Yet line 368 explicitly keeps `model_to_profile` globally unique across profiles (*"duplicate claims across profiles remain rejected"*), making the primary CUJ 30 setup impossible to configure. Meanwhile, `Problem Statement` never explains why `model_aliases` exists at all (the actual root cause is `ProviderRegistry`'s 1:1 `model -> profile` claim check forcing distinct local names for multi-account fallback).
- **Recommendation:** Fix CUJ 30 to use distinct local alias keys (e.g., `sonnet-a` / `sonnet-b`) and add a brief sentence in `Problem Statement` explaining that `model_aliases` works around `ProviderRegistry`'s globally unique `model_to_profile` map.

#### 6. Token-budget floor invariant (#9) omits `daemon/vcm_rpc.rs` (`VcmCompact`) and duplicates `measure_prompt_chars`
- **Affected Scope:** `docs/designs/aether-os-v5.md` (line 45 Invariant #9, lines 480–494 §5D, line 624 Wave 2)
- **Root Problem / Reuse Rationale:** Invariant #9 requires *"Every completed CLI inference call"* to charge `max(reported, kernel_estimate)`, and CUJ 27 explicitly routes `VcmCompact` through CLI providers. Yet §5D and Wave 2 only update `daemon/ask.rs`; `crates/aetherd/src/daemon/vcm_rpc.rs:914-916` still charges raw `resp.prompt_tokens + resp.completion_tokens`. Also, `estimate_request_and_response_tokens` should reuse `aether_kernel::vcm::estimate_page_tokens` (`crates/aether-kernel/src/vcm.rs:63`) via one shared helper instead of adding a second estimator alongside `ask.rs:138-154` (`measure_prompt_chars`).
- **Recommendation:** Apply the CLI token-budget floor in a shared helper called from both `daemon/ask.rs` and `daemon/vcm_rpc.rs` (or move the floor calculation into `ProviderRegistry::complete_routed` / `RoutedMeta` so no caller can forget it).

#### 7. Omarchy-specific registry parsing couples core `aether-cli` to an external desktop tool
- **Affected Scope:** `docs/designs/aether-os-v5.md` (lines 121–124 CUJ 33, lines 545–561 §6C)
- **Architectural Fit / YAGNI Rationale:** No file under `crates/` references `omarchy` account registries today. Embedding Omarchy's private file layout (`${XDG_STATE_HOME}/omarchy/agents/accounts/<provider>.json`, `omarchy/agent-accounts/bin/`, `.primary`, `account.login`, `seat()` behavior) inside `aether-cli/src/discover.rs` creates brittle coupling to an external repo's undocumented state format and adds symlink/FIFO/size-cap parsing logic for a convenience snippet generator.
- **Recommendation:** Either narrow `aether provider discover` to ELF binary discovery + minimal `config.json` templates (and put Omarchy-specific account discovery in an Omarchy wrapper/script), or explicitly state in the spec that Omarchy registry integration is a deliberate, versioned external contract with a schema/fixture rationale.

#### 8. YAGNI surface: `custom` preset templating (`{schema_file}`), redundant `memory_max_bytes`, and duplicate binary validation
- **Affected Scope:** `docs/designs/aether-os-v5.md` (lines 350–362, 371 §4B, line 410 §4D, line 239 §2B, line 621 Wave 2)
- **Simplicity Rationale:**
  - `custom` adds placeholder substitution (`{model}`, `{schema_file}`), per-invocation schema tempfiles, and an extra `AETHER_CLI_AUTH_HOME` contract with no motivating user journey beyond synthetic tests.
  - `CliProfileConfig.memory_max_bytes` overlaps conceptually with `FileConfig.resource_limits.memory_max_bytes` (`crates/aetherd/src/config.rs:41-46`), and `max_output_bytes` has no demonstrated need to be operator-configurable in v5.0.
  - Binary validation is described in both `cli_bwrap.rs` (§2B item 1) and `cli_provider.rs` (`validate_cli_binary`, Wave 2 item 6), duplicating checks across layers.
- **Recommendation:** Defer `custom` (or drop `{schema_file}` templating) and `max_output_bytes`/`memory_max_bytes` overrides until an operator requirement proves them needed, and keep filesystem/FD binary validation solely in `aether-sandbox` while `aetherd` enforces only daemon-level path disjointness (`state_dir`, `socket_path`, `$HOME`).

#### 9. `Safe Spawn Audit Records` leaves `event_type` undecided and conflates inference spawns with agent tool calls
- **Affected Scope:** `docs/designs/aether-os-v5.md` (lines 526–543 §6B)
- **Architectural Fit Rationale:** Saying `event_type = "ToolExec" (or "CliInference", ...)` leaves the audit contract ambiguous. Reusing `"ToolExec"` would mix daemon-internal inference provider spawns with sandboxed agent tool executions (`fs_read`, `exec`) inside `audit.db` queries.
- **Recommendation:** Pick a single distinct event type (`"CliInference"`), noting explicitly that `openai` calls are not currently audited per step and explaining whether CLI calls warrant per-spawn auditing (e.g., for `auth_home` lock-wait and `CliFailureClass` visibility).

---

### 🟢 Nit

#### 10. Altitude drops (weeds) and fragile line-number references in high-level sections
- **Affected Scope:** `docs/designs/aether-os-v5.md` (lines 171–192 §2A, line 379 §4C, lines 522–524 §6A)
- **Rationale:** Exact cBPF jump formula (`jt = (55 - (6 + i + 1)) as u8`), exact test assertion line numbers (`format.rs:1896`, `e2e_cli.rs:1300,1839`), and `daemon/mod.rs` line numbers (`lines ~441–470`, which is actually *before* `audit` is opened at lines 487–492; `ProviderRegistry::build` sits at line 617) drift quickly and distract from architecture.
- **Recommendation:** Keep §2A at the policy level (allowed/denied syscalls + low-32-bit `AF_UNIX` invariant) and move jump offsets/assertion line numbers to implementation notes; fix the `daemon/mod.rs` ordering note so `SandboxRuntime` is constructed after `audit` is opened.

#### 11. `model_aliases` scope on non-CLI profiles is unmotivated
- **Affected Scope:** `docs/designs/aether-os-v5.md` (lines 337–338 §4B, line 375 §4B)
- **Rationale:** Adding `model_aliases` to `ProviderProfileConfig` and `ProviderProfileSpec` applies it to `deterministic`, `openai`, and `cassette` profiles too, even though only subscription CLI multi-account fallback motivates it.
- **Recommendation:** Either justify why `openai` profiles benefit from `model_aliases` (e.g., multi-endpoint fallback with identical upstream model names) or keep it scoped cleanly to where it is tested.

#### 12. Redacted `Debug` for `auth_home` could reuse `aether_proto::SecretString` convention wording
- **Affected Scope:** `docs/designs/aether-os-v5.md` (line 374 §4B)
- **Rationale:** Spec says `prints auth_home: "[REDACTED]" (or omits host path)`—minor ambiguity. Match the existing `ProviderConfig::OpenAi` convention in `crates/aetherd/src/lib.rs:62` (`"[REDACTED]"`).
- **Recommendation:** Specify `"[REDACTED]"` unconditionally when `Some(_)`, matching `ProviderConfig::OpenAi.api_key`.

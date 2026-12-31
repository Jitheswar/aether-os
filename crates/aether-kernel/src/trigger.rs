//! Pure trigger constants and creation validation helpers.
//!
//! `state.db` (`agent_triggers`) is the single source of truth for persisted triggers;
//! this module intentionally holds no in-memory trigger mirror.

use crate::KernelError;
use aether_proto::TriggerKind;

pub const MAX_TRIGGERS: usize = 64;
pub const MAX_TRIGGERS_PER_AGENT: usize = 16;
pub const DEFAULT_MIN_TRIGGER_INTERVAL_MS: u64 = 1_000;
pub const DEFAULT_MIN_TRIGGER_COOLDOWN_MS: u64 = 1_000;
pub const DEFAULT_TRIGGER_MAX_FIRES: u32 = 100;
pub const MAX_TRIGGER_MAX_FIRES: u32 = 10_000;
pub const DEFAULT_TRIGGER_MAX_STEPS: u32 = 4;
pub const MAX_TRIGGER_MAX_STEPS: u32 = 8;
pub const MAX_CONSECUTIVE_TRIGGER_FAILURES: u32 = 3;
pub const MAX_TRIGGER_PROMPT_BYTES: usize = 4_096;
pub const MAX_TRIGGER_NAME_LEN: usize = 128;
pub const MAX_TRIGGER_MENTION_TAG_LEN: usize = 64;

/// Validated, defaulted parameters ready to persist into `agent_triggers`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedTriggerCreate {
    pub name: String,
    pub kind: TriggerKind,
    pub prompt: String,
    pub cooldown_ms: u64,
    pub max_fires: u32,
    pub max_steps: u32,
}

/// Validates a `SwarmMention` tag against `[A-Za-z0-9_-]{1,64}`.
pub fn validate_mention_tag(tag: &str) -> Result<String, KernelError> {
    if tag.is_empty() || tag.len() > MAX_TRIGGER_MENTION_TAG_LEN {
        return Err(KernelError::InvalidInput(format!(
            "mention_tag must be 1..={MAX_TRIGGER_MENTION_TAG_LEN} bytes"
        )));
    }
    if !tag
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(KernelError::InvalidInput(format!(
            "mention_tag must match [A-Za-z0-9_-]{{1,{MAX_TRIGGER_MENTION_TAG_LEN}}}: '{tag}'"
        )));
    }
    Ok(tag.to_string())
}

/// Computes the initial monotonic `next_fire_ms` for a newly created trigger.
pub fn compute_initial_next_fire_ms(kind: &TriggerKind, now_ms: i64) -> Option<i64> {
    match kind {
        TriggerKind::Interval { interval_ms } => {
            Some(now_ms.saturating_add(i64::try_from(*interval_ms).unwrap_or(i64::MAX)))
        }
        TriggerKind::OneShot { delay_ms } => {
            Some(now_ms.saturating_add(i64::try_from(*delay_ms).unwrap_or(i64::MAX)))
        }
        TriggerKind::SwarmMention { .. } => None,
    }
}

/// Validates and applies defaults for `TriggerCreate`.
#[allow(clippy::too_many_arguments)]
pub fn validate_trigger_create(
    name: &str,
    kind: TriggerKind,
    prompt: &str,
    cooldown_ms: Option<u64>,
    max_fires: Option<u32>,
    max_steps: Option<u32>,
    min_interval_ms: u64,
    min_cooldown_ms: u64,
) -> Result<ValidatedTriggerCreate, KernelError> {
    let trimmed_name = name.trim();
    if trimmed_name.is_empty() || trimmed_name.len() > MAX_TRIGGER_NAME_LEN {
        return Err(KernelError::InvalidInput(format!(
            "trigger name must be 1..={MAX_TRIGGER_NAME_LEN} bytes"
        )));
    }
    if prompt.trim().is_empty() {
        return Err(KernelError::InvalidInput(
            "trigger prompt cannot be empty".to_string(),
        ));
    }
    if prompt.len() > MAX_TRIGGER_PROMPT_BYTES {
        return Err(KernelError::InvalidInput(format!(
            "trigger prompt exceeds {MAX_TRIGGER_PROMPT_BYTES} bytes"
        )));
    }

    let effective_cooldown_ms = cooldown_ms.unwrap_or(min_cooldown_ms);
    if effective_cooldown_ms < min_cooldown_ms {
        return Err(KernelError::InvalidInput(format!(
            "cooldown_ms {effective_cooldown_ms} is below minimum {min_cooldown_ms}"
        )));
    }

    let effective_max_steps = max_steps.unwrap_or(DEFAULT_TRIGGER_MAX_STEPS);
    if effective_max_steps == 0 || effective_max_steps > MAX_TRIGGER_MAX_STEPS {
        return Err(KernelError::InvalidInput(format!(
            "max_steps must be within 1..={MAX_TRIGGER_MAX_STEPS}, got {effective_max_steps}"
        )));
    }

    let (validated_kind, effective_max_fires) = match kind {
        TriggerKind::Interval { interval_ms } => {
            if interval_ms == 0 || interval_ms < min_interval_ms {
                return Err(KernelError::InvalidInput(format!(
                    "interval_ms {interval_ms} must be >= {min_interval_ms} (and > 0)"
                )));
            }
            let mf = max_fires.unwrap_or(DEFAULT_TRIGGER_MAX_FIRES);
            if mf == 0 || mf > MAX_TRIGGER_MAX_FIRES {
                return Err(KernelError::InvalidInput(format!(
                    "max_fires must be within 1..={MAX_TRIGGER_MAX_FIRES}, got {mf}"
                )));
            }
            (TriggerKind::Interval { interval_ms }, mf)
        }
        TriggerKind::OneShot { delay_ms } => {
            if delay_ms == 0 {
                return Err(KernelError::InvalidInput(
                    "OneShot delay_ms must be > 0".to_string(),
                ));
            }
            if let Some(mf) = max_fires {
                if mf != 1 {
                    return Err(KernelError::InvalidInput(format!(
                        "OneShot trigger requires max_fires == 1, got {mf}"
                    )));
                }
            }
            (TriggerKind::OneShot { delay_ms }, 1)
        }
        TriggerKind::SwarmMention {
            swarm_id,
            mention_tag,
        } => {
            let tag = validate_mention_tag(&mention_tag)?;
            let mf = max_fires.unwrap_or(DEFAULT_TRIGGER_MAX_FIRES);
            if mf == 0 || mf > MAX_TRIGGER_MAX_FIRES {
                return Err(KernelError::InvalidInput(format!(
                    "max_fires must be within 1..={MAX_TRIGGER_MAX_FIRES}, got {mf}"
                )));
            }
            (
                TriggerKind::SwarmMention {
                    swarm_id,
                    mention_tag: tag,
                },
                mf,
            )
        }
    };

    Ok(ValidatedTriggerCreate {
        name: trimmed_name.to_string(),
        kind: validated_kind,
        prompt: prompt.to_string(),
        cooldown_ms: effective_cooldown_ms,
        max_fires: effective_max_fires,
        max_steps: effective_max_steps,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use aether_proto::SwarmId;

    #[test]
    fn mention_tag_validation() {
        assert_eq!(validate_mention_tag("triage").unwrap(), "triage");
        assert_eq!(validate_mention_tag("ops_team-1").unwrap(), "ops_team-1");
        assert!(validate_mention_tag(&"a".repeat(MAX_TRIGGER_MENTION_TAG_LEN)).is_ok());
        assert!(validate_mention_tag("").is_err());
        assert!(validate_mention_tag("@triage").is_err());
        assert!(validate_mention_tag("bad tag").is_err());
        assert!(validate_mention_tag("bad!").is_err());
        assert!(validate_mention_tag(&"a".repeat(MAX_TRIGGER_MENTION_TAG_LEN + 1)).is_err());
    }

    #[test]
    fn trigger_create_defaults_and_bounds() {
        let interval = validate_trigger_create(
            "  heartbeat  ",
            TriggerKind::Interval {
                interval_ms: DEFAULT_MIN_TRIGGER_INTERVAL_MS,
            },
            "check status",
            None,
            None,
            None,
            DEFAULT_MIN_TRIGGER_INTERVAL_MS,
            DEFAULT_MIN_TRIGGER_COOLDOWN_MS,
        )
        .unwrap();
        assert_eq!(interval.name, "heartbeat");
        assert_eq!(interval.cooldown_ms, DEFAULT_MIN_TRIGGER_COOLDOWN_MS);
        assert_eq!(interval.max_fires, DEFAULT_TRIGGER_MAX_FIRES);
        assert_eq!(interval.max_steps, DEFAULT_TRIGGER_MAX_STEPS);
        assert_eq!(
            compute_initial_next_fire_ms(&interval.kind, 10_000),
            Some(11_000)
        );

        let one_shot = validate_trigger_create(
            "once",
            TriggerKind::OneShot { delay_ms: 250 },
            "remind",
            None,
            None,
            None,
            DEFAULT_MIN_TRIGGER_INTERVAL_MS,
            DEFAULT_MIN_TRIGGER_COOLDOWN_MS,
        )
        .unwrap();
        assert_eq!(one_shot.max_fires, 1);
        assert_eq!(
            compute_initial_next_fire_ms(&one_shot.kind, 5_000),
            Some(5_250)
        );

        let mention = validate_trigger_create(
            "watch",
            TriggerKind::SwarmMention {
                swarm_id: SwarmId::new(),
                mention_tag: "triage".into(),
            },
            "respond",
            Some(2_000),
            Some(5),
            Some(MAX_TRIGGER_MAX_STEPS),
            DEFAULT_MIN_TRIGGER_INTERVAL_MS,
            DEFAULT_MIN_TRIGGER_COOLDOWN_MS,
        )
        .unwrap();
        assert_eq!(mention.cooldown_ms, 2_000);
        assert_eq!(mention.max_fires, 5);
        assert_eq!(mention.max_steps, MAX_TRIGGER_MAX_STEPS);
        assert_eq!(compute_initial_next_fire_ms(&mention.kind, 5_000), None);

        // Bounds rejections
        assert!(validate_trigger_create(
            "",
            TriggerKind::Interval { interval_ms: 1_000 },
            "p",
            None,
            None,
            None,
            1_000,
            1_000
        )
        .is_err());
        assert!(validate_trigger_create(
            &"n".repeat(MAX_TRIGGER_NAME_LEN + 1),
            TriggerKind::Interval { interval_ms: 1_000 },
            "p",
            None,
            None,
            None,
            1_000,
            1_000
        )
        .is_err());
        assert!(validate_trigger_create(
            "n",
            TriggerKind::Interval { interval_ms: 999 },
            "p",
            None,
            None,
            None,
            1_000,
            1_000
        )
        .is_err());
        assert!(validate_trigger_create(
            "n",
            TriggerKind::OneShot { delay_ms: 0 },
            "p",
            None,
            None,
            None,
            1_000,
            1_000
        )
        .is_err());
        assert!(validate_trigger_create(
            "n",
            TriggerKind::OneShot { delay_ms: 500 },
            "p",
            None,
            Some(2),
            None,
            1_000,
            1_000
        )
        .is_err());
        assert!(validate_trigger_create(
            "n",
            TriggerKind::Interval { interval_ms: 1_000 },
            "p",
            Some(500),
            None,
            None,
            1_000,
            1_000
        )
        .is_err());
        assert!(validate_trigger_create(
            "n",
            TriggerKind::Interval { interval_ms: 1_000 },
            "p",
            None,
            Some(MAX_TRIGGER_MAX_FIRES + 1),
            None,
            1_000,
            1_000
        )
        .is_err());
        assert!(validate_trigger_create(
            "n",
            TriggerKind::Interval { interval_ms: 1_000 },
            "p",
            None,
            None,
            Some(MAX_TRIGGER_MAX_STEPS + 1),
            1_000,
            1_000
        )
        .is_err());
        assert!(validate_trigger_create(
            "n",
            TriggerKind::Interval { interval_ms: 1_000 },
            "p",
            None,
            None,
            Some(0),
            1_000,
            1_000
        )
        .is_err());
        assert!(validate_trigger_create(
            "n",
            TriggerKind::Interval { interval_ms: 1_000 },
            &"x".repeat(MAX_TRIGGER_PROMPT_BYTES + 1),
            None,
            None,
            None,
            1_000,
            1_000
        )
        .is_err());
        assert!(validate_trigger_create(
            "n",
            TriggerKind::Interval { interval_ms: 1_000 },
            "   ",
            None,
            None,
            None,
            1_000,
            1_000
        )
        .is_err());

        // Overflow safety for huge delay_ms
        assert_eq!(
            compute_initial_next_fire_ms(&TriggerKind::OneShot { delay_ms: u64::MAX }, 10),
            Some(i64::MAX)
        );
    }
}

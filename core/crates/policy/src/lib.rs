//! Which connections the proxy may intercept: the configuration shared with Swift, host
//! patterns, the bundled passthrough list and certificate pin learning.

mod bundled;
mod config;
mod pattern;
mod policy;

pub use bundled::{BundledGroup, bundled_passthrough};
pub use config::{Config, DohUpstream};
pub use pattern::HostPattern;
pub use policy::{
    Decision, GRACE_SECS, PIN_LIFETIME_SECS, PIN_RENEW_SECS, PassthroughReason, Policy,
    REFUSAL_MEMORY_SECS, REJECTION_WINDOW_SECS, RejectionKind, SHORT_PIN_SECS, SILENT_FLOOD_RATIO,
    SILENT_FLOOD_SECONDS, SILENT_FLOOD_SECS, SILENT_HELD_BACK_LOG_SECS,
    SILENT_NOT_LEARNED_LOG_SECS, SILENT_PROMPT_FLOOD_REFUSALS, SILENT_PROMPT_FLOOD_SECONDS,
    SILENT_PROMPT_MS, SILENT_REFUSALS, TRUST_MEMORY_SECS, UPSTREAM_BURST_HOSTS,
    UPSTREAM_BURST_SECS, UPSTREAM_RECENT_SECS, UPSTREAM_SUPPRESS_SECS,
};

/// Errors from parsing configuration and host patterns.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PolicyError {
    #[error("invalid configuration: {0}")]
    Config(String),
    #[error("invalid host pattern {pattern:?}: {reason}")]
    InvalidPattern {
        pattern: String,
        reason: &'static str,
    },
}

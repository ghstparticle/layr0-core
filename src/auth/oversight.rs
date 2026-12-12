use crate::types::OversightMode;

/// Action to take based on oversight mode evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OversightAction {
    /// Allow the message/request to proceed normally.
    Allow,
    /// Queue the message for human approval before processing.
    Queue,
    /// Allow the message but log it for human review.
    Log,
    /// Silently drop the message.
    Drop,
}

/// Determine the oversight action for a given oversight mode.
///
/// Mapping:
/// - `Blocked`    -> `Drop`       (silently discard)
/// - `Gated`      -> `Queue`      (hold for human approval)
/// - `Monitored`  -> `Log`        (process + log to human)
/// - `Autonomous` -> `Allow`      (process normally)
pub fn check_oversight(mode: OversightMode) -> OversightAction {
    match mode {
        OversightMode::Blocked => OversightAction::Drop,
        OversightMode::Gated => OversightAction::Queue,
        OversightMode::Monitored => OversightAction::Log,
        OversightMode::Autonomous => OversightAction::Allow,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocked_maps_to_drop() {
        assert_eq!(
            check_oversight(OversightMode::Blocked),
            OversightAction::Drop
        );
    }

    #[test]
    fn gated_maps_to_queue() {
        assert_eq!(
            check_oversight(OversightMode::Gated),
            OversightAction::Queue
        );
    }

    #[test]
    fn monitored_maps_to_log() {
        assert_eq!(
            check_oversight(OversightMode::Monitored),
            OversightAction::Log
        );
    }

    #[test]
    fn autonomous_maps_to_allow() {
        assert_eq!(
            check_oversight(OversightMode::Autonomous),
            OversightAction::Allow
        );
    }

    #[test]
    fn all_modes_covered() {
        // Ensure all four modes produce distinct actions
        let actions: std::collections::HashSet<_> = [
            check_oversight(OversightMode::Blocked),
            check_oversight(OversightMode::Gated),
            check_oversight(OversightMode::Monitored),
            check_oversight(OversightMode::Autonomous),
        ]
        .into_iter()
        .map(|a| format!("{a:?}"))
        .collect();
        assert_eq!(actions.len(), 4);
    }

    #[test]
    fn default_oversight_is_autonomous() {
        assert_eq!(OversightMode::default(), OversightMode::Autonomous);
        assert_eq!(
            check_oversight(OversightMode::default()),
            OversightAction::Allow
        );
    }
}

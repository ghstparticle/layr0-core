use std::time::{Duration, Instant};

/// Task lifecycle state, following A2A protocol conventions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TaskState {
    /// Task has been created but not yet picked up by the executor
    Pending,
    /// Executor is actively working on the task
    Working,
    /// Task completed successfully
    Completed,
    /// Task failed with an error
    Failed,
    /// Task was rejected by the executor (e.g., unauthorized, unsupported)
    Rejected,
    /// Executor needs additional input to proceed
    InputRequired,
    /// Task was cancelled by the requester or supervisor
    Cancelled,
}

impl TaskState {
    /// Returns true if this state is terminal (no further transitions expected).
    pub fn is_terminal(&self) -> bool {
        matches!(
            self,
            Self::Completed | Self::Failed | Self::Rejected | Self::Cancelled
        )
    }

    /// Check if transitioning from `self` to `next` is valid.
    pub fn can_transition_to(&self, next: TaskState) -> bool {
        match (self, next) {
            // From Pending: can start working, be rejected, or be cancelled
            (Self::Pending, Self::Working | Self::Rejected | Self::Cancelled) => true,
            // From Working: can complete, fail, request input, or be cancelled
            (
                Self::Working,
                Self::Completed | Self::Failed | Self::InputRequired | Self::Cancelled,
            ) => true,
            // From InputRequired: can resume working or be cancelled
            (Self::InputRequired, Self::Working | Self::Cancelled) => true,
            // Terminal states cannot transition
            _ => false,
        }
    }
}

/// Metadata about an in-progress task.
#[derive(Clone, Debug)]
pub struct TaskInfo {
    /// Correlation ID matching the envelope that created this task
    pub correlation_id: [u8; 16],
    /// Current lifecycle state
    pub state: TaskState,
    /// Task timeout duration (None = no timeout)
    pub timeout: Option<Duration>,
    /// When the task was created
    pub created_at: Instant,
}

impl TaskInfo {
    pub fn new(correlation_id: [u8; 16], timeout: Option<Duration>) -> Self {
        Self {
            correlation_id,
            state: TaskState::Pending,
            timeout,
            created_at: Instant::now(),
        }
    }

    /// Check if this task has exceeded its timeout.
    pub fn is_expired(&self) -> bool {
        self.timeout
            .map(|t| self.created_at.elapsed() > t)
            .unwrap_or(false)
    }

    /// Attempt to transition to a new state. Returns `true` if the transition was valid.
    pub fn transition_to(&mut self, next: TaskState) -> bool {
        if self.state.can_transition_to(next) {
            self.state = next;
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_states() {
        assert!(TaskState::Completed.is_terminal());
        assert!(TaskState::Failed.is_terminal());
        assert!(TaskState::Rejected.is_terminal());
        assert!(TaskState::Cancelled.is_terminal());
        assert!(!TaskState::Pending.is_terminal());
        assert!(!TaskState::Working.is_terminal());
        assert!(!TaskState::InputRequired.is_terminal());
    }

    #[test]
    fn valid_transitions() {
        assert!(TaskState::Pending.can_transition_to(TaskState::Working));
        assert!(TaskState::Pending.can_transition_to(TaskState::Rejected));
        assert!(TaskState::Pending.can_transition_to(TaskState::Cancelled));
        assert!(TaskState::Working.can_transition_to(TaskState::Completed));
        assert!(TaskState::Working.can_transition_to(TaskState::Failed));
        assert!(TaskState::Working.can_transition_to(TaskState::InputRequired));
        assert!(TaskState::Working.can_transition_to(TaskState::Cancelled));
        assert!(TaskState::InputRequired.can_transition_to(TaskState::Working));
        assert!(TaskState::InputRequired.can_transition_to(TaskState::Cancelled));
    }

    #[test]
    fn invalid_transitions() {
        // Terminal states can't transition
        assert!(!TaskState::Completed.can_transition_to(TaskState::Working));
        assert!(!TaskState::Failed.can_transition_to(TaskState::Pending));
        assert!(!TaskState::Rejected.can_transition_to(TaskState::Working));
        assert!(!TaskState::Cancelled.can_transition_to(TaskState::Pending));

        // Can't go backwards
        assert!(!TaskState::Working.can_transition_to(TaskState::Pending));
        assert!(!TaskState::Pending.can_transition_to(TaskState::Completed));
    }

    #[test]
    fn task_info_lifecycle() {
        let mut task = TaskInfo::new([0u8; 16], None);
        assert_eq!(task.state, TaskState::Pending);

        assert!(task.transition_to(TaskState::Working));
        assert_eq!(task.state, TaskState::Working);

        assert!(task.transition_to(TaskState::InputRequired));
        assert_eq!(task.state, TaskState::InputRequired);

        assert!(task.transition_to(TaskState::Working));
        assert!(task.transition_to(TaskState::Completed));
        assert_eq!(task.state, TaskState::Completed);

        // Can't transition from terminal
        assert!(!task.transition_to(TaskState::Working));
        assert_eq!(task.state, TaskState::Completed);
    }

    #[test]
    fn task_info_timeout() {
        let task = TaskInfo::new([0u8; 16], Some(Duration::from_millis(1)));
        std::thread::sleep(Duration::from_millis(5));
        assert!(task.is_expired());
    }

    #[test]
    fn task_info_no_timeout() {
        let task = TaskInfo::new([0u8; 16], None);
        assert!(!task.is_expired());
    }
}

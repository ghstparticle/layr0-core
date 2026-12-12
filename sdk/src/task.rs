use crate::error::{Result, SdkError};

/// Current state of a remote task.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TaskState {
    Pending,
    Working,
    Completed,
    Failed,
    Rejected,
    InputRequired,
    Cancelled,
}

/// A handle to an in-flight task on a remote agent.
///
/// Provides methods to query task status and cancel the task.
/// Not yet connected to the relay-based transport.
#[derive(Debug)]
pub struct TaskHandle {
    /// Unique correlation ID for this task (matches the envelope correlation_id)
    pub correlation_id: [u8; 16],
    /// The peer this task was sent to
    pub peer_did: String,
    /// The command that was invoked
    pub command: String,
}

impl TaskHandle {
    /// Query the current status of this task.
    ///
    /// Currently a placeholder that always returns `Pending`.
    /// Not yet connected to the relay-based transport.
    pub fn status(&self) -> Result<TaskState> {
        // Not yet implemented — task status tracking requires relay-side support
        Ok(TaskState::Pending)
    }

    /// Request cancellation of this task.
    ///
    /// Currently a placeholder. Not yet connected to the relay-based transport.
    pub fn cancel(&self) -> Result<()> {
        // Not yet implemented — relay-based architecture does not support task cancellation yet
        Err(SdkError::NotImplemented(
            "task cancellation not yet implemented in relay-based architecture".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn task_handle_status_placeholder() {
        let handle = TaskHandle {
            correlation_id: [1u8; 16],
            peer_did: "did:key:z6MkTest".into(),
            command: "/test/echo".into(),
        };
        assert_eq!(handle.status().unwrap(), TaskState::Pending);
    }

    #[test]
    fn task_handle_cancel_returns_not_implemented() {
        let handle = TaskHandle {
            correlation_id: [2u8; 16],
            peer_did: "did:key:z6MkTest".into(),
            command: "/test/echo".into(),
        };
        let err = handle.cancel().unwrap_err();
        assert!(err.to_string().contains("not yet implemented"));
    }
}

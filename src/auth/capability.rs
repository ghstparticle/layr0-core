/// A capability representing a command path like "/agent/invoke/papers/search".
///
/// Capabilities form a hierarchy based on path prefixes:
/// - "/" is the wildcard (full access)
/// - "/agent/invoke" is a parent of "/agent/invoke/papers/search"
/// - A child capability is always a subset of its parent
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capability {
    command: String,
}

impl Capability {
    /// Create a new capability from a command path string.
    /// The path must start with "/".
    pub fn new(command: &str) -> Result<Self, CapabilityError> {
        if !command.starts_with('/') {
            return Err(CapabilityError::InvalidPath(format!(
                "capability path must start with '/', got: {command}"
            )));
        }
        Ok(Self {
            command: command.to_string(),
        })
    }

    /// Return the command path string.
    pub fn command(&self) -> &str {
        &self.command
    }

    /// Check if this capability is a subset of (or equal to) `parent`.
    ///
    /// A capability is a subset if the parent's path is a prefix of this capability's path
    /// at a segment boundary. The wildcard "/" is a parent of everything.
    ///
    /// Examples:
    /// - "/agent/invoke/papers/search".is_subset_of("/agent/invoke") => true
    /// - "/agent/invoke".is_subset_of("/agent/invoke") => true (equal)
    /// - "/agent/invoke".is_subset_of("/agent/invoke/papers") => false
    /// - "/agent/invoke".is_subset_of("/") => true
    /// - "/agent/invokex".is_subset_of("/agent/invoke") => false (not a segment boundary)
    pub fn is_subset_of(&self, parent: &Capability) -> bool {
        // "/" is the wildcard — everything is a subset of it
        if parent.command == "/" {
            return true;
        }

        // Exact match
        if self.command == parent.command {
            return true;
        }

        // Check path prefix at segment boundary: parent path + "/"
        self.command.starts_with(&parent.command)
            && self.command.as_bytes().get(parent.command.len()) == Some(&b'/')
    }
}

impl std::fmt::Display for Capability {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.command)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CapabilityError {
    InvalidPath(String),
}

impl std::fmt::Display for CapabilityError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CapabilityError::InvalidPath(msg) => write!(f, "invalid capability path: {msg}"),
        }
    }
}

impl std::error::Error for CapabilityError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capability_must_start_with_slash() {
        assert!(Capability::new("/agent/invoke").is_ok());
        assert!(Capability::new("/").is_ok());
        assert!(Capability::new("agent/invoke").is_err());
        assert!(Capability::new("").is_err());
    }

    #[test]
    fn wildcard_is_parent_of_everything() {
        let root = Capability::new("/").unwrap();
        let child = Capability::new("/agent/invoke/papers/search").unwrap();
        assert!(child.is_subset_of(&root));

        let mid = Capability::new("/peer/introduce").unwrap();
        assert!(mid.is_subset_of(&root));

        // Root is subset of itself
        assert!(root.is_subset_of(&root));
    }

    #[test]
    fn exact_match_is_subset() {
        let a = Capability::new("/agent/invoke").unwrap();
        let b = Capability::new("/agent/invoke").unwrap();
        assert!(a.is_subset_of(&b));
    }

    #[test]
    fn child_is_subset_of_parent() {
        let parent = Capability::new("/agent/invoke").unwrap();
        let child = Capability::new("/agent/invoke/papers/search").unwrap();
        assert!(child.is_subset_of(&parent));
    }

    #[test]
    fn parent_is_not_subset_of_child() {
        let parent = Capability::new("/agent/invoke").unwrap();
        let child = Capability::new("/agent/invoke/papers/search").unwrap();
        assert!(!parent.is_subset_of(&child));
    }

    #[test]
    fn sibling_capabilities_not_subsets() {
        let a = Capability::new("/agent/invoke").unwrap();
        let b = Capability::new("/peer/introduce").unwrap();
        assert!(!a.is_subset_of(&b));
        assert!(!b.is_subset_of(&a));
    }

    #[test]
    fn partial_segment_match_is_not_subset() {
        let parent = Capability::new("/agent/invoke").unwrap();
        let not_child = Capability::new("/agent/invokex").unwrap();
        assert!(!not_child.is_subset_of(&parent));
    }

    #[test]
    fn deep_hierarchy() {
        let root = Capability::new("/").unwrap();
        let l1 = Capability::new("/agent").unwrap();
        let l2 = Capability::new("/agent/invoke").unwrap();
        let l3 = Capability::new("/agent/invoke/papers").unwrap();
        let l4 = Capability::new("/agent/invoke/papers/search").unwrap();

        assert!(l4.is_subset_of(&root));
        assert!(l4.is_subset_of(&l1));
        assert!(l4.is_subset_of(&l2));
        assert!(l4.is_subset_of(&l3));
        assert!(l4.is_subset_of(&l4));

        assert!(!l1.is_subset_of(&l2));
        assert!(!l2.is_subset_of(&l3));
    }

    #[test]
    fn display() {
        let cap = Capability::new("/agent/invoke/papers/search").unwrap();
        assert_eq!(cap.to_string(), "/agent/invoke/papers/search");
    }
}

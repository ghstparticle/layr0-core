use super::*;

pub const CONTRACT_ID: &str = "urn:layr0:handoff-observations:v1";

#[derive(Clone, Copy)]
pub enum SyntheticReadAccess {
    Available,
    Partial,
    Denied,
    Unreachable,
}
pub struct SyntheticReadScope {
    source: String,
    max_tasks: usize,
    access: SyntheticReadAccess,
}
impl SyntheticReadScope {
    pub fn new(label: &[u8], max_tasks: usize, access: SyntheticReadAccess) -> Result<Self> {
        if label.is_empty() || label.len() > 256 || !(1..=100).contains(&max_tasks) {
            return Err(DurableError::Invalid);
        }
        Ok(Self {
            source: opaque(b"layr0-observation-source-v1", label),
            max_tasks,
            access,
        })
    }
}
#[derive(Serialize)]
pub struct ObservationExport {
    observations: Vec<Observation>,
}
#[derive(Serialize)]
struct Observation {
    schema_version: &'static str,
    origin: &'static str,
    source_id: String,
    observed_at: Option<String>,
    scope: &'static str,
    freshness: &'static str,
    coverage: &'static str,
    verification_ref: (),
    task_authority: &'static str,
    task_execution: &'static str,
    checkpoint: (),
    completion_ref: (),
    acceptance_ref: (),
    values: OptionValues,
}
#[derive(Serialize)]
#[serde(untagged)]
enum OptionValues {
    Handoff(Box<Values>),
    Unavailable(std::collections::BTreeMap<String, ()>),
}
#[derive(Serialize)]
struct Values {
    contract_id: &'static str,
    source_ref: String,
    handoff_ref: String,
    journal_role: &'static str,
    handoff_phase: &'static str,
    permission_observation: &'static str,
    permission_observed_at: Option<String>,
    timestamps: Timestamps,
    owner_mapping: OwnerMapping,
    parent_ref: (),
    children: (),
    history: &'static str,
    producer_revision: (),
    result_evidence: ResultEvidence,
    effect_outcome: &'static str,
    external_work_stopped: &'static str,
    reason_code: &'static str,
    recommended_action: &'static str,
    provenance: Provenance,
    retry_authorized: bool,
}
#[derive(Serialize)]
struct OwnerMapping {
    status: &'static str,
    owner_ref: (),
    task_ref: (),
    run_ref: (),
    attempt_ref: (),
    operation_ref: (),
}
#[derive(Serialize)]
struct Timestamps {
    request_created_at: Option<String>,
    admission_deadline_at: Option<String>,
    recovery_access_until: Option<String>,
    result_created_at: Option<String>,
    transition_at: (),
}
#[derive(Serialize)]
struct ResultEvidence {
    availability: &'static str,
    reported_outcome: &'static str,
    failure_code: Option<&'static str>,
    receipt_ref: (),
    authority: &'static str,
}
#[derive(Serialize)]
struct Provenance {
    phase_basis: &'static str,
    clock_basis: &'static str,
    transport_verification: &'static str,
    lineage: &'static str,
}
fn opaque(domain: &[u8], bytes: &[u8]) -> String {
    let mut hash = Sha256::new();
    hash.update(domain);
    hash.update((bytes.len() as u64).to_be_bytes());
    hash.update(bytes);
    hex::encode(hash.finalize())
}
pub(super) fn task_ref(task: &TaskIdentity) -> String {
    let mut bytes = Vec::new();
    for part in [
        task.caller.as_bytes(),
        task.receiver.as_bytes(),
        &task.correlation_id,
        &task.request_digest,
    ] {
        bytes.extend_from_slice(&(part.len() as u64).to_be_bytes());
        bytes.extend_from_slice(part);
    }
    opaque(b"layr0-observation-handoff-v1", &bytes)
}
fn role(role: Role) -> &'static str {
    match role {
        Role::Caller => "caller",
        Role::Receiver => "receiver",
    }
}
fn base(scope: &SyntheticReadScope, journal_role: Role) -> Observation {
    Observation {
        schema_version: "andromeda.observation/v1",
        origin: "unavailable",
        source_id: format!("synthetic:layr0:{}:{}", scope.source, role(journal_role)),
        observed_at: None,
        scope: "bounded_handoff_current_state_metadata_only",
        freshness: "unavailable",
        coverage: "unavailable",
        verification_ref: (),
        task_authority: "unavailable",
        task_execution: "unknown",
        checkpoint: (),
        completion_ref: (),
        acceptance_ref: (),
        values: OptionValues::Unavailable(Default::default()),
    }
}
fn unavailable(
    scope: &SyntheticReadScope,
    journal_role: Role,
    coverage: &'static str,
) -> ObservationExport {
    let mut row = base(scope, journal_role);
    row.coverage = coverage;
    ObservationExport {
        observations: vec![row],
    }
}
impl DurableCaller {
    pub fn observe_synthetic(&self, scope: &SyntheticReadScope) -> ObservationExport {
        project(&self.store, None, None, scope)
    }
}
impl DurableReceiver {
    pub fn observe_synthetic(
        &self,
        scope: &SyntheticReadScope,
        policy: Option<&PermissionPolicy>,
    ) -> ObservationExport {
        if matches!(
            scope.access,
            SyntheticReadAccess::Available | SyntheticReadAccess::Partial
        ) && policy.is_some_and(|policy| self.policy(policy).is_err())
        {
            return unavailable(scope, Role::Receiver, "unavailable:journal_policy_pairing");
        }
        project(&self.store, Some(&self.executions), policy, scope)
    }
}
fn project(
    store: &store::Store,
    executions: Option<&HashSet<TaskIdentity>>,
    policy: Option<&PermissionPolicy>,
    scope: &SyntheticReadScope,
) -> ObservationExport {
    let journal_role = store.state.role;
    match scope.access {
        SyntheticReadAccess::Denied => {
            return unavailable(scope, journal_role, "unavailable:read_denied")
        }
        SyntheticReadAccess::Unreachable => {
            return unavailable(scope, journal_role, "unavailable:source_unreachable")
        }
        _ => {}
    }
    if store.check().is_err() {
        return unavailable(scope, journal_role, "unavailable:store_or_clock");
    }
    if store.state.tasks.len() > scope.max_tasks {
        return unavailable(scope, journal_role, "unavailable:select_smaller_scope");
    }
    let Ok(capture) = now() else {
        return unavailable(scope, journal_role, "unavailable:clock");
    };
    let Some(captured_at) = timestamp(capture) else {
        return unavailable(scope, journal_role, "unavailable:clock");
    };
    let mut observations = Vec::new();
    for entry in &store.state.tasks {
        let Ok((env, req)) = request(&entry.task.receiver, &entry.request) else {
            return unavailable(scope, journal_role, "unavailable:invalid_journal");
        };
        let expired = capture >= entry.retain_until;
        let phase = if expired {
            "ambiguous"
        } else {
            match entry.state {
                DurableState::Prepared => "prepared",
                DurableState::SendAttempted => "send_attempted",
                DurableState::Accepted => "admission_accepted",
                DurableState::Running
                    if journal_role == Role::Caller
                        || executions.is_some_and(|live| live.contains(&entry.task)) =>
                {
                    "running"
                }
                DurableState::CompletedResultRetained => "result_retained",
                DurableState::Delivered => "delivered",
                _ => "ambiguous",
            }
        };
        let permission = match policy {
            None => "not_observed",
            Some(policy) => match policy.check_scope(
                &env,
                &entry.task.caller,
                &entry.task.receiver,
                HANDOFF_OPERATION,
            ) {
                Ok(_) => "scope_valid_observed",
                Err(PermissionError::Revoked) => "revoked",
                Err(PermissionError::Expired) => "expired",
                Err(PermissionError::Storage(_)) => {
                    return unavailable(scope, journal_role, "unavailable:permission_store")
                }
                Err(_) => "invalid_proof",
            },
        };
        let mut evidence = ResultEvidence {
            availability: if expired {
                "access_expired"
            } else {
                "not_recorded"
            },
            reported_outcome: "unknown",
            failure_code: None,
            receipt_ref: (),
            authority: "evidence_only",
        };
        let mut result_at = None;
        if !expired {
            if let Some(bytes) = &entry.result {
                evidence.availability = "retained";
                match result(&entry.task, bytes) {
                    Ok(HandoffResult::Completed { .. }) => evidence.reported_outcome = "completed",
                    Ok(HandoffResult::Failed { code }) => {
                        evidence.reported_outcome = "failed";
                        evidence.failure_code = Some(match code {
                            HandoffFailure::WorkerFailed => "worker_failed",
                            HandoffFailure::InvalidOutput => "invalid_output",
                        });
                    }
                    Err(_) => {
                        return unavailable(scope, journal_role, "unavailable:invalid_journal")
                    }
                }
                result_at = decode(bytes, MessageType::TaskResult)
                    .ok()
                    .and_then(|env| timestamp(env.timestamp));
            }
        }
        let (reason, action) = if expired {
            ("recovery_access_expired", "owner_reconciliation_required")
        } else if phase == "ambiguous" {
            ("execution_outcome_unknown", "owner_reconciliation_required")
        } else if phase == "send_attempted" {
            ("admission_uncertain", "owner_reconciliation_required")
        } else if evidence.reported_outcome == "failed" {
            (
                evidence.failure_code.unwrap(),
                "owner_reconciliation_required",
            )
        } else if phase == "delivered" {
            ("owner_mapping_required", "none")
        } else if evidence.availability == "retained" {
            ("owner_mapping_required", "recover_retained_result")
        } else if permission == "revoked" {
            ("local_grant_revoked", "owner_reconciliation_required")
        } else if permission == "expired" {
            ("local_grant_expired", "owner_reconciliation_required")
        } else if capture >= req.expires_at {
            ("admission_uncertain", "owner_reconciliation_required")
        } else {
            ("owner_mapping_required", "owner_mapping_required")
        };
        let handoff_ref = task_ref(&entry.task);
        let mut row = base(scope, journal_role);
        row.origin = "synthetic";
        row.source_id.push(':');
        row.source_id.push_str(&handoff_ref);
        row.observed_at = Some(captured_at.clone());
        row.freshness = "fresh";
        row.coverage = match scope.access {
            SyntheticReadAccess::Partial => {
                "partial_current_state_only:owner_mapping_parent_history_unavailable"
            }
            _ => "current_state_only:owner_mapping_parent_history_unavailable",
        };
        row.values = OptionValues::Handoff(Box::new(Values {
            contract_id: CONTRACT_ID,
            source_ref: scope.source.clone(),
            handoff_ref,
            journal_role: role(journal_role),
            handoff_phase: phase,
            permission_observation: permission,
            permission_observed_at: policy.map(|_| captured_at.clone()),
            timestamps: Timestamps {
                request_created_at: timestamp(env.timestamp),
                admission_deadline_at: timestamp(req.expires_at),
                recovery_access_until: timestamp(entry.retain_until),
                result_created_at: result_at,
                transition_at: (),
            },
            owner_mapping: OwnerMapping {
                status: "owner_mapping_required",
                owner_ref: (),
                task_ref: (),
                run_ref: (),
                attempt_ref: (),
                operation_ref: (),
            },
            parent_ref: (),
            children: (),
            history: "unavailable",
            producer_revision: (),
            result_evidence: evidence,
            effect_outcome: "unknown",
            external_work_stopped: "not_proven",
            reason_code: reason,
            recommended_action: action,
            provenance: Provenance {
                phase_basis: if journal_role == Role::Caller {
                    "caller_journal_remote_status_unverified"
                } else if phase == "running" {
                    "receiver_journal_and_live_execution"
                } else {
                    "receiver_journal_current_state"
                },
                clock_basis: "local_unix_clock_capture_and_envelope_metadata",
                transport_verification: "unavailable",
                lineage: "unavailable",
            },
            retry_authorized: false,
        }));
        observations.push(row);
    }
    ObservationExport { observations }
}
pub(super) fn timestamp(seconds: u64) -> Option<String> {
    if seconds > 253_402_300_799 {
        return None;
    }
    let mut days = seconds / 86400;
    let mut year = 1970u64;
    fn leap(year: u64) -> bool {
        year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
    }
    loop {
        let n = if leap(year) { 366 } else { 365 };
        if days < n {
            break;
        }
        days -= n;
        year += 1;
    }
    let months = [
        31,
        if leap(year) { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    let mut month = 0;
    while days >= months[month] {
        days -= months[month];
        month += 1;
    }
    let time = seconds % 86400;
    Some(format!(
        "{year:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        month + 1,
        days + 1,
        time / 3600,
        time / 60 % 60,
        time % 60
    ))
}

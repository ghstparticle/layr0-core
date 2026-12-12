//! A local, synthetic permission review. No network, accounts, files or live grants.
use layr0_core::identity::SigningIdentity;
use layr0_core::message::envelope::{Envelope, MessageType};
use layr0_sdk::permissions::{GrantSpec, PermissionPolicy};
use std::time::{SystemTime, UNIX_EPOCH};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let owner = SigningIdentity::generate();
    let worker = SigningIdentity::generate();
    let reports = SigningIdentity::generate();
    let owner_did = owner.to_did_key();
    let worker_did = worker.to_did_key();
    let reports_did = reports.to_did_key();
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let requested = GrantSpec {
        recipient: &worker_did,
        resource: &reports_did,
        operation: "/reports/read/weekly",
        expires_at: now + 600,
    };
    println!("Synthetic review only\nAuthority: {owner_did}\n{requested}");
    let grant = requested.issue(&owner)?;
    let leaf = GrantSpec {
        recipient: &reports_did,
        resource: &reports_did,
        operation: "/reports/read/weekly",
        expires_at: now + 60,
    }
    .issue(&worker)?;
    let mut proof = vec![];
    ciborium::into_writer(
        &vec![grant.to_bytes().to_vec(), leaf.to_bytes().to_vec()],
        &mut proof,
    )?;
    let envelope = Envelope {
        version: Envelope::CURRENT_VERSION,
        msg_type: MessageType::Invoke,
        correlation_id: [0; 16],
        timestamp: now,
        payload: b"synthetic request".to_vec(),
        ucan_proof: Some(proof),
    };
    let mut policy = PermissionPolicy::new(&reports_did)?;
    println!(
        "Default: {}",
        policy
            .authorize(&envelope, &worker_did, &reports_did, "/reports/read/weekly")
            .unwrap_err()
    );
    policy.trust_root(&owner_did)?;
    println!(
        "Write attempt: {}",
        policy
            .authorize(&envelope, &worker_did, &reports_did, "/reports/write")
            .unwrap_err()
    );
    let decision =
        policy.authorize(&envelope, &worker_did, &reports_did, "/reports/read/weekly")?;
    println!("Allowed: {decision}");
    policy.revoke(&grant)?;
    println!(
        "After local revocation: {}",
        policy
            .authorize(&envelope, &worker_did, &reports_did, "/reports/read/weekly")
            .unwrap_err()
    );
    Ok(())
}

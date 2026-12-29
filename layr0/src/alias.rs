//! `layr0 alias`: manage local peer nicknames in `<state_dir>/aliases.toml`.

use std::error::Error;
use std::path::PathBuf;

use serde_json::json;

use layr0_mcp::aliases::PeerAliases;

use crate::cli::AliasSubcommand;
use crate::custody::CustodyIdentity;
use crate::messaging::print_line;

pub fn run_alias(action: AliasSubcommand) -> Result<i32, Box<dyn Error>> {
    match action {
        AliasSubcommand::Set {
            name,
            did,
            state_dir,
            json: as_json,
        } => {
            let dir = resolve_state_dir(state_dir)?;
            let (previous, path) =
                PeerAliases::update_locked(&dir, |aliases| aliases.set(&name, &did))?;
            if as_json {
                print_line(
                    &json!({
                        "status": "set",
                        "alias": name,
                        "did": did,
                        "previous_did": previous,
                        "path": path.display().to_string(),
                    })
                    .to_string(),
                )?;
            } else {
                print_line(&format!("{name} = {did}"))?;
            }
            Ok(0)
        }

        AliasSubcommand::List {
            state_dir,
            json: as_json,
        } => {
            let dir = resolve_state_dir(state_dir)?;
            let path = PeerAliases::path_in(&dir);
            let aliases = PeerAliases::load(&dir)?;
            if as_json {
                print_line(
                    &json!({
                        "aliases": aliases.entries(),
                        "count": aliases.entries().len(),
                        "path": path.display().to_string(),
                    })
                    .to_string(),
                )?;
            } else if aliases.entries().is_empty() {
                print_line("no aliases configured")?;
            } else {
                for (name, did) in aliases.entries() {
                    print_line(&format!("{name}\t{did}"))?;
                }
            }
            Ok(0)
        }

        AliasSubcommand::Rm {
            name,
            state_dir,
            json: as_json,
        } => {
            let dir = resolve_state_dir(state_dir)?;
            let path = PeerAliases::path_in(&dir);
            let (removed_did, saved_path) = PeerAliases::update_locked(&dir, |aliases| {
                aliases.remove(&name)?.ok_or_else(|| {
                    format!(
                        "unknown peer alias '{name}' (not found in {})",
                        path.display()
                    )
                })
            })?;
            if as_json {
                print_line(
                    &json!({
                        "status": "removed",
                        "alias": name,
                        "did": removed_did,
                        "path": saved_path.display().to_string(),
                    })
                    .to_string(),
                )?;
            } else {
                print_line(&format!("removed {name} ({removed_did})"))?;
            }
            Ok(0)
        }
    }
}

fn resolve_state_dir(explicit: Option<PathBuf>) -> Result<PathBuf, Box<dyn Error>> {
    match explicit {
        Some(dir) => Ok(dir),
        None => Ok(CustodyIdentity::default_state_dir()?),
    }
}

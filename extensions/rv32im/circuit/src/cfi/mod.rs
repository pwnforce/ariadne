//! Forward-edge control-flow integrity.
//!
//! The authorized `(from_pc, to_pc)` edges of the program form the preprocessed columns of
//! [`CfiTableAir`], stored as a [`CfiEdgeSet`]. Every executed JALR looks its edge up in that
//! table over [`CfiBus`], and [`CfiTableChip`] counts the lookups of each row.

use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, OnceLock},
    time::SystemTime,
};

mod air;
mod bus;
mod chip;
#[cfg(test)]
mod tests;

pub use air::*;
pub use bus::CfiBus;
pub use chip::{CfiEdgeSet, CfiTableChip, CfiViolation, SharedCfiTableChip, CFI_CLASS_BASE};
use serde::Deserialize;

/// On-disk form of an edge set: `{"edges": [[from_pc, to_pc], ...]}`.
#[derive(Debug, Deserialize)]
pub struct CfiPolicyFile {
    pub edges: Vec<(u32, u32)>,
}

type PolicyCacheKey = (PathBuf, u64, Option<SystemTime>);

/// Loads an edge set from a policy file.
///
/// The circuit, the executor and the prover each load the policy of a VM configuration, so the
/// parsed set is cached by path, size and modification time.
pub fn load_edges_from_file(
    path: impl AsRef<Path>,
) -> Result<Arc<CfiEdgeSet>, Box<dyn std::error::Error>> {
    static CACHE: OnceLock<Mutex<HashMap<PolicyCacheKey, Arc<CfiEdgeSet>>>> = OnceLock::new();

    let path = path.as_ref();
    let metadata = std::fs::metadata(path)?;
    let key = (path.to_path_buf(), metadata.len(), metadata.modified().ok());
    let cache = CACHE.get_or_init(Default::default);
    if let Some(edges) = cache.lock().unwrap().get(&key) {
        return Ok(edges.clone());
    }

    let file: CfiPolicyFile =
        serde_json::from_reader(std::io::BufReader::new(std::fs::File::open(path)?))?;
    let edges = Arc::new(CfiEdgeSet::new(file.edges));
    cache.lock().unwrap().insert(key, edges.clone());
    Ok(edges)
}

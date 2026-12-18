use std::{collections::HashMap, fmt, sync::Arc};

use openvm_circuit_primitives::bitwise_op_lookup::SharedBitwiseOperationLookupChip;
use openvm_instructions::program::PC_BITS;

use super::{CfiBus, CfiTableAir, CFI_KEY_WIDTH};
use crate::adapters::RV32_CELL_BITS;

/// First target-class identifier. Program counters are below `2^PC_BITS`, so an identifier is
/// never equal to a program counter.
pub const CFI_CLASS_BASE: u32 = 1 << PC_BITS;

/// The set of authorized `(from_pc, to_pc)` edges.
///
/// JALR sites that share the same set of destinations form a *target class*. The edge set is
/// stored as two relations:
///
/// - `(from_pc, class)`: the class of each site, one entry per site;
/// - `(class, to_pc)`: the destinations of each class, one entry per destination.
///
/// `(from_pc, to_pc)` is an edge if and only if `(from_pc, class)` and `(class, to_pc)` are
/// entries for the same `class`. The two relations together are the rows of the edge table, the
/// site entries first.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CfiEdgeSet {
    /// `(from_pc, class)`, sorted by `from_pc`, which is unique.
    sites: Vec<(u32, u32)>,
    /// `(class, to_pc)`, sorted.
    targets: Vec<(u32, u32)>,
    num_edges: usize,
}

impl CfiEdgeSet {
    /// Builds the set from a list of edges, in any order and possibly with repetitions.
    ///
    /// # Panics
    /// If a program counter is not below `2^PC_BITS`.
    pub fn new(edges: impl IntoIterator<Item = (u32, u32)>) -> Self {
        let mut edges: Vec<_> = edges.into_iter().collect();
        edges.sort_unstable();
        edges.dedup();
        assert!(
            edges
                .iter()
                .all(|&(from_pc, to_pc)| from_pc < CFI_CLASS_BASE && to_pc < CFI_CLASS_BASE),
            "program counter out of range in the control-flow policy"
        );

        let mut sites = Vec::new();
        let mut targets = Vec::new();
        // The destinations of one site are a run of `edges`. Two sites are in the same class if
        // their runs hold the same destinations.
        let mut dests: Vec<u32> = Vec::new();
        let mut by_dests: HashMap<Vec<u32>, u32> = HashMap::new();
        for run in edges.chunk_by(|a, b| a.0 == b.0) {
            let from_pc = run[0].0;
            dests.clear();
            dests.extend(run.iter().map(|&(_, to_pc)| to_pc));
            let class = match by_dests.get(&dests) {
                Some(&class) => class,
                None => {
                    let class = CFI_CLASS_BASE + by_dests.len() as u32;
                    targets.extend(dests.iter().map(|&to_pc| (class, to_pc)));
                    by_dests.insert(dests.clone(), class);
                    class
                }
            };
            sites.push((from_pc, class));
        }

        Self {
            sites,
            targets,
            num_edges: edges.len(),
        }
    }

    /// Number of edges.
    pub fn len(&self) -> usize {
        self.num_edges
    }

    pub fn is_empty(&self) -> bool {
        self.num_edges == 0
    }

    /// Number of target classes.
    pub fn num_classes(&self) -> usize {
        self.targets
            .last()
            .map_or(0, |&(class, _)| (class - CFI_CLASS_BASE) as usize + 1)
    }

    /// Number of rows of the edge table.
    pub fn num_rows(&self) -> usize {
        self.sites.len() + self.targets.len()
    }

    /// The rows of the edge table: the `(from_pc, class)` entries, then the `(class, to_pc)`
    /// entries.
    pub fn rows(&self) -> impl Iterator<Item = &(u32, u32)> {
        self.sites.iter().chain(self.targets.iter())
    }

    /// The edges, sorted.
    pub fn iter(&self) -> impl Iterator<Item = (u32, u32)> + '_ {
        self.sites.iter().flat_map(move |&(from_pc, class)| {
            let start = self.targets.partition_point(|&(c, _)| c < class);
            self.targets[start..]
                .iter()
                .take_while(move |&&(c, _)| c == class)
                .map(move |&(_, to_pc)| (from_pc, to_pc))
        })
    }

    pub fn contains(&self, from_pc: u32, to_pc: u32) -> bool {
        self.rows_of(from_pc, to_pc).is_some()
    }

    /// Row of the site `from_pc` in the edge table and its target class.
    pub fn site(&self, from_pc: u32) -> Option<(usize, u32)> {
        let row = self
            .sites
            .binary_search_by_key(&from_pc, |&(pc, _)| pc)
            .ok()?;
        Some((row, self.sites[row].1))
    }

    /// Row of the entry `(class, to_pc)` in the edge table.
    pub fn target(&self, class: u32, to_pc: u32) -> Option<usize> {
        let row = self.targets.binary_search(&(class, to_pc)).ok()?;
        Some(self.sites.len() + row)
    }

    /// The two rows of the edge table that authorize the edge `(from_pc, to_pc)`.
    pub fn rows_of(&self, from_pc: u32, to_pc: u32) -> Option<(usize, usize)> {
        let (site_row, class) = self.site(from_pc)?;
        Some((site_row, self.target(class, to_pc)?))
    }
}

#[derive(Debug, Clone)]
pub struct CfiViolation {
    pub from_pc: u32,
    pub to_pc: u32,
}

impl fmt::Display for CfiViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "CFI violation: JALR at 0x{:08x} jumped to 0x{:08x}, \
             which is not an edge of the control-flow graph",
            self.from_pc, self.to_pc
        )
    }
}

impl std::error::Error for CfiViolation {}

/// Trace generator of the edge table. Counts how often each row is looked up.
///
/// The counters are the multiplicity column of the edge table, which is part of the trace of the
/// bitwise lookup table, so they are kept by `host` and written when its trace is generated.
pub struct CfiTableChip {
    pub air: CfiTableAir,
    host: SharedBitwiseOperationLookupChip<RV32_CELL_BITS>,
}

pub type SharedCfiTableChip = Arc<CfiTableChip>;

impl CfiTableChip {
    /// `host` must be the chip of [`CfiTableAir::host_air`].
    pub fn new(
        air: CfiTableAir,
        host: SharedBitwiseOperationLookupChip<RV32_CELL_BITS>,
    ) -> SharedCfiTableChip {
        let table = host.air.table.as_ref();
        assert!(
            table.is_some_and(|t| t.bus == air.bus.inner
                && t.key_width == CFI_KEY_WIDTH
                && t.num_keys() == air.edges.num_rows()),
            "the bitwise lookup table does not hold this edge table"
        );
        Arc::new(Self { air, host })
    }

    pub fn bus(&self) -> CfiBus {
        self.air.bus
    }

    pub fn edges(&self) -> &Arc<CfiEdgeSet> {
        &self.air.edges
    }

    /// Counts one traversal of `(from_pc, to_pc)` and returns the target class of `from_pc`,
    /// which the JALR row carries as a witness.
    ///
    /// A lookup that no row of the table answers is not counted, which leaves the corresponding
    /// lookup of the JALR row unmatched. If `from_pc` is not a site of the policy, the returned
    /// class is zero.
    pub fn record_jump(&self, from_pc: u32, to_pc: u32) -> u32 {
        let Some((site_row, class)) = self.air.edges.site(from_pc) else {
            return 0;
        };
        self.host.request_table(site_row);
        if let Some(target_row) = self.air.edges.target(class, to_pc) {
            self.host.request_table(target_row);
        }
        class
    }

    pub fn check_and_record(&self, from_pc: u32, to_pc: u32) -> Result<u32, CfiViolation> {
        match self.air.edges.rows_of(from_pc, to_pc) {
            Some(_) => Ok(self.record_jump(from_pc, to_pc)),
            None => Err(CfiViolation { from_pc, to_pc }),
        }
    }
}

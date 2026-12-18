use std::sync::Arc;

use openvm_circuit_primitives::bitwise_op_lookup::{
    AttachedLookupTable, BitwiseOperationLookupAir, BitwiseOperationLookupBus,
};

use super::{CfiBus, CfiEdgeSet};

/// Number of field elements of a key of the edge table.
pub const CFI_KEY_WIDTH: usize = 2;

/// The edge table, the provider side of the forward-edge lookup argument.
///
/// The table holds the authorized edge set as the rows of [`CfiEdgeSet::rows`]: one row
/// `(from_pc, class)` per JALR site and one row `(class, to_pc)` per destination of a target
/// class. A JALR row looks up `(from_pc, class)` and `(class, to_pc)` for a witness `class`. The
/// first lookup is answered only by the row of the site, which fixes `class`, and the second only
/// if `to_pc` is a destination of that class, so both succeed exactly when `(from_pc, to_pc)` is
/// an authorized edge.
///
/// The columns are laid out in the trace of the bitwise lookup table: the keys and a selector are
/// preprocessed columns, and the number of lookups of each row is a main column. The edge set is
/// therefore covered by a preprocessed commitment, which is part of the verifying key: a proof
/// verifies only against the key derived from the same edge set, and the prover has no freedom
/// over the table contents. The only witness is the multiplicity column, which is forced to zero
/// on rows that hold no key.
#[derive(Clone, Debug)]
pub struct CfiTableAir {
    pub bus: CfiBus,
    pub edges: Arc<CfiEdgeSet>,
}

impl CfiTableAir {
    pub fn new(bus: CfiBus, edges: Arc<CfiEdgeSet>) -> Self {
        Self { bus, edges }
    }

    /// The keys in table order.
    pub fn lookup_table(&self) -> AttachedLookupTable {
        let keys = self.edges.rows().flat_map(|&(a, b)| [a, b]).collect();
        AttachedLookupTable::new(self.bus.inner, CFI_KEY_WIDTH, Arc::new(keys))
    }

    /// The bitwise lookup table on `bus` that also holds this edge table.
    pub fn host_air<const NUM_BITS: usize>(
        &self,
        bus: BitwiseOperationLookupBus,
    ) -> BitwiseOperationLookupAir<NUM_BITS> {
        BitwiseOperationLookupAir::with_table(bus, self.lookup_table())
    }
}

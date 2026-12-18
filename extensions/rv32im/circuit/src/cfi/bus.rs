use openvm_stark_backend::interaction::{BusIndex, InteractionBuilder, LookupBus};

/// Lookup bus between the JALR chip and the edge table.
///
/// The bus carries two-element keys of two kinds, `(from_pc, class)` and `(class, to_pc)`. A
/// class identifier is never equal to a program counter (see
/// [`CFI_CLASS_BASE`](super::CFI_CLASS_BASE)), so a key of one kind is never equal to a key of the
/// other.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CfiBus {
    pub inner: LookupBus,
}

impl CfiBus {
    pub const fn new(index: BusIndex) -> Self {
        Self {
            inner: LookupBus::new(index),
        }
    }

    pub fn index(&self) -> BusIndex {
        self.inner.index
    }

    /// Looks up the edge `(from_pc, to_pc)` in the edge table: `class` must be the target class
    /// of the site `from_pc`, and `to_pc` must be a destination of that class.
    pub fn lookup_edge<AB: InteractionBuilder>(
        &self,
        builder: &mut AB,
        from_pc: impl Into<AB::Expr>,
        class: impl Into<AB::Expr>,
        to_pc: impl Into<AB::Expr>,
        enabled: impl Into<AB::Expr>,
    ) {
        let class = class.into();
        let enabled = enabled.into();
        self.inner
            .lookup_key(builder, [from_pc.into(), class.clone()], enabled.clone());
        self.inner
            .lookup_key(builder, [class, to_pc.into()], enabled);
    }
}

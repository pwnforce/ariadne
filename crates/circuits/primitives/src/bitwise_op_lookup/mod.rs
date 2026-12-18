use std::{
    borrow::{Borrow, BorrowMut},
    mem::size_of,
    sync::{atomic::AtomicU32, Arc},
};

use openvm_circuit_primitives_derive::AlignedBorrow;
use openvm_stark_backend::{
    config::{StarkGenericConfig, Val},
    interaction::{InteractionBuilder, LookupBus},
    p3_air::{Air, BaseAir, PairBuilder},
    p3_field::{Field, PrimeCharacteristicRing},
    p3_matrix::{dense::RowMajorMatrix, Matrix},
    prover::{cpu::CpuBackend, types::AirProvingContext},
    rap::{get_air_name, BaseAirWithPublicValues, PartitionedBaseAir},
    Chip, ChipUsageGetter,
};

mod bus;
pub use bus::*;

#[cfg(feature = "cuda")]
mod cuda;
#[cfg(feature = "cuda")]
pub use cuda::*;

#[cfg(test)]
mod tests;

#[derive(Default, AlignedBorrow, Copy, Clone)]
#[repr(C)]
pub struct BitwiseOperationLookupCols<T> {
    /// Number of range check operations requested for each (x, y) pair
    pub mult_range: T,
    /// Number of XOR operations requested for each (x, y) pair
    pub mult_xor: T,
}

#[derive(Default, AlignedBorrow, Copy, Clone)]
#[repr(C)]
pub struct BitwiseOperationLookupPreprocessedCols<T> {
    pub x: T,
    pub y: T,
    /// XOR result of x and y (x ⊕ y)
    pub z_xor: T,
}

pub const NUM_BITWISE_OP_LOOKUP_COLS: usize = size_of::<BitwiseOperationLookupCols<u8>>();
pub const NUM_BITWISE_OP_LOOKUP_PREPROCESSED_COLS: usize =
    size_of::<BitwiseOperationLookupPreprocessedCols<u8>>();

/// A table of constant keys that is stored in extra columns of the bitwise lookup trace and
/// provided on a lookup bus of its own.
///
/// The keys and a selector column are appended to the preprocessed trace, and one multiplicity
/// column is appended to the main trace. The table therefore has no trace or commitment of its
/// own: its keys are covered by the preprocessed commitment of the bitwise lookup table.
#[derive(Clone, Debug)]
pub struct AttachedLookupTable {
    pub bus: LookupBus,
    /// Number of field elements per key.
    pub key_width: usize,
    /// The keys in row-major order.
    pub keys: Arc<Vec<u32>>,
}

impl AttachedLookupTable {
    pub fn new(bus: LookupBus, key_width: usize, keys: Arc<Vec<u32>>) -> Self {
        assert!(key_width > 0);
        assert_eq!(keys.len() % key_width, 0);
        Self {
            bus,
            key_width,
            keys,
        }
    }

    pub fn num_keys(&self) -> usize {
        self.keys.len() / self.key_width
    }
}

#[derive(Clone, Debug)]
pub struct BitwiseOperationLookupAir<const NUM_BITS: usize> {
    pub bus: BitwiseOperationLookupBus,
    pub table: Option<AttachedLookupTable>,
}

impl<const NUM_BITS: usize> BitwiseOperationLookupAir<NUM_BITS> {
    pub fn new(bus: BitwiseOperationLookupBus) -> Self {
        Self { bus, table: None }
    }

    /// The bitwise lookup table with `table` stored next to it.
    pub fn with_table(bus: BitwiseOperationLookupBus, table: AttachedLookupTable) -> Self {
        Self {
            bus,
            table: Some(table),
        }
    }

    /// Number of rows. The bitwise table has `2^(2 * NUM_BITS)` rows; an attached table with
    /// more keys than that extends the trace, and the extra rows repeat the pair `(0, 0)`.
    pub fn height(&self) -> usize {
        let num_keys = self.table.as_ref().map_or(0, |t| t.num_keys());
        num_keys.next_power_of_two().max(1 << (2 * NUM_BITS))
    }

    pub fn main_width(&self) -> usize {
        NUM_BITWISE_OP_LOOKUP_COLS + self.table.is_some() as usize
    }

    /// The attached table occupies `key_width` key columns followed by one selector column.
    pub fn preprocessed_width(&self) -> usize {
        NUM_BITWISE_OP_LOOKUP_PREPROCESSED_COLS + self.table.as_ref().map_or(0, |t| t.key_width + 1)
    }
}

impl<F: Field, const NUM_BITS: usize> BaseAirWithPublicValues<F>
    for BitwiseOperationLookupAir<NUM_BITS>
{
}
impl<F: Field, const NUM_BITS: usize> PartitionedBaseAir<F>
    for BitwiseOperationLookupAir<NUM_BITS>
{
}
impl<F: Field, const NUM_BITS: usize> BaseAir<F> for BitwiseOperationLookupAir<NUM_BITS> {
    fn width(&self) -> usize {
        self.main_width()
    }

    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<F>> {
        let width = self.preprocessed_width();
        let mut rows = F::zero_vec(self.height() * width);
        for (n, row) in rows
            .chunks_exact_mut(width)
            .take(1 << (2 * NUM_BITS))
            .enumerate()
        {
            let (x, y) = ((n >> NUM_BITS) as u32, (n & ((1 << NUM_BITS) - 1)) as u32);
            row[0] = F::from_u32(x);
            row[1] = F::from_u32(y);
            row[2] = F::from_u32(x ^ y);
        }
        if let Some(table) = &self.table {
            for (row, key) in rows
                .chunks_exact_mut(width)
                .zip(table.keys.chunks_exact(table.key_width))
            {
                let row = &mut row[NUM_BITWISE_OP_LOOKUP_PREPROCESSED_COLS..];
                for (cell, &limb) in row.iter_mut().zip(key) {
                    *cell = F::from_u32(limb);
                }
                row[table.key_width] = F::ONE;
            }
        }
        Some(RowMajorMatrix::new(rows, width))
    }
}

impl<AB: InteractionBuilder + PairBuilder, const NUM_BITS: usize> Air<AB>
    for BitwiseOperationLookupAir<NUM_BITS>
{
    fn eval(&self, builder: &mut AB) {
        let preprocessed = builder.preprocessed();
        let prep_local = preprocessed
            .row_slice(0)
            .expect("window should have two elements");
        let (prep_local, prep_table) = prep_local.split_at(NUM_BITWISE_OP_LOOKUP_PREPROCESSED_COLS);
        let prep_local: &BitwiseOperationLookupPreprocessedCols<AB::Var> = prep_local.borrow();

        let main = builder.main();
        let local = main.row_slice(0).expect("window should have two elements");
        let (local, table_mult) = local.split_at(NUM_BITWISE_OP_LOOKUP_COLS);
        let local: &BitwiseOperationLookupCols<AB::Var> = local.borrow();

        self.bus
            .receive(prep_local.x, prep_local.y, AB::F::ZERO, AB::F::ZERO)
            .eval(builder, local.mult_range);
        self.bus
            .receive(prep_local.x, prep_local.y, prep_local.z_xor, AB::F::ONE)
            .eval(builder, local.mult_xor);

        if let Some(table) = &self.table {
            let (key, is_key) = (&prep_table[..table.key_width], prep_table[table.key_width]);
            let mult = table_mult[0];
            // Only rows that hold a key can be looked up.
            builder.assert_zero(mult * (AB::Expr::ONE - is_key));
            table
                .bus
                .add_key_with_lookups(builder, key.iter().copied(), mult);
        }
    }
}

// Lookup chip for operations on size NUM_BITS integers. Currently has pre-processed columns
// for x ^ y and range check. Interactions are of form [x, y, z] where z is either x ^ y for
// XOR or 0 for range check.

pub struct BitwiseOperationLookupChip<const NUM_BITS: usize> {
    pub air: BitwiseOperationLookupAir<NUM_BITS>,
    pub count_range: Vec<AtomicU32>,
    pub count_xor: Vec<AtomicU32>,
    /// Number of lookups requested for each key of the attached table
    pub count_table: Vec<AtomicU32>,
}

pub type SharedBitwiseOperationLookupChip<const NUM_BITS: usize> =
    Arc<BitwiseOperationLookupChip<NUM_BITS>>;

impl<const NUM_BITS: usize> BitwiseOperationLookupChip<NUM_BITS> {
    pub fn new(bus: BitwiseOperationLookupBus) -> Self {
        Self::from_air(BitwiseOperationLookupAir::new(bus))
    }

    pub fn from_air(air: BitwiseOperationLookupAir<NUM_BITS>) -> Self {
        let num_rows = (1 << NUM_BITS) * (1 << NUM_BITS);
        let num_keys = air.table.as_ref().map_or(0, |t| t.num_keys());
        let count_range = (0..num_rows).map(|_| AtomicU32::new(0)).collect();
        let count_xor = (0..num_rows).map(|_| AtomicU32::new(0)).collect();
        let count_table = (0..num_keys).map(|_| AtomicU32::new(0)).collect();
        Self {
            air,
            count_range,
            count_xor,
            count_table,
        }
    }

    pub fn bus(&self) -> BitwiseOperationLookupBus {
        self.air.bus
    }

    pub fn air_width(&self) -> usize {
        self.air.main_width()
    }

    /// Requests one lookup of the key in row `index` of the attached table.
    pub fn request_table(&self, index: usize) {
        self.count_table[index].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    pub fn request_range(&self, x: u32, y: u32) {
        let upper_bound = 1 << NUM_BITS;
        debug_assert!(x < upper_bound, "x out of range: {x} >= {upper_bound}");
        debug_assert!(y < upper_bound, "y out of range: {y} >= {upper_bound}");
        self.count_range[Self::idx(x, y)].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    pub fn request_xor(&self, x: u32, y: u32) -> u32 {
        let upper_bound = 1 << NUM_BITS;
        debug_assert!(x < upper_bound, "x out of range: {x} >= {upper_bound}");
        debug_assert!(y < upper_bound, "y out of range: {y} >= {upper_bound}");
        self.count_xor[Self::idx(x, y)].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        x ^ y
    }

    pub fn clear(&self) {
        for i in 0..self.count_range.len() {
            self.count_range[i].store(0, std::sync::atomic::Ordering::Relaxed);
            self.count_xor[i].store(0, std::sync::atomic::Ordering::Relaxed);
        }
        for count in &self.count_table {
            count.store(0, std::sync::atomic::Ordering::Relaxed);
        }
    }

    /// Generates trace and resets all internal counters to 0.
    pub fn generate_trace<F: Field>(&self) -> RowMajorMatrix<F> {
        let width = self.air.main_width();
        let mut rows = F::zero_vec(self.air.height() * width);
        for (n, row) in rows
            .chunks_exact_mut(width)
            .take(self.count_range.len())
            .enumerate()
        {
            let cols: &mut BitwiseOperationLookupCols<F> =
                row[..NUM_BITWISE_OP_LOOKUP_COLS].borrow_mut();
            cols.mult_range =
                F::from_u32(self.count_range[n].swap(0, std::sync::atomic::Ordering::SeqCst));
            cols.mult_xor =
                F::from_u32(self.count_xor[n].swap(0, std::sync::atomic::Ordering::SeqCst));
        }
        for (row, count) in rows.chunks_exact_mut(width).zip(&self.count_table) {
            row[NUM_BITWISE_OP_LOOKUP_COLS] =
                F::from_u32(count.swap(0, std::sync::atomic::Ordering::SeqCst));
        }
        RowMajorMatrix::new(rows, width)
    }

    fn idx(x: u32, y: u32) -> usize {
        (x * (1 << NUM_BITS) + y) as usize
    }
}

impl<R, SC: StarkGenericConfig, const NUM_BITS: usize> Chip<R, CpuBackend<SC>>
    for BitwiseOperationLookupChip<NUM_BITS>
{
    /// Generates trace and resets all internal counters to 0.
    fn generate_proving_ctx(&self, _: R) -> AirProvingContext<CpuBackend<SC>> {
        let trace = self.generate_trace::<Val<SC>>();
        AirProvingContext::simple_no_pis(Arc::new(trace))
    }
}

impl<const NUM_BITS: usize> ChipUsageGetter for BitwiseOperationLookupChip<NUM_BITS> {
    fn air_name(&self) -> String {
        get_air_name(&self.air)
    }
    fn constant_trace_height(&self) -> Option<usize> {
        Some(self.air.height())
    }
    fn current_trace_height(&self) -> usize {
        self.air.height()
    }
    fn trace_width(&self) -> usize {
        self.air.main_width()
    }
}

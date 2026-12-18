//! JALR adapter with a shadow stack for backward-edge control-flow integrity.
//!
//! The shadow stack lives in its own address space, [`RV32_SHADOW_STACK_AS`]. Word 0 of that
//! address space holds the current call depth; the return address pushed by the call that raised
//! the depth to `d` is stored in the word at pointer `4 * d`.
//!
//! A *call* is a JALR that links through `ra`; a *return* is a JALR that discards the link and
//! jumps through `ra`. Besides the register accesses of a plain JALR, a call or return row
//! performs two accesses to the shadow stack:
//!
//! - at `t + 2` it replaces the depth `d` by `d + 1` (call) or `d - 1` (return);
//! - at `t + 3` a call writes its return address to slot `d + 1`, and a return reads slot `d` and
//!   requires the value to be its jump destination.
//!
//! Both accesses go through the memory bus, so the depth a row starts from is the depth the
//! previous call or return left behind, and the value a return reads is the value most recently
//! written to that slot. The prover therefore has no freedom in which slot a row uses.
//!
//! The slot access of a call and of a return share one set of columns: a return is constrained
//! as a write that leaves the slot unchanged, which the memory bus does not distinguish from a
//! read.

use std::{
    borrow::{Borrow, BorrowMut},
    cell::Cell,
};

use openvm_circuit::{
    arch::{
        get_record_from_slice, AdapterAirContext, AdapterTraceExecutor, AdapterTraceFiller,
        BasicAdapterInterface, ExecutionBridge, ExecutionState, SignedImmInstruction, VmAdapterAir,
    },
    system::memory::{
        offline_checker::{
            MemoryBridge, MemoryReadAuxCols, MemoryReadAuxRecord, MemoryWriteAuxCols,
            MemoryWriteBytesAuxRecord,
        },
        online::TracingMemory,
        MemoryAddress, MemoryAuxColsFactory,
    },
};
use openvm_circuit_primitives::{
    bitwise_op_lookup::{BitwiseOperationLookupBus, SharedBitwiseOperationLookupChip},
    utils::not,
    AlignedBytesBorrow,
};
use openvm_circuit_primitives_derive::AlignedBorrow;
use openvm_instructions::{
    instruction::Instruction,
    program::DEFAULT_PC_STEP,
    riscv::{RV32_REGISTER_AS, RV32_SHADOW_STACK_AS, RV32_SHADOW_STACK_MAX_DEPTH},
};
use openvm_stark_backend::{
    interaction::InteractionBuilder,
    p3_air::{AirBuilder, BaseAir},
    p3_field::{Field, PrimeCharacteristicRing, PrimeField32},
};

use super::{RV32_CELL_BITS, RV32_REGISTER_NUM_LIMBS};
use crate::adapters::{abstract_compose, tracing_read, tracing_write};

/// Pointer of the `ra` register in the register address space.
const RA_PTR: u32 = RV32_REGISTER_NUM_LIMBS as u32;
/// Pointer of the word that holds the call depth in the shadow stack address space.
const DEPTH_PTR: u32 = 0;
/// Number of byte limbs of the call depth that can be non-zero.
const DEPTH_LIMBS: usize = 2;

const _: () = assert!(RV32_SHADOW_STACK_MAX_DEPTH < 1 << (DEPTH_LIMBS * RV32_CELL_BITS));

/// Pointer of the shadow stack slot written by the call that raises the depth to `depth`.
const fn slot_ptr(depth: u32) -> u32 {
    depth * RV32_REGISTER_NUM_LIMBS as u32
}

#[repr(C)]
#[derive(Debug, Clone, AlignedBorrow)]
pub struct Rv32JalrCfiAdapterCols<T> {
    pub from_state: ExecutionState<T>,
    pub rs1_ptr: T,
    pub rs1_aux_cols: MemoryReadAuxCols<T>,
    pub rd_ptr: T,
    pub rd_aux_cols: MemoryWriteAuxCols<T, RV32_REGISTER_NUM_LIMBS>,
    pub needs_write: T,

    /// 1 iff the instruction is a call: `rd` is written and is `ra`.
    pub is_call: T,
    /// Inverse of `rd_ptr - RA_PTR` when it is non-zero; zero otherwise.
    pub inv_rd_ra_diff: T,
    /// 1 iff the instruction is a return: `rd` is not written and `rs1` is `ra`.
    pub is_return: T,
    /// Inverse of `rs1_ptr - RA_PTR` when it is non-zero; zero otherwise.
    pub inv_rs1_ra_diff: T,

    /// Call depth after this instruction, as byte limbs. Zero on rows that are neither a call
    /// nor a return.
    pub ss_depth: [T; DEPTH_LIMBS],
    /// Auxiliary columns of the depth update. `prev_data` is the depth before this instruction.
    pub ss_depth_aux: MemoryWriteAuxCols<T, RV32_REGISTER_NUM_LIMBS>,

    /// Auxiliary columns of the slot access. `prev_data` is the content of the slot before this
    /// instruction; on a return it is the return address on top of the shadow stack.
    pub ss_slot_aux: MemoryWriteAuxCols<T, RV32_REGISTER_NUM_LIMBS>,
}

#[derive(Clone, Copy, Debug, derive_new::new)]
pub struct Rv32JalrCfiAdapterAir {
    pub(super) memory_bridge: MemoryBridge,
    pub(super) execution_bridge: ExecutionBridge,
    pub(super) bitwise_lookup_bus: BitwiseOperationLookupBus,
}

impl<F: Field> BaseAir<F> for Rv32JalrCfiAdapterAir {
    fn width(&self) -> usize {
        Rv32JalrCfiAdapterCols::<F>::width()
    }
}

impl<AB: InteractionBuilder> VmAdapterAir<AB> for Rv32JalrCfiAdapterAir {
    type Interface = BasicAdapterInterface<
        AB::Expr,
        SignedImmInstruction<AB::Expr>,
        1,
        1,
        RV32_REGISTER_NUM_LIMBS,
        RV32_REGISTER_NUM_LIMBS,
    >;

    fn eval(
        &self,
        builder: &mut AB,
        local: &[AB::Var],
        ctx: AdapterAirContext<AB::Expr, Self::Interface>,
    ) {
        let cols: &Rv32JalrCfiAdapterCols<AB::Var> = local.borrow();
        let is_valid = ctx.instruction.is_valid.clone();

        let timestamp: AB::Var = cols.from_state.timestamp;
        let mut timestamp_delta: usize = 0;
        let mut timestamp_pp = || {
            timestamp_delta += 1;
            timestamp + AB::Expr::from_usize(timestamp_delta - 1)
        };

        let write_count = cols.needs_write;

        builder.assert_bool(write_count);
        builder
            .when::<AB::Expr>(not(is_valid.clone()))
            .assert_zero(write_count);

        self.memory_bridge
            .read(
                MemoryAddress::new(AB::F::from_u32(RV32_REGISTER_AS), cols.rs1_ptr),
                ctx.reads[0].clone(),
                timestamp_pp(),
                &cols.rs1_aux_cols,
            )
            .eval(builder, is_valid.clone());

        self.memory_bridge
            .write(
                MemoryAddress::new(AB::F::from_u32(RV32_REGISTER_AS), cols.rd_ptr),
                ctx.writes[0].clone(),
                timestamp_pp(),
                &cols.rd_aux_cols,
            )
            .eval(builder, write_count);

        // `is_call = needs_write * [rd_ptr == RA_PTR]`. It is zero on padding rows because
        // `needs_write` is.
        let rd_ra_diff = cols.rd_ptr - AB::F::from_u32(RA_PTR);
        builder.assert_zero(cols.is_call * rd_ra_diff.clone());
        builder.assert_zero(cols.is_call * not::<AB::Expr>(cols.needs_write.into()));
        builder
            .when(cols.needs_write)
            .assert_one(cols.inv_rd_ra_diff * rd_ra_diff + cols.is_call);

        // `is_return = (is_valid - needs_write) * [rs1_ptr == RA_PTR]`, where the first factor
        // is 1 exactly on the rows of an instruction that does not write `rd`.
        let rs1_ra_diff = cols.rs1_ptr - AB::F::from_u32(RA_PTR);
        builder.assert_zero(cols.is_return * rs1_ra_diff.clone());
        builder.assert_zero(cols.is_return * cols.needs_write);
        builder
            .when::<AB::Expr>(not(is_valid.clone()))
            .assert_zero(cols.is_return);
        builder
            .when(is_valid.clone() - cols.needs_write)
            .assert_one(cols.inv_rs1_ra_diff * rs1_ra_diff + cols.is_return);

        let is_call = cols.is_call;
        let is_return = cols.is_return;
        let is_call_or_return = is_call + is_return;

        // Depth update. The limbs written here are range checked, and this is the only access
        // to the depth word, so the limbs read back as `prev_data` are bytes as well.
        let depth_before: AB::Expr =
            abstract_compose(cols.ss_depth_aux.prev_data().map(|x| x.into()));
        let depth_after: AB::Expr =
            cols.ss_depth[0] + cols.ss_depth[1] * AB::F::from_u32(1 << RV32_CELL_BITS);
        let mut depth_data = [
            AB::Expr::ZERO,
            AB::Expr::ZERO,
            AB::Expr::ZERO,
            AB::Expr::ZERO,
        ];
        depth_data[0] = cols.ss_depth[0].into();
        depth_data[1] = cols.ss_depth[1].into();

        self.memory_bridge
            .write(
                MemoryAddress::new(
                    AB::F::from_u32(RV32_SHADOW_STACK_AS),
                    AB::F::from_u32(DEPTH_PTR),
                ),
                depth_data,
                timestamp_pp(),
                &cols.ss_depth_aux,
            )
            .eval(builder, is_call_or_return.clone());
        self.bitwise_lookup_bus
            .send_range(cols.ss_depth[0], cols.ss_depth[1])
            .eval(builder, is_call_or_return.clone());

        // On rows that are neither a call nor a return, both depths are zero.
        builder.assert_eq(depth_after, depth_before.clone() + is_call - is_return);

        // Slot access. A call fills the slot of the new depth with its return address, which is
        // the value it writes to `rd`. A return accesses the slot of the depth it leaves and
        // writes back the value the slot holds.
        let slot_prev_data = cols.ss_slot_aux.prev_data().map(|x| x.into());
        let slot_data: [AB::Expr; RV32_REGISTER_NUM_LIMBS] = std::array::from_fn(|i| {
            is_call * ctx.writes[0][i].clone() + is_return * slot_prev_data[i].clone()
        });
        self.memory_bridge
            .write(
                MemoryAddress::new(
                    AB::F::from_u32(RV32_SHADOW_STACK_AS),
                    (depth_before + is_call) * AB::F::from_u32(slot_ptr(1)),
                ),
                slot_data,
                timestamp_pp(),
                &cols.ss_slot_aux,
            )
            .eval(builder, is_call_or_return);

        let to_pc = ctx
            .to_pc
            .unwrap_or(cols.from_state.pc + AB::F::from_u32(DEFAULT_PC_STEP));

        // A return goes to the address on top of the shadow stack.
        builder.when(is_return).assert_eq(
            to_pc.clone(),
            abstract_compose::<AB::Expr, AB::Expr>(slot_prev_data),
        );

        self.execution_bridge
            .execute(
                ctx.instruction.opcode,
                [
                    cols.rd_ptr.into(),
                    cols.rs1_ptr.into(),
                    ctx.instruction.immediate,
                    AB::Expr::from_u32(RV32_REGISTER_AS),
                    AB::Expr::ZERO,
                    write_count.into(),
                    ctx.instruction.imm_sign,
                ],
                cols.from_state,
                ExecutionState {
                    pc: to_pc,
                    timestamp: timestamp + AB::F::from_usize(timestamp_delta),
                },
            )
            .eval(builder, is_valid);
    }

    fn get_from_pc(&self, local: &[AB::Var]) -> AB::Var {
        let cols: &Rv32JalrCfiAdapterCols<_> = local.borrow();
        cols.from_state.pc
    }
}

#[repr(C)]
#[derive(AlignedBytesBorrow, Debug)]
pub struct Rv32JalrCfiAdapterRecord {
    pub from_pc: u32,
    pub from_timestamp: u32,
    pub rs1_ptr: u32,
    // Will use u32::MAX to indicate no write
    pub rd_ptr: u32,
    pub reads_aux: MemoryReadAuxRecord,
    pub writes_aux: MemoryWriteBytesAuxRecord<RV32_REGISTER_NUM_LIMBS>,

    /// Call depth after the instruction.
    pub ss_depth: u32,
    pub ss_is_call: bool,
    pub ss_is_return: bool,
    /// `prev_data` is the call depth before the instruction.
    pub ss_depth_aux: MemoryWriteBytesAuxRecord<RV32_REGISTER_NUM_LIMBS>,
    /// `prev_data` is the content of the accessed slot before the instruction.
    pub ss_slot_aux: MemoryWriteBytesAuxRecord<RV32_REGISTER_NUM_LIMBS>,
}

/// Executor of the JALR adapter with a shadow stack.
///
/// By default it panics as soon as a return does not match the shadow stack, since no proof can
/// be produced for such an execution. [`Self::without_runtime_check`] disables this and lets the
/// trace be generated anyway, to exercise the constraints directly.
#[derive(Clone)]
pub struct Rv32JalrCfiAdapterExecutor {
    cached_rs1_val: Cell<u32>,
    runtime_check: bool,
}

impl Rv32JalrCfiAdapterExecutor {
    pub fn new() -> Self {
        Self {
            cached_rs1_val: Cell::new(0),
            runtime_check: true,
        }
    }

    pub fn without_runtime_check(mut self) -> Self {
        self.runtime_check = false;
        self
    }
}

impl Default for Rv32JalrCfiAdapterExecutor {
    fn default() -> Self {
        Self::new()
    }
}

impl<F> AdapterTraceExecutor<F> for Rv32JalrCfiAdapterExecutor
where
    F: PrimeField32,
{
    const WIDTH: usize = size_of::<Rv32JalrCfiAdapterCols<u8>>();
    type ReadData = [u8; RV32_REGISTER_NUM_LIMBS];
    type WriteData = [u8; RV32_REGISTER_NUM_LIMBS];
    type RecordMut<'a> = &'a mut Rv32JalrCfiAdapterRecord;

    #[inline(always)]
    fn start(pc: u32, memory: &TracingMemory, record: &mut Self::RecordMut<'_>) {
        record.from_pc = pc;
        record.from_timestamp = memory.timestamp;
    }

    #[inline(always)]
    fn read(
        &self,
        memory: &mut TracingMemory,
        instruction: &Instruction<F>,
        record: &mut Self::RecordMut<'_>,
    ) -> Self::ReadData {
        let &Instruction { b, d, .. } = instruction;

        debug_assert_eq!(d.as_canonical_u32(), RV32_REGISTER_AS);

        record.rs1_ptr = b.as_canonical_u32();
        let data = tracing_read(
            memory,
            RV32_REGISTER_AS,
            b.as_canonical_u32(),
            &mut record.reads_aux.prev_timestamp,
        );
        self.cached_rs1_val.set(u32::from_le_bytes(data));
        data
    }

    #[inline(always)]
    fn write(
        &self,
        memory: &mut TracingMemory,
        instruction: &Instruction<F>,
        data: Self::WriteData,
        record: &mut Self::RecordMut<'_>,
    ) {
        let &Instruction {
            a,
            b,
            d,
            f: enabled,
            ..
        } = instruction;

        debug_assert_eq!(d.as_canonical_u32(), RV32_REGISTER_AS);

        if enabled.is_one() {
            record.rd_ptr = a.as_canonical_u32();
            tracing_write(
                memory,
                RV32_REGISTER_AS,
                a.as_canonical_u32(),
                data,
                &mut record.writes_aux.prev_timestamp,
                &mut record.writes_aux.prev_data,
            );
        } else {
            record.rd_ptr = u32::MAX;
            memory.increment_timestamp();
        }

        let is_call = enabled.is_one() && a.as_canonical_u32() == RA_PTR;
        let is_return = !enabled.is_one() && b.as_canonical_u32() == RA_PTR;
        record.ss_is_call = is_call;
        record.ss_is_return = is_return;

        if !is_call && !is_return {
            record.ss_depth = 0;
            memory.increment_timestamp_by(2);
            return;
        }

        // SAFETY: the shadow stack address space has `u8` cells and block size
        // `RV32_REGISTER_NUM_LIMBS`, and every pointer used below is a multiple of the block
        // size within the address space.
        let depth_before = u32::from_le_bytes(unsafe {
            memory
                .data()
                .read::<u8, RV32_REGISTER_NUM_LIMBS>(RV32_SHADOW_STACK_AS, DEPTH_PTR)
        });
        let depth_after = if is_call {
            assert!(
                depth_before < RV32_SHADOW_STACK_MAX_DEPTH,
                "Shadow stack overflow: call depth exceeds {RV32_SHADOW_STACK_MAX_DEPTH}"
            );
            depth_before + 1
        } else {
            if self.runtime_check {
                assert!(
                    depth_before > 0,
                    "Shadow stack underflow: return with depth=0"
                );
            }
            // Without the runtime check an underflow wraps around within the depth limbs.
            depth_before.wrapping_sub(1) & ((1 << (DEPTH_LIMBS * RV32_CELL_BITS)) - 1)
        };
        record.ss_depth = depth_after;

        let (prev_timestamp, prev_data) = unsafe {
            memory.write::<u8, RV32_REGISTER_NUM_LIMBS, RV32_REGISTER_NUM_LIMBS>(
                RV32_SHADOW_STACK_AS,
                DEPTH_PTR,
                depth_after.to_le_bytes(),
            )
        };
        record.ss_depth_aux.prev_timestamp = prev_timestamp;
        record.ss_depth_aux.prev_data = prev_data;

        // A call writes `data`, its return address `from_pc + DEFAULT_PC_STEP`, to the slot of the
        // new depth. A return leaves the slot of the old depth as it is.
        let (ptr, slot_data) = if is_call {
            (slot_ptr(depth_after), data)
        } else {
            let ptr = slot_ptr(depth_before);
            let ret_addr = unsafe {
                memory
                    .data()
                    .read::<u8, RV32_REGISTER_NUM_LIMBS>(RV32_SHADOW_STACK_AS, ptr)
            };
            (ptr, ret_addr)
        };
        let (prev_timestamp, prev_data) = unsafe {
            memory.write::<u8, RV32_REGISTER_NUM_LIMBS, RV32_REGISTER_NUM_LIMBS>(
                RV32_SHADOW_STACK_AS,
                ptr,
                slot_data,
            )
        };
        record.ss_slot_aux.prev_timestamp = prev_timestamp;
        record.ss_slot_aux.prev_data = prev_data;

        if is_return && self.runtime_check {
            let expected_pc = u32::from_le_bytes(prev_data);
            let imm_extended =
                instruction.c.as_canonical_u32() + instruction.g.as_canonical_u32() * 0xffff0000;
            let actual_to_pc = self.cached_rs1_val.get().wrapping_add(imm_extended) & !1;
            assert_eq!(
                expected_pc, actual_to_pc,
                "Shadow stack violation: return address mismatch \
                 (expected {expected_pc:#x}, got {actual_to_pc:#x})"
            );
        }
    }
}

#[derive(Clone, derive_new::new)]
pub struct Rv32JalrCfiAdapterFiller {
    bitwise_lookup_chip: SharedBitwiseOperationLookupChip<RV32_CELL_BITS>,
}

impl<F: PrimeField32> AdapterTraceFiller<F> for Rv32JalrCfiAdapterFiller {
    const WIDTH: usize = size_of::<Rv32JalrCfiAdapterCols<u8>>();

    #[inline(always)]
    fn fill_trace_row(&self, mem_helper: &MemoryAuxColsFactory<F>, mut adapter_row: &mut [F]) {
        // SAFETY:
        // - caller ensures `adapter_row` contains a valid record representation that was
        //   previously written by the executor
        // - get_record_from_slice correctly interprets the bytes as Rv32JalrCfiAdapterRecord
        let record: &Rv32JalrCfiAdapterRecord =
            unsafe { get_record_from_slice(&mut adapter_row, ()) };
        let adapter_row: &mut Rv32JalrCfiAdapterCols<F> = adapter_row.borrow_mut();

        // The record shares its memory with the first columns of the row. Every field is copied
        // out before any column is written, and every column is written below.
        let from_pc = record.from_pc;
        let from_timestamp = record.from_timestamp;
        let rs1_ptr = record.rs1_ptr;
        let rd_ptr = record.rd_ptr;
        let reads_prev_timestamp = record.reads_aux.prev_timestamp;
        let writes_prev_timestamp = record.writes_aux.prev_timestamp;
        let writes_prev_data = record.writes_aux.prev_data;
        let ss_depth = record.ss_depth;
        let ss_is_call = record.ss_is_call;
        let ss_is_return = record.ss_is_return;
        let ss_depth_prev_timestamp = record.ss_depth_aux.prev_timestamp;
        let ss_depth_prev_data = record.ss_depth_aux.prev_data;
        let ss_slot_prev_timestamp = record.ss_slot_aux.prev_timestamp;
        let ss_slot_prev_data = record.ss_slot_aux.prev_data;

        let zero_limbs = [F::ZERO; RV32_REGISTER_NUM_LIMBS];

        if ss_is_call || ss_is_return {
            adapter_row
                .ss_slot_aux
                .set_prev_data(ss_slot_prev_data.map(F::from_u8));
            mem_helper.fill(
                ss_slot_prev_timestamp,
                from_timestamp + 3,
                adapter_row.ss_slot_aux.as_mut(),
            );
        } else {
            adapter_row.ss_slot_aux.set_prev_data(zero_limbs);
            mem_helper.fill_zero(adapter_row.ss_slot_aux.as_mut());
        }

        if ss_is_call || ss_is_return {
            let depth_limbs = ss_depth.to_le_bytes();
            self.bitwise_lookup_chip
                .request_range(depth_limbs[0] as u32, depth_limbs[1] as u32);
            adapter_row
                .ss_depth_aux
                .set_prev_data(ss_depth_prev_data.map(F::from_u8));
            mem_helper.fill(
                ss_depth_prev_timestamp,
                from_timestamp + 2,
                adapter_row.ss_depth_aux.as_mut(),
            );
            adapter_row.ss_depth = [depth_limbs[0], depth_limbs[1]].map(F::from_u8);
        } else {
            adapter_row.ss_depth_aux.set_prev_data(zero_limbs);
            mem_helper.fill_zero(adapter_row.ss_depth_aux.as_mut());
            adapter_row.ss_depth = [F::ZERO; DEPTH_LIMBS];
        }

        // When rd is not written, the `rd_ptr` column is 0.
        let rd_ptr_col = if rd_ptr == u32::MAX { 0 } else { rd_ptr };
        let inv_ra_diff = |ptr: u32| {
            if ptr == RA_PTR {
                F::ZERO
            } else {
                (F::from_u32(ptr) - F::from_u32(RA_PTR)).inverse()
            }
        };
        adapter_row.inv_rs1_ra_diff = inv_ra_diff(rs1_ptr);
        adapter_row.is_return = F::from_bool(ss_is_return);
        adapter_row.inv_rd_ra_diff = inv_ra_diff(rd_ptr_col);
        adapter_row.is_call = F::from_bool(ss_is_call);

        adapter_row.needs_write = F::from_bool(rd_ptr != u32::MAX);

        if rd_ptr != u32::MAX {
            adapter_row
                .rd_aux_cols
                .set_prev_data(writes_prev_data.map(F::from_u8));
            mem_helper.fill(
                writes_prev_timestamp,
                from_timestamp + 1,
                adapter_row.rd_aux_cols.as_mut(),
            );
        } else {
            adapter_row.rd_aux_cols.set_prev_data(zero_limbs);
            mem_helper.fill_zero(adapter_row.rd_aux_cols.as_mut());
        }
        adapter_row.rd_ptr = F::from_u32(rd_ptr_col);

        mem_helper.fill(
            reads_prev_timestamp,
            from_timestamp,
            adapter_row.rs1_aux_cols.as_mut(),
        );
        adapter_row.rs1_ptr = F::from_u32(rs1_ptr);
        adapter_row.from_state.timestamp = F::from_u32(from_timestamp);
        adapter_row.from_state.pc = F::from_u32(from_pc);
    }
}

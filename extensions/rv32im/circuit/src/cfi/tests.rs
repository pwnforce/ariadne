use std::{borrow::BorrowMut, sync::Arc};

use openvm_circuit::arch::testing::{
    TestBuilder, TestChipHarness, VmChipTestBuilder, BITWISE_OP_LOOKUP_BUS,
};
use openvm_circuit_primitives::bitwise_op_lookup::{
    BitwiseOperationLookupAir, BitwiseOperationLookupBus, BitwiseOperationLookupChip,
    SharedBitwiseOperationLookupChip,
};
use openvm_instructions::{instruction::Instruction, LocalOpcode};
use openvm_rv32im_transpiler::Rv32JalrOpcode::JALR;
use openvm_stark_backend::{
    p3_air::BaseAir,
    p3_field::{PrimeCharacteristicRing, PrimeField32},
    p3_matrix::{dense::RowMajorMatrix, Matrix},
    prover::types::AirProvingContext,
    utils::disable_debug_builder,
    verifier::VerificationError,
};
use openvm_stark_sdk::p3_baby_bear::BabyBear;

use crate::{
    adapters::{
        Rv32JalrAdapterAir, Rv32JalrAdapterExecutor, Rv32JalrAdapterFiller, Rv32JalrCfiAdapterAir,
        Rv32JalrCfiAdapterCols, Rv32JalrCfiAdapterExecutor, Rv32JalrCfiAdapterFiller,
        RV32_CELL_BITS, RV32_REGISTER_NUM_LIMBS,
    },
    cfi::{CfiBus, CfiEdgeSet, CfiTableAir, CfiTableChip, CfiViolation, SharedCfiTableChip},
    jalr::{Rv32JalrCfiAir, Rv32JalrCfiChip, Rv32JalrChip, Rv32JalrExecutor},
    Rv32JalrAir, Rv32JalrCoreAir, Rv32JalrFiller,
};

type F = BabyBear;
type Harness = TestChipHarness<F, Rv32JalrExecutor, Rv32JalrAir, Rv32JalrChip<F>>;
type Bitwise = (
    BitwiseOperationLookupAir<RV32_CELL_BITS>,
    SharedBitwiseOperationLookupChip<RV32_CELL_BITS>,
);

const CFI_BUS_INDEX: u16 = 20;

const SITE_PC: u32 = 0x100;
const OTHER_SITE_PC: u32 = 0x200;
const THIRD_SITE_PC: u32 = 0x300;
const TARGET_PC: u32 = 0x400;
const OTHER_TARGET_PC: u32 = 0x800;

/// Register pointers of x1 (`ra`), x2 and x5.
const RA: usize = 4;
const X2: usize = 8;
const X5: usize = 20;

fn into_limbs(x: u32) -> [u32; RV32_REGISTER_NUM_LIMBS] {
    x.to_le_bytes().map(u32::from)
}

/// Edge table for `edges`, together with the bitwise lookup table whose trace holds it.
fn edge_table(edges: &[(u32, u32)]) -> (SharedCfiTableChip, Bitwise) {
    let air = CfiTableAir::new(
        CfiBus::new(CFI_BUS_INDEX),
        Arc::new(CfiEdgeSet::new(edges.iter().copied())),
    );
    let bitwise_chip = Arc::new(BitwiseOperationLookupChip::from_air(
        air.host_air(BitwiseOperationLookupBus::new(BITWISE_OP_LOOKUP_BUS)),
    ));
    let table = CfiTableChip::new(air, bitwise_chip.clone());
    (table, (bitwise_chip.air.clone(), bitwise_chip))
}

// ---------------------------------------------------------------------------------------------
// Forward edges
// ---------------------------------------------------------------------------------------------

/// JALR chip whose AIR looks every edge up on the CFI bus. `runtime_check` selects whether the
/// executor also refuses edges outside `table`.
fn make_cfi_harness(
    tester: &mut VmChipTestBuilder<F>,
    table: &SharedCfiTableChip,
    bitwise_chip: &SharedBitwiseOperationLookupChip<RV32_CELL_BITS>,
    runtime_check: bool,
) -> Harness {
    let range_chip = tester.range_checker().clone();

    let air = Rv32JalrAir::new(
        Rv32JalrAdapterAir::new(tester.memory_bridge(), tester.execution_bridge()),
        Rv32JalrCoreAir::new(bitwise_chip.bus(), range_chip.bus()).with_cfi(table.bus()),
    );

    let mut executor = Rv32JalrExecutor::new(Rv32JalrAdapterExecutor);
    if runtime_check {
        executor = executor.with_cfi(table.edges().clone());
    }

    let chip = Rv32JalrChip::<F>::new(
        Rv32JalrFiller::new(
            Rv32JalrAdapterFiller::new(),
            bitwise_chip.clone(),
            range_chip,
        )
        .with_cfi(table.clone()),
        tester.memory_helper(),
    );

    Harness::with_capacity(executor, air, chip, 64)
}

/// Executes `jalr x5, x2, 0` at `from_pc` with `x2 = target_pc`.
fn execute_jalr_to(
    tester: &mut VmChipTestBuilder<F>,
    harness: &mut Harness,
    from_pc: u32,
    target_pc: u32,
) {
    tester.write(1, X2, into_limbs(target_pc).map(F::from_u32));
    tester.execute_with_pc(
        &mut harness.executor,
        &mut harness.arena,
        &Instruction::from_usize(JALR.global_opcode(), [X5, X2, 0, 1, 0, 1, 0]),
        from_pc,
    );
    assert_eq!(tester.last_to_pc().as_canonical_u32(), target_pc & !1);
}

/// Proves the execution of the given JALR jumps against the edge set `edges`, without the
/// runtime check.
fn prove_jumps(edges: &[(u32, u32)], jumps: &[(u32, u32)]) -> Result<(), VerificationError> {
    let (table, bitwise) = edge_table(edges);
    let mut tester = VmChipTestBuilder::default();
    let mut harness = make_cfi_harness(&mut tester, &table, &bitwise.1, false);
    for &(from_pc, to_pc) in jumps {
        execute_jalr_to(&mut tester, &mut harness, from_pc, to_pc);
    }
    tester
        .build()
        .load(harness)
        .load_periphery(bitwise)
        .finalize()
        .simple_test()
        .map(|_| ())
}

#[test]
fn test_cfi_edge_set_groups_sites_by_destinations() {
    let edges = [
        (SITE_PC, TARGET_PC),
        (SITE_PC, OTHER_TARGET_PC),
        (OTHER_SITE_PC, OTHER_TARGET_PC),
        (OTHER_SITE_PC, TARGET_PC),
        (THIRD_SITE_PC, TARGET_PC),
    ];
    let set = CfiEdgeSet::new(edges);

    // The first two sites have the same destinations and share a class.
    assert_eq!(set.len(), 5);
    assert_eq!(set.num_classes(), 2);
    assert_eq!(set.num_rows(), 3 + 2 + 1);
    assert_eq!(
        set.site(SITE_PC).unwrap().1,
        set.site(OTHER_SITE_PC).unwrap().1
    );
    assert_ne!(
        set.site(SITE_PC).unwrap().1,
        set.site(THIRD_SITE_PC).unwrap().1
    );

    // The stored relations describe exactly the given edges.
    let mut sorted = edges.to_vec();
    sorted.sort_unstable();
    assert_eq!(set.iter().collect::<Vec<_>>(), sorted);
    assert!(set.contains(OTHER_SITE_PC, TARGET_PC));
    assert!(!set.contains(THIRD_SITE_PC, OTHER_TARGET_PC));
    assert!(!set.contains(TARGET_PC, TARGET_PC));
}

#[test]
fn test_cfi_edge_set_lookup() {
    let (table, (bitwise_air, bitwise_chip)) =
        edge_table(&[(SITE_PC, TARGET_PC), (OTHER_SITE_PC, OTHER_TARGET_PC)]);

    table
        .check_and_record(SITE_PC, TARGET_PC)
        .expect("edge of the set must be accepted");

    // Both addresses occur in the set, but not as a pair.
    let CfiViolation { from_pc, to_pc } = table
        .check_and_record(SITE_PC, OTHER_TARGET_PC)
        .expect_err("pair outside the set must be rejected");
    assert_eq!((from_pc, to_pc), (SITE_PC, OTHER_TARGET_PC));

    // The multiplicities are the last column of the trace of the bitwise lookup table. The
    // accepted edge is counted on the row of its site and on the row of its destination.
    let trace = bitwise_chip.generate_trace::<F>();
    let count_col = bitwise_air.main_width() - 1;
    let count = |row| trace.get(row, count_col).unwrap().as_canonical_u32();
    let taken = table.edges().rows_of(SITE_PC, TARGET_PC).unwrap();
    let other = table
        .edges()
        .rows_of(OTHER_SITE_PC, OTHER_TARGET_PC)
        .unwrap();
    assert_eq!((count(taken.0), count(taken.1)), (1, 1));
    assert_eq!((count(other.0), count(other.1)), (0, 0));
}

#[test]
fn test_cfi_runtime_blocks_hijacking() {
    let (table, bitwise) = edge_table(&[(SITE_PC, TARGET_PC)]);
    let mut tester = VmChipTestBuilder::default();
    let mut harness = make_cfi_harness(&mut tester, &table, &bitwise.1, true);

    tester.write(1, X2, into_limbs(OTHER_TARGET_PC).map(F::from_u32));
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        tester.execute_with_pc(
            &mut harness.executor,
            &mut harness.arena,
            &Instruction::from_usize(JALR.global_opcode(), [X5, X2, 0, 1, 0, 1, 0]),
            SITE_PC,
        );
    }));
    assert!(result.is_err(), "the executor must stop at the violation");
}

#[test]
fn test_cfi_proves_valid_execution() {
    prove_jumps(
        &[
            (SITE_PC, TARGET_PC),
            (SITE_PC, OTHER_TARGET_PC),
            (OTHER_SITE_PC, TARGET_PC),
        ],
        &[
            (SITE_PC, TARGET_PC),
            (OTHER_SITE_PC, TARGET_PC),
            (SITE_PC, TARGET_PC),
            (SITE_PC, OTHER_TARGET_PC),
        ],
    )
    .expect("an execution that stays on the edge set must verify");
}

#[test]
fn test_cfi_zk_blocks_control_flow_hijack() {
    disable_debug_builder();
    assert_eq!(
        prove_jumps(&[(SITE_PC, TARGET_PC)], &[(SITE_PC, OTHER_TARGET_PC)]).err(),
        Some(VerificationError::ChallengePhaseError),
        "a jump to a destination outside the edge set must not verify"
    );
}

/// The policy is a set of pairs: a destination that is valid for one site is not valid for
/// another site.
#[test]
fn test_cfi_zk_blocks_valid_target_from_wrong_site() {
    disable_debug_builder();
    assert_eq!(
        prove_jumps(
            &[(SITE_PC, TARGET_PC), (OTHER_SITE_PC, OTHER_TARGET_PC)],
            &[(SITE_PC, OTHER_TARGET_PC)]
        )
        .err(),
        Some(VerificationError::ChallengePhaseError),
        "a pair assembled from two different edges must not verify"
    );
}

/// The target class of a JALR row is a witness. A prover that claims the class of another site,
/// whose destinations include the one it jumped to, leaves the lookup of its own site unanswered.
#[test]
fn test_cfi_zk_blocks_class_of_other_site() {
    let (table, (bitwise_air, bitwise_chip)) =
        edge_table(&[(SITE_PC, TARGET_PC), (OTHER_SITE_PC, OTHER_TARGET_PC)]);
    let (site_row, _) = table.edges().site(SITE_PC).unwrap();
    let (_, other_class) = table.edges().site(OTHER_SITE_PC).unwrap();
    let target_row = table.edges().target(other_class, OTHER_TARGET_PC).unwrap();

    let mut tester = VmChipTestBuilder::default();
    let mut harness = make_cfi_harness(&mut tester, &table, &bitwise_chip, false);
    execute_jalr_to(&mut tester, &mut harness, SITE_PC, OTHER_TARGET_PC);

    disable_debug_builder();
    // The class is the last column of the JALR row.
    let forge_class = |trace: &mut RowMajorMatrix<F>| {
        let width = trace.width();
        trace.values[width - 1] = F::from_u32(other_class);
    };
    let mut tester = tester.build().load_and_prank_trace(harness, forge_class);
    // The destination is counted under the claimed class, so that lookup is answered.
    let mut trace = bitwise_chip.generate_trace::<F>();
    let width = bitwise_air.main_width();
    trace.values[site_row * width + width - 1] = F::ZERO;
    trace.values[target_row * width + width - 1] = F::ONE;
    tester.air_ctxs.push((
        Arc::new(bitwise_air),
        AirProvingContext::simple_no_pis(Arc::new(trace)),
    ));
    assert_eq!(
        tester.finalize().simple_test().err(),
        Some(VerificationError::ChallengePhaseError)
    );
}

/// An edge set with more rows than the bitwise lookup table extends that trace.
#[test]
fn test_cfi_proves_edge_beyond_bitwise_table() {
    let num_rows = 1u32 << (2 * RV32_CELL_BITS);
    let edges: Vec<_> = (0..num_rows + 10).map(|i| (SITE_PC, 4 * (i + 1))).collect();
    let last = *edges.last().unwrap();

    let (table, (bitwise_air, _)) = edge_table(&edges);
    assert_eq!(bitwise_air.height(), 2 * num_rows as usize);
    assert!(table.edges().rows_of(last.0, last.1).unwrap().1 >= num_rows as usize);

    prove_jumps(&edges, &[edges[0], last])
        .expect("an edge stored beyond the bitwise table must verify");
}

/// The prover cannot add an edge to the table: the rows are preprocessed, and a row that holds
/// no key cannot carry a multiplicity.
#[test]
fn test_cfi_zk_blocks_multiplicity_on_padding_row() {
    // Every row after the rows of the edge set holds the key (0, 0), which is not part of it.
    let (table, (bitwise_air, bitwise_chip)) = edge_table(&[
        (SITE_PC, TARGET_PC),
        (SITE_PC, OTHER_TARGET_PC),
        (OTHER_SITE_PC, TARGET_PC),
    ]);

    let mut tester = VmChipTestBuilder::default();
    let mut harness = make_cfi_harness(&mut tester, &table, &bitwise_chip, false);
    execute_jalr_to(&mut tester, &mut harness, SITE_PC, TARGET_PC);

    disable_debug_builder();
    let mut tester = tester.build().load(harness);
    let mut trace = bitwise_chip.generate_trace::<F>();
    let width = bitwise_air.main_width();
    trace.values[table.edges().num_rows() * width + width - 1] = F::ONE;
    tester.air_ctxs.push((
        Arc::new(bitwise_air),
        AirProvingContext::simple_no_pis(Arc::new(trace)),
    ));
    assert_eq!(
        tester.finalize().simple_test().err(),
        Some(VerificationError::OodEvaluationMismatch)
    );
}

// ---------------------------------------------------------------------------------------------
// Backward edges
// ---------------------------------------------------------------------------------------------

type SsHarness = TestChipHarness<
    F,
    Rv32JalrExecutor<Rv32JalrCfiAdapterExecutor>,
    Rv32JalrCfiAir,
    Rv32JalrCfiChip<F>,
>;

fn make_ss_harness(tester: &mut VmChipTestBuilder<F>, runtime_check: bool) -> (SsHarness, Bitwise) {
    let bitwise_bus = BitwiseOperationLookupBus::new(BITWISE_OP_LOOKUP_BUS);
    let bitwise_chip = Arc::new(BitwiseOperationLookupChip::<RV32_CELL_BITS>::new(
        bitwise_bus,
    ));
    let range_chip = tester.range_checker().clone();

    let air = Rv32JalrCfiAir::new(
        Rv32JalrCfiAdapterAir::new(
            tester.memory_bridge(),
            tester.execution_bridge(),
            bitwise_bus,
        ),
        Rv32JalrCoreAir::new(bitwise_chip.bus(), range_chip.bus()),
    );

    let mut adapter = Rv32JalrCfiAdapterExecutor::new();
    if !runtime_check {
        adapter = adapter.without_runtime_check();
    }
    let executor = Rv32JalrExecutor::new(adapter);

    let chip = Rv32JalrCfiChip::<F>::new(
        Rv32JalrFiller::new(
            Rv32JalrCfiAdapterFiller::new(bitwise_chip.clone()),
            bitwise_chip.clone(),
            range_chip,
        ),
        tester.memory_helper(),
    );

    let harness = SsHarness::with_capacity(executor, air, chip, 64);
    (harness, (bitwise_chip.air.clone(), bitwise_chip))
}

/// Executes `jalr ra, x2, 0` at `from_pc` with `x2 = target_pc`.
fn execute_ss_call(
    tester: &mut VmChipTestBuilder<F>,
    harness: &mut SsHarness,
    from_pc: u32,
    target_pc: u32,
) {
    tester.write(1, X2, into_limbs(target_pc).map(F::from_u32));
    tester.execute_with_pc(
        &mut harness.executor,
        &mut harness.arena,
        &Instruction::from_usize(JALR.global_opcode(), [RA, X2, 0, 1, 0, 1, 0]),
        from_pc,
    );
}

/// Executes `jalr x0, ra, 0` at `from_pc` with `ra = return_addr`.
fn execute_ss_return(
    tester: &mut VmChipTestBuilder<F>,
    harness: &mut SsHarness,
    from_pc: u32,
    return_addr: u32,
) {
    tester.write(1, RA, into_limbs(return_addr).map(F::from_u32));
    tester.execute_with_pc(
        &mut harness.executor,
        &mut harness.arena,
        &Instruction::from_usize(JALR.global_opcode(), [0, RA, 0, 1, 0, 0, 0]),
        from_pc,
    );
}

/// Executes `jalr x5, x2, 0`, which is neither a call nor a return.
fn execute_ss_jump(
    tester: &mut VmChipTestBuilder<F>,
    harness: &mut SsHarness,
    from_pc: u32,
    target_pc: u32,
) {
    tester.write(1, X2, into_limbs(target_pc).map(F::from_u32));
    tester.execute_with_pc(
        &mut harness.executor,
        &mut harness.arena,
        &Instruction::from_usize(JALR.global_opcode(), [X5, X2, 0, 1, 0, 1, 0]),
        from_pc,
    );
}

#[test]
#[should_panic(expected = "Shadow stack violation")]
fn test_shadow_stack_runtime_catches_mismatch() {
    let mut tester = VmChipTestBuilder::default();
    let (mut harness, _bitwise) = make_ss_harness(&mut tester, true);

    execute_ss_call(&mut tester, &mut harness, 0x100, 0x1000);
    execute_ss_return(&mut tester, &mut harness, 0x1000, 0x200);
}

#[test]
#[should_panic(expected = "Shadow stack underflow")]
fn test_shadow_stack_runtime_catches_underflow() {
    let mut tester = VmChipTestBuilder::default();
    let (mut harness, _bitwise) = make_ss_harness(&mut tester, true);

    execute_ss_return(&mut tester, &mut harness, 0x100, 0x200);
}

#[test]
fn test_shadow_stack_proves_nested_calls() {
    let mut tester = VmChipTestBuilder::default();
    let (mut harness, bitwise) = make_ss_harness(&mut tester, true);

    execute_ss_call(&mut tester, &mut harness, 0x100, 0x1000);
    execute_ss_jump(&mut tester, &mut harness, 0x1000, 0x1100);
    execute_ss_call(&mut tester, &mut harness, 0x1100, 0x2000);
    execute_ss_return(&mut tester, &mut harness, 0x2000, 0x1104);
    // The slot of depth 2 is reused by the next call at that depth.
    execute_ss_call(&mut tester, &mut harness, 0x1104, 0x3000);
    execute_ss_return(&mut tester, &mut harness, 0x3000, 0x1108);
    execute_ss_return(&mut tester, &mut harness, 0x1108, 0x104);

    tester
        .build()
        .load(harness)
        .load_periphery(bitwise)
        .finalize()
        .simple_test()
        .expect("matched calls and returns must verify");
}

/// A return to an address other than the one its call pushed. The trace is otherwise honest, so
/// the row reads the pushed address from the shadow stack and the equality with the jump
/// destination fails.
#[test]
fn test_shadow_stack_zk_rejects_forged_return() {
    let mut tester = VmChipTestBuilder::default();
    let (mut harness, bitwise) = make_ss_harness(&mut tester, false);

    execute_ss_call(&mut tester, &mut harness, 0x100, 0x1000);
    execute_ss_return(&mut tester, &mut harness, 0x1000, 0x200);

    disable_debug_builder();
    tester
        .build()
        .load(harness)
        .load_periphery(bitwise)
        .finalize()
        .simple_test_with_expected_error(VerificationError::OodEvaluationMismatch);
}

/// A return with an empty shadow stack. The depth cannot go from 0 to a value whose limbs are
/// bytes.
#[test]
fn test_shadow_stack_zk_rejects_underflow() {
    let mut tester = VmChipTestBuilder::default();
    let (mut harness, bitwise) = make_ss_harness(&mut tester, false);

    execute_ss_return(&mut tester, &mut harness, 0x100, 0x200);

    disable_debug_builder();
    tester
        .build()
        .load(harness)
        .load_periphery(bitwise)
        .finalize()
        .simple_test_with_expected_error(VerificationError::OodEvaluationMismatch);
}

/// A return that skips a frame by claiming a smaller depth than the one in memory.
///
/// After two nested calls the inner function returns to the return address of the outer call.
/// The return row is rewritten to claim that the depth was 1, so that it is consistent with the
/// outer return address on its own: every constraint local to the row holds. The depth and the
/// slot it claims to have read do not match the memory log, which the memory bus rejects.
#[test]
fn test_shadow_stack_zk_rejects_depth_forgery() {
    let mut tester = VmChipTestBuilder::default();
    let (mut harness, bitwise) = make_ss_harness(&mut tester, false);

    execute_ss_call(&mut tester, &mut harness, 0x100, 0x1000);
    execute_ss_call(&mut tester, &mut harness, 0x1000, 0x2000);
    execute_ss_return(&mut tester, &mut harness, 0x2000, 0x104);

    let adapter_width = BaseAir::<F>::width(&harness.air.adapter);
    let modify_trace = |trace: &mut RowMajorMatrix<F>| {
        let mut row = trace.row_slice(2).unwrap().to_vec();
        let cols: &mut Rv32JalrCfiAdapterCols<F> = row[..adapter_width].borrow_mut();
        cols.ss_depth_aux
            .set_prev_data([F::ONE, F::ZERO, F::ZERO, F::ZERO]);
        cols.ss_depth = [F::ZERO, F::ZERO];
        cols.ss_slot_aux
            .set_prev_data(into_limbs(0x104).map(F::from_u32));
        let width = trace.width();
        trace.values[2 * width..3 * width].copy_from_slice(&row);
    };

    disable_debug_builder();
    tester
        .build()
        .load_and_prank_trace(harness, modify_trace)
        .load_periphery(bitwise)
        .finalize()
        .simple_test_with_expected_error(VerificationError::ChallengePhaseError);
}

/// Proves a single JALR that is neither a call nor a return, after `forge` has rewritten the
/// adapter columns of its row, and expects a constraint failure.
fn expect_rejected_skip(
    instruction: Instruction<F>,
    forge: impl Fn(&mut Rv32JalrCfiAdapterCols<F>) + Send + Sync,
) {
    let mut tester = VmChipTestBuilder::default();
    let (mut harness, bitwise) = make_ss_harness(&mut tester, false);
    tester.write(1, X2, into_limbs(0x1000).map(F::from_u32));
    tester.execute_with_pc(
        &mut harness.executor,
        &mut harness.arena,
        &instruction,
        0x100,
    );

    let adapter_width = BaseAir::<F>::width(&harness.air.adapter);
    let modify_trace = |trace: &mut RowMajorMatrix<F>| {
        let mut row = trace.row_slice(0).unwrap().to_vec();
        forge(row[..adapter_width].borrow_mut());
        let width = trace.width();
        trace.values[..width].copy_from_slice(&row);
    };

    disable_debug_builder();
    tester
        .build()
        .load_and_prank_trace(harness, modify_trace)
        .load_periphery(bitwise)
        .finalize()
        .simple_test_with_expected_error(VerificationError::OodEvaluationMismatch);
}

/// A row that writes `rd` skips the shadow stack only if it shows that `rd` is not `ra`.
#[test]
fn test_shadow_stack_zk_rejects_unjustified_non_call() {
    // jalr x5, x2, 0
    expect_rejected_skip(
        Instruction::from_usize(JALR.global_opcode(), [X5, X2, 0, 1, 0, 1, 0]),
        |cols| cols.inv_rd_ra_diff = F::ZERO,
    );
}

/// A row that does not write `rd` skips the shadow stack only if it shows that `rs1` is not
/// `ra`.
#[test]
fn test_shadow_stack_zk_rejects_unjustified_non_return() {
    // jalr x0, x2, 0
    expect_rejected_skip(
        Instruction::from_usize(JALR.global_opcode(), [0, X2, 0, 1, 0, 0, 0]),
        |cols| cols.inv_rs1_ra_diff = F::ZERO,
    );
}

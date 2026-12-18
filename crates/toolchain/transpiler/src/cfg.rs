//! Static control-flow policy extraction for RV32 guest executables.
//!
//! `JALR` is the only RISC-V instruction whose destination is not fixed by the instruction
//! encoding. This module computes, for every `JALR` site in an ELF, the set of destinations the
//! program's control-flow graph allows, and returns the result as a set of `(from_pc, to_pc)`
//! edges.
//!
//! Each `JALR` site falls into one of four classes:
//!
//! - **Direct**: the site is the second half of an `AUIPC`/`LUI` + `JALR` pair, so its destination
//!   is a constant. The site gets exactly one edge.
//! - **Return** (`jalr x0, ra`): the destinations are the return sites of every call that can
//!   reach the enclosing function, including calls that reach it through a chain of tail calls.
//! - **Indirect call** (`rd != x0`, destination not constant): the destinations are the entries
//!   of all address-taken functions.
//! - **Indirect jump** (`rd == x0`, `rs1 != ra`): the destinations are the address-taken code
//!   addresses inside the enclosing function (jump-table targets) and the entries of all
//!   address-taken functions (indirect tail calls). If the jump goes through `t0`, the alternate
//!   link register of the RISC-V calling convention, it may also be the return of an outlined
//!   function, and the destinations of a return are added.
//!
//! A code address is *address-taken* if it occurs as a word in the loaded image or is
//! materialised by an `AUIPC`/`LUI` + `ADDI` sequence. Function boundaries come from the ELF
//! symbol table; direct call targets are added as entries so that the analysis also works on
//! binaries without symbols, with a coarser result.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::elf::Elf;

const OPCODE_LUI: u32 = 0x37;
const OPCODE_AUIPC: u32 = 0x17;
const OPCODE_JAL: u32 = 0x6f;
const OPCODE_JALR: u32 = 0x67;
const OPCODE_BRANCH: u32 = 0x63;
const OPCODE_STORE: u32 = 0x23;
const OPCODE_OP_IMM: u32 = 0x13;

const REG_ZERO: u32 = 0;
const REG_RA: u32 = 1;
/// The alternate link register. Compiler-outlined functions are called and return through it.
const REG_T0: u32 = 5;

/// How far past an `AUIPC`/`LUI` the analysis looks for the instruction that completes the
/// address, in instructions.
const MATERIALIZE_WINDOW: usize = 64;

/// The control-flow policy of a guest executable.
#[derive(Clone, Debug, Default)]
pub struct CfiPolicy {
    /// Allowed `(from_pc, to_pc)` pairs for `JALR`, sorted and deduplicated.
    pub edges: Vec<(u32, u32)>,
    pub stats: CfiPolicyStats,
}

/// Static counts gathered while extracting a [`CfiPolicy`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CfiPolicyStats {
    /// Instruction slots in the executable segment.
    pub instructions: usize,
    /// Functions the code was partitioned into.
    pub functions: usize,
    /// Functions whose entry address is address-taken.
    pub address_taken_functions: usize,
    /// `JALR` sites with a constant destination.
    pub direct_sites: usize,
    /// `JALR` sites that are indirect calls linking through `ra`.
    pub indirect_call_sites: usize,
    /// `JALR` sites that are indirect calls linking through another register.
    pub other_link_sites: usize,
    /// `JALR` sites that are indirect jumps.
    pub indirect_jump_sites: usize,
    /// `JALR` sites that are returns.
    pub return_sites: usize,
    /// Edges contributed by each class of site, before deduplication.
    pub direct_edges: usize,
    pub indirect_call_edges: usize,
    pub indirect_jump_edges: usize,
    pub return_edges: usize,
}

impl CfiPolicy {
    /// Serialises the edge set as `{"edges":[[from_pc,to_pc],...]}`.
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(16 + self.edges.len() * 20);
        out.push_str("{\"edges\":[");
        for (i, (from_pc, to_pc)) in self.edges.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&format!("[{from_pc},{to_pc}]"));
        }
        out.push_str("]}");
        out
    }
}

#[derive(Clone, Copy, Debug)]
enum Insn {
    /// `rd = value`.
    Lui {
        rd: u32,
        value: u32,
    },
    /// `rd = value`, where `value` already includes the instruction's own address.
    Auipc {
        rd: u32,
        value: u32,
    },
    Jal {
        rd: u32,
        target: u32,
    },
    Jalr {
        rd: u32,
        rs1: u32,
        imm: i32,
    },
    Branch {
        target: u32,
    },
    Addi {
        rd: u32,
        rs1: u32,
        imm: i32,
    },
    /// Any other instruction. `rd` is the register it may write, if any.
    Other {
        rd: Option<u32>,
    },
}

impl Insn {
    fn decode(word: u32, pc: u32) -> Self {
        let rd = (word >> 7) & 0x1f;
        let rs1 = (word >> 15) & 0x1f;
        let funct3 = (word >> 12) & 0x7;
        match word & 0x7f {
            OPCODE_LUI => Insn::Lui {
                rd,
                value: word & 0xffff_f000,
            },
            OPCODE_AUIPC => Insn::Auipc {
                rd,
                value: pc.wrapping_add(word & 0xffff_f000),
            },
            OPCODE_JAL => {
                let imm = ((word >> 31) & 1) << 20
                    | ((word >> 12) & 0xff) << 12
                    | ((word >> 20) & 1) << 11
                    | ((word >> 21) & 0x3ff) << 1;
                Insn::Jal {
                    rd,
                    target: pc.wrapping_add(sign_extend(imm, 21) as u32),
                }
            }
            OPCODE_JALR if funct3 == 0 => Insn::Jalr {
                rd,
                rs1,
                imm: sign_extend(word >> 20, 12),
            },
            OPCODE_BRANCH => {
                let imm = ((word >> 31) & 1) << 12
                    | ((word >> 7) & 1) << 11
                    | ((word >> 25) & 0x3f) << 5
                    | ((word >> 8) & 0xf) << 1;
                Insn::Branch {
                    target: pc.wrapping_add(sign_extend(imm, 13) as u32),
                }
            }
            OPCODE_OP_IMM if funct3 == 0 => Insn::Addi {
                rd,
                rs1,
                imm: sign_extend(word >> 20, 12),
            },
            OPCODE_STORE => Insn::Other { rd: None },
            _ => Insn::Other { rd: Some(rd) },
        }
    }

    /// The register this instruction may write.
    fn written_register(&self) -> Option<u32> {
        match *self {
            Insn::Lui { rd, .. }
            | Insn::Auipc { rd, .. }
            | Insn::Jal { rd, .. }
            | Insn::Jalr { rd, .. }
            | Insn::Addi { rd, .. } => Some(rd),
            Insn::Branch { .. } => None,
            Insn::Other { rd } => rd,
        }
    }
}

fn sign_extend(value: u32, bits: u32) -> i32 {
    ((value << (32 - bits)) as i32) >> (32 - bits)
}

/// A `JALR` site whose destinations are not a single constant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SiteKind {
    Return,
    IndirectCall,
    IndirectJump,
    /// An indirect jump through the alternate link register.
    IndirectJumpOrReturn,
}

struct Analysis<'a> {
    elf: &'a Elf,
    insns: Vec<Insn>,
    /// Function entry addresses, sorted. `fn_starts[0]` is the base of the code.
    fn_starts: Vec<u32>,
}

impl<'a> Analysis<'a> {
    fn new(elf: &'a Elf) -> Self {
        let insns: Vec<Insn> = elf
            .instructions
            .iter()
            .enumerate()
            .map(|(i, &word)| Insn::decode(word, elf.pc_base + 4 * i as u32))
            .collect();
        let mut analysis = Self {
            elf,
            insns,
            fn_starts: Vec::new(),
        };

        let mut starts: BTreeSet<u32> = elf
            .fn_entries
            .iter()
            .copied()
            .filter(|&addr| analysis.is_code(addr))
            .collect();
        starts.insert(elf.pc_base);
        if analysis.is_code(elf.pc_start) {
            starts.insert(elf.pc_start);
        }
        for i in 0..analysis.insns.len() {
            let target = match analysis.insns[i] {
                Insn::Jal { rd, target } if rd != REG_ZERO => Some(target),
                Insn::Jalr { rd, .. } if rd != REG_ZERO => analysis.direct_target(i),
                _ => None,
            };
            if let Some(target) = target.filter(|&t| analysis.is_code(t)) {
                starts.insert(target);
            }
        }
        analysis.fn_starts = starts.into_iter().collect();
        analysis
    }

    fn pc(&self, index: usize) -> u32 {
        self.elf.pc_base + 4 * index as u32
    }

    fn code_end(&self) -> u32 {
        self.pc(self.insns.len())
    }

    /// Whether `addr` is the address of an instruction.
    fn is_code(&self, addr: u32) -> bool {
        addr >= self.elf.pc_base
            && addr < self.code_end()
            && addr % 4 == 0
            // Every 32-bit RISC-V encoding has its two low bits set.
            && self.elf.instructions[((addr - self.elf.pc_base) / 4) as usize] & 0b11 == 0b11
    }

    /// Index of the function containing `addr`.
    fn function_of(&self, addr: u32) -> usize {
        self.fn_starts.partition_point(|&start| start <= addr) - 1
    }

    /// One past the index of the last instruction of function `f`.
    fn function_end(&self, f: usize) -> usize {
        match self.fn_starts.get(f + 1) {
            Some(&next) => ((next - self.elf.pc_base) / 4) as usize,
            None => self.insns.len(),
        }
    }

    /// The destination of the `JALR` at `index` if it is fixed by the preceding instruction.
    fn direct_target(&self, index: usize) -> Option<u32> {
        let Insn::Jalr { rs1, imm, .. } = self.insns[index] else {
            return None;
        };
        if rs1 == REG_ZERO {
            return Some(imm as u32 & !1);
        }
        let base = match *self.insns.get(index.checked_sub(1)?)? {
            Insn::Lui { rd, value } | Insn::Auipc { rd, value } if rd == rs1 => value,
            _ => return None,
        };
        Some(base.wrapping_add(imm as u32) & !1)
    }

    /// Code addresses that occur as data or are computed by the code.
    fn address_taken(&self) -> BTreeSet<u32> {
        let mut taken: BTreeSet<u32> = self
            .elf
            .memory_image
            .values()
            .copied()
            .filter(|&word| self.is_code(word))
            .collect();

        for (i, insn) in self.insns.iter().enumerate() {
            let (reg, base) = match *insn {
                Insn::Lui { rd, value } | Insn::Auipc { rd, value } if rd != REG_ZERO => {
                    (rd, value)
                }
                _ => continue,
            };
            let end = self
                .function_end(self.function_of(self.pc(i)))
                .min(i + 1 + MATERIALIZE_WINDOW);
            for j in i + 1..end {
                match self.insns[j] {
                    Insn::Addi { rs1, imm, .. } if rs1 == reg => {
                        let addr = base.wrapping_add(imm as u32);
                        if self.is_code(addr) {
                            taken.insert(addr);
                        }
                    }
                    // A `JALR` that directly follows is a direct site and takes no address.
                    Insn::Jalr { rs1, imm, .. } if rs1 == reg && j > i + 1 => {
                        let addr = base.wrapping_add(imm as u32) & !1;
                        if self.is_code(addr) {
                            taken.insert(addr);
                        }
                    }
                    _ => {}
                }
                if self.insns[j].written_register() == Some(reg) {
                    break;
                }
            }
        }
        taken
    }

    fn extract(&self) -> CfiPolicy {
        let num_fns = self.fn_starts.len();
        // Node `num_fns` stands for "any address-taken function".
        let any_taken = num_fns;

        let taken = self.address_taken();
        let taken_fns: Vec<usize> = (0..num_fns)
            .filter(|&f| taken.contains(&self.fn_starts[f]))
            .collect();
        let taken_entries: Vec<u32> = taken_fns.iter().map(|&f| self.fn_starts[f]).collect();
        // Address-taken code addresses that are not function entries, by function.
        let mut local_targets: BTreeMap<usize, Vec<u32>> = BTreeMap::new();
        for &addr in &taken {
            let f = self.function_of(addr);
            if self.fn_starts[f] != addr {
                local_targets.entry(f).or_default().push(addr);
            }
        }

        let mut edges: Vec<(u32, u32)> = Vec::new();
        let mut sites: Vec<(u32, usize, SiteKind)> = Vec::new();
        // `return_sites[n]`: addresses a return from node `n` may go to.
        let mut return_sites: Vec<BTreeSet<u32>> = vec![BTreeSet::new(); num_fns + 1];
        // `tail_edges[n]`: nodes that control can enter from node `n` without a call, so that
        // their returns go to the callers of `n`.
        let mut tail_edges: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); num_fns + 1];
        tail_edges[any_taken].extend(taken_fns.iter().copied());

        let mut stats = CfiPolicyStats {
            instructions: self.insns.len(),
            functions: num_fns,
            address_taken_functions: taken_fns.len(),
            ..Default::default()
        };

        for (i, insn) in self.insns.iter().enumerate() {
            let pc = self.pc(i);
            let f = self.function_of(pc);
            match *insn {
                Insn::Jal { rd, target } if self.is_code(target) => {
                    let callee = self.function_of(target);
                    if rd != REG_ZERO {
                        return_sites[callee].insert(pc + 4);
                    } else if callee != f {
                        tail_edges[f].insert(callee);
                    }
                }
                Insn::Branch { target } if self.is_code(target) => {
                    let callee = self.function_of(target);
                    if callee != f {
                        tail_edges[f].insert(callee);
                    }
                }
                Insn::Jalr { rd, rs1, .. } => {
                    if let Some(target) = self.direct_target(i).filter(|&t| self.is_code(t)) {
                        stats.direct_sites += 1;
                        edges.push((pc, target));
                        let callee = self.function_of(target);
                        if rd != REG_ZERO {
                            return_sites[callee].insert(pc + 4);
                        } else if callee != f {
                            tail_edges[f].insert(callee);
                        }
                    } else if rd != REG_ZERO {
                        if rd == REG_RA {
                            stats.indirect_call_sites += 1;
                        } else {
                            stats.other_link_sites += 1;
                        }
                        sites.push((pc, f, SiteKind::IndirectCall));
                        return_sites[any_taken].insert(pc + 4);
                    } else if rs1 == REG_RA {
                        stats.return_sites += 1;
                        sites.push((pc, f, SiteKind::Return));
                    } else {
                        stats.indirect_jump_sites += 1;
                        let kind = if rs1 == REG_T0 {
                            SiteKind::IndirectJumpOrReturn
                        } else {
                            SiteKind::IndirectJump
                        };
                        sites.push((pc, f, kind));
                        tail_edges[f].insert(any_taken);
                    }
                }
                _ => {}
            }
        }
        stats.direct_edges = edges.len();

        // Execution that runs off the end of a function enters the next one.
        for f in 0..num_fns.saturating_sub(1) {
            let last = self.insns[self.function_end(f) - 1];
            if !matches!(last, Insn::Jal { .. } | Insn::Jalr { .. }) {
                tail_edges[f].insert(f + 1);
            }
        }

        // Propagate return sites along tail edges until nothing changes.
        let mut queue: VecDeque<usize> = (0..=num_fns).collect();
        let mut queued = vec![true; num_fns + 1];
        while let Some(n) = queue.pop_front() {
            queued[n] = false;
            let sources = std::mem::take(&mut return_sites[n]);
            for &succ in &tail_edges[n] {
                if succ == n {
                    continue;
                }
                let before = return_sites[succ].len();
                return_sites[succ].extend(sources.iter().copied());
                if return_sites[succ].len() != before && !queued[succ] {
                    queued[succ] = true;
                    queue.push_back(succ);
                }
            }
            return_sites[n] = sources;
        }

        for &(pc, f, kind) in &sites {
            let before = edges.len();
            match kind {
                SiteKind::Return => {
                    edges.extend(return_sites[f].iter().map(|&to| (pc, to)));
                    stats.return_edges += edges.len() - before;
                }
                SiteKind::IndirectCall => {
                    edges.extend(taken_entries.iter().map(|&to| (pc, to)));
                    stats.indirect_call_edges += edges.len() - before;
                }
                SiteKind::IndirectJump | SiteKind::IndirectJumpOrReturn => {
                    edges.extend(taken_entries.iter().map(|&to| (pc, to)));
                    if let Some(targets) = local_targets.get(&f) {
                        edges.extend(targets.iter().map(|&to| (pc, to)));
                    }
                    if kind == SiteKind::IndirectJumpOrReturn {
                        edges.extend(return_sites[f].iter().map(|&to| (pc, to)));
                    }
                    stats.indirect_jump_edges += edges.len() - before;
                }
            }
        }

        edges.sort_unstable();
        edges.dedup();
        CfiPolicy { edges, stats }
    }
}

/// Extracts the control-flow policy of `elf`.
pub fn extract_cfi_policy(elf: &Elf) -> CfiPolicy {
    Analysis::new(elf).extract()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    const A0: u32 = 10;
    const BASE: u32 = 0x1000;

    fn jal(rd: u32, pc: u32, target: u32) -> u32 {
        let off = target.wrapping_sub(pc);
        ((off >> 20) & 1) << 31
            | ((off >> 1) & 0x3ff) << 21
            | ((off >> 11) & 1) << 20
            | ((off >> 12) & 0xff) << 12
            | rd << 7
            | OPCODE_JAL
    }

    fn jalr(rd: u32, rs1: u32, imm: u32) -> u32 {
        (imm & 0xfff) << 20 | rs1 << 15 | rd << 7 | OPCODE_JALR
    }

    fn auipc(rd: u32, imm20: u32) -> u32 {
        imm20 << 12 | rd << 7 | OPCODE_AUIPC
    }

    fn lui(rd: u32, imm20: u32) -> u32 {
        imm20 << 12 | rd << 7 | OPCODE_LUI
    }

    fn addi(rd: u32, rs1: u32, imm: u32) -> u32 {
        (imm & 0xfff) << 20 | rs1 << 15 | rd << 7 | OPCODE_OP_IMM
    }

    const RET: u32 = 0x0000_8067;
    const NOP: u32 = 0x0000_0013;

    fn policy(instructions: Vec<u32>, data: &[(u32, u32)], fn_entries: &[u32]) -> CfiPolicy {
        let elf = Elf::new(
            instructions,
            BASE,
            BASE,
            data.iter().copied().collect::<BTreeMap<_, _>>(),
            Default::default(),
            fn_entries.to_vec(),
        );
        extract_cfi_policy(&elf)
    }

    #[test]
    fn calls_and_returns() {
        let (main, f, g, h) = (BASE, BASE + 0x1c, BASE + 0x20, BASE + 0x24);
        let instructions = vec![
            jal(REG_RA, main, f),       // 0x1000: call f
            auipc(REG_RA, 0),           // 0x1004
            jalr(REG_RA, REG_RA, 0x1c), // 0x1008: call g
            lui(A0, h >> 12),           // 0x100c
            addi(A0, A0, h & 0xfff),    // 0x1010: a0 = &h
            jalr(REG_RA, A0, 0),        // 0x1014: indirect call
            RET,                        // 0x1018
            jal(REG_ZERO, f, g),        // 0x101c: f tail-calls g
            RET,                        // 0x1020: g
            RET,                        // 0x1024: h
        ];
        let policy = policy(instructions, &[], &[main, f, g, h]);

        assert_eq!(
            policy.edges,
            vec![
                // The call of g has a constant destination.
                (BASE + 0x08, g),
                // The indirect call can reach the one address-taken function.
                (BASE + 0x14, h),
                // g returns to its own caller and, through the tail call, to the caller of f.
                (g, BASE + 0x04),
                (g, BASE + 0x0c),
                // h returns to the indirect call.
                (h, BASE + 0x18),
            ]
        );
        assert_eq!(policy.stats.direct_sites, 1);
        assert_eq!(policy.stats.indirect_call_sites, 1);
        assert_eq!(policy.stats.indirect_jump_sites, 0);
        assert_eq!(policy.stats.return_sites, 3);
        assert_eq!(policy.stats.address_taken_functions, 1);
    }

    #[test]
    fn return_through_alternate_link_register() {
        let outlined = BASE + 0x0c;
        let instructions = vec![
            auipc(REG_T0, 0),           // 0x1000
            jalr(REG_T0, REG_T0, 0x0c), // 0x1004: call the outlined function
            RET,                        // 0x1008
            jalr(REG_ZERO, REG_T0, 0),  // 0x100c: return through t0
        ];
        let policy = policy(instructions, &[], &[BASE, outlined]);

        assert_eq!(
            policy.edges,
            vec![(BASE + 0x04, outlined), (outlined, BASE + 0x08)]
        );
    }

    #[test]
    fn jump_table() {
        let instructions = vec![
            jalr(REG_ZERO, A0, 0), // 0x1000: jump through a table
            NOP,                   // 0x1004: table target
            RET,                   // 0x1008
        ];
        // The table lives in a data segment and points into the function.
        let policy = policy(
            instructions,
            &[(0x2000, BASE + 0x04), (0x2004, 0x2000)],
            &[BASE],
        );

        assert_eq!(policy.edges, vec![(BASE, BASE + 0x04)]);
        assert_eq!(policy.stats.indirect_jump_sites, 1);
        assert_eq!(policy.to_json(), r#"{"edges":[[4096,4100]]}"#);
    }
}

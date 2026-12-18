use std::{
    cell::{Cell, RefCell},
    collections::HashSet,
};

#[derive(Debug, Default, Clone, Copy, serde::Serialize, serde::Deserialize)]
pub struct JalrRuntimeStats {
    pub calls: u64,
    pub call_via_ra: u64,
    pub returns: u64,
    pub tails_or_ijumps: u64,
    pub other_link: u64,
    pub jalrs_total: u64,
    pub max_depth: u32,
    pub final_depth: u32,
    pub unique_edges_total: u64,
    pub unique_edges_fwd: u64,
}

impl JalrRuntimeStats {
    pub fn merge(&mut self, other: &Self) {
        self.calls += other.calls;
        self.call_via_ra += other.call_via_ra;
        self.returns += other.returns;
        self.tails_or_ijumps += other.tails_or_ijumps;
        self.other_link += other.other_link;
        self.jalrs_total += other.jalrs_total;
        self.max_depth = self.max_depth.max(other.max_depth);
        self.final_depth = other.final_depth;
        self.unique_edges_total = self.unique_edges_total.max(other.unique_edges_total);
        self.unique_edges_fwd = self.unique_edges_fwd.max(other.unique_edges_fwd);
    }
}

thread_local! {
    static ACTIVE:        Cell<bool>             = const { Cell::new(false) };
    static STATS:         Cell<JalrRuntimeStats> = const { Cell::new(JalrRuntimeStats {
        calls: 0, call_via_ra: 0, returns: 0, tails_or_ijumps: 0,
        other_link: 0, jalrs_total: 0, max_depth: 0, final_depth: 0,
        unique_edges_total: 0, unique_edges_fwd: 0,
    }) };
    static CURRENT_DEPTH: Cell<u32>              = const { Cell::new(0) };

    static EDGES_ALL: RefCell<HashSet<(u32, u32)>> = RefCell::new(HashSet::new());
    static EDGES_FWD: RefCell<HashSet<(u32, u32)>> = RefCell::new(HashSet::new());
}

pub fn enable() {
    ACTIVE.with(|a| a.set(true));
    reset();
}

pub fn disable() {
    ACTIVE.with(|a| a.set(false));
}

#[inline(always)]
pub fn is_active() -> bool {
    ACTIVE.with(|a| a.get())
}

pub fn reset() {
    STATS.with(|s| s.set(JalrRuntimeStats::default()));
    CURRENT_DEPTH.with(|d| d.set(0));
    EDGES_ALL.with(|e| e.borrow_mut().clear());
    EDGES_FWD.with(|e| e.borrow_mut().clear());
}

/// The distinct `(from_pc, to_pc)` pairs executed since the last reset, sorted.
pub fn executed_edges() -> Vec<(u32, u32)> {
    let mut edges: Vec<_> = EDGES_ALL.with(|e| e.borrow().iter().copied().collect());
    edges.sort_unstable();
    edges
}

pub fn take() -> JalrRuntimeStats {
    let mut s = STATS.with(|s| s.get());
    s.final_depth = CURRENT_DEPTH.with(|d| d.get());
    s.unique_edges_total = EDGES_ALL.with(|e| e.borrow().len() as u64);
    s.unique_edges_fwd = EDGES_FWD.with(|e| e.borrow().len() as u64);
    reset();
    s
}

#[inline(always)]
pub fn record_jalr(rd_writes: bool, rd_b: u8, rs1_b: u8, from_pc: u32, to_pc: u32) {
    if !is_active() {
        return;
    }
    STATS.with(|s| {
        let mut st = s.get();
        st.jalrs_total += 1;
        let mut is_return = false;
        match (rd_writes, rd_b, rs1_b) {
            (false, _, 4) => {
                st.returns += 1;
                is_return = true;
                CURRENT_DEPTH.with(|d| d.set(d.get().saturating_sub(1)));
            }
            (false, _, _) => {
                st.tails_or_ijumps += 1;
            }
            (true, 4, 4) => {
                st.call_via_ra += 1;
                push_call(&mut st);
            }
            (true, 4, _) => {
                st.calls += 1;
                push_call(&mut st);
            }
            (true, _, _) => {
                st.other_link += 1;
            }
        }
        s.set(st);

        EDGES_ALL.with(|e| {
            e.borrow_mut().insert((from_pc, to_pc));
        });
        if !is_return {
            EDGES_FWD.with(|e| {
                e.borrow_mut().insert((from_pc, to_pc));
            });
        }
    });
}

#[inline(always)]
fn push_call(st: &mut JalrRuntimeStats) {
    let new_depth = CURRENT_DEPTH.with(|d| {
        let nd = d.get() + 1;
        d.set(nd);
        nd
    });
    if new_depth > st.max_depth {
        st.max_depth = new_depth;
    }
}

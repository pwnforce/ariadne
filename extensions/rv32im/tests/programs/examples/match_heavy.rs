#![cfg_attr(not(feature = "std"), no_main)]
#![cfg_attr(not(feature = "std"), no_std)]

openvm::entry!(main);

// Exercises branches and indirect jumps via a state-machine loop.
// Each state calls a dedicated #[inline(never)] function (generating
// JALR for the call and return), and transitions to the next state
// based on a runtime computation.

#[inline(never)]
fn state_0(acc: u32, i: u32) -> u32 {
    acc.wrapping_add(i)
}

#[inline(never)]
fn state_1(acc: u32, i: u32) -> u32 {
    acc.wrapping_sub(i)
}

#[inline(never)]
fn state_2(acc: u32, i: u32) -> u32 {
    acc ^ i
}

#[inline(never)]
fn state_3(acc: u32, i: u32) -> u32 {
    acc | i
}

#[inline(never)]
fn state_4(acc: u32, i: u32) -> u32 {
    acc & i.wrapping_add(1)
}

#[inline(never)]
fn state_5(acc: u32, _i: u32) -> u32 {
    acc.wrapping_add(7)
}

#[inline(never)]
fn state_6(acc: u32, _i: u32) -> u32 {
    acc.wrapping_sub(3)
}

#[inline(never)]
fn state_7(acc: u32, i: u32) -> u32 {
    acc ^ i.wrapping_add(5)
}

#[inline(never)]
fn dispatch(state: u32, acc: u32, i: u32) -> u32 {
    if state == 0 {
        state_0(acc, i)
    } else if state == 1 {
        state_1(acc, i)
    } else if state == 2 {
        state_2(acc, i)
    } else if state == 3 {
        state_3(acc, i)
    } else if state == 4 {
        state_4(acc, i)
    } else if state == 5 {
        state_5(acc, i)
    } else if state == 6 {
        state_6(acc, i)
    } else {
        state_7(acc, i)
    }
}

pub fn main() {
    let mut acc = core::hint::black_box(1u32);
    let iters = core::hint::black_box(10_000u32);

    for i in 0..iters {
        let state = (acc ^ i) % 8;
        acc = dispatch(state, acc, i);
    }

    // Prevent dead-code elimination.
    if acc == 0 && iters == 0 {
        panic!();
    }
}

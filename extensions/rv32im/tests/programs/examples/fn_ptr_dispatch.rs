#![cfg_attr(not(feature = "std"), no_main)]
#![cfg_attr(not(feature = "std"), no_std)]

openvm::entry!(main);

// Function-pointer dispatch: a table of function pointers indexed by a
// runtime value.  Each call through the table is a true indirect JALR
// (the target address is loaded from memory at runtime).

type Op = fn(u32, u32) -> u32;

#[inline(never)]
fn op_add(a: u32, b: u32) -> u32 {
    a.wrapping_add(b)
}

#[inline(never)]
fn op_sub(a: u32, b: u32) -> u32 {
    a.wrapping_sub(b)
}

#[inline(never)]
fn op_xor(a: u32, b: u32) -> u32 {
    a ^ b
}

#[inline(never)]
fn op_or(a: u32, b: u32) -> u32 {
    a | b
}

#[inline(never)]
fn op_and(a: u32, b: u32) -> u32 {
    a & b
}

#[inline(never)]
fn op_shl(a: u32, b: u32) -> u32 {
    a.wrapping_shl(b & 31)
}

#[inline(never)]
fn op_shr(a: u32, b: u32) -> u32 {
    a.wrapping_shr(b & 31)
}

#[inline(never)]
fn op_rot(a: u32, b: u32) -> u32 {
    a.rotate_left(b & 31)
}

static DISPATCH: [Op; 8] = [
    op_add, op_sub, op_xor, op_or, op_and, op_shl, op_shr, op_rot,
];

pub fn main() {
    let mut acc = core::hint::black_box(1u32);
    let iters = core::hint::black_box(10_000u32);

    for i in 0..iters {
        let idx = (acc ^ i) as usize % DISPATCH.len();
        acc = DISPATCH[idx](acc, i);
    }

    // Prevent dead-code elimination.
    if acc == 0 && iters == 0 {
        panic!();
    }
}

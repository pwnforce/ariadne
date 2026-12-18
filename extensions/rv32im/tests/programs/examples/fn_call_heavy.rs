#![cfg_attr(not(feature = "std"), no_main)]
#![cfg_attr(not(feature = "std"), no_std)]

openvm::entry!(main);

// Many small functions forming deep call chains.
// Every function return is a JALR (ret = jalr x0, ra, 0).

#[inline(never)]
fn add(a: u32, b: u32) -> u32 {
    a.wrapping_add(b)
}

#[inline(never)]
fn sub(a: u32, b: u32) -> u32 {
    a.wrapping_sub(b)
}

#[inline(never)]
fn mul2(a: u32) -> u32 {
    a.wrapping_mul(2)
}

#[inline(never)]
fn div2(a: u32) -> u32 {
    a >> 1
}

#[inline(never)]
fn step(x: u32, i: u32) -> u32 {
    let a = add(x, i);
    let b = mul2(a);
    let c = sub(b, i);
    div2(c)
}

#[inline(never)]
fn chain(mut x: u32, rounds: u32) -> u32 {
    for i in 0..rounds {
        x = step(x, i);
    }
    x
}

pub fn main() {
    let seed = core::hint::black_box(42u32);
    let rounds = core::hint::black_box(10_000u32);
    let result = chain(seed, rounds);
    // Prevent dead-code elimination.
    if result == 0 && seed == 0 {
        panic!();
    }
}

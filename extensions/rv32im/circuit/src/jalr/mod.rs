use openvm_circuit::arch::{VmAirWrapper, VmChipWrapper};

use crate::adapters::{Rv32JalrAdapterAir, Rv32JalrCfiAdapterAir, Rv32JalrCfiAdapterFiller};

mod core;
mod execution;
pub mod runtime_stats;
pub use core::*;

#[cfg(feature = "cuda")]
mod cuda;
#[cfg(feature = "cuda")]
pub use cuda::*;

#[cfg(test)]
mod tests;

pub type Rv32JalrAir = VmAirWrapper<Rv32JalrAdapterAir, Rv32JalrCoreAir>;
pub type Rv32JalrChip<F> = VmChipWrapper<F, Rv32JalrFiller>;

pub type Rv32JalrCfiAir = VmAirWrapper<Rv32JalrCfiAdapterAir, Rv32JalrCoreAir>;
pub type Rv32JalrCfiChip<F> = VmChipWrapper<F, Rv32JalrFiller<Rv32JalrCfiAdapterFiller>>;

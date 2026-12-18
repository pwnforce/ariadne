//! Prints the control-flow policy statistics of one or more guest ELF files.
//!
//! Usage: `cargo run -p openvm-transpiler --example cfi_policy -- [--out policy.json] <elf>...`

use openvm_transpiler::{cfg::extract_cfi_policy, elf::Elf, openvm_platform::memory::MEM_SIZE};

fn main() -> eyre::Result<()> {
    let mut out = None;
    let mut paths = Vec::new();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--out" {
            out = args.next();
        } else {
            paths.push(arg);
        }
    }
    for path in &paths {
        let elf = Elf::decode(&std::fs::read(path)?, MEM_SIZE as u32)?;
        let policy = extract_cfi_policy(&elf);
        println!(
            "{path}\n  edges: {}\n  {:?}",
            policy.edges.len(),
            policy.stats
        );
        if let Some(out) = &out {
            std::fs::write(out, policy.to_json())?;
        }
    }
    Ok(())
}

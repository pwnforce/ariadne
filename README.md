# Ariadne

Artifact for *Ariadne: Privacy-Preserving Control-Flow Attestation for Verifiable Computation*.

Ariadne extends the [OpenVM](https://github.com/openvm-org/openvm) zkVM (v1.5.0) so that a proof
of execution also attests that the execution followed the control-flow graph of the program:

- **Forward edges.** Every executed `JALR` is checked against a lookup table of the authorized
  `(from_pc, to_pc)` edges. The table is in preprocessed columns, so the edge set is committed in
  the verifying key.
- **Backward edges.** A shadow stack in a dedicated address space. A call pushes its return
  address, and a return must jump to the address on top of the stack.

This document walks through the artifact in the order an evaluator would use it:

1. [Build](#1-build)
2. [Run the tests](#2-run-the-tests) (functionality)
3. [Prove one program](#3-prove-one-program)
4. [Scaled-down evaluation](#4-scaled-down-evaluation) (Tables I to III on 10 of the 19 programs)
5. [Full evaluation](#5-full-evaluation) (all 19 programs)

## Requirements

|                        | Scaled-down evaluation (steps 1 to 4) | Full evaluation (step 5) |
|------------------------|---------------------------------------|--------------------------|
| CPU                    | x86-64, 8 cores                       | x86-64, 8 cores or more  |
| Memory                 | 16 GiB                                | 32 GiB                   |
| Disk                   | 20 GiB                                | 20 GiB                   |
| Software               | Docker, or Rust and Python 3.10+      | same                     |

No GPU and no special hardware is needed. The steps were also run on macOS on Apple silicon.

The measurements in the paper were taken on an Intel Xeon Gold 5318Y (48 physical cores,
128 GiB RAM, Ubuntu 22.04.5), with 10 timed iterations after 2 warm-up iterations. Absolute
times on a smaller machine are larger; the quantities to compare are the overheads of the three
Ariadne configurations relative to the baseline, and the proof sizes.

## 1. Build

With Docker:

```bash
docker build -t ariadne .
docker run --rm -it -v "$PWD/out:/ariadne/quick_run" ariadne
```

The image is based on Ubuntu 22.04 and contains the Rust toolchains, the Python dependency and
the compiled benchmark harness. The second command opens a shell in `/ariadne`; everything the
scaled-down evaluation writes ends up in `out/` on the host. On Docker Desktop, give the virtual
machine at least 16 GiB of memory (Settings, Resources).

Without Docker, on Ubuntu 22.04:

```bash
sudo apt-get install -y build-essential curl git pkg-config python3 python3-pip
pip3 install openpyxl
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
cargo build --release -p openvm-paper-bench
```

`rust-toolchain.toml` pins Rust 1.90.0, which `rustup` installs on the first `cargo` call. The
build takes a few minutes.

## 2. Run the tests

All commands are run from the repository root (`/ariadne` in the container).

**Policy extraction** (a few seconds):

```bash
cargo test -p openvm-transpiler --lib -- cfg
```

Expected: `test result: ok. 3 passed`.

**Forward-edge table and shadow stack** (about 2 minutes, most of it compilation):

```bash
cargo test -p openvm-rv32im-circuit --lib -- cfi
```

Expected: `test result: ok. 17 passed`. Each `test_*_zk_*` test builds a proof for an execution
that violates the policy and checks that verification fails:

| Test | Violation |
|---|---|
| `test_cfi_zk_blocks_control_flow_hijack` | jump to a destination outside the edge set |
| `test_cfi_zk_blocks_valid_target_from_wrong_site` | destination that is valid only for another site |
| `test_cfi_zk_blocks_class_of_other_site` | site that claims the destinations of another site |
| `test_cfi_zk_blocks_multiplicity_on_padding_row` | multiplicity on a table row that holds no edge |
| `test_shadow_stack_zk_rejects_forged_return` | return to an address other than the pushed one |
| `test_shadow_stack_zk_rejects_underflow` | return on an empty shadow stack |
| `test_shadow_stack_zk_rejects_depth_forgery` | return that claims a different stack depth |
| `test_shadow_stack_zk_rejects_unjustified_non_call` | call that skips the shadow stack |
| `test_shadow_stack_zk_rejects_unjustified_non_return` | return that skips the shadow stack |

The remaining tests check that honest executions verify and that the executor stops at a
violation.

**End to end on guest programs** (about 5 minutes):

```bash
cargo test -p openvm-rv32im-integration-tests --lib -- cfi shadow_stack
```

Expected: `test result: ok. 15 passed`. The tests compile four small guests, extract their
policies and prove them with forward-edge CFI, with the shadow stack, and with both. They also
check that an execution outside the policy is rejected, at run time and by the verifier, and that
a proof does not verify under the key of a different policy.

## 3. Prove one program

Extract the policy of one benchmark program and prove it with both mechanisms enabled (about one
minute):

```bash
B=target/release/paper-bench
$B emit-cfg --program fibonacci_recursive --out policy.json
$B run --program fibonacci_recursive --mode prove --iters 1 --warmup 0 \
    --cfi-cfg-path policy.json --enable-shadow-stack --out result.json
cat result.json
```

`policy.json` holds the edge set. `result.json` holds the time of key generation, proving and
verification (`keygen_ms`, `prove_ms`, `verify_ms`), the proof size (`proof_size_bytes`) and the
peak memory of the process (`peak_rss_bytes`). The run fails if the proof does not verify.
Dropping `--cfi-cfg-path` gives the shadow stack alone, dropping `--enable-shadow-stack` gives
forward-edge CFI alone, and dropping both gives the unmodified OpenVM baseline.

## 4. Scaled-down evaluation

```bash
benchmarks/paper_bench/scripts/quick_run.sh
```

The script runs the experiments behind Tables I, II and III:

- the control-flow statistics of **all 19 programs**;
- the performance of **10 programs** in the three modes (native host run, zkVM execution,
  proving) and the four configurations (baseline, +CFI, +SS, +CFI+SS), with 3 timed iterations
  after 1 warm-up.

The 10 programs are the ones that need less than 8 GiB of prover memory and less than 30 seconds
per proof on the machine used for the paper, so that the run fits a 16 GiB machine and a working
day. They cover the four workload classes of the paper:

| Class | Programs |
|---|---|
| Compute | `fibonacci_iterative`, `quicksort`, `bubblesort` |
| Crypto | `sha256`, `pairing`, `ecdsa_k256` |
| Parsing | `regex`, `rkyv` |
| Real-world | `revm_transfer`, `smartcore_ml` |

Run time: about 45 minutes, measured in the Docker container limited to 8 cores and 16 GiB of
memory on an Apple M1 Max; a slower processor takes proportionally longer. The time is dominated
by proving and scales with the iteration count. To use the protocol of the paper (10 timed
iterations after 2 warm-ups) on the same programs, which takes about three times as long:

```bash
ITERS=10 WARMUP=2 benchmarks/paper_bench/scripts/quick_run.sh
```

An interrupted run continues from the last finished measurement when the script is started
again with the same settings.

### Reading the output

The script prints three tables and writes `quick_run/cfi_stats.csv` and
`quick_run/results.xlsx`.

**Control-flow statistics (Table I).** One row per program. The static columns are the number
of instructions and of indirect-call, indirect-jump and return sites in the binary. The runtime
columns are the number of executed `JALR` instructions, calls, returns, tail calls and indirect
jumps, and the maximum call depth. `|E|` is the size of the extracted edge set. `Missed` counts
executed edges that are not in the edge set and is 0 for every program; the script exits with an
error otherwise.

**End-to-end time (Table II).** Native run time, zkVM execution time and proving time (key
generation, proving and verification) of the baseline, followed by the proving-time overhead of
the three configurations and their geometric mean. Single measurements of the same configuration
differ by a few percent, so with 3 iterations the overheads scatter around zero by that amount.

**Proof size, memory and verifier time (Table III).** Baseline proof size, peak prover memory
and verifier time, with the overhead of the three configurations.

`summarize.py` prints the last two tables again from the stored measurements:

```bash
python3 benchmarks/paper_bench/scripts/summarize.py --raw-dir quick_run/raw
```

## 5. Full evaluation

All 19 programs with the protocol of the paper. The largest prover process uses about 14 GiB,
so the machine needs 32 GiB of memory. One pass over the 19 programs in the four configurations
takes about an hour and a half of proving; with 10 timed and 2 warm-up iterations the run takes
about a day on the machine used for the paper.

```bash
python3 benchmarks/paper_bench/scripts/run_cfi_stats.py
python3 benchmarks/paper_bench/scripts/run_all.py \
    --modes host execute prove \
    --variants baseline cfi shadow cfi_shadow \
    --iters 10 --warmup 2 --skip-elf-build --resume \
    --out bench-results.xlsx
python3 benchmarks/paper_bench/scripts/summarize.py
```

`--programs` and `--skip` select programs, and lower `--iters` and `--warmup` values shorten the
run. See `benchmarks/paper_bench/README.md` for all options.

## Repository layout

- `crates/toolchain/transpiler/src/cfg.rs`: static extraction of the edge set from a guest ELF
- `extensions/rv32im/circuit/src/cfi/`: edge table (bus, AIR, trace generation) and the tests of
  both mechanisms
- `extensions/rv32im/circuit/src/jalr/`: JALR core chip with the edge lookup
- `extensions/rv32im/circuit/src/adapters/jalr_cfi.rs`: JALR adapter with the shadow stack
- `crates/circuits/primitives/src/bitwise_op_lookup/`: lookup table whose trace also holds the
  edge table
- `extensions/rv32im/tests/`: end-to-end tests on small guest programs
- `benchmarks/guest/`: guest programs, including the 19 programs of the evaluation and their
  compiled ELF files
- `benchmarks/paper_bench/`: benchmark harness and scripts
- everything else: OpenVM, with the shadow-stack address space added to the memory configuration

## License

OpenVM is distributed under the MIT and Apache 2.0 licenses (`LICENSE-MIT`, `LICENSE-APACHE`);
the additions in this repository are distributed under the same terms.

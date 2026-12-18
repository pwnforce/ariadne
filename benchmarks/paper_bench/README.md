# paper_bench

Benchmark harness used to produce the tables in the paper's evaluation
section. It runs each guest program in three modes (`host`, `execute`,
`prove`) under the four variants (`baseline`, `cfi`, `shadow`,
`cfi_shadow`), handles warm-up, captures per-process peak RSS, and
breaks the proving phase down into keygen / setup / prove / verify.

## Layout

- `src/` — the `paper-bench` binary. It runs one (program, mode, variant) cell and emits a JSON
  record with one entry per iteration. `paper-bench programs` lists the programs.
- `scripts/run_all.py` — driver that loops over programs, modes and variants, stores the JSON
  records under `--raw-dir` and writes an Excel workbook.
- `scripts/run_cfi_stats.py` — extracts the control-flow policy of each guest ELF, executes the
  guest once, and emits the static and dynamic statistics. It fails if an executed edge is
  missing from the policy.
- `scripts/summarize.py` — prints the time, proof-size, memory and verifier tables from the
  JSON records of `run_all.py`.
- `scripts/quick_run.sh` — the scaled-down evaluation described in the top-level README.

## Quick start

From the repo root:

```
python3 benchmarks/paper_bench/scripts/run_all.py \
    --modes host execute prove \
    --variants baseline cfi shadow cfi_shadow \
    --iters 10 --warmup 2 --skip-elf-build \
    --out bench-results.xlsx
python3 benchmarks/paper_bench/scripts/summarize.py
```

## `run_all.py` flags

| flag | default | description |
|---|---|---|
| `--iters N` | `10` | Timed iterations per (program, mode, variant) cell. |
| `--warmup N` | `2` | Warm-up iterations before timing starts. |
| `--modes M [M ...]` | `host execute prove` | Subset of modes to run. |
| `--variants V [V ...]` | `baseline` | Variants to run in `execute`/`prove` modes. Choices: `baseline`, `cfi`, `shadow`, `cfi_shadow`. Host mode ignores this. |
| `--programs P [P ...]` | all 19 | Limit to specific programs by name or directory. |
| `--skip P [P ...]` | empty | Programs to skip. |
| `--out FILE` | `paper_bench_results.xlsx` | Output Excel workbook. |
| `--raw-dir DIR` | `.paper_bench_raw` | Where per-iteration JSONs are cached. |
| `--cfg-dir DIR` | `.paper_bench_cfg` | Where the control-flow policy extracted from each program is stored. Delete it after changing a guest. |
| `--skip-elf-build` | off | Don't rebuild guest ELFs (assume they're already built). |
| `--skip-host-build` | off | Skip host mode entirely. Equivalent to dropping `host` from `--modes`. |
| `--resume` | off | Reuse cached `.paper_bench_raw/*.json` files when their iter/warmup counts match the request. Errors are still re-attempted. |
| `--discover-programs-from-raw` | off | Set `--programs` from the JSON filenames found under `--raw-dir`. Use with `--resume` to rebuild the workbook from a snapshot without re-benching. |

## `run_cfi_stats.py` flags


```
python3 benchmarks/paper_bench/scripts/run_cfi_stats.py
```

| flag | default | description |
|---|---|---|
| `--programs P [P ...]` | all 19 eval programs | Restrict to a subset. |
| `--skip P [P ...]` | empty | Programs to skip. |
| `--resume` | off | Skip programs whose JSON already exists under `--out-dir`. |
| `--no-build` | off | Assume `paper-bench` is already built; don't recompile. |
| `--out-dir DIR` | `benchmarks/paper_bench/results` | Where `cfi_stats.csv` and the per-program JSON files are written. |

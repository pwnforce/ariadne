#!/usr/bin/env bash
# Scaled-down evaluation for a machine with 8 cores and 16 GiB of memory.
#
# Runs the control-flow statistics of all 19 programs, then measures ten of them in every mode
# (host, execute, prove) and configuration (baseline, +CFI, +SS, +CFI+SS) and prints the result
# tables. The ten programs are the ones that need less than 8 GiB of prover memory and less than
# 30 seconds per proof on a server-class machine.
#
#   ITERS, WARMUP   timed and warm-up iterations per measurement (default 3 and 1)
#   OUT             output directory (default quick_run)
#
# An interrupted run continues where it stopped when the script is started again.
set -euo pipefail
cd "$(dirname "$0")/../../.."

PROGRAMS=(
    fibonacci_iterative quicksort bubblesort
    sha256 pairing ecdsa_k256
    regex rkyv
    revm_transfer smartcore_ml
)
ITERS=${ITERS:-3}
WARMUP=${WARMUP:-1}
OUT=${OUT:-quick_run}
SCRIPTS=benchmarks/paper_bench/scripts
start=$(date +%s)

echo "== Control-flow statistics (19 programs) =="
python3 "$SCRIPTS/run_cfi_stats.py" --out-dir "$OUT"

echo
echo "== Performance (${#PROGRAMS[@]} programs, $ITERS timed + $WARMUP warm-up iterations) =="
python3 "$SCRIPTS/run_all.py" \
    --programs "${PROGRAMS[@]}" \
    --modes host execute prove \
    --variants baseline cfi shadow cfi_shadow \
    --iters "$ITERS" --warmup "$WARMUP" \
    --skip-elf-build --resume \
    --raw-dir "$OUT/raw" --cfg-dir "$OUT/policies" --out "$OUT/results.xlsx"

echo
python3 "$SCRIPTS/summarize.py" --raw-dir "$OUT/raw"

elapsed=$(( $(date +%s) - start ))
echo
echo "Results: $OUT/cfi_stats.csv and $OUT/results.xlsx"
printf 'Elapsed: %dh %02dm\n' $((elapsed / 3600)) $((elapsed % 3600 / 60))

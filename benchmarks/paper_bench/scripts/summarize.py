#!/usr/bin/env python3
"""Print the performance tables from the per-run JSON files written by run_all.py.

For every program found under --raw-dir this prints the baseline value of each metric and the
relative overhead of the three CFI configurations, in the layout of the evaluation tables:

  * end-to-end time (key generation + proving + verification), with host and execute time when
    those modes were run;
  * proof size, peak prover memory and verifier time.
"""
from __future__ import annotations

import argparse
import json
import math
import statistics
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
VARIANTS = ("cfi", "shadow", "cfi_shadow")
PROGRAM_ORDER = [
    "fibonacci_iterative", "fibonacci_recursive", "quicksort", "bubblesort",
    "factorial_iterative_u256",
    "sha256", "sha256_iter", "keccak256", "keccak256_iter", "pairing", "ecdsa_k256",
    "regex", "bincode", "rkyv",
    "revm_transfer", "voting_machine", "password_checker", "smartcore_ml", "jwt_validator",
]


def load(raw_dir: Path, program: str, mode: str, variant: str) -> dict | None:
    name = f"{program}.host.json" if mode == "host" else f"{program}.{mode}.{variant}.json"
    path = raw_dir / name
    if not path.exists():
        return None
    with path.open() as f:
        data = json.load(f)
    return data if data.get("timed_iters") else None


def mean(data: dict | None, key: str) -> float | None:
    if data is None:
        return None
    values = [row[key] for row in data["timed_iters"] if row.get(key) is not None]
    return statistics.fmean(values) if values else None


def pct(variant: float | None, baseline: float | None) -> float | None:
    if variant is None or not baseline:
        return None
    return (variant / baseline - 1.0) * 100.0


def fmt(value: float | None, spec: str, width: int) -> str:
    return (format(value, spec) if value is not None else "-").rjust(width)


def geomean_pct(values: list[float]) -> float | None:
    if not values:
        return None
    return (math.exp(statistics.fmean(math.log1p(v / 100.0) for v in values)) - 1.0) * 100.0


def programs_in(raw_dir: Path) -> list[str]:
    names = {p.name.split(".")[0] for p in raw_dir.glob("*.json")}
    return [n for n in PROGRAM_ORDER if n in names] + sorted(names - set(PROGRAM_ORDER))


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--raw-dir", type=Path, default=REPO_ROOT / ".paper_bench_raw",
                    help="Directory with the per-run JSON files (run_all.py --raw-dir).")
    args = ap.parse_args()
    raw_dir = args.raw_dir if args.raw_dir.is_absolute() else REPO_ROOT / args.raw_dir
    programs = programs_in(raw_dir)
    if not programs:
        raise SystemExit(f"no results under {raw_dir}")

    print("End-to-end time: host and execute in ms, prove (keygen + prove + verify) in s;")
    print("the last three columns are the prove-time overhead over the baseline.\n")
    print(f"{'program':26s}{'host':>9s}{'execute':>10s}{'prove':>9s}"
          f"{'+CFI %':>9s}{'+SS %':>9s}{'+CFI+SS %':>11s}")
    overheads: dict[str, list[float]] = {v: [] for v in VARIANTS}
    for program in programs:
        host = mean(load(raw_dir, program, "host", "baseline"), "total_ms")
        execute = mean(load(raw_dir, program, "execute", "baseline"), "total_ms")
        base = mean(load(raw_dir, program, "prove", "baseline"), "total_ms")
        row = f"{program:26s}{fmt(host, '.2f', 9)}{fmt(execute, '.1f', 10)}"
        row += fmt(base / 1000.0 if base else None, ".2f", 9)
        for variant, width in zip(VARIANTS, (9, 9, 11)):
            over = pct(mean(load(raw_dir, program, "prove", variant), "total_ms"), base)
            if over is not None:
                overheads[variant].append(over)
            row += fmt(over, "+.2f", width)
        print(row)
    row = f"{'geometric mean':26s}{'':>9s}{'':>10s}{'':>9s}"
    for variant, width in zip(VARIANTS, (9, 9, 11)):
        row += fmt(geomean_pct(overheads[variant]), "+.2f", width)
    print(row)

    print("\nProof size (MiB), peak prover memory (GiB) and verifier time (ms): baseline value,")
    print("then overhead of each configuration (proof size) or the largest deviation across")
    print("the three configurations (memory, verifier time).\n")
    print(f"{'program':26s}{'proof':>8s}{'+C %':>7s}{'+S %':>7s}{'+CS %':>7s}"
          f"{'memory':>9s}{'max %':>7s}{'verify':>9s}{'max %':>7s}")
    size_over: dict[str, list[float]] = {v: [] for v in VARIANTS}
    for program in programs:
        base = load(raw_dir, program, "prove", "baseline")
        if base is None:
            continue
        size = mean(base, "proof_size_bytes")
        rss = base.get("peak_rss_bytes")
        verify = mean(base, "verify_ms")
        row = f"{program:26s}{fmt(size / 2**20 if size else None, '.2f', 8)}"
        rss_dev: list[float] = []
        verify_dev: list[float] = []
        for variant in VARIANTS:
            data = load(raw_dir, program, "prove", variant)
            over = pct(mean(data, "proof_size_bytes"), size)
            if over is not None:
                size_over[variant].append(over)
            row += fmt(over, "+.1f", 7)
            if data is not None:
                d = pct(data.get("peak_rss_bytes"), rss)
                if d is not None:
                    rss_dev.append(d)
                d = pct(mean(data, "verify_ms"), verify)
                if d is not None:
                    verify_dev.append(d)
        row += fmt(rss / 2**30 if rss else None, ".1f", 9)
        row += fmt(max(rss_dev, key=abs) if rss_dev else None, "+.1f", 7)
        row += fmt(verify, ".1f", 9)
        row += fmt(max(verify_dev, key=abs) if verify_dev else None, "+.1f", 7)
        print(row)
    row = f"{'median':26s}{'':>8s}"
    for variant in VARIANTS:
        row += fmt(statistics.median(size_over[variant]) if size_over[variant] else None,
                   "+.1f", 7)
    print(row)


if __name__ == "__main__":
    main()

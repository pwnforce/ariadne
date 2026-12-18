#!/usr/bin/env python3
from __future__ import annotations

import argparse
import csv
import json
import subprocess
import sys
from pathlib import Path

REPO_ROOT  = Path(__file__).resolve().parents[3]
DEFAULT_OUT_DIR = REPO_ROOT / "benchmarks" / "paper_bench" / "results"

EVAL_PROGRAMS = [
    ("fibonacci_iterative",     "Compute"),
    ("fibonacci_recursive",     "Compute"),
    ("quicksort",               "Compute"),
    ("bubblesort",              "Compute"),
    ("factorial_iterative_u256","Compute"),

    ("sha256",                  "Crypto"),
    ("sha256_iter",             "Crypto"),
    ("keccak256",               "Crypto"),
    ("keccak256_iter",          "Crypto"),
    ("pairing",                 "Crypto"),
    ("ecdsa_k256",              "Crypto"),

    ("regex",                   "Parsing"),
    ("bincode",                 "Parsing"),
    ("rkyv",                    "Parsing"),

    ("revm_transfer",           "Real-world"),
    ("voting_machine",          "Real-world"),
    ("password_checker",        "Real-world"),
    ("smartcore_ml",            "Real-world"),
    ("jwt_validator",           "Real-world"),
]


def cargo_target_dir() -> Path:
    out = subprocess.check_output(
        ["cargo", "metadata", "--format-version=1", "--no-deps"],
        cwd=REPO_ROOT, text=True,
    )
    return Path(json.loads(out)["target_directory"])


def build_paper_bench_binary() -> Path:
    print("[cfi-stats] building paper-bench (release)...", flush=True)
    subprocess.run(
        ["cargo", "build", "--release",
         "--package", "openvm-paper-bench",
         "--bin", "paper-bench"],
        cwd=REPO_ROOT, check=True,
    )
    bin_path = cargo_target_dir() / "release" / "paper-bench"
    if not bin_path.exists():
        raise SystemExit(f"paper-bench binary not found at {bin_path}")
    return bin_path


def run_one(bin_path: Path, program: str, out_json: Path) -> dict | None:
    out_json.parent.mkdir(parents=True, exist_ok=True)
    out_json.unlink(missing_ok=True)
    print(f"[cfi-stats] {program}", flush=True)
    try:
        subprocess.run(
            [str(bin_path), "cfi-stats",
             "--program", program,
             "--out", str(out_json)],
            cwd=REPO_ROOT, check=True,
        )
    except subprocess.CalledProcessError as e:
        print(f"  ! {program} failed (exit {e.returncode})", file=sys.stderr)
        if not out_json.exists():
            return None
    with out_json.open() as f:
        return json.load(f)


def write_csv(rows: list[dict], summary_csv: Path) -> None:
    summary_csv.parent.mkdir(parents=True, exist_ok=True)
    cols = [
        "program", "category", "execute_ms", "static_instrs",
        "jalrs_total", "calls", "call_via_ra", "returns",
        "tails_or_ijumps", "other_link", "max_depth", "final_depth",
        # Convenience aggregates
        "calls_total",            # calls + call_via_ra
        "shadow_stack_pushes",    # = calls_total
        "shadow_stack_pops",      # = returns
        "ratio_jalrs_per_kinsn",  # JALRs per 1k static instrs (rough density)
        # (source, destination) edge counts observed at runtime
        "unique_edges_total",     # all distinct (from_pc, to_pc) JALR pairs
        "unique_edges_fwd",       # non-return JALR pairs only
        # Static control-flow policy extracted from the ELF
        "policy_edges",           # |E|: (from_pc, to_pc) pairs in the policy
        "functions",
        "address_taken_functions",
        "direct_sites",           # JALR sites with a constant destination
        "indirect_call_sites",
        "other_link_sites",
        "indirect_jump_sites",
        "return_sites",
        "edges_outside_policy",   # executed edges missing from the policy; must be 0
    ]
    with summary_csv.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        for r in rows:
            w.writerow({c: r.get(c, "") for c in cols})
    print(f"\n[cfi-stats] wrote {summary_csv}")


def flatten(program: str, category: str, raw: dict) -> dict:
    j = raw["jalr_stats"]
    pol = raw["policy"]
    calls_total = j["calls"] + j["call_via_ra"]
    static_instrs = raw.get("static_instrs", 0) or 0
    ratio = (j["jalrs_total"] * 1000.0 / static_instrs) if static_instrs else 0.0
    return {
        "program":              program,
        "category":             category,
        "execute_ms":           raw.get("execute_ms"),
        "static_instrs":        static_instrs,
        "jalrs_total":          j["jalrs_total"],
        "calls":                j["calls"],
        "call_via_ra":          j["call_via_ra"],
        "returns":              j["returns"],
        "tails_or_ijumps":      j["tails_or_ijumps"],
        "other_link":           j["other_link"],
        "max_depth":            j["max_depth"],
        "final_depth":          j["final_depth"],
        "calls_total":          calls_total,
        "shadow_stack_pushes":  calls_total,
        "shadow_stack_pops":    j["returns"],
        "ratio_jalrs_per_kinsn": round(ratio, 2),
        "unique_edges_total":   j.get("unique_edges_total", 0),
        "unique_edges_fwd":     j.get("unique_edges_fwd", 0),
        "policy_edges":         pol["edges"],
        "functions":            pol["functions"],
        "address_taken_functions": pol["address_taken_functions"],
        "direct_sites":         pol["direct_sites"],
        "indirect_call_sites":  pol["indirect_call_sites"],
        "other_link_sites":     pol["other_link_sites"],
        "indirect_jump_sites":  pol["indirect_jump_sites"],
        "return_sites":         pol["return_sites"],
        "edges_outside_policy": len(raw["edges_outside_policy"]),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--programs", nargs="*", default=None,
                    help="restrict to a subset (default: all 19 eval programs)")
    ap.add_argument("--skip", nargs="*", default=[],
                    help="programs to skip")
    ap.add_argument("--resume", action="store_true",
                    help="skip programs whose JSON already exists on disk")
    ap.add_argument("--no-build", action="store_true",
                    help="assume paper-bench is already built")
    ap.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR,
                    help="directory for cfi_stats.csv and the per-program JSON files")
    args = ap.parse_args()
    out_dir = args.out_dir if args.out_dir.is_absolute() else REPO_ROOT / args.out_dir
    result_dir = out_dir / "cfi_stats"

    bin_path = (cargo_target_dir() / "release" / "paper-bench"
                if args.no_build else build_paper_bench_binary())
    if not bin_path.exists():
        raise SystemExit(f"paper-bench binary not found at {bin_path}")

    targets = EVAL_PROGRAMS
    if args.programs:
        sel = set(args.programs)
        targets = [(p, c) for (p, c) in targets if p in sel]
    if args.skip:
        skip = set(args.skip)
        targets = [(p, c) for (p, c) in targets if p not in skip]

    rows: list[dict] = []
    for program, category in targets:
        out_json = result_dir / f"{program}.json"
        if args.resume and out_json.exists():
            print(f"[cfi-stats] resume: {program} (cached)", flush=True)
            with out_json.open() as f:
                raw = json.load(f)
        else:
            raw = run_one(bin_path, program, out_json)
            if raw is None:
                continue
        rows.append(flatten(program, category, raw))

    write_csv(rows, out_dir / "cfi_stats.csv")

    # Summary on stdout: static site counts, then what the execution did.
    print(f"\n{'':26s}{'--------- static ---------':>30s}"
          f"{'------------- runtime -------------':>40s}")
    print(f"{'program':26s}{'Instrs':>9s}{'ICalls':>7s}{'IJumps':>7s}{'Rets':>7s}"
          f"{'JALRs':>10s}{'Calls':>9s}{'Rets':>9s}{'T/IJ':>7s}{'MaxD':>5s}"
          f"{'|E|':>10s}{'Missed':>7s}")
    for r in rows:
        print(f"{r['program']:26s}{r['static_instrs']:9d}{r['indirect_call_sites']:7d}"
              f"{r['indirect_jump_sites']:7d}{r['return_sites']:7d}"
              f"{r['jalrs_total']:10d}{r['calls_total']:9d}{r['returns']:9d}"
              f"{r['tails_or_ijumps']:7d}{r['max_depth']:5d}"
              f"{r['policy_edges']:10d}{r['edges_outside_policy']:7d}")

    missing = [p for (p, _) in targets if p not in {r["program"] for r in rows}]
    uncovered = [r["program"] for r in rows if r["edges_outside_policy"]]
    if missing:
        print(f"\n[cfi-stats] no result for: {', '.join(missing)}", file=sys.stderr)
    if uncovered:
        print(f"\n[cfi-stats] policy does not cover the execution of: "
              f"{', '.join(uncovered)}", file=sys.stderr)
    if missing or uncovered:
        sys.exit(1)


if __name__ == "__main__":
    main()

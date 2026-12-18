#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import math
import os
import shutil
import statistics as stats
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional

try:
    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Font, PatternFill
    from openpyxl.utils import get_column_letter
except ImportError:
    print("Missing dependency: openpyxl. Install with: pip install openpyxl", file=sys.stderr)
    sys.exit(1)


REPO_ROOT = Path(__file__).resolve().parents[3]
GUEST_DIR = REPO_ROOT / "benchmarks" / "guest"


MODES = ("host", "execute", "prove")

VARIANTS = ("baseline", "cfi", "shadow", "cfi_shadow")
VARIANT_LABELS = {
    "baseline": "baseline",
    "cfi": "cfi",
    "shadow": "shadow_stack",
    "cfi_shadow": "cfi+shadow_stack",
}

PHASE_FIELDS = [
    ("keygen_ms", "Keygen (ms)"),
    ("prover_setup_ms", "Prover setup (ms)"),
    ("execute_ms", "Execute (ms)"),
    ("prove_ms", "Prove (ms)"),
    ("verify_ms", "Verify (ms)"),
    ("total_ms", "Total (ms)"),
]


@dataclass
class IterationSample:
    phase_ms: dict = field(default_factory=dict)  
    proof_size_bytes: Optional[int] = None
    peak_rss_bytes: Optional[int] = None  
    wall_ms: Optional[float] = None  

    @classmethod
    def from_json_row(cls, row: dict) -> "IterationSample":
        s = cls()
        for key, label in PHASE_FIELDS:
            v = row.get(key)
            if v is not None:
                s.phase_ms[label] = float(v)
        if row.get("proof_size_bytes") is not None:
            s.proof_size_bytes = int(row["proof_size_bytes"])
        return s


@dataclass
class ProgramModeResult:
    program: str
    mode: str
    timed: List[IterationSample]
    warmup: List[IterationSample]
    peak_rss_bytes: int
    variant: str = "baseline"
    extras: dict = field(default_factory=dict)  # elf size, blowup, etc.
    error: Optional[str] = None


# ---------------------------------------------------------------------------
# Raw-JSON cache (for --resume)
# ---------------------------------------------------------------------------


def _discover_program_names_in_raw_dir(raw_dir: Path) -> List[str]:
    names: set[str] = set()
    if not raw_dir.is_dir():
        return []
    for p in raw_dir.glob("*.json"):
        base = p.name
        if base.endswith(".host.json"):
            names.add(base[: -len(".host.json")])
            continue
        parts = base.removesuffix(".json").split(".")
        if len(parts) >= 3:
            names.add(parts[0])
    return sorted(names)


def _resolve_repo_path(p: Path) -> Path:
    if p.is_absolute():
        return p.resolve()
    return (REPO_ROOT / p).resolve()


def _raw_json_path(raw_dir: Path, program: str, mode: str, variant: str) -> Path:
    if mode == "host":
        return raw_dir / f"{program}.host.json"
    return raw_dir / f"{program}.{mode}.{variant}.json"


def _load_vm_result_from_json(
    path: Path, program: str, mode: str, variant: str,
    iters: int, warmup: int,
    explain_mismatch: bool = False,
) -> Optional[ProgramModeResult]:
    try:
        with path.open() as f:
            data = json.load(f)
        timed_rows = data["timed_iters"]
        warm_rows = data["warmup_iters"]
        if len(timed_rows) != iters or len(warm_rows) != warmup:
            if explain_mismatch:
                print(
                    f"    resume: skip {path.name} "
                    f"(cached timed={len(timed_rows)} warmup={len(warm_rows)} "
                    f"but CLI wants --iters {iters} --warmup {warmup})",
                    flush=True,
                )
            return None
        timed = [IterationSample.from_json_row(r) for r in timed_rows]
        warm = [IterationSample.from_json_row(r) for r in warm_rows]
    except (OSError, KeyError, ValueError) as e:
        if explain_mismatch:
            print(f"    resume: skip {path.name} (parse error: {e})", flush=True)
        return None
    return ProgramModeResult(
        program, mode, timed, warm,
        int(data.get("peak_rss_bytes", 0) or 0),
        variant=variant,
        extras={
            "app_log_blowup": data.get("app_log_blowup"),
            "elf_size_bytes": data.get("elf_size_bytes"),
            "variant_flags": data.get("variant"),
        },
    )


def _host_sample_to_dict(s: IterationSample) -> dict:
    return {
        "total_ms": s.phase_ms.get("Total (ms)"),
        "peak_rss_bytes": s.peak_rss_bytes,
        "wall_ms": s.wall_ms,
    }


def _host_sample_from_dict(row: dict) -> IterationSample:
    s = IterationSample()
    if row.get("total_ms") is not None:
        s.phase_ms["Total (ms)"] = float(row["total_ms"])
    if row.get("peak_rss_bytes") is not None:
        s.peak_rss_bytes = int(row["peak_rss_bytes"])
    if row.get("wall_ms") is not None:
        s.wall_ms = float(row["wall_ms"])
    return s


def _write_host_cache(path: Path, result: ProgramModeResult, iters: int, warmup: int) -> None:
    payload = {
        "program": result.program,
        "mode": "host",
        "variant": "baseline",
        "iters": iters,
        "warmup": warmup,
        "peak_rss_bytes": result.peak_rss_bytes,
        "timed_iters": [_host_sample_to_dict(s) for s in result.timed],
        "warmup_iters": [_host_sample_to_dict(s) for s in result.warmup],
        "extras": result.extras,
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    with tmp.open("w") as f:
        json.dump(payload, f, indent=2)
    tmp.replace(path)


def _load_host_result_from_json(
    path: Path, program: str, iters: int, warmup: int,
) -> Optional[ProgramModeResult]:
    try:
        with path.open() as f:
            data = json.load(f)
        timed_rows = data["timed_iters"]
        warm_rows = data["warmup_iters"]
        if len(timed_rows) != iters or len(warm_rows) != warmup:
            return None
        timed = [_host_sample_from_dict(r) for r in timed_rows]
        warm = [_host_sample_from_dict(r) for r in warm_rows]
    except (OSError, KeyError, ValueError):
        return None
    return ProgramModeResult(
        program, "host", timed, warm,
        int(data.get("peak_rss_bytes", 0) or 0),
        variant="baseline",
        extras=dict(data.get("extras") or {}),
    )


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _cargo_target_dir() -> Path:
    out = subprocess.check_output(
        ["cargo", "metadata", "--no-deps", "--format-version", "1"],
        cwd=REPO_ROOT,
    )
    return Path(json.loads(out)["target_directory"])


def build_paper_bench_binary() -> Path:
    print("[paper_bench] building paper-bench binary (release)...", flush=True)
    subprocess.run(
        ["cargo", "build", "--release", "-p", "openvm-paper-bench"],
        cwd=REPO_ROOT,
        check=True,
    )
    bin_path = _cargo_target_dir() / "release" / "paper-bench"
    if not bin_path.exists():
        raise SystemExit(f"paper-bench binary not found at {bin_path}")
    return bin_path


def list_programs(paper_bench_bin: Path) -> List[dict]:
    out = subprocess.check_output([str(paper_bench_bin), "programs"], cwd=REPO_ROOT)
    return json.loads(out)


def build_all_elfs() -> None:
    print("[paper_bench] building all guest ELFs (if missing)...", flush=True)
    subprocess.run(
        [
            "cargo", "run", "--release",
            "--package", "openvm-benchmarks-utils",
            "--bin", "build-elfs",
            "--features", "build-elfs",
        ],
        cwd=REPO_ROOT,
        check=True,
    )


# ---------------------------------------------------------------------------
# Host-mode runner
# ---------------------------------------------------------------------------


def _peak_rss_bytes_from_child_rusage(ru_maxrss: int) -> int:
    if sys.platform == "darwin":
        return int(ru_maxrss)
    return int(ru_maxrss) * 1024


def _build_host_binary(guest_dir: Path) -> Path:
    print(f"    host build: {guest_dir.name}", flush=True)
    target_dir = guest_dir / "target-host"
    subprocess.run(
        [
            "cargo", "build", "--release",
            "--target-dir", str(target_dir),
        ],
        cwd=guest_dir,
        check=True,
    )

    manifest = guest_dir / "Cargo.toml"
    meta = json.loads(subprocess.check_output(
        ["cargo", "metadata", "--no-deps", "--format-version", "1",
         "--manifest-path", str(manifest)],
        cwd=guest_dir,
    ))
    pkg = next(
        (p for p in meta["packages"] if Path(p["manifest_path"]) == manifest),
        meta["packages"][0],
    )
    bin_name = None
    for tgt in pkg.get("targets", []):
        if "bin" in tgt.get("kind", []):
            bin_name = tgt["name"]
            break
    if bin_name is None:
        bin_name = pkg["name"]
    bin_path = target_dir / "release" / bin_name
    if not bin_path.exists() or not os.access(bin_path, os.X_OK):
        raise RuntimeError(f"host binary not found at {bin_path}")
    return bin_path


def _run_host_iteration(bin_path: Path, stdin_bytes: Optional[bytes], iter_idx: int) -> IterationSample:
    stdin_r, stdin_w = (None, None)
    if stdin_bytes is not None:
        stdin_r, stdin_w = os.pipe()
    stderr_r, stderr_w = os.pipe()

    t0 = time.perf_counter()
    pid = os.fork()
    if pid == 0:
        try:
            if stdin_r is not None:
                os.dup2(stdin_r, 0)
                os.close(stdin_r)
                os.close(stdin_w)
            else:
                devnull = os.open(os.devnull, os.O_RDONLY)
                os.dup2(devnull, 0)
                os.close(devnull)
            devnull_out = os.open(os.devnull, os.O_WRONLY)
            os.dup2(devnull_out, 1)
            os.close(devnull_out)
            os.dup2(stderr_w, 2)
            os.close(stderr_w)
            os.close(stderr_r)
            os.execvp(str(bin_path), [str(bin_path)])
        except Exception as e:
            os.write(2, f"child exec failed: {e}\n".encode())
            os._exit(127)

    if stdin_r is not None:
        os.close(stdin_r)
        try:
            os.write(stdin_w, stdin_bytes)
        finally:
            os.close(stdin_w)
    os.close(stderr_w)

    stderr_chunks = []
    while True:
        chunk = os.read(stderr_r, 65536)
        if not chunk:
            break
        stderr_chunks.append(chunk)
    os.close(stderr_r)

    waited_pid, status, rusage = os.wait4(pid, 0)
    wall_ms = (time.perf_counter() - t0) * 1000.0
    if os.WIFEXITED(status):
        rc = os.WEXITSTATUS(status)
    else:
        rc = -1
    if rc != 0:
        err = b"".join(stderr_chunks).decode(errors="replace")[-2000:]
        raise RuntimeError(
            f"host binary {bin_path.name} iter {iter_idx} exited with "
            f"code {rc}\nstderr tail:\n{err}"
        )
    return IterationSample(
        phase_ms={"Total (ms)": wall_ms},
        peak_rss_bytes=_peak_rss_bytes_from_child_rusage(rusage.ru_maxrss),
        wall_ms=wall_ms,
    )


def run_host_mode(
    program_dir: str,
    host_stdin: Optional[bytes],
    iters: int,
    warmup: int,
    raw_dir: Optional[Path] = None,
    resume: bool = False,
) -> ProgramModeResult:
    cache_path = _raw_json_path(raw_dir, program_dir, "host", "baseline") if raw_dir else None
    if resume and cache_path is not None and cache_path.exists():
        cached = _load_host_result_from_json(cache_path, program_dir, iters, warmup)
        if cached is not None and cached.error is None:
            print(f"    resume: host cache hit ({cache_path.name})", flush=True)
            return cached

    guest = GUEST_DIR / program_dir
    try:
        bin_path = _build_host_binary(guest)
    except subprocess.CalledProcessError as e:
        return ProgramModeResult(program_dir, "host", [], [], 0, error=f"build failed: {e}")

    warmup_samples = []
    timed_samples = []
    for i in range(warmup + iters):
        try:
            sample = _run_host_iteration(bin_path, host_stdin, i)
        except Exception as e:
            return ProgramModeResult(program_dir, "host", timed_samples, warmup_samples, 0, error=str(e))
        if i < warmup:
            warmup_samples.append(sample)
        else:
            timed_samples.append(sample)
    peak = max((s.peak_rss_bytes or 0 for s in timed_samples + warmup_samples), default=0)
    result = ProgramModeResult(
        program_dir, "host", timed_samples, warmup_samples, peak,
        extras={"host_binary": str(bin_path)},
    )
    if cache_path is not None:
        try:
            _write_host_cache(cache_path, result, iters, warmup)
        except OSError as e:
            print(f"    warning: could not write host cache {cache_path}: {e}", flush=True)
    return result


# ---------------------------------------------------------------------------
# VM-mode runners (via paper-bench binary)
# ---------------------------------------------------------------------------


def _read_input_bytes_for_program(spec: dict) -> Optional[bytes]:
    # Pulled from programs.rs defaults.  Keep in sync with that module!
    dir_name = spec["dir"]
    if dir_name == "regex":
        return (GUEST_DIR / "regex" / "regex_email.txt").read_bytes()
    if dir_name in ("bincode", "rkyv"):
        p = GUEST_DIR / dir_name / "minecraft_savedata.bin"
        return p.read_bytes() if p.exists() else None
    return None


def _ensure_cfg_json(paper_bench_bin: Path, program: str, cfg_dir: Path) -> Path:
    cfg_dir.mkdir(parents=True, exist_ok=True)
    out = cfg_dir / f"{program}.policy.json"
    if out.exists() and out.stat().st_size > 0:
        return out
    cmd = [
        str(paper_bench_bin), "emit-cfg",
        "--program", program,
        "--out", str(out),
    ]
    print(f"    emit-cfg: {program}", flush=True)
    subprocess.run(cmd, cwd=REPO_ROOT, check=True)
    return out


def run_vm_mode(
    paper_bench_bin: Path,
    program: str,
    mode: str,
    variant: str,
    iters: int,
    warmup: int,
    out_dir: Path,
    cfg_dir: Path,
    resume: bool = False,
) -> ProgramModeResult:
    out_json = _raw_json_path(out_dir, program, mode, variant)

    if resume and out_json.exists():
        cached = _load_vm_result_from_json(
            out_json, program, mode, variant, iters, warmup,
            explain_mismatch=True,
        )
        if cached is not None and cached.error is None:
            print(f"    resume: {mode}/{variant} cache hit ({out_json.name})", flush=True)
            return cached

    cfi_flags: List[str] = []
    if variant in ("cfi", "cfi_shadow"):
        cfg = _ensure_cfg_json(paper_bench_bin, program, cfg_dir)
        cfi_flags += ["--cfi-cfg-path", str(cfg)]
    if variant in ("shadow", "cfi_shadow"):
        cfi_flags += ["--enable-shadow-stack"]

    cmd = [
        str(paper_bench_bin), "run",
        "--program", program,
        "--mode", mode,
        "--iters", str(iters),
        "--warmup", str(warmup),
        "--out", str(out_json),
        *cfi_flags,
    ]
    print(f"    running: {' '.join(cmd[1:])}", flush=True)
    try:
        subprocess.run(cmd, cwd=REPO_ROOT, check=True)
    except subprocess.CalledProcessError as e:
        return ProgramModeResult(
            program, mode, [], [], 0, variant=variant,
            error=f"paper-bench failed (exit {e.returncode})",
        )

    cached = _load_vm_result_from_json(
        out_json, program, mode, variant, iters, warmup, explain_mismatch=False,
    )
    if cached is not None:
        return cached
    # Fall-through parse (tolerant of iter-count mismatch).
    with out_json.open() as f:
        data = json.load(f)
    timed = [IterationSample.from_json_row(r) for r in data["timed_iters"]]
    warm = [IterationSample.from_json_row(r) for r in data["warmup_iters"]]
    return ProgramModeResult(
        program, mode, timed, warm,
        int(data.get("peak_rss_bytes", 0) or 0),
        variant=variant,
        extras={
            "app_log_blowup": data.get("app_log_blowup"),
            "elf_size_bytes": data.get("elf_size_bytes"),
            "variant_flags": data.get("variant"),
        },
    )


# ---------------------------------------------------------------------------
# Aggregation
# ---------------------------------------------------------------------------


def _mean_std(xs: List[float]) -> tuple:
    if not xs:
        return (math.nan, math.nan, math.nan, math.nan)
    mn = min(xs)
    mx = max(xs)
    mean = stats.fmean(xs)
    sd = stats.pstdev(xs) if len(xs) > 1 else 0.0
    return (mean, sd, mn, mx)


# ---------------------------------------------------------------------------
# Excel output
# ---------------------------------------------------------------------------


HEADER_FILL = PatternFill(start_color="FFE6E6FA", end_color="FFE6E6FA", fill_type="solid")
HEADER_FONT = Font(bold=True)


def _autosize(ws):
    for col_cells in ws.columns:
        col_cells = list(col_cells)
        if not col_cells:
            continue
        col_letter = get_column_letter(col_cells[0].column)
        width = max((len(str(c.value)) for c in col_cells if c.value is not None), default=10)
        ws.column_dimensions[col_letter].width = min(max(width + 2, 10), 40)


def _write_header(ws, row: int, headers: List[str]):
    for j, h in enumerate(headers, 1):
        c = ws.cell(row=row, column=j, value=h)
        c.font = HEADER_FONT
        c.fill = HEADER_FILL
        c.alignment = Alignment(horizontal="center")


def write_excel(results: List[ProgramModeResult], out_path: Path, iters: int, warmup: int) -> None:
    wb = Workbook()

    # Sheet 1: Summary
    summary = wb.active
    summary.title = "Summary"
    headers = [
        "Program", "Mode", "Variant", "Status",
        "Total mean (ms)", "Total std (ms)",
        "Total min (ms)", "Total max (ms)",
        "Keygen mean (ms)", "Prove mean (ms)", "Execute mean (ms)", "Verify mean (ms)",
        "Proof size (bytes)", "Peak RSS (MiB)",
        "ELF size (bytes)", "Iterations", "Warmup",
    ]
    _write_header(summary, 1, headers)
    r = 2
    for res in results:
        total = [s.phase_ms.get("Total (ms)", math.nan) for s in res.timed]
        kg = [s.phase_ms["Keygen (ms)"] for s in res.timed if "Keygen (ms)" in s.phase_ms]
        pv = [s.phase_ms["Prove (ms)"] for s in res.timed if "Prove (ms)" in s.phase_ms]
        ex = [s.phase_ms["Execute (ms)"] for s in res.timed if "Execute (ms)" in s.phase_ms]
        vf = [s.phase_ms["Verify (ms)"] for s in res.timed if "Verify (ms)" in s.phase_ms]
        ps = [s.proof_size_bytes for s in res.timed if s.proof_size_bytes is not None]
        tmean, tstd, tmin, tmax = _mean_std([x for x in total if not math.isnan(x)])
        peak_mib = (res.peak_rss_bytes or 0) / (1024 * 1024)
        row = [
            res.program, res.mode, VARIANT_LABELS.get(res.variant, res.variant),
            (res.error or "ok"),
            tmean, tstd, tmin, tmax,
            (_mean_std(kg)[0] if kg else math.nan),
            (_mean_std(pv)[0] if pv else math.nan),
            (_mean_std(ex)[0] if ex else math.nan),
            (_mean_std(vf)[0] if vf else math.nan),
            (stats.median(ps) if ps else math.nan),
            peak_mib,
            res.extras.get("elf_size_bytes", ""),
            iters, warmup,
        ]
        for j, v in enumerate(row, 1):
            summary.cell(row=r, column=j, value=v)
        r += 1
    _autosize(summary)

    # Sheet 2: Per-iteration raw numbers
    raw = wb.create_sheet("Raw iterations")
    raw_headers = [
        "Program", "Mode", "Variant", "Iter", "Phase",
        "Keygen (ms)", "Prover setup (ms)", "Execute (ms)",
        "Prove (ms)", "Verify (ms)", "Total (ms)", "Proof size (bytes)",
    ]
    _write_header(raw, 1, raw_headers)
    r = 2
    for res in results:
        variant_label = VARIANT_LABELS.get(res.variant, res.variant)
        for phase_name, samples in (("warmup", res.warmup), ("timed", res.timed)):
            for i, s in enumerate(samples):
                raw.cell(row=r, column=1, value=res.program)
                raw.cell(row=r, column=2, value=res.mode)
                raw.cell(row=r, column=3, value=variant_label)
                raw.cell(row=r, column=4, value=i)
                raw.cell(row=r, column=5, value=phase_name)
                raw.cell(row=r, column=6, value=s.phase_ms.get("Keygen (ms)"))
                raw.cell(row=r, column=7, value=s.phase_ms.get("Prover setup (ms)"))
                raw.cell(row=r, column=8, value=s.phase_ms.get("Execute (ms)"))
                raw.cell(row=r, column=9, value=s.phase_ms.get("Prove (ms)"))
                raw.cell(row=r, column=10, value=s.phase_ms.get("Verify (ms)"))
                raw.cell(row=r, column=11, value=s.phase_ms.get("Total (ms)"))
                raw.cell(row=r, column=12, value=s.proof_size_bytes)
                r += 1
    _autosize(raw)

    # Sheet 3: Phase breakdown (prove mode only, per variant)
    prove = wb.create_sheet("Prove phase stats")
    ph_headers = ["Program", "Variant", "Phase",
                  "Mean (ms)", "Std (ms)", "Min (ms)", "Max (ms)", "n"]
    _write_header(prove, 1, ph_headers)
    r = 2
    for res in [x for x in results if x.mode == "prove"]:
        variant_label = VARIANT_LABELS.get(res.variant, res.variant)
        for label in ["Keygen (ms)", "Prover setup (ms)", "Prove (ms)", "Verify (ms)", "Total (ms)"]:
            xs = [s.phase_ms[label] for s in res.timed if label in s.phase_ms]
            mean, sd, mn, mx = _mean_std(xs)
            prove.cell(row=r, column=1, value=res.program)
            prove.cell(row=r, column=2, value=variant_label)
            prove.cell(row=r, column=3, value=label)
            prove.cell(row=r, column=4, value=mean)
            prove.cell(row=r, column=5, value=sd)
            prove.cell(row=r, column=6, value=mn)
            prove.cell(row=r, column=7, value=mx)
            prove.cell(row=r, column=8, value=len(xs))
            r += 1
    _autosize(prove)

    # Sheet 4: Variant overhead vs baseline (per program x mode)
    overhead = wb.create_sheet("Variant overhead")
    oh_headers = [
        "Program", "Mode", "Variant",
        "Baseline total (ms)", "Variant total (ms)", "Overhead (ms)", "Overhead (%)",
        "Baseline proof size", "Variant proof size", "Proof size overhead (%)",
        "Baseline peak RSS (MiB)", "Variant peak RSS (MiB)", "RSS overhead (%)",
    ]
    _write_header(overhead, 1, oh_headers)

    # Index baseline results for quick lookup.
    baseline_by_key = {
        (r.program, r.mode): r for r in results if r.variant == "baseline"
    }

    r = 2
    for res in results:
        if res.variant == "baseline":
            continue
        base = baseline_by_key.get((res.program, res.mode))
        if base is None or not base.timed:
            continue

        def mean_total(res):
            xs = [s.phase_ms.get("Total (ms)") for s in res.timed]
            xs = [x for x in xs if x is not None]
            return (stats.fmean(xs) if xs else math.nan)

        def median_proof(res):
            xs = [s.proof_size_bytes for s in res.timed if s.proof_size_bytes is not None]
            return (stats.median(xs) if xs else math.nan)

        def peak_rss_mib(res):
            return (res.peak_rss_bytes or 0) / (1024 * 1024)

        bt = mean_total(base)
        vt = mean_total(res)
        bp = median_proof(base)
        vp = median_proof(res)
        br = peak_rss_mib(base)
        vr = peak_rss_mib(res)

        def pct(a, b):
            return (b - a) / a * 100.0 if (a and not math.isnan(a) and a != 0) else math.nan

        row = [
            res.program, res.mode, VARIANT_LABELS.get(res.variant, res.variant),
            bt, vt, (vt - bt) if not (math.isnan(bt) or math.isnan(vt)) else math.nan,
            pct(bt, vt),
            bp, vp, pct(bp, vp),
            br, vr, pct(br, vr),
        ]
        for j, v in enumerate(row, 1):
            overhead.cell(row=r, column=j, value=v)
        r += 1
    _autosize(overhead)

    # Sheet 5: Metadata / reproducibility
    meta = wb.create_sheet("Metadata")
    meta["A1"] = "Key"
    meta["B1"] = "Value"
    meta["A1"].font = HEADER_FONT
    meta["B1"].font = HEADER_FONT
    r = 2
    for k, v in [
        ("Timed iterations", iters),
        ("Warmup iterations", warmup),
        ("Platform", sys.platform),
        ("Repo root", str(REPO_ROOT)),
        ("Generated", time.strftime("%Y-%m-%d %H:%M:%S")),
    ]:
        meta.cell(row=r, column=1, value=k)
        meta.cell(row=r, column=2, value=v)
        r += 1
    _autosize(meta)

    wb.save(out_path)
    print(f"[paper_bench] wrote Excel workbook: {out_path}", flush=True)


# ---------------------------------------------------------------------------
# CLI entry
# ---------------------------------------------------------------------------


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--iters", type=int, default=10, help="Timed iterations per (program, mode).")
    parser.add_argument("--warmup", type=int, default=2, help="Warmup iterations per (program, mode).")
    parser.add_argument("--modes", nargs="+", default=list(MODES),
                        choices=MODES, help="Subset of modes to run.")
    parser.add_argument("--variants", nargs="+", default=["baseline"],
                        choices=list(VARIANTS),
                        help=("Security-hardening variants to bench in VM modes "
                              "(`execute` and `prove`).  Host mode ignores this. "
                              "Default: baseline only."))
    parser.add_argument("--programs", nargs="*", default=None,
                        help="Specific program names to run (default: all).")
    parser.add_argument("--skip", nargs="*", default=[], help="Programs to skip.")
    parser.add_argument("--out", type=Path, default=REPO_ROOT / "paper_bench_results.xlsx",
                        help="Output Excel file.")
    parser.add_argument("--raw-dir", type=Path,
                        default=REPO_ROOT / ".paper_bench_raw",
                        help="Where to stash per-run JSON files.")
    parser.add_argument("--cfg-dir", type=Path,
                        default=REPO_ROOT / ".paper_bench_cfg",
                        help="Where to cache the control-flow policy extracted from each program.")
    parser.add_argument("--skip-elf-build", action="store_true",
                        help="Don't run the build-elfs helper (assume ELFs already built).")
    parser.add_argument("--skip-host-build", action="store_true",
                        help="Skip host-mode entirely (overrides --modes if it contains 'host').")
    parser.add_argument("--resume", action="store_true",
                        help=("Reuse existing per-(program,mode,variant) JSONs "
                              "under --raw-dir instead of re-running, when the "
                              "cached iter/warmup counts match.  Cached results "
                              "with errors are still re-attempted."))
    parser.add_argument(
        "--discover-programs-from-raw",
        action="store_true",
        help=("Set --programs from the `*.json` filenames under --raw-dir "
              "(implies you want an offline Excel from an existing snapshot). "
              "Use with --resume to avoid accidentally benching the full suite."),
    )
    args = parser.parse_args(argv)

    args.raw_dir = _resolve_repo_path(args.raw_dir)
    args.cfg_dir = _resolve_repo_path(args.cfg_dir)
    args.out = _resolve_repo_path(args.out)

    args.raw_dir.mkdir(parents=True, exist_ok=True)

    paper_bench_bin = build_paper_bench_binary()
    programs_info = list_programs(paper_bench_bin)

    if not args.skip_elf_build:
        build_all_elfs()

    if args.discover_programs_from_raw:
        discovered = _discover_program_names_in_raw_dir(args.raw_dir)
        if not discovered:
            print(
                f"[paper_bench] error: --discover-programs-from-raw found no "
                f"*.json under {args.raw_dir}",
                file=sys.stderr,
            )
            sys.exit(2)
        args.programs = discovered
        print(
            f"[paper_bench] discovered {len(discovered)} program(s) from {args.raw_dir}: "
            f"{' '.join(discovered)}",
            flush=True,
        )

    selected = programs_info
    if args.programs:
        selected = [p for p in selected if p["name"] in args.programs or p["dir"] in args.programs]
    selected = [p for p in selected if p["name"] not in args.skip and p["dir"] not in args.skip]

    if not selected:
        print(
            "[paper_bench] error: no programs match --programs / --skip.  "
            "Check names against `target/release/paper-bench programs`.  "
            "If rebuilding from JSON only, try --discover-programs-from-raw.",
            file=sys.stderr,
        )
        sys.exit(2)

    modes = list(args.modes)
    if args.skip_host_build and "host" in modes:
        modes = [m for m in modes if m != "host"]

    all_results: List[ProgramModeResult] = []
    for prog in selected:
        print(f"[paper_bench] program: {prog['name']}", flush=True)
        for mode in modes:
            if mode == "host" and not prog.get("supports_host", True):
                print(f"    skipping host mode for {prog['name']}", flush=True)
                continue
            if mode == "host":
                stdin_bytes = _read_input_bytes_for_program(prog)
                all_results.append(run_host_mode(
                    prog["dir"], stdin_bytes, args.iters, args.warmup,
                    raw_dir=args.raw_dir, resume=args.resume,
                ))
                continue
            for variant in args.variants:
                all_results.append(run_vm_mode(
                    paper_bench_bin, prog["name"], mode, variant,
                    args.iters, args.warmup, args.raw_dir, args.cfg_dir,
                    resume=args.resume,
                ))

    write_excel(all_results, args.out, args.iters, args.warmup)


if __name__ == "__main__":
    main()

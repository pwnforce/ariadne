mod mem;
mod programs;

use std::{path::PathBuf, sync::Arc, time::Instant};

use clap::{Parser, ValueEnum};
use eyre::{eyre, Result};
use openvm_benchmarks_utils::{build_elf, get_elf_path, read_elf_file};
use openvm_circuit::arch::{instructions::exe::VmExe, VmExecutor};
use openvm_native_circuit::NativeCpuBuilder;
use openvm_rv32im_circuit::runtime_stats as jalr_stats;
use openvm_sdk::{
    config::{
        AppConfig, SdkRv32I, SdkVmBuilder, SdkVmConfig, TranspilerConfig, DEFAULT_APP_LOG_BLOWUP,
    },
    prover::verify_app_proof,
    GenericSdk,
};
use openvm_stark_sdk::{
    config::{baby_bear_poseidon2::BabyBearPoseidon2Engine, FriParameters},
    p3_baby_bear::BabyBear,
};
use openvm_transpiler::{
    cfg::{extract_cfi_policy, CfiPolicyStats},
    elf::Elf,
    FromElf,
};
use serde::{Deserialize, Serialize};
use tracing_subscriber::EnvFilter;

use crate::{mem::peak_rss_bytes, programs::find_program};

type F = BabyBear;
type Poseidon2Engine = BabyBearPoseidon2Engine;

#[derive(Copy, Clone, Debug, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Mode {
    /// Run the ELF through the VM interpreter only - no trace, no proof.
    Execute,
    /// Full prove pipeline: keygen -> prove (execute + trace + STARK) -> verify.
    Prove,
}

#[derive(Parser, Debug)]
#[command(author, version)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(clap::Subcommand, Debug)]
enum Cmd {
    /// Run one program in one mode and emit a JSON file.
    Run(RunArgs),
    /// Print the list of known programs and their capabilities as JSON.
    Programs,
    /// Extract the control-flow policy of a program from its ELF and write it as JSON.
    EmitCfg(EmitCfgArgs),
    /// Execute a program once and report static and dynamic control-flow statistics, including
    /// whether every executed JALR edge is covered by the extracted policy.
    CfiStats(CfiStatsArgs),
}

#[derive(clap::Args, Debug)]
struct CfiStatsArgs {
    /// Program name or directory under `benchmarks/guest/`.
    #[arg(long)]
    program: String,
    /// Output JSON file.
    #[arg(long)]
    out: PathBuf,
    /// Pre-built ELF override (same resolution as `run`).
    #[arg(long)]
    elf: Option<PathBuf>,
}

#[derive(clap::Args, Debug)]
struct EmitCfgArgs {
    /// Program name or directory under `benchmarks/guest/`.
    #[arg(long)]
    program: String,
    /// Output policy file.
    #[arg(long)]
    out: PathBuf,
    /// Pre-built ELF override (same resolution as `run`).
    #[arg(long)]
    elf: Option<PathBuf>,
}

#[derive(clap::Args, Debug)]
struct RunArgs {
    /// Program name or directory under `benchmarks/guest/`.
    #[arg(long)]
    program: String,

    /// Which mode to benchmark.
    #[arg(long, value_enum)]
    mode: Mode,

    /// Number of timed iterations (after warmup).
    #[arg(long, default_value_t = 10)]
    iters: usize,

    /// Number of untimed warmup iterations.
    #[arg(long, default_value_t = 2)]
    warmup: usize,

    /// Output JSON file.
    #[arg(long)]
    out: PathBuf,

    /// Application FRI log blowup. Defaults to the SDK default.
    #[arg(long)]
    app_log_blowup: Option<usize>,

    /// Pre-built ELF file path. If omitted, the harness builds the guest ELF
    /// from source via `build_elf`.
    #[arg(long)]
    elf: Option<PathBuf>,
    /// Control-flow policy file written by `emit-cfg`. Enables forward-edge CFI.
    #[arg(long)]
    cfi_cfg_path: Option<PathBuf>,

    /// Skip the policy check during trace generation and keep only the lookup argument.
    #[arg(long, default_value_t = false)]
    skip_runtime_cfi_check: bool,

    /// Enable the shadow stack for backward-edge CFI.
    #[arg(long, default_value_t = false)]
    enable_shadow_stack: bool,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
struct PhaseTimings {
    /// Milliseconds spent in proving-key generation.
    pub keygen_ms: Option<f64>,
    /// Milliseconds spent constructing the prover (includes exe commitment).
    pub prover_setup_ms: Option<f64>,
    /// Milliseconds spent in `interpreter.execute` (execute mode only).
    pub execute_ms: Option<f64>,
    /// Milliseconds spent in `prover.prove`
    pub prove_ms: Option<f64>,
    /// Milliseconds spent in `verify_app_proof`.
    pub verify_ms: Option<f64>,
    /// Total wall-clock milliseconds for the iteration.
    pub total_ms: f64,
    /// Proof size in bytes (prove mode only).
    pub proof_size_bytes: Option<u64>,
}

#[derive(Serialize, Deserialize, Debug, Default)]
struct VariantFlags {
    cfi_cfg_path: Option<String>,
    skip_runtime_cfi_check: bool,
    enable_shadow_stack: bool,
}

#[derive(Serialize, Deserialize, Debug)]
struct RunResult {
    program: String,
    mode: Mode,
    iters: usize,
    warmup: usize,
    app_log_blowup: usize,
    variant: VariantFlags,
    warmup_iters: Vec<PhaseTimings>,
    timed_iters: Vec<PhaseTimings>,
    peak_rss_bytes: u64,
    elf_size_bytes: u64,
}

fn variant_from_cli(cli: &RunArgs) -> VariantFlags {
    VariantFlags {
        cfi_cfg_path: cli
            .cfi_cfg_path
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned()),
        skip_runtime_cfi_check: cli.skip_runtime_cfi_check,
        enable_shadow_stack: cli.enable_shadow_stack,
    }
}

fn apply_cfi_overrides(cfg: &mut SdkVmConfig, cli: &RunArgs) {
    let rv32i = cfg.rv32i.get_or_insert_with(SdkRv32I::default);
    if let Some(path) = &cli.cfi_cfg_path {
        rv32i.cfi_cfg_path = Some(path.to_string_lossy().into_owned());
    }
    rv32i.skip_runtime_cfi_check = cli.skip_runtime_cfi_check;
    rv32i.enable_shadow_stack = cli.enable_shadow_stack;
}

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("warn,paper_bench=info"));
    let _ = tracing_subscriber::fmt().with_env_filter(filter).try_init();
}

fn load_or_build_elf(program_dir: &std::path::Path, elf_override: Option<&PathBuf>) -> Result<Elf> {
    if let Some(path) = elf_override {
        return read_elf_file(&path.to_path_buf()).map_err(Into::into);
    }
    let cached = get_elf_path(&program_dir.to_path_buf());
    if cached.exists() {
        return read_elf_file(&cached).map_err(Into::into);
    }
    // Otherwise build it now.
    build_elf(&program_dir.to_path_buf(), "release".to_string())
}

fn run_execute(cli: &RunArgs) -> Result<RunResult> {
    let spec = find_program(&cli.program)?;
    let mut vm_config = spec.sdk_vm_config()?;
    apply_cfi_overrides(&mut vm_config, cli);

    let elf = load_or_build_elf(&spec.guest_dir(), cli.elf.as_ref())?;
    let elf_size_bytes = elf.instructions.len() as u64 * 4;

    let transpiler = vm_config.transpiler();
    let exe = Arc::new(VmExe::<F>::from_elf(elf, transpiler)?);

    let executor = VmExecutor::<F, SdkVmConfig>::new(vm_config.clone())
        .map_err(|e| eyre!("failed to build VmExecutor: {e:?}"))?;

    let mut warmup = Vec::with_capacity(cli.warmup);
    let mut timed = Vec::with_capacity(cli.iters);

    for i in 0..(cli.warmup + cli.iters) {
        let stdin = spec.build_stdin()?;
        let interpreter = executor
            .instance(&exe)
            .map_err(|e| eyre!("failed to build interpreter: {e:?}"))?;

        let t0 = Instant::now();
        interpreter
            .execute(stdin, None)
            .map_err(|e| eyre!("execute failed: {e:?}"))?;
        let total_ms = t0.elapsed().as_secs_f64() * 1000.0;

        let row = PhaseTimings {
            execute_ms: Some(total_ms),
            total_ms,
            ..Default::default()
        };
        if i < cli.warmup {
            warmup.push(row);
        } else {
            timed.push(row);
        }
    }

    Ok(RunResult {
        program: spec.name.to_string(),
        mode: cli.mode,
        iters: cli.iters,
        warmup: cli.warmup,
        app_log_blowup: cli.app_log_blowup.unwrap_or(DEFAULT_APP_LOG_BLOWUP),
        variant: variant_from_cli(cli),
        warmup_iters: warmup,
        timed_iters: timed,
        peak_rss_bytes: peak_rss_bytes(),
        elf_size_bytes,
    })
}

fn run_prove(cli: &RunArgs) -> Result<RunResult> {
    let spec = find_program(&cli.program)?;
    let mut sdk_vm_config = spec.sdk_vm_config()?;
    apply_cfi_overrides(&mut sdk_vm_config, cli);
    let app_log_blowup = cli.app_log_blowup.unwrap_or(DEFAULT_APP_LOG_BLOWUP);
    sdk_vm_config.as_mut().max_constraint_degree = (1 << app_log_blowup) + 1;

    let app_config: AppConfig<SdkVmConfig> = AppConfig {
        app_fri_params: FriParameters::standard_with_100_bits_security(app_log_blowup).into(),
        app_vm_config: sdk_vm_config.clone(),
        leaf_fri_params: FriParameters::standard_with_100_bits_security(app_log_blowup).into(),
        compiler_options: Default::default(),
    };

    let elf = load_or_build_elf(&spec.guest_dir(), cli.elf.as_ref())?;
    let elf_size_bytes = (elf.instructions.len() as u64) * 4;

    let transpiler = sdk_vm_config.transpiler();
    let exe = Arc::new(VmExe::<F>::from_elf(elf, transpiler)?);

    let mut warmup = Vec::with_capacity(cli.warmup);
    let mut timed = Vec::with_capacity(cli.iters);

    for i in 0..(cli.warmup + cli.iters) {
        let stdin = spec.build_stdin()?;

        let iter_t0 = Instant::now();

        // --- keygen -----------------------------------------------------
        let sdk =
            GenericSdk::<Poseidon2Engine, SdkVmBuilder, NativeCpuBuilder>::new(app_config.clone())?;
        let kg_t0 = Instant::now();
        let (_app_pk, app_vk) = sdk.app_keygen();
        let keygen_ms = kg_t0.elapsed().as_secs_f64() * 1000.0;

        // --- prover setup (includes program commitment) ----------------
        let ps_t0 = Instant::now();
        let mut prover = sdk
            .app_prover(exe.clone())?
            .with_program_name(spec.name.to_string());
        let prover_setup_ms = ps_t0.elapsed().as_secs_f64() * 1000.0;

        // --- prove ------------------------------------------------------
        let pr_t0 = Instant::now();
        let app_proof = prover
            .prove(stdin)
            .map_err(|e| eyre!("prove failed: {e:?}"))?;
        let prove_ms = pr_t0.elapsed().as_secs_f64() * 1000.0;

        // --- verify -----------------------------------------------------
        let v_t0 = Instant::now();
        verify_app_proof(&app_vk, &app_proof).map_err(|e| eyre!("verify failed: {e:?}"))?;
        let verify_ms = v_t0.elapsed().as_secs_f64() * 1000.0;

        // --- proof size -------------------------------------------------
        let proof_bytes =
            bitcode::serialize(&app_proof).map_err(|e| eyre!("proof serialize failed: {e:?}"))?;
        let proof_size_bytes = proof_bytes.len() as u64;

        let total_ms = iter_t0.elapsed().as_secs_f64() * 1000.0;

        let row = PhaseTimings {
            keygen_ms: Some(keygen_ms),
            prover_setup_ms: Some(prover_setup_ms),
            execute_ms: None,
            prove_ms: Some(prove_ms),
            verify_ms: Some(verify_ms),
            total_ms,
            proof_size_bytes: Some(proof_size_bytes),
        };
        if i < cli.warmup {
            warmup.push(row);
        } else {
            timed.push(row);
        }
    }

    Ok(RunResult {
        program: spec.name.to_string(),
        mode: cli.mode,
        iters: cli.iters,
        warmup: cli.warmup,
        app_log_blowup,
        variant: variant_from_cli(cli),
        warmup_iters: warmup,
        timed_iters: timed,
        peak_rss_bytes: peak_rss_bytes(),
        elf_size_bytes,
    })
}

fn do_run(args: &RunArgs) -> Result<()> {
    let result = match args.mode {
        Mode::Execute => run_execute(args)?,
        Mode::Prove => run_prove(args)?,
    };
    if let Some(parent) = args.out.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let file = std::fs::File::create(&args.out)?;
    serde_json::to_writer_pretty(file, &result)?;
    tracing::info!(
        "wrote {} timings to {}",
        result.timed_iters.len(),
        args.out.display()
    );
    Ok(())
}

#[derive(Serialize)]
struct ProgramInfo {
    name: String,
    dir: String,
    supports_host: bool,
    has_input: bool,
}

fn list_programs() -> Result<()> {
    let infos: Vec<ProgramInfo> = programs::all_programs()
        .into_iter()
        .map(|p| ProgramInfo {
            name: p.name.to_string(),
            dir: p.dir.to_string(),
            supports_host: p.supports_host,
            has_input: !matches!(p.input, programs::InputKind::None),
        })
        .collect();
    serde_json::to_writer_pretty(std::io::stdout(), &infos)?;
    println!();
    Ok(())
}

#[derive(Serialize, Debug)]
struct PolicyStats {
    /// Number of `(from_pc, to_pc)` pairs in the policy.
    edges: usize,
    instructions: usize,
    functions: usize,
    address_taken_functions: usize,
    direct_sites: usize,
    indirect_call_sites: usize,
    other_link_sites: usize,
    indirect_jump_sites: usize,
    return_sites: usize,
}

impl PolicyStats {
    fn new(edges: usize, stats: &CfiPolicyStats) -> Self {
        Self {
            edges,
            instructions: stats.instructions,
            functions: stats.functions,
            address_taken_functions: stats.address_taken_functions,
            direct_sites: stats.direct_sites,
            indirect_call_sites: stats.indirect_call_sites,
            other_link_sites: stats.other_link_sites,
            indirect_jump_sites: stats.indirect_jump_sites,
            return_sites: stats.return_sites,
        }
    }
}

#[derive(Serialize, Debug)]
struct CfiStatsResult {
    program: String,
    /// Wall-clock time of the single execute pass (ms).
    execute_ms: f64,
    /// Number of instructions in the transpiled program.
    static_instrs: usize,
    /// Static control-flow policy extracted from the ELF.
    policy: PolicyStats,
    /// Counters of the JALR instructions that were executed.
    jalr_stats: jalr_stats::JalrRuntimeStats,
    /// Executed `(from_pc, to_pc)` pairs that the policy does not contain. Must be empty.
    edges_outside_policy: Vec<(u32, u32)>,
}

fn write_json_file(
    path: &std::path::Path,
    write: impl FnOnce(std::fs::File) -> Result<()>,
) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    write(std::fs::File::create(path)?)
}

fn run_cfi_stats(args: &CfiStatsArgs) -> Result<()> {
    let spec = find_program(&args.program)?;
    let vm_config = spec.sdk_vm_config()?;

    let elf = load_or_build_elf(&spec.guest_dir(), args.elf.as_ref())?;
    let policy = extract_cfi_policy(&elf);

    let transpiler = vm_config.transpiler();
    let exe = Arc::new(VmExe::<F>::from_elf(elf, transpiler)?);
    let static_instrs = exe
        .program
        .instructions_and_debug_infos
        .iter()
        .filter(|s| s.is_some())
        .count();

    let executor = VmExecutor::<F, SdkVmConfig>::new(vm_config.clone())
        .map_err(|e| eyre!("failed to build VmExecutor: {e:?}"))?;
    let stdin = spec.build_stdin()?;
    let interpreter = executor
        .instance(&exe)
        .map_err(|e| eyre!("failed to build interpreter: {e:?}"))?;

    jalr_stats::enable();
    let t0 = Instant::now();
    interpreter
        .execute(stdin, None)
        .map_err(|e| eyre!("execute failed: {e:?}"))?;
    let execute_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let edges_outside_policy: Vec<(u32, u32)> = jalr_stats::executed_edges()
        .into_iter()
        .filter(|edge| policy.edges.binary_search(edge).is_err())
        .collect();
    let stats = jalr_stats::take();
    jalr_stats::disable();

    let result = CfiStatsResult {
        program: spec.name.to_string(),
        execute_ms,
        static_instrs,
        policy: PolicyStats::new(policy.edges.len(), &policy.stats),
        jalr_stats: stats,
        edges_outside_policy,
    };

    write_json_file(&args.out, |f| Ok(serde_json::to_writer_pretty(f, &result)?))?;
    tracing::info!(
        "cfi-stats: {} policy_edges={} jalrs={} calls={} returns={} tails={} max_depth={} \
         executed_edges={} -> {}",
        spec.name,
        result.policy.edges,
        result.jalr_stats.jalrs_total,
        result.jalr_stats.calls,
        result.jalr_stats.returns,
        result.jalr_stats.tails_or_ijumps,
        result.jalr_stats.max_depth,
        result.jalr_stats.unique_edges_total,
        args.out.display(),
    );
    if !result.edges_outside_policy.is_empty() {
        return Err(eyre!(
            "{} executed {} JALR edge(s) that the extracted policy does not contain",
            spec.name,
            result.edges_outside_policy.len()
        ));
    }
    Ok(())
}

fn emit_cfg(args: &EmitCfgArgs) -> Result<()> {
    let spec = find_program(&args.program)?;
    let elf = load_or_build_elf(&spec.guest_dir(), args.elf.as_ref())?;
    let policy = extract_cfi_policy(&elf);

    write_json_file(&args.out, |f| {
        use std::io::Write;
        let mut f = std::io::BufWriter::new(f);
        f.write_all(policy.to_json().as_bytes())?;
        Ok(f.flush()?)
    })?;
    tracing::info!(
        "wrote {} edges for program {} to {}",
        policy.edges.len(),
        spec.name,
        args.out.display()
    );
    Ok(())
}

fn main() -> Result<()> {
    init_tracing();
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Run(args) => do_run(&args),
        Cmd::Programs => list_programs(),
        Cmd::EmitCfg(args) => emit_cfg(&args),
        Cmd::CfiStats(args) => run_cfi_stats(&args),
    }
}

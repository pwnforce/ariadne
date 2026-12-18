use std::path::PathBuf;

use eyre::{eyre, Result};
use openvm_benchmarks_utils::get_programs_dir;
use openvm_sdk::{config::SdkVmConfig, StdIn};

#[derive(Clone)]
pub enum InputKind {
    None,
    BytesFromFile(&'static str),
}

#[derive(Clone)]
pub struct ProgramSpec {
    pub dir: &'static str,
    pub name: &'static str,
    pub openvm_toml: &'static str,
    pub input: InputKind,
    pub supports_host: bool,
}

macro_rules! toml_for {
    ($dir:literal) => {
        include_str!(concat!("../../guest/", $dir, "/openvm.toml"))
    };
}

pub fn all_programs() -> Vec<ProgramSpec> {
    use InputKind::*;
    vec![
        ProgramSpec {
            dir: "fibonacci_iterative",
            name: "fibonacci_iterative",
            openvm_toml: toml_for!("fibonacci_iterative"),
            input: None,
            supports_host: true,
        },
        ProgramSpec {
            dir: "fibonacci_recursive",
            name: "fibonacci_recursive",
            openvm_toml: toml_for!("fibonacci_recursive"),
            input: None,
            supports_host: true,
        },
        ProgramSpec {
            dir: "quicksort",
            name: "quicksort",
            openvm_toml: toml_for!("quicksort"),
            input: None,
            supports_host: true,
        },
        ProgramSpec {
            dir: "bubblesort",
            name: "bubblesort",
            openvm_toml: toml_for!("bubblesort"),
            input: None,
            supports_host: true,
        },
        ProgramSpec {
            dir: "factorial_iterative_u256",
            name: "factorial_iterative_u256",
            openvm_toml: toml_for!("factorial_iterative_u256"),
            input: None,
            supports_host: true,
        },
        ProgramSpec {
            dir: "keccak256",
            name: "keccak256",
            openvm_toml: toml_for!("keccak256"),
            input: None,
            supports_host: true,
        },
        ProgramSpec {
            dir: "keccak256_iter",
            name: "keccak256_iter",
            openvm_toml: toml_for!("keccak256_iter"),
            input: None,
            supports_host: true,
        },
        ProgramSpec {
            dir: "sha256",
            name: "sha256",
            openvm_toml: toml_for!("sha256"),
            input: None,
            supports_host: true,
        },
        ProgramSpec {
            dir: "sha256_iter",
            name: "sha256_iter",
            openvm_toml: toml_for!("sha256_iter"),
            input: None,
            supports_host: true,
        },
        ProgramSpec {
            dir: "revm_transfer",
            name: "revm_transfer",
            openvm_toml: toml_for!("revm_transfer"),
            input: None,
            supports_host: true,
        },
        ProgramSpec {
            dir: "pairing",
            name: "pairing",
            openvm_toml: toml_for!("pairing"),
            input: None,
            supports_host: true,
        },
        ProgramSpec {
            dir: "regex",
            name: "regex",
            openvm_toml: toml_for!("regex"),
            input: BytesFromFile("regex_email.txt"),
            supports_host: true,
        },
        ProgramSpec {
            dir: "bincode",
            name: "bincode",
            openvm_toml: toml_for!("bincode"),
            input: BytesFromFile("minecraft_savedata.bin"),
            supports_host: true,
        },
        ProgramSpec {
            dir: "rkyv",
            name: "rkyv",
            openvm_toml: toml_for!("rkyv"),
            input: BytesFromFile("minecraft_savedata.bin"),
            supports_host: true,
        },
        ProgramSpec {
            dir: "password_checker",
            name: "password_checker",
            openvm_toml: toml_for!("password_checker"),
            input: None,
            supports_host: true,
        },
        ProgramSpec {
            dir: "voting_machine",
            name: "voting_machine",
            openvm_toml: toml_for!("voting_machine"),
            input: None,
            supports_host: true,
        },
        ProgramSpec {
            dir: "ecdsa_k256",
            name: "ecdsa_k256",
            openvm_toml: toml_for!("ecdsa_k256"),
            input: None,
            // k256 ECC precompiles are not used off-zkvm, but the guest still
            // builds as a regular binary.
            supports_host: true,
        },
        ProgramSpec {
            dir: "smartcore_ml",
            name: "smartcore_ml",
            openvm_toml: toml_for!("smartcore_ml"),
            input: None,
            supports_host: true,
        },
        ProgramSpec {
            dir: "jwt_validator",
            name: "jwt_validator",
            openvm_toml: toml_for!("jwt_validator"),
            input: None,
            supports_host: true,
        },
    ]
}

impl ProgramSpec {
    pub fn guest_dir(&self) -> PathBuf {
        get_programs_dir().join(self.dir)
    }

    /// Parse the embedded `openvm.toml` into an `SdkVmConfig` (the
    /// `app_vm_config` section).
    pub fn sdk_vm_config(&self) -> Result<SdkVmConfig> {
        Ok(SdkVmConfig::from_toml(self.openvm_toml)?.app_vm_config)
    }

    /// Build the `StdIn` for VM-side runs.
    pub fn build_stdin(&self) -> Result<StdIn> {
        match &self.input {
            InputKind::None => Ok(StdIn::default()),
            InputKind::BytesFromFile(rel) => {
                let path = self.guest_dir().join(rel);
                let bytes = std::fs::read(&path).map_err(|e| {
                    eyre!(
                        "failed to read input file {:?} for program {}: {}",
                        path,
                        self.name,
                        e
                    )
                })?;
                Ok(StdIn::from_bytes(&bytes))
            }
        }
    }

    #[allow(dead_code)]
    pub fn host_stdin_bytes(&self) -> Result<Option<Vec<u8>>> {
        match &self.input {
            InputKind::None => Ok(Option::None),
            InputKind::BytesFromFile(rel) => {
                let path = self.guest_dir().join(rel);
                let bytes = std::fs::read(&path).map_err(|e| {
                    eyre!(
                        "failed to read input file {:?} for program {}: {}",
                        path,
                        self.name,
                        e
                    )
                })?;
                Ok(Some(bytes))
            }
        }
    }
}

pub fn find_program(name: &str) -> Result<ProgramSpec> {
    all_programs()
        .into_iter()
        .find(|p| p.name == name || p.dir == name)
        .ok_or_else(|| eyre!("unknown program: {name}"))
}

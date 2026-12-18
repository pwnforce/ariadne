#[cfg(test)]
mod tests {
    use std::{collections::HashMap, sync::Arc};

    use eyre::Result;
    use openvm_circuit::{
        arch::{
            hasher::poseidon2::vm_poseidon2_hasher, vm::VirtualMachine, ExecutionError, Streams,
            VmExecutor,
        },
        system::memory::{
            merkle::{public_values::UserPublicValuesProof, MerkleTree},
            online::LinearMemory,
        },
        utils::{
            air_test, air_test_impl, air_test_with_min_segments, test_system_config,
            TestStarkEngine,
        },
    };
    use openvm_instructions::{
        exe::VmExe,
        instruction::Instruction,
        program::{DEFAULT_PC_STEP, PC_BITS},
        LocalOpcode, SystemOpcode,
    };
    use openvm_rv32im_circuit::{Rv32IBuilder, Rv32IConfig, Rv32ImBuilder, Rv32ImConfig};
    use openvm_rv32im_guest::hint_load_by_key_encode;
    use openvm_rv32im_transpiler::{
        DivRemOpcode, MulHOpcode, MulOpcode, Rv32ITranspilerExtension, Rv32IoTranspilerExtension,
        Rv32MTranspilerExtension,
    };
    use openvm_stark_sdk::{
        config::FriParameters,
        engine::{StarkEngine, StarkFriEngine},
        openvm_stark_backend::p3_field::PrimeCharacteristicRing,
        p3_baby_bear::BabyBear,
    };
    use openvm_toolchain_tests::{
        build_example_program_at_path, build_example_program_at_path_with_features,
        get_programs_dir,
    };
    use openvm_transpiler::{cfg::extract_cfi_policy, elf::Elf, transpiler::Transpiler, FromElf};
    use strum::IntoEnumIterator;
    use test_case::test_case;

    type F = BabyBear;

    #[cfg(test)]
    fn test_rv32im_config() -> Rv32ImConfig {
        Rv32ImConfig {
            rv32i: Rv32IConfig {
                system: test_system_config(),
                ..Default::default()
            },
            ..Default::default()
        }
    }

    #[test_case("fibonacci", 1)]
    fn test_rv32i(example_name: &str, min_segments: usize) -> Result<()> {
        let config = Rv32IConfig::default();
        let elf = build_example_program_at_path(get_programs_dir!(), example_name, &config)?;
        let mut exe = VmExe::from_elf(
            elf,
            Transpiler::<F>::default()
                .with_extension(Rv32ITranspilerExtension)
                .with_extension(Rv32MTranspilerExtension)
                .with_extension(Rv32IoTranspilerExtension),
        )?;
        change_rv32m_insn_to_nop(&mut exe);
        air_test_with_min_segments(Rv32IBuilder, config, exe, vec![], min_segments);
        Ok(())
    }

    #[test]
    fn test_suspend() -> Result<()> {
        let config = test_rv32im_config();
        let elf = build_example_program_at_path(get_programs_dir!(), "fibonacci", &config)?;
        let exe = VmExe::from_elf(
            elf,
            Transpiler::<F>::default()
                .with_extension(Rv32ITranspilerExtension)
                .with_extension(Rv32MTranspilerExtension)
                .with_extension(Rv32IoTranspilerExtension),
        )?;

        let executor = VmExecutor::new(config)?;
        let instance = executor.instance(&exe)?;
        let state = instance.execute(vec![], Some(10))?;
        let state = instance.execute_from_state(state, Some(10))?;
        let end_state1 = instance.execute_from_state(state, None)?;
        let end_state2 = instance.execute(vec![], None)?;
        assert_eq!(end_state1.pc(), end_state2.pc());
        for addr_space in 1..end_state1.memory.memory.mem.len() {
            assert_eq!(
                end_state1.memory.memory.mem[addr_space].size(),
                end_state2.memory.memory.mem[addr_space].size()
            );
            let len = end_state2.memory.memory.mem[addr_space].size();
            for i in 0..len {
                unsafe {
                    assert_eq!(
                        end_state1.memory.memory.mem[addr_space].read::<u8>(i),
                        end_state2.memory.memory.mem[addr_space].read::<u8>(i)
                    );
                }
            }
        }
        Ok(())
    }

    #[test_case("fibonacci", 1)]
    #[test_case("collatz", 1)]
    fn test_rv32im(example_name: &str, min_segments: usize) -> Result<()> {
        let config = test_rv32im_config();
        let elf = build_example_program_at_path(get_programs_dir!(), example_name, &config)?;
        let exe = VmExe::from_elf(
            elf,
            Transpiler::<F>::default()
                .with_extension(Rv32ITranspilerExtension)
                .with_extension(Rv32IoTranspilerExtension)
                .with_extension(Rv32MTranspilerExtension),
        )?;
        air_test_with_min_segments(Rv32ImBuilder, config, exe, vec![], min_segments);
        Ok(())
    }

    #[test_case("fibonacci", 1)]
    #[test_case("collatz", 1)]
    fn test_rv32im_std(example_name: &str, min_segments: usize) -> Result<()> {
        let config = test_rv32im_config();
        let elf = build_example_program_at_path_with_features(
            get_programs_dir!(),
            example_name,
            ["std"],
            &config,
        )?;
        let exe = VmExe::from_elf(
            elf,
            Transpiler::<F>::default()
                .with_extension(Rv32ITranspilerExtension)
                .with_extension(Rv32IoTranspilerExtension)
                .with_extension(Rv32MTranspilerExtension),
        )?;
        air_test_with_min_segments(Rv32ImBuilder, config, exe, vec![], min_segments);
        Ok(())
    }

    #[test]
    fn test_read_vec() -> Result<()> {
        let config = test_rv32im_config();
        let elf = build_example_program_at_path(get_programs_dir!(), "hint", &config)?;
        let exe = VmExe::from_elf(
            elf,
            Transpiler::<F>::default()
                .with_extension(Rv32ITranspilerExtension)
                .with_extension(Rv32MTranspilerExtension)
                .with_extension(Rv32IoTranspilerExtension),
        )?;
        let input = vec![[0, 1, 2, 3].map(F::from_u8).to_vec()];
        air_test_with_min_segments(Rv32ImBuilder, config, exe, input, 1);
        Ok(())
    }

    #[test]
    fn test_hint_load_by_key() -> Result<()> {
        let config = test_rv32im_config();
        let elf = build_example_program_at_path(get_programs_dir!(), "hint_load_by_key", &config)?;
        let exe = VmExe::from_elf(
            elf,
            Transpiler::<F>::default()
                .with_extension(Rv32ITranspilerExtension)
                .with_extension(Rv32MTranspilerExtension)
                .with_extension(Rv32IoTranspilerExtension),
        )?;
        // stdin will be read after reading kv_store
        let stdin = vec![[0, 1, 2].map(F::from_u8).to_vec()];
        let mut streams: Streams<F> = stdin.into();
        let input = vec![[0, 1, 2, 3].map(F::from_u8).to_vec()];
        streams.kv_store = Arc::new(HashMap::from([(
            "key".as_bytes().to_vec(),
            hint_load_by_key_encode(&input),
        )]));
        air_test_with_min_segments(Rv32ImBuilder, config, exe, streams, 1);
        Ok(())
    }

    #[test]
    fn test_read() -> Result<()> {
        let config = test_rv32im_config();
        let elf = build_example_program_at_path(get_programs_dir!(), "read", &config)?;
        let exe = VmExe::from_elf(
            elf,
            Transpiler::<F>::default()
                .with_extension(Rv32ITranspilerExtension)
                .with_extension(Rv32MTranspilerExtension)
                .with_extension(Rv32IoTranspilerExtension),
        )?;

        #[derive(serde::Serialize)]
        struct Foo {
            bar: u32,
            baz: Vec<u32>,
        }
        let foo = Foo {
            bar: 42,
            baz: vec![0, 1, 2, 3],
        };
        let serialized_foo = openvm::serde::to_vec(&foo).unwrap();
        let input = serialized_foo
            .into_iter()
            .flat_map(|w| w.to_le_bytes())
            .map(F::from_u8)
            .collect();
        air_test_with_min_segments(Rv32ImBuilder, config, exe, vec![input], 1);
        Ok(())
    }

    #[test]
    fn test_reveal() -> Result<()> {
        let config = test_rv32im_config();
        let elf = build_example_program_at_path(get_programs_dir!(), "reveal", &config)?;
        let exe = VmExe::from_elf(
            elf,
            Transpiler::<F>::default()
                .with_extension(Rv32ITranspilerExtension)
                .with_extension(Rv32MTranspilerExtension)
                .with_extension(Rv32IoTranspilerExtension),
        )?;

        let executor = VmExecutor::new(config.clone())?;
        let instance = executor.instance(&exe)?;
        let state = instance.execute(vec![], None)?;
        let final_memory = state.memory.memory;
        let hasher = vm_poseidon2_hasher::<F>();
        let md = config.as_ref().memory_config.memory_dimensions();
        let tree = MerkleTree::from_memory(&final_memory, &md, &hasher);
        let top_tree = tree.top_tree(md.addr_space_height);
        let pv_proof = UserPublicValuesProof::compute(md, 64, &hasher, &final_memory, &top_tree);
        let mut bytes = [0u8; 32];
        for (i, byte) in bytes.iter_mut().enumerate() {
            *byte = i as u8;
        }
        assert_eq!(
            pv_proof.public_values,
            bytes
                .into_iter()
                .chain(
                    [123, 0, 456, 0u32, 0u32, 0u32, 0u32, 0u32]
                        .into_iter()
                        .flat_map(|x| x.to_le_bytes())
                )
                .map(F::from_u8)
                .collect::<Vec<_>>()
        );
        Ok(())
    }

    #[test]
    fn test_print() -> Result<()> {
        let config = test_rv32im_config();
        let elf = build_example_program_at_path(get_programs_dir!(), "print", &config)?;
        let exe = VmExe::from_elf(
            elf,
            Transpiler::<F>::default()
                .with_extension(Rv32ITranspilerExtension)
                .with_extension(Rv32MTranspilerExtension)
                .with_extension(Rv32IoTranspilerExtension),
        )?;
        air_test(Rv32ImBuilder, config, exe);
        Ok(())
    }

    #[test]
    fn test_heap_overflow() -> Result<()> {
        let config = test_rv32im_config();
        let elf = build_example_program_at_path(get_programs_dir!(), "heap_overflow", &config)?;
        let exe = VmExe::from_elf(
            elf,
            Transpiler::<F>::default()
                .with_extension(Rv32ITranspilerExtension)
                .with_extension(Rv32MTranspilerExtension)
                .with_extension(Rv32IoTranspilerExtension),
        )?;

        let executor = VmExecutor::new(config)?;
        let instance = executor.instance(&exe)?;
        let input = vec![[0, 0, 0, 1].map(F::from_u8).to_vec()];
        match instance.execute(input.clone(), None) {
            Err(ExecutionError::FailedWithExitCode(_)) => Ok(()),
            Err(_) => panic!("should fail with `FailedWithExitCode`"),
            Ok(_) => panic!("should fail"),
        }
    }

    #[test]
    fn test_hashmap() -> Result<()> {
        let config = test_rv32im_config();
        let elf = build_example_program_at_path_with_features(
            get_programs_dir!(),
            "hashmap",
            ["std"],
            &config,
        )?;
        let exe = VmExe::from_elf(
            elf,
            Transpiler::<F>::default()
                .with_extension(Rv32ITranspilerExtension)
                .with_extension(Rv32MTranspilerExtension)
                .with_extension(Rv32IoTranspilerExtension),
        )?;
        air_test(Rv32ImBuilder, config, exe);
        Ok(())
    }

    #[test]
    fn test_tiny_mem_test() -> Result<()> {
        let config = test_rv32im_config();
        let elf = build_example_program_at_path_with_features(
            get_programs_dir!(),
            "tiny-mem-test",
            ["heap-embedded-alloc"],
            &config,
        )?;
        let exe = VmExe::from_elf(
            elf,
            Transpiler::<F>::default()
                .with_extension(Rv32ITranspilerExtension)
                .with_extension(Rv32MTranspilerExtension)
                .with_extension(Rv32IoTranspilerExtension),
        )?;
        air_test(Rv32ImBuilder, config, exe);
        Ok(())
    }

    #[test]
    #[should_panic]
    #[cfg(not(feature = "aot"))] // AOT skips this test since it is not a trusted program
    fn test_load_x0() {
        let config = test_rv32im_config();
        let elf = build_example_program_at_path(get_programs_dir!(), "load_x0", &config).unwrap();
        let exe = VmExe::from_elf(
            elf,
            Transpiler::<F>::default()
                .with_extension(Rv32ITranspilerExtension)
                .with_extension(Rv32MTranspilerExtension)
                .with_extension(Rv32IoTranspilerExtension),
        )
        .unwrap();
        let executor = VmExecutor::new(config).unwrap();
        let instance = executor.instance(&exe).unwrap();
        instance.execute(vec![], None).unwrap();
    }

    #[test_case("getrandom", vec!["getrandom", "getrandom-unsupported"])]
    #[test_case("getrandom", vec!["getrandom"])]
    #[test_case("getrandom_v02", vec!["getrandom-v02", "getrandom-unsupported"])]
    #[test_case("getrandom_v02", vec!["getrandom-v02/custom"])]
    fn test_getrandom_unsupported(program: &str, features: Vec<&str>) {
        let config = test_rv32im_config();
        let elf = build_example_program_at_path_with_features(
            get_programs_dir!(),
            program,
            &features,
            &config,
        )
        .unwrap();
        let exe = VmExe::from_elf(
            elf,
            Transpiler::<F>::default()
                .with_extension(Rv32ITranspilerExtension)
                .with_extension(Rv32MTranspilerExtension)
                .with_extension(Rv32IoTranspilerExtension),
        )
        .unwrap();
        air_test(Rv32ImBuilder, config, exe);
    }
    /// The three ways the control-flow checks can be enabled.
    #[derive(Clone, Copy)]
    enum Cfi {
        ForwardEdge,
        ShadowStack,
        Both,
    }

    fn rv32i_exe(example_name: &str) -> Result<(Elf, VmExe<F>)> {
        let elf = build_example_program_at_path(
            get_programs_dir!(),
            example_name,
            &Rv32IConfig::default(),
        )?;
        let mut exe = VmExe::from_elf(
            elf.clone(),
            Transpiler::<F>::default()
                .with_extension(Rv32ITranspilerExtension)
                .with_extension(Rv32MTranspilerExtension)
                .with_extension(Rv32IoTranspilerExtension),
        )?;
        change_rv32m_insn_to_nop(&mut exe);
        Ok((elf, exe))
    }

    /// Writes a control-flow policy file and returns its path. Tests run concurrently, so every
    /// caller passes a name of its own.
    fn write_policy(name: &str, json: &str) -> String {
        let dir = std::env::temp_dir().join(format!("openvm_cfi_test_{name}"));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("policy.json");
        std::fs::write(&path, json).unwrap();
        path.to_string_lossy().into_owned()
    }

    fn cfi_config(cfi: Cfi, policy_path: Option<String>) -> Rv32IConfig {
        Rv32IConfig {
            base: openvm_rv32im_circuit::Rv32I {
                cfi_cfg_path: policy_path,
                enable_shadow_stack: matches!(cfi, Cfi::ShadowStack | Cfi::Both),
                ..Default::default()
            },
            ..Default::default()
        }
    }

    /// Builds an example and the configuration that enforces the policy extracted from its ELF.
    fn build_exe_with_cfi(example_name: &str, cfi: Cfi) -> Result<(Rv32IConfig, VmExe<F>)> {
        let (elf, exe) = rv32i_exe(example_name)?;
        let policy_name = match cfi {
            Cfi::ShadowStack => None,
            Cfi::ForwardEdge => Some(format!("{example_name}_forward")),
            Cfi::Both => Some(format!("{example_name}_both")),
        };
        let policy_path = policy_name.map(|name| {
            let policy = extract_cfi_policy(&elf);
            assert!(!policy.edges.is_empty());
            write_policy(&name, &policy.to_json())
        });
        Ok((cfi_config(cfi, policy_path), exe))
    }

    #[test_case("fibonacci", 1)]
    #[test_case("fn_call_heavy", 1)]
    #[test_case("fn_ptr_dispatch", 1)]
    #[test_case("match_heavy", 1)]
    fn test_rv32i_with_cfi(example_name: &str, min_segments: usize) -> Result<()> {
        let (config, exe) = build_exe_with_cfi(example_name, Cfi::ForwardEdge)?;
        air_test_with_min_segments(Rv32IBuilder, config, exe, vec![], min_segments);
        Ok(())
    }

    #[test_case("fibonacci", 1)]
    #[test_case("fn_call_heavy", 1)]
    #[test_case("fn_ptr_dispatch", 1)]
    #[test_case("match_heavy", 1)]
    fn test_rv32i_with_shadow_stack(example_name: &str, min_segments: usize) -> Result<()> {
        let (config, exe) = build_exe_with_cfi(example_name, Cfi::ShadowStack)?;
        air_test_with_min_segments(Rv32IBuilder, config, exe, vec![], min_segments);
        Ok(())
    }

    #[test_case("fibonacci", 1)]
    #[test_case("fn_call_heavy", 1)]
    #[test_case("fn_ptr_dispatch", 1)]
    #[test_case("match_heavy", 1)]
    fn test_rv32i_with_cfi_and_shadow_stack(example_name: &str, min_segments: usize) -> Result<()> {
        let (config, exe) = build_exe_with_cfi(example_name, Cfi::Both)?;
        air_test_with_min_segments(Rv32IBuilder, config, exe, vec![], min_segments);
        Ok(())
    }

    /// With an empty policy the first JALR is a violation, and trace generation stops there.
    #[test]
    #[should_panic(expected = "CFI violation")]
    fn test_rv32i_cfi_violation() {
        let (_, exe) = rv32i_exe("fibonacci").unwrap();
        let policy_path = write_policy("violation", r#"{"edges":[]}"#);
        let config = cfi_config(Cfi::ForwardEdge, Some(policy_path));
        air_test_with_min_segments(Rv32IBuilder, config, exe, vec![], 1);
    }

    /// Same as [`test_rv32i_cfi_violation`], but without the check during trace generation: the
    /// violation is caught by the lookup argument.
    #[test]
    #[should_panic(expected = "LogUp multiset equality check failed")]
    fn test_rv32i_cfi_zk_violation() {
        let (_, exe) = rv32i_exe("fibonacci").unwrap();
        let policy_path = write_policy("zk_violation", r#"{"edges":[]}"#);
        let mut config = cfi_config(Cfi::ForwardEdge, Some(policy_path));
        config.base.skip_runtime_cfi_check = true;
        air_test_with_min_segments(Rv32IBuilder, config, exe, vec![], 1);
    }

    /// The policy is part of the verifying key: a proof produced under one policy does not
    /// verify under the key of another one, even if the execution satisfies both.
    #[test]
    fn test_rv32i_cfi_policy_is_bound_to_vk() -> Result<()> {
        let (elf, exe) = rv32i_exe("fn_ptr_dispatch")?;
        let policy = extract_cfi_policy(&elf);

        // A strictly larger policy, so that the execution is valid under both. The added edge
        // lies at the last address of the program-counter range.
        let mut wider = policy.clone();
        let last_pc = (1 << PC_BITS) - DEFAULT_PC_STEP;
        wider.edges.push((last_pc, last_pc));

        let config = cfi_config(
            Cfi::ForwardEdge,
            Some(write_policy("vk_binding", &policy.to_json())),
        );
        let wider_config = cfi_config(
            Cfi::ForwardEdge,
            Some(write_policy("vk_binding_wider", &wider.to_json())),
        );

        let fri_params = FriParameters::new_for_testing(1);
        let (_, proofs) = air_test_impl::<TestStarkEngine, _>(
            fri_params,
            Rv32IBuilder,
            config,
            exe,
            Streams::default(),
            1,
            false,
        )?;

        let engine = TestStarkEngine::new(fri_params);
        let (_, wider_pk) = VirtualMachine::new_with_keygen(engine, Rv32IBuilder, wider_config)?;
        let wider_vk = wider_pk.get_vk();

        let engine = TestStarkEngine::new(fri_params);
        for vdata in &proofs {
            engine
                .verify(&vdata.data.vk, &vdata.data.proof)
                .expect("the proof verifies under the key of its own policy");
            assert!(
                engine.verify(&wider_vk, &vdata.data.proof).is_err(),
                "the proof must not verify under the key of a different policy"
            );
        }
        Ok(())
    }

    fn change_rv32m_insn_to_nop(exe: &mut VmExe<F>) {
        for (insn, _) in exe
            .program
            .instructions_and_debug_infos
            .iter_mut()
            .flatten()
        {
            if MulOpcode::iter().any(|op| op.global_opcode() == insn.opcode)
                || MulHOpcode::iter().any(|op| op.global_opcode() == insn.opcode)
                || DivRemOpcode::iter().any(|op| op.global_opcode() == insn.opcode)
            {
                *insn = Instruction::default();
                insn.opcode = SystemOpcode::PHANTOM.global_opcode();
            }
        }
    }
}

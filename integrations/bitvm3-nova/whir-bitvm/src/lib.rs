//! Complete transparent Spartan-WHIR verifier circuit & BitVM3 enforcement on M12/M14 `CircuitContext`.
pub mod bip340;
pub mod bisection;
pub mod bitvm3;
pub mod codec;
pub mod constants;
pub mod dispute_v2;
pub mod fast_field;
pub mod merkle_multi;
pub mod poseidon;
pub mod query_sampler;
pub mod quintic;
pub mod sha256_circuit;
pub mod shard_dispute;
pub mod spark_verifier;
pub mod sumcheck;
pub mod template_counter;
pub mod trace_step_circuits;
pub mod trace_step_circuits_v2;
pub mod trace_vm;
pub mod trace_vm_v2;
pub mod spark_program_v2;
pub mod verifier;

pub mod canonical_ir;
pub mod macro_compiler_v2;
pub mod trace04;

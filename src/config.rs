use plonky2::{fri::{reduction_strategies::FriReductionStrategy, FriConfig}, plonk::{circuit_data::CircuitConfig, config::{GenericConfig, PoseidonGoldilocksConfig}}};

// change size of each circuits here
pub const BATCH_SIZE: usize = 512;
pub const RECURSIVE_SIZE: usize = 8;

pub const D: usize = 2;
pub type C = PoseidonGoldilocksConfig;
pub type F = <C as GenericConfig<D>>::F;
pub type H = <C as GenericConfig<D>>::Hasher;

// Circuit input bounds. These must satisfy
//   MAX_ACCOUNT_BALANCE_BITS + MAX_ASSET_PRICE_BITS + log2(MAX_ASSET_COUNT) <= MAX_EQUITY_BITS < 64
// so that the per-account equity sum fits in the Goldilocks field without wrap.
// 24 + 32 + 7 = 63, and 2^63 < F::ORDER ≈ 2^64.
pub const MAX_ACCOUNT_BALANCE_BITS: usize = 24;
pub const MAX_ACCOUNT_BALANCE: u64 = (1u64 << MAX_ACCOUNT_BALANCE_BITS) - 1;
pub const MAX_ASSET_PRICE_BITS: usize = 32;
pub const MAX_ASSET_PRICE: u64 = (1u64 << MAX_ASSET_PRICE_BITS) - 1;
pub const MAX_ASSET_COUNT: usize = 128;
pub const MAX_EQUITY_BITS: usize = 63;
// Recursive aggregation: RECURSIVE_SIZE * BATCH_SIZE * MAX_ACCOUNT_BALANCE
// = 8 * 512 * 2^24 = 2^36, so 37 bits covers with 1 bit of margin.
pub const MAX_RECURSIVE_BALANCE_SUM_BITS: usize = 37;

// batch circuit config
pub const BATCH_CIRCUIT_CONFIG: CircuitConfig = CircuitConfig {
    num_wires: 135,
    num_routed_wires: 80,
    num_constants: 2,
    use_base_arithmetic_gate: true,
    security_bits: 100,
    num_challenges: 2,
    zero_knowledge: true,
    max_quotient_degree_factor: 8,
    fri_config: FriConfig {
        rate_bits: 3,
        cap_height: 4,
        proof_of_work_bits: 16,
        reduction_strategy: FriReductionStrategy::ConstantArityBits(4, 5),
        num_query_rounds: 28,
    }
};

// recursive circuit config
pub const RECURSIVE_CIRCUIT_CONFIG: CircuitConfig = CircuitConfig {
    num_wires: 135,
    num_routed_wires: 80,
    num_constants: 2,
    use_base_arithmetic_gate: true,
    security_bits: 100,
    num_challenges: 2,
    zero_knowledge: true,
    max_quotient_degree_factor: 8,
    fri_config: FriConfig {
        rate_bits: 3,
        cap_height: 4,
        proof_of_work_bits: 16,
        reduction_strategy: FriReductionStrategy::ConstantArityBits(4, 5),
        num_query_rounds: 28,
    }
};

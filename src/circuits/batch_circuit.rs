use anyhow::Result;
use plonky2::field::types::Field;
use plonky2::iop::target::Target;
use plonky2::iop::witness::{PartialWitness, WitnessWrite};
use plonky2::plonk::circuit_builder::CircuitBuilder;
use plonky2::plonk::circuit_data::CircuitData;
use plonky2::plonk::proof::ProofWithPublicInputs;
use plonky2::plonk::prover::prove;
use plonky2::util::serialization::gate_serialization::log::Level;
use plonky2::util::timing::TimingTree;
use crate::config::*;

#[derive(Clone, Debug)]
pub struct Account {
    asset_balances: Vec<Target>,
    userhash: [Target; 4],
    nonce: Target,
    equity: Target,
}

#[derive(Debug)]
pub struct BatchCircuit {
    asset_prices_target: Vec<Target>,
    account_targets: Vec<Account>,
    pub circuit_data: CircuitData<F, C, D>,
}

impl BatchCircuit {
    pub fn new(asset_count: usize) -> BatchCircuit {
        assert!(
            asset_count <= MAX_ASSET_COUNT,
            "asset_count must be <= {} to keep equity inside MAX_EQUITY_BITS (got {})",
            MAX_ASSET_COUNT, asset_count
        );

        let config = BATCH_CIRCUIT_CONFIG;
        let mut builder = CircuitBuilder::<F, D>::new(config);

        let mut accounts: Vec<Account> = Vec::new();

        let asset_prices_target = builder.add_virtual_targets(asset_count);

        for price in &asset_prices_target {
            builder.range_check(*price, MAX_ASSET_PRICE_BITS);
        }

        for _ in 0..BATCH_SIZE {
            let asset_balances = builder.add_virtual_targets(asset_count);
            let userhash = builder.add_virtual_target_arr::<4>();
            let nonce = builder.add_virtual_target();

            let account = Account {
                asset_balances,
                userhash,
                nonce,
                equity: builder.zero(),
            };
            accounts.push(account);
        }

        // Per-account equity constraint: balance_i × price_i summed across all assets
        // must fit in MAX_EQUITY_BITS (63), which also enforces non-negativity since
        // the only field values ≥ 2^63 are the wrap-around representations of negatives.
        // Field safety relies on: MAX_ACCOUNT_BALANCE_BITS + MAX_ASSET_PRICE_BITS
        //                         + log2(MAX_ASSET_COUNT) ≤ MAX_EQUITY_BITS < 64.
        const _: () = {
            assert!(
                MAX_ACCOUNT_BALANCE_BITS
                    + MAX_ASSET_PRICE_BITS
                    + (MAX_ASSET_COUNT - 1).ilog2() as usize + 1
                    <= MAX_EQUITY_BITS,
                "equity bounds exceeded: widen MAX_EQUITY_BITS or tighten the component bounds"
            );
            assert!(MAX_EQUITY_BITS < 64, "equity bits must leave margin under Goldilocks");
        };
        for account in &mut accounts {
            for balance in &account.asset_balances {
                builder.range_check(*balance, MAX_ACCOUNT_BALANCE_BITS);
            }

            account.equity = account
                .asset_balances
                .iter()
                .zip(asset_prices_target.iter())
                .fold(account.equity, |acc, (balance, value)| {
                    builder.mul_add(*balance, *value, acc)
                });

            builder.range_check(account.equity, MAX_EQUITY_BITS);
        }

        
        // calculate the sum of all assets of all accounts
        let total_asset_values = builder.add_virtual_targets(asset_count);

        for (i, total_value) in total_asset_values.iter().enumerate().take(asset_count) {
            let mut sum = builder.zero();
            for account in &accounts {
                sum = builder.add(account.asset_balances[i], sum);
            }
            builder.connect(sum, *total_value);
        }

        // compute leaf hashes in-circuit from (balances, userhash, nonce)
        let mut concat_hashes = Vec::new();
        for account in &accounts {
            let mut hash_input: Vec<Target> = account.asset_balances.clone();
            hash_input.extend_from_slice(&account.userhash);
            hash_input.push(account.nonce);
            let leaf_hash = builder.hash_n_to_hash_no_pad::<H>(hash_input);
            concat_hashes.extend_from_slice(&leaf_hash.elements);
        }

        let root_hash = builder.hash_n_to_hash_no_pad::<H>(concat_hashes);

        // register the public inputs
        builder.register_public_inputs(&total_asset_values); // sum of all assets of BATCH_SIZE accounts
        builder.register_public_inputs(&asset_prices_target);
        builder.register_public_inputs(&root_hash.elements);

        let circuit = builder.build::<C>();

        BatchCircuit {
            asset_prices_target,
            account_targets: accounts,
            circuit_data: circuit,
        }
    }

    pub fn prove_batch_circuit(
        &self,
        asset_prices: &[u64],
        accounts: &[Vec<i64>],
        userhashes: &[String],
        nonces: &[u64],
    ) -> Result<ProofWithPublicInputs<F, C, D>> {
        anyhow::ensure!(accounts.len() == BATCH_SIZE, "accounts.len() must equal BATCH_SIZE");
        anyhow::ensure!(userhashes.len() == BATCH_SIZE, "userhashes.len() must equal BATCH_SIZE");
        anyhow::ensure!(nonces.len() == BATCH_SIZE, "nonces.len() must equal BATCH_SIZE");

        let mut pw = PartialWitness::<F>::new();

        let asset_prices_f: Vec<F> = asset_prices.iter().map(|&p| F::from_canonical_u64(p)).collect();
        pw.set_target_arr(&self.asset_prices_target, &asset_prices_f)?;

        for (i, account) in self.account_targets.iter().enumerate() {
            // Early validation for better error messages
            // Note: This validates i64 input values but doesn't prevent malicious field
            // representations. The real security enforcement is the 24-bit range check
            // in the circuit, which will reject any out-of-bounds values (including
            // negative values represented as large field elements).
            anyhow::ensure!(
                accounts[i].iter().all(|&b| b >= 0),
                "account {} has negative balance (negative balances not supported in-circuit)",
                i
            );

            let balances_f: Vec<F> = accounts[i].iter().map(|&b| F::from_noncanonical_i64(b)).collect();
            pw.set_target_arr(&account.asset_balances, &balances_f)?;

            // userhash: 64 hex chars -> 4 field elements
            anyhow::ensure!(userhashes[i].len() == 64, "userhash must be 64 hex chars");
            for j in 0..4 {
                let hex = &userhashes[i][j * 16..(j + 1) * 16];
                let num = u64::from_str_radix(hex, 16)
                    .map_err(|e| anyhow::anyhow!("invalid hex in userhash: {}", e))?;
                pw.set_target(account.userhash[j], F::from_canonical_u64(num))?;
            }

            pw.set_target(account.nonce, F::from_canonical_u64(nonces[i]))?;
        }

        let mut timing = TimingTree::new("prove", Level::Trace);
        let proof = prove::<F, C, D>(
            &self.circuit_data.prover_only,
            &self.circuit_data.common,
            pw,
            &mut timing,
        )?;
        timing.print();

        Ok(proof)
    }

    pub fn prove_empty(&self, asset_prices: &[u64]) -> ProofWithPublicInputs<F, C, D> {
        let mut pw = PartialWitness::<F>::new();
        let asset_count = self.asset_prices_target.len();

        let asset_prices_f: Vec<F> = asset_prices.iter().map(|&p| F::from_canonical_u64(p)).collect();
        pw.set_target_arr(&self.asset_prices_target, &asset_prices_f).unwrap();

        for account in self.account_targets.iter() {
            pw.set_target_arr(&account.asset_balances, &vec![F::ZERO; asset_count]).unwrap();
            for j in 0..4 {
                pw.set_target(account.userhash[j], F::ZERO).unwrap();
            }
            pw.set_target(account.nonce, F::ZERO).unwrap();
        }

        let mut timing = TimingTree::new("prove empty batch", Level::Trace);
        let proof = prove::<F, C, D>(
            &self.circuit_data.prover_only,
            &self.circuit_data.common,
            pw,
            &mut timing,
        ).unwrap();
        timing.print();

        proof
    }

    // Verify a proof
    pub fn verify_batch_circuit(
        &self,
        proof: ProofWithPublicInputs<F, C, D>,
    ) -> Result<()> {
    
        let res = self.circuit_data.verify(proof);

        if res.is_err() {
            panic!("Verification failed");
        }

        Ok(())
    }
    
    // final balances public input
    pub fn get_final_balances_offset(asset_count: usize) -> std::ops::Range<usize> {
        let start = 0;
        let end = asset_count;
        start..end
    }

    // asset prices
    pub fn get_asset_prices_offset(asset_count: usize) -> std::ops::Range<usize> {
        // after the root hash
        let start = asset_count;
        let end = asset_count*2;
        start..end
    }

    // root hash public input
    pub fn get_root_hash_offset(asset_count: usize) -> std::ops::Range<usize> {
        let start = asset_count*2;
        let end = start + 4;
        start..end
    }
}

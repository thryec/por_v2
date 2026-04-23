use crate::config::*;
use anyhow::Result;
use bigdecimal::BigDecimal;
use plonky2::{
    field::{extension::Extendable, types::Field},
    hash::{
        hash_types::{HashOut, RichField},
        poseidon::PoseidonHash,
    },
    plonk::{
        config::{GenericHashOut, Hasher},
        proof::ProofWithPublicInputs,
    },
};
use chrono::{DateTime, Utc};


/// Validate that a ledger's balances, prices, and asset count fit the circuit's
/// in-field bounds. Returns a precise error identifying the first offender so
/// callers fail fast instead of hitting plonky2's opaque "Wire set twice" panic
/// during proving.
pub fn validate_ledger_bounds(
    account_balances: &[Vec<i64>],
    asset_prices: &[u64],
    asset_count: usize,
) -> Result<()> {
    if asset_count > MAX_ASSET_COUNT {
        anyhow::bail!(
            "asset_count {} exceeds MAX_ASSET_COUNT {}; widen MAX_ASSET_COUNT (affects MAX_EQUITY_BITS budget) or reduce the asset set",
            asset_count, MAX_ASSET_COUNT
        );
    }
    if asset_prices.len() != asset_count {
        anyhow::bail!(
            "asset_prices length {} does not match asset_count {}",
            asset_prices.len(), asset_count
        );
    }
    for (i, price) in asset_prices.iter().enumerate() {
        if *price > MAX_ASSET_PRICE {
            anyhow::bail!(
                "asset_prices[{}] = {} exceeds MAX_ASSET_PRICE {} (2^{} - 1). Rescale prices to fewer decimals before building the ledger.",
                i, price, MAX_ASSET_PRICE, MAX_ASSET_PRICE_BITS
            );
        }
    }
    for (acct_idx, balances) in account_balances.iter().enumerate() {
        if balances.len() != asset_count {
            anyhow::bail!(
                "account_balances[{}] has {} entries, expected asset_count {}",
                acct_idx, balances.len(), asset_count
            );
        }
        for (asset_idx, balance) in balances.iter().enumerate() {
            if *balance < 0 {
                anyhow::bail!(
                    "account_balances[{}][{}] = {} is negative; negative balances are not supported by this circuit. Encode signed positions externally if borrowing support is required.",
                    acct_idx, asset_idx, balance
                );
            }
            if (*balance as u64) > MAX_ACCOUNT_BALANCE {
                anyhow::bail!(
                    "account_balances[{}][{}] = {} exceeds MAX_ACCOUNT_BALANCE {} (2^{} - 1). Rescale balances to fewer decimals before building the ledger.",
                    acct_idx, asset_idx, balance, MAX_ACCOUNT_BALANCE, MAX_ACCOUNT_BALANCE_BITS
                );
            }
        }
    }
    Ok(())
}

// NEED TO ADD PADDING TO RECURSIVE TREES

// pad accounts to have a multiple of BATCH_SIZE
pub fn pad_accounts(
    accounts: &mut Vec<Vec<i64>>,
    hashes: &mut Vec<String>,
    asset_count: usize,
    batch_size: usize,
) -> Result<()> {
    let mut padded_accounts = Vec::new();
    let mut padded_hashes = Vec::new();

    let hash_nibbles = hashes[0].len();

    // only pad if the number of accounts is not a multiple of batch_size
    if accounts.len() % batch_size != 0 {
        let padding = batch_size - (accounts.len() % batch_size);
        for _ in 0..padding {
            padded_accounts.push(vec![0; asset_count]); // pad with zero balances
            padded_hashes.push("0".repeat(hash_nibbles)); // pad with zero hash
        }
    }

    accounts.extend(padded_accounts);
    hashes.extend(padded_hashes);

    Ok(())
}

pub fn pad_recursive_proofs(
    proofs: &mut Vec<ProofWithPublicInputs<F, C, D>>,
    empty_proof: &ProofWithPublicInputs<F, C, D>,
) {
    // only pad if the number of proofs is not a multiple of RECURSIVE_SIZE
    if proofs.len() % RECURSIVE_SIZE != 0 {
        let padding = RECURSIVE_SIZE - (proofs.len() % RECURSIVE_SIZE);
        for _ in 0..padding {
            proofs.push(empty_proof.clone());
        }
    }
}

// hash n subhashes
pub fn hash_n_subhashes<F: RichField + Extendable<D>, const D: usize>(
    hashes: &[Vec<u8>],
) -> HashOut<F> {
    // convert the u8 vector to HashOut then to Field
    let hashout_inputs = hashes
        .iter()
        .map(|h| HashOut::<F>::from_bytes(h))
        .collect::<Vec<HashOut<F>>>();

    let inputs: Vec<F> = hashout_inputs
        .iter()
        .flat_map(|h| h.elements.to_vec())
        .collect();
    
    PoseidonHash::hash_no_pad(inputs.as_slice())
}

// hash account: Poseidon([balances, userhash, nonce])
pub fn hash_account(balances: &[i64], userhash: &str, nonce: u64) -> HashOut<F> {
    let mut hash_input: Vec<F> = balances.iter().map(|&b| F::from_noncanonical_i64(b)).collect();

    // userhash: 64 hex chars -> 4 field elements (16 chars each)
    for j in 0..4 {
        let num = u64::from_str_radix(&userhash[j * 16..(j + 1) * 16], 16).unwrap();
        hash_input.push(F::from_canonical_u64(num));
    }

    hash_input.push(F::from_canonical_u64(nonce));
    PoseidonHash::hash_no_pad(&hash_input)
}

// convert HashOut elements to hash bytes
pub fn pis_to_hash_bytes<F: RichField + Extendable<D>, const D: usize>(pis: &[F]) -> Vec<u8> {
    HashOut::from_partial(pis).to_bytes()
}

pub fn calculate_with_decimals(value: i64, decimals: i64) -> BigDecimal {
    BigDecimal::new(value.into(), decimals)
}


pub fn format_timestamp(timestamp_milliseconds: u64) -> Result<String, &'static str> {
    // Convert u64 to i64. chrono::DateTime::from_timestamp_opt requires i64.
    let timestamp_i64: i64 = timestamp_milliseconds
        .try_into()
        .map_err(|_| "Timestamp value out of range for i64")?;

    // Create a NaiveDateTime object from the timestamp (seconds) assuming UTC.
    // `from_timestamp_opt` returns None if the timestamp is out of the representable range.
    let naive_datetime = DateTime::from_timestamp_millis(timestamp_i64)
        .ok_or("Invalid timestamp value")?;

    // Convert the NaiveDateTime (UTC) to a DateTime<Utc>
    let datetime_utc = DateTime::<Utc>::from_naive_utc_and_offset(naive_datetime.naive_utc(), Utc);

    // Format the local DateTime into a human-readable string.
    // Format codes: %Y=Year, %m=Month, %d=Day, %H=Hour(24h), %M=Minute, %S=Second, %Z=Timezone offset
    let formatted_string = datetime_utc.format("%Y-%m-%d %H:%M:%S %Z").to_string();

    Ok(formatted_string)
}
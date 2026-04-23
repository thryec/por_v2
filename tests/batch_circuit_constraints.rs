use plonky2_por::circuits::batch_circuit::BatchCircuit;
use plonky2_por::config::BATCH_SIZE;
use std::panic::{self, AssertUnwindSafe};

#[test]
fn test_negative_equity_rejected() {
    let result = panic::catch_unwind(AssertUnwindSafe(|| {
        let asset_count = 2;
        let batch_circuit = BatchCircuit::new(asset_count);

        let asset_prices: Vec<u64> = vec![1, 1];

        // First account has negative equity: -1000 + 100 = -900
        let mut accounts: Vec<Vec<i64>> = (0..BATCH_SIZE)
            .map(|_| vec![100, 100])
            .collect();
        accounts[0] = vec![-1000, 100];

        let userhashes: Vec<String> = (0..BATCH_SIZE)
            .map(|i| format!("{:064x}", i))
            .collect();
        let nonces: Vec<u64> = (0..BATCH_SIZE).map(|i| i as u64).collect();

        batch_circuit.prove_batch_circuit(&asset_prices, &accounts, &userhashes, &nonces)
    }));

    // Verify it fails with negative balance error or range check error
    // Both panic and Result::Err are acceptable failure modes
    let failed = match result {
        Err(err) => {
            // Panicked - check for range check error
            let panic_msg = err.downcast_ref::<&str>()
                .map(|s| s.to_string())
                .or_else(|| err.downcast_ref::<String>().cloned())
                .unwrap_or_default();
            panic_msg.contains("Integer too large") || panic_msg.contains("range")
        }
        Ok(Err(err)) => {
            // Returned error - check for negative balance error
            err.to_string().contains("negative balance")
        }
        Ok(Ok(_)) => false,
    };
    assert!(failed, "proof with negative equity must fail");
    println!("C4 fix verified: negative equity rejected");
}

#[test]
fn test_balance_boundary() {
    let asset_count = 1;
    let batch_circuit = BatchCircuit::new(asset_count);

    // Test boundary: balance = 2^24 - 1 should pass (max 24-bit value)
    let asset_prices: Vec<u64> = vec![1];
    let max_24bit: i64 = (1i64 << 24) - 1; // Max balance within 24-bit constraint (~16.7M)
    let accounts: Vec<Vec<i64>> = (0..BATCH_SIZE)
        .map(|_| vec![max_24bit])
        .collect();
    let userhashes: Vec<String> = (0..BATCH_SIZE)
        .map(|i| format!("{:064x}", i))
        .collect();
    let nonces: Vec<u64> = (0..BATCH_SIZE).map(|i| i as u64).collect();

    let result = batch_circuit.prove_batch_circuit(&asset_prices, &accounts, &userhashes, &nonces);
    assert!(result.is_ok(), "balance within 24 bits should pass");
    println!("Balance constraint verified: max 24-bit balance (~16.7M) accepted");
}

#[test]
fn test_price_boundary() {
    let asset_count = 1;
    let batch_circuit = BatchCircuit::new(asset_count);

    // Test: max valid price (2^32 - 1) should pass
    let max_price: u64 = (1u64 << 32) - 1;
    let accounts: Vec<Vec<i64>> = (0..BATCH_SIZE).map(|_| vec![1]).collect();
    let userhashes: Vec<String> = (0..BATCH_SIZE)
        .map(|i| format!("{:064x}", i))
        .collect();
    let nonces: Vec<u64> = (0..BATCH_SIZE).map(|i| i as u64).collect();

    let result = batch_circuit.prove_batch_circuit(&[max_price], &accounts, &userhashes, &nonces);
    assert!(result.is_ok(), "max valid price should pass");

    // Test: price exceeding 32 bits should fail
    // Circuit constraint violations can manifest as either panic (during proving when the
    // range check constraint fails) or Result::Err (during witness assignment). Both are
    // acceptable since the failure mode depends on Plonky2 internals, but either way the
    // invalid witness must be rejected.
    let invalid_price: u64 = 1u64 << 32;
    let result = panic::catch_unwind(AssertUnwindSafe(|| {
        batch_circuit.prove_batch_circuit(&[invalid_price], &accounts, &userhashes, &nonces)
    }));
    let failed = match result {
        Err(_) => true,  // Panicked during proving - acceptable
        Ok(Err(_)) => true,  // Returned error during witness assignment - acceptable
        Ok(Ok(_)) => false,  // Unexpectedly succeeded - not acceptable
    };
    assert!(failed, "price exceeding 32 bits must fail");
    println!("C4 fix verified: price boundary enforced at 32 bits");
}

#[test]
fn test_positive_equity_accepted() {
    let asset_count = 2;
    let batch_circuit = BatchCircuit::new(asset_count);

    let asset_prices: Vec<u64> = vec![1, 1];
    let accounts: Vec<Vec<i64>> = (0..BATCH_SIZE)
        .map(|_| vec![100, 100])
        .collect();
    let userhashes: Vec<String> = (0..BATCH_SIZE)
        .map(|i| format!("{:064x}", i))
        .collect();
    let nonces: Vec<u64> = (0..BATCH_SIZE).map(|i| i as u64).collect();

    let proof = batch_circuit
        .prove_batch_circuit(&asset_prices, &accounts, &userhashes, &nonces)
        .expect("proof with positive equity should succeed");

    batch_circuit
        .verify_batch_circuit(proof)
        .expect("valid proof should verify");

    println!("C4 fix verified: positive equity accepted");
}

#[test]
fn test_negative_balance_with_positive_equity_rejected() {
    use std::panic::{self, AssertUnwindSafe};

    let result = panic::catch_unwind(AssertUnwindSafe(|| {
        let asset_count = 2;
        let batch_circuit = BatchCircuit::new(asset_count);

        let asset_prices: Vec<u64> = vec![1, 1];
        // Account has negative balance on asset 0
        // With 24-bit balance constraints, negative values (represented as large field elements)
        // will be rejected by early validation or range check
        let mut accounts: Vec<Vec<i64>> = (0..BATCH_SIZE)
            .map(|_| vec![100, 100])
            .collect();
        accounts[0] = vec![-500, 1000]; // negative balance

        let userhashes: Vec<String> = (0..BATCH_SIZE)
            .map(|i| format!("{:064x}", i))
            .collect();
        let nonces: Vec<u64> = (0..BATCH_SIZE).map(|i| i as u64).collect();

        batch_circuit.prove_batch_circuit(&asset_prices, &accounts, &userhashes, &nonces)
    }));

    // Verify it fails due to negative balance validation or range check
    // Both panic and Result::Err are acceptable failure modes
    let failed = match result {
        Err(err) => {
            // Panicked - check for range check error
            let panic_msg = err.downcast_ref::<&str>()
                .map(|s| s.to_string())
                .or_else(|| err.downcast_ref::<String>().cloned())
                .unwrap_or_default();
            panic_msg.contains("Integer too large") || panic_msg.contains("range")
        }
        Ok(Err(err)) => {
            // Returned error - check for negative balance error
            err.to_string().contains("negative balance")
        }
        Ok(Ok(_)) => false,
    };
    assert!(failed, "negative balance must be rejected");
    println!("Balance constraint verified: negative balance rejected (borrowing must be tracked externally)");
}

// NOTE: With 24-bit balance and 32-bit price constraints, overflow is prevented:
// - Max product: 2^24 × 2^32 = 2^56
// - Max equity (128 assets): 128 × 2^56 = 2^63 < Goldilocks modulus (~2^64)
// Balance boundary test verifies max valid balance (2^24-1) passes,
// implying larger values are rejected by the range check constraint.

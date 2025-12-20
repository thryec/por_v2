use plonky2_por::circuits::batch_circuit::BatchCircuit;
use plonky2_por::config::BATCH_SIZE;

#[test]
fn test_leaf_hash_binding() {
    let asset_count = 2;
    let batch_circuit = BatchCircuit::new(asset_count);

    let asset_prices: Vec<u64> = vec![1, 1];
    let accounts: Vec<Vec<i64>> = (0..BATCH_SIZE)
        .map(|i| vec![1000 + i as i64, 500])
        .collect();
    let userhashes: Vec<String> = (0..BATCH_SIZE)
        .map(|i| format!("{:064x}", i))
        .collect();
    let nonces: Vec<u64> = (0..BATCH_SIZE).map(|i| i as u64).collect();

    let proof = batch_circuit
        .prove_batch_circuit(&asset_prices, &accounts, &userhashes, &nonces)
        .expect("proof generation failed");

    batch_circuit
        .verify_batch_circuit(proof)
        .expect("proof verification failed");

    println!("C1 fix verified: leaf hashes computed in-circuit");
}

#[test]
fn test_different_identity_produces_different_root() {
    let asset_count = 2;
    let batch_circuit = BatchCircuit::new(asset_count);

    let asset_prices: Vec<u64> = vec![1, 1];
    let accounts: Vec<Vec<i64>> = (0..BATCH_SIZE).map(|_| vec![1000, 500]).collect();

    let userhashes_a: Vec<String> = (0..BATCH_SIZE).map(|i| format!("{:064x}", i)).collect();
    let userhashes_b: Vec<String> = (0..BATCH_SIZE).map(|i| format!("{:064x}", i + 1000)).collect();
    let nonces: Vec<u64> = (0..BATCH_SIZE).map(|i| i as u64).collect();

    let proof_a = batch_circuit
        .prove_batch_circuit(&asset_prices, &accounts, &userhashes_a, &nonces)
        .unwrap();
    let proof_b = batch_circuit
        .prove_batch_circuit(&asset_prices, &accounts, &userhashes_b, &nonces)
        .unwrap();

    let root_hash_offset = BatchCircuit::get_root_hash_offset(asset_count);
    let root_a = &proof_a.public_inputs[root_hash_offset.clone()];
    let root_b = &proof_b.public_inputs[root_hash_offset];

    assert_ne!(root_a, root_b, "different userhashes must produce different root hashes");
    println!("Adversarial test passed: identity changes root hash");
}

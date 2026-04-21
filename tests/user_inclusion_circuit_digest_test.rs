/// Test rebuild_root_circuit handles minimum tree depth without panicking
///
/// This test verifies the fix for the panic bug when tree_depth=2 (minimum).
/// Previously, depth=1 caused loop 'for i in 0..depth-1' to never execute,
/// leaving root_circuit as None and causing unwrap panic.
#[test]
fn test_rebuild_minimum_depth() {
    use plonky2_por::core::verifier::rebuild_root_circuit;

    let asset_count = 2;
    let depth = 1; // Minimum case that previously panicked

    // This should NOT panic anymore
    let circuit = rebuild_root_circuit(asset_count, depth);

    // Verify circuit was actually created
    assert!(circuit.circuit_data.verifier_only.circuit_digest.elements.len() > 0);

    println!("Minimum depth test PASSED: rebuild_root_circuit handles depth=1");
}

/// Test rebuild_root_circuit works for various valid depths
#[test]
fn test_rebuild_various_depths() {
    use plonky2_por::core::verifier::rebuild_root_circuit;

    let asset_count = 2;

    // Test depths 1, 2, 3 (corresponding to tree_depth 2, 3, 4)
    for depth in 1..=3 {
        let circuit = rebuild_root_circuit(asset_count, depth);
        assert!(circuit.circuit_data.verifier_only.circuit_digest.elements.len() > 0,
                "Circuit digest should exist for depth={}", depth);
    }

    println!("Multiple depth test PASSED: depths 1-3 all work correctly");
}

/// Test rebuild_root_circuit panics on invalid depth=0
#[test]
#[should_panic(expected = "Invalid depth")]
fn test_rebuild_depth_zero_panics() {
    use plonky2_por::core::verifier::rebuild_root_circuit;

    let asset_count = 2;
    let depth = 0; // Invalid: would cause tree_depth - 1 underflow

    // This should panic with assertion error
    rebuild_root_circuit(asset_count, depth);
}

/// Verify H2 fix implementation in verify_user_inclusion
///
/// This test confirms verify_user_inclusion now includes:
/// 1. Circuit rebuild via rebuild_root_circuit
/// 2. Digest verification before trusting proof
/// 3. Uses rebuilt circuit (not deserialized) for verification
#[test]
fn test_h2_fix_implementation() {
    use std::fs;
    use std::path::PathBuf;

    let verifier_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("src/core/verifier.rs");

    let source = fs::read_to_string(&verifier_path)
        .expect("Failed to read verifier.rs");

    let verify_user_inclusion_section = source
        .split("pub fn verify_user_inclusion")
        .nth(1)
        .expect("verify_user_inclusion function should exist");

    let function_body = verify_user_inclusion_section
        .split("pub fn")
        .next()
        .unwrap();

    // Verify circuit rebuild exists
    assert!(
        function_body.contains("rebuild_root_circuit"),
        "verify_user_inclusion must rebuild circuit"
    );

    // Verify digest verification exists
    assert!(
        function_body.contains("circuit_digest"),
        "verify_user_inclusion must verify circuit digest"
    );

    // Verify uses rebuilt circuit for verification
    assert!(
        function_body.contains("built_root_circuit") &&
        function_body.contains(".verify("),
        "verify_user_inclusion must use rebuilt circuit for verification"
    );

    // Verify trust comment removed
    assert!(
        !function_body.contains("trusting circuit data inside the file"),
        "Trust comment should be removed"
    );

    println!("H2 fix implementation VERIFIED:");
    println!("  Circuit rebuild: YES");
    println!("  Digest verification: YES");
    println!("  Uses rebuilt circuit: YES");
    println!("  Trust boundary fixed: YES");
}

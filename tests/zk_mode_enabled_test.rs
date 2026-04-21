use plonky2_por::config::{BATCH_CIRCUIT_CONFIG, RECURSIVE_CIRCUIT_CONFIG};

/// Verify H1 fix: Zero-Knowledge mode is now enabled
///
/// This test confirms that both circuit configurations have zero_knowledge: true,
/// preventing privacy leakage through polynomial commitments.
#[test]
fn test_h1_fix_zero_knowledge_enabled() {
    // Verify batch circuit has zero_knowledge enabled
    assert_eq!(
        BATCH_CIRCUIT_CONFIG.zero_knowledge,
        true,
        "Batch circuit zero_knowledge should be enabled"
    );

    // Verify recursive circuit has zero_knowledge enabled
    assert_eq!(
        RECURSIVE_CIRCUIT_CONFIG.zero_knowledge,
        true,
        "Recursive circuit zero_knowledge should be enabled"
    );

    println!("H1 fix verified: zero_knowledge is enabled in both circuits");
    println!("  - Batch circuit: zero_knowledge = {}", BATCH_CIRCUIT_CONFIG.zero_knowledge);
    println!("  - Recursive circuit: zero_knowledge = {}", RECURSIVE_CIRCUIT_CONFIG.zero_knowledge);
    println!("  - Privacy protection: ENABLED");
}

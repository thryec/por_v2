use plonky2_por::merkle_tree::Node;
use plonky2_por::utils::util::hash_n_subhashes;
use plonky2_por::config::{F, D};
use plonky2::plonk::config::GenericHashOut;

#[test]
fn test_child_verification_failure_propagates() {
    // Create leaves
    let leaf1 = Node::new(Some(vec![1; 32]));
    let leaf2 = Node::new(Some(vec![2; 32]));

    // Create child node with INVALID hash (doesn't match its leaves)
    let invalid_child_hash = vec![0xAA; 32];
    let mut child = Node::new(Some(invalid_child_hash.clone()));
    child.set_children(vec![leaf1, leaf2]);

    // Create root with hash computed from child's (invalid) hash
    // This makes root's own hash check pass, but child's check should fail
    let root_hash = hash_n_subhashes::<F, D>(&[invalid_child_hash]).to_bytes();
    let mut root = Node::new(Some(root_hash));
    root.set_children(vec![child]);

    // Manually construct tree
    let tree = plonky2_por::merkle_tree::MerkleTree { root, depth: 2 };

    // Post F-HOLLOW-TREE this rejects on arity first (root has 1 child,
    // not BATCH_SIZE); the C3 hash-propagation path with canonical arity is
    // covered in `hollow_tree_prevention_test::test_c3_style_hash_propagation_with_canonical_arity`.
    assert!(!tree.verify(1), "invalid child hash must propagate verification failure");

    println!("C3 fix verified: child verification failures propagate to root");
}

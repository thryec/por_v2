//! Regression tests for F-HOLLOW-TREE: `MerkleTree::verify` must reject
//! hollow / partially-unhashed trees that would previously have satisfied
//! the pre-fix `children.is_none()` short-circuit and the `filter_map`
//! drop of `None`-hashed children.

use plonky2_por::config::{BATCH_SIZE, RECURSIVE_SIZE, F, D};
use plonky2_por::merkle_tree::{MerkleTree, Node};
use plonky2_por::utils::util::{hash_account, hash_n_subhashes};
use plonky2::hash::poseidon::PoseidonHash;
use plonky2::plonk::config::{GenericHashOut, Hasher};

/// Mirrors `MerkleTree::compute_empty_hashes` (pub(crate), so duplicated
/// here). Must stay in sync with the production computation.
fn canonical_empty_hashes(asset_count: usize, leaf_depth: usize) -> Vec<Vec<u8>> {
    let empty_leaf = hash_account(&vec![0i64; asset_count], &"0".repeat(64), 0u64);
    let mut concat: Vec<F> = Vec::with_capacity(BATCH_SIZE * empty_leaf.elements.len());
    for _ in 0..BATCH_SIZE {
        concat.extend_from_slice(&empty_leaf.elements);
    }
    let empty_batch = PoseidonHash::hash_no_pad(&concat).to_bytes();

    let mut empty = vec![Vec::new(); leaf_depth];
    empty[leaf_depth - 1] = empty_batch.clone();
    let mut cur = empty_batch;
    for d in (1..leaf_depth - 1).rev() {
        let inputs: Vec<Vec<u8>> = (0..RECURSIVE_SIZE).map(|_| cur.clone()).collect();
        cur = hash_n_subhashes::<F, D>(&inputs).to_bytes();
        empty[d] = cur.clone();
    }
    empty
}

/// Build a canonical honest tree with depth = 3: one real batch of 512
/// identical leaves, seven padding batches, one root. Returns the tree plus
/// the single unique leaf hash used.
fn honest_single_batch_tree(asset_count: usize) -> (MerkleTree, Vec<u8>) {
    let leaf_hash = vec![0x42u8; 32];

    // Batch 0: BATCH_SIZE real leaves with the same leaf hash.
    let real_leaves: Vec<Node> = (0..BATCH_SIZE).map(|_| Node::new(Some(leaf_hash.clone()))).collect();
    let real_batch_hash = hash_n_subhashes::<F, D>(
        &real_leaves.iter().map(|n| n.hash().clone().unwrap()).collect::<Vec<_>>()
    ).to_bytes();
    let mut real_batch = Node::new(Some(real_batch_hash.clone()));
    real_batch.set_children(real_leaves);

    // Padding batches 1..8: children=None, hash = canonical empty_batch.
    let empty_hashes = canonical_empty_hashes(asset_count, 3);
    let empty_batch_hash = empty_hashes[2].clone();
    let mut batches: Vec<Node> = Vec::with_capacity(RECURSIVE_SIZE);
    batches.push(real_batch);
    for _ in 1..RECURSIVE_SIZE {
        batches.push(Node::new(Some(empty_batch_hash.clone())));
    }

    // Root.
    let root_hash = hash_n_subhashes::<F, D>(
        &batches.iter().map(|n| n.hash().clone().unwrap()).collect::<Vec<_>>()
    ).to_bytes();
    let mut root = Node::new(Some(root_hash));
    root.set_children(batches);

    (MerkleTree { root, depth: 3 }, leaf_hash)
}

#[test]
fn test_hollow_root_rejected() {
    // Audit PoC: claims depth 3, ships only a root with no children.
    let tree = MerkleTree {
        root: Node::new(Some(vec![1u8; 32])),
        depth: 3,
    };
    assert!(!tree.verify(1), "hollow root (claimed depth > 1 but no children) must be rejected");
}

#[test]
fn test_honest_single_batch_tree_accepted() {
    // Sanity: a properly-constructed canonical tree still passes verification.
    let (tree, _) = honest_single_batch_tree(2);
    assert!(tree.verify(2), "canonical single-batch tree must verify");
}

#[test]
fn test_hollow_padding_with_wrong_hash_rejected() {
    // `children=None` must imply the canonical empty-subtree hash, or an
    // attacker could swap in an arbitrary stub that still matches the root
    // commitment.
    let (mut tree, _) = honest_single_batch_tree(2);

    // Rebuild the root hash after corrupting the padding so only the
    // padding-level check fires.
    if let Some(children) = tree.root.children_mut() {
        children[1] = Node::new(Some(vec![0xDE; 32]));
        let recomputed_root = hash_n_subhashes::<F, D>(
            &children.iter().map(|c| c.hash().clone().unwrap()).collect::<Vec<_>>()
        ).to_bytes();
        tree.root.set_hash(recomputed_root);
    }

    assert!(
        !tree.verify(2),
        "padding node with non-canonical hash must be rejected"
    );
}

#[test]
fn test_hollow_real_internal_rejected() {
    // Replace the real batch with a children=None stub carrying the same hash
    // — the root commitment still matches, but the leaf structure is hidden.
    let (mut tree, _) = honest_single_batch_tree(2);

    if let Some(children) = tree.root.children_mut() {
        let real_hash = children[0].hash().clone().unwrap();
        children[0] = Node::new(Some(real_hash));
    }

    assert!(
        !tree.verify(2),
        "real internal replaced by children=None stub must be rejected \
         (hash is not the canonical empty-subtree hash)"
    );
}

#[test]
fn test_none_hash_child_rejected() {
    // A child whose hash field is `None` must reject the parent — not be
    // silently filter_map'd out of the parent-hash recomputation.
    let (mut tree, _) = honest_single_batch_tree(2);

    if let Some(children) = tree.root.children_mut() {
        // Null out one child's hash while keeping children=None (padding shape).
        children[1] = Node::new(None);
    }

    assert!(
        !tree.verify(2),
        "child with hash=None must cause parent verification to fail"
    );
}

#[test]
fn test_wrong_arity_at_root_rejected() {
    // Root with fewer than RECURSIVE_SIZE children: canonical arity violated.
    let single_leaf = Node::new(Some(vec![0x01; 32]));
    let only_child = {
        let mut n = Node::new(Some(vec![0x02; 32]));
        n.set_children(vec![single_leaf]);
        n
    };
    let root_hash = hash_n_subhashes::<F, D>(&[only_child.hash().clone().unwrap()]).to_bytes();
    let mut root = Node::new(Some(root_hash));
    root.set_children(vec![only_child]);

    let tree = MerkleTree { root, depth: 3 };
    assert!(!tree.verify(1), "root with non-canonical arity must be rejected");
}

#[test]
fn test_wrong_arity_at_batch_layer_rejected() {
    // Real batch with fewer than BATCH_SIZE children.
    let asset_count = 2;
    let empty_hashes = canonical_empty_hashes(asset_count, 3);
    let empty_batch_hash = empty_hashes[2].clone();

    // "Real" batch with only 3 leaves.
    let few_leaves: Vec<Node> = (0..3).map(|i| Node::new(Some(vec![i as u8; 32]))).collect();
    let real_batch_hash = hash_n_subhashes::<F, D>(
        &few_leaves.iter().map(|n| n.hash().clone().unwrap()).collect::<Vec<_>>()
    ).to_bytes();
    let mut real_batch = Node::new(Some(real_batch_hash.clone()));
    real_batch.set_children(few_leaves);

    let mut batches = vec![real_batch];
    for _ in 1..RECURSIVE_SIZE {
        batches.push(Node::new(Some(empty_batch_hash.clone())));
    }
    let root_hash = hash_n_subhashes::<F, D>(
        &batches.iter().map(|n| n.hash().clone().unwrap()).collect::<Vec<_>>()
    ).to_bytes();
    let mut root = Node::new(Some(root_hash));
    root.set_children(batches);

    let tree = MerkleTree { root, depth: 3 };
    assert!(!tree.verify(asset_count), "batch with fewer than BATCH_SIZE children must be rejected");
}

#[test]
fn test_c3_style_hash_propagation_with_canonical_arity() {
    // C3's invariant in a canonical-arity tree: a wrong internal hash must
    // propagate to root rejection, not be filter_map'd away.
    let asset_count = 2;
    let empty_hashes = canonical_empty_hashes(asset_count, 3);
    let empty_batch_hash = empty_hashes[2].clone();

    let real_leaves: Vec<Node> = (0..BATCH_SIZE).map(|_| Node::new(Some(vec![0x42; 32]))).collect();
    let bogus_batch_hash = vec![0xAA; 32];
    let mut real_batch = Node::new(Some(bogus_batch_hash.clone()));
    real_batch.set_children(real_leaves);

    let mut batches = vec![real_batch];
    for _ in 1..RECURSIVE_SIZE {
        batches.push(Node::new(Some(empty_batch_hash.clone())));
    }

    // Root hash is consistent with the bogus batch hash so only the
    // batch-level check fires.
    let root_hash = hash_n_subhashes::<F, D>(
        &batches.iter().map(|n| n.hash().clone().unwrap()).collect::<Vec<_>>()
    ).to_bytes();
    let mut root = Node::new(Some(root_hash));
    root.set_children(batches);

    let tree = MerkleTree { root, depth: 3 };
    assert!(
        !tree.verify(asset_count),
        "wrong internal hash must propagate to root-level verification failure"
    );
}

use crate::{config::*, utils::util::{hash_account, hash_n_subhashes}, types::*};
use plonky2::hash::poseidon::PoseidonHash;
use plonky2::plonk::config::{GenericHashOut, Hasher};
use serde::{Deserialize, Serialize};
use crate::custom_serializer::base64;

// This module implements a Merkle tree structure for storing and verifying data
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Node {
    #[serde(serialize_with = "base64::serialize_option", deserialize_with = "base64::deserialize_option")]
    hash: Option<Vec<u8>>,
    children: Option<Vec<Node>>,
}

impl Node {
    // Creates a new node with the given hash.
    pub fn new(hash: Option<Vec<u8>>) -> Self {
        Node {
            hash,
            children: None,
        }
    }

    // Returns the hash of the node.
    pub fn hash(&self) -> &Option<Vec<u8>> {
        &self.hash
    }

    pub fn set_hash(&mut self, hash: Vec<u8>) {
        self.hash = Some(hash);
    }

    pub fn set_children(&mut self, children: Vec<Node>) {
        self.children = Some(children);
    }

    /// Returns a mutable reference to the children
    pub fn children_mut(&mut self) -> Option<&mut Vec<Node>> {
        self.children.as_mut()
    }

    fn collect_nodes_at_depth_mut<'a>(
        &'a mut self,
        target_depth: usize,
        result: &mut Vec<&'a mut Node>,
        current_depth: usize,
    ) {
        if current_depth == target_depth {
            result.push(self);
        } else if current_depth < target_depth {
            if let Some(ref mut children) = self.children {
                for child in children {
                    child.collect_nodes_at_depth_mut(target_depth, result, current_depth + 1);
                }
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MerkleTree {
    pub root: Node,
    pub depth: usize,
}

// This struct represents an adapted Merkle tree, which is not a binary tree where each non-leaf node is the hash of its children.
// Depth is the number of levels in the tree, starting from 1 for the root.
// Depth 1 --> root
// Depth 2 --> level 2
// Depth 3 --> level 3
// Depth n-1 --> level n-1
// Depth n --> leaves (merkle.depth)

impl MerkleTree {
    // Creates a new Merkle tree recursively with the given root hash and proof.
    pub fn new_from_leafs(leafs: Vec<Node>, depth: usize, batch: bool) -> Self {
        // recursively generate the entire tree structure from the leafs
        let mut nodes = Vec::new();

        // if batch is true, chunk the leafs into BATCH_SIZE length chunks --> only in the first depth
        let mut padded_nodes = Vec::new();
        let chunks = if batch {
            // account leafs are already padded with BATCH_SIZE, but we need to pad the batch_circuit nodes
            leafs.chunks(BATCH_SIZE)           
        } else {
            // must pad to be multiple of RECURSIVE_SIZE (if it is not the root)
            leafs.chunks(RECURSIVE_SIZE)
        };

        // pad to be multiple of RECURSIVE_SIZE
        if chunks.len() % RECURSIVE_SIZE != 0 {
            let padding_size = RECURSIVE_SIZE - (chunks.len() % RECURSIVE_SIZE);
            for _ in 0..padding_size {
                padded_nodes.push(Node::new(None));
            }
        }

        for chunk in chunks {
            let mut node = Node::new(None);

            node.set_children(chunk.to_vec());
            nodes.push(node);
        }

        // if there is only one node (and it is not the batch circuit), set it as the root
        if nodes.len() == 1 && !batch {
            Self {
                root: nodes[0].clone(),
                depth: depth + 1, // minimum depth is 2 --> 1 for the leafs and 1 for the root
            }
        } else {
            // otherwise, include the padding chunks and continue recursively generating the tree
            nodes.extend(padded_nodes);
            Self::new_from_leafs(nodes, depth + 1, false)
        }
    }

    pub fn get_nodes_from_depth(&mut self, depth: usize) -> Vec<&mut Node> {
        let mut result = Vec::new();

        self.root.collect_nodes_at_depth_mut(depth, &mut result, 1);
        result
    }

    //  NOT USED
    pub fn get_merkle_tree_exclude_leaves(&self) -> MerkleTree {
        let mut new_tree = self.clone();

        // get all the nodes a level before the leaves and exclude all children
        let nodes = new_tree.get_nodes_from_depth(self.depth - 1);

        // set the children of the nodes to None
        for node in nodes {
            node.children = None;
        }

        new_tree.depth -= 1;

        new_tree
    }

    pub fn get_nth_leaf_path(&self, n: usize) -> Option<Vec<usize>> {
        // get the leaf at the nth position

        let mut start_position = 0;
        let mut node_leafs;
        let mut current_node = &self.root;
        let mut path = Vec::new();

        for current_depth in 1..self.depth {
            // calculate what is the next node to enter
            node_leafs = RECURSIVE_SIZE.pow(self.depth as u32 - current_depth as u32 - 1) * BATCH_SIZE;

            // get the index of next node
            let index = (n - start_position) / node_leafs;
            
            current_node = &current_node.children.as_ref().unwrap()[index];
            start_position += index * node_leafs;

            path.push(index);
        }

        // get the leaf index at the nth position
        let leaf_index = n - start_position;
        path.push(leaf_index);

        // return the path
        if path.len() == self.depth {
            return Some(path);
        }

        None
    }

    /// Canonical empty-subtree hash per internal depth. Must match the hashes
    /// `build_tree_only` and the empty-proof public inputs in `core::prover`
    /// assign to padding nodes — drift between writers and this reader
    /// silently breaks honest-tree verification.
    pub(crate) fn compute_empty_hashes(
        asset_count: usize,
        leaf_depth: usize,
    ) -> Option<Vec<Vec<u8>>> {
        if leaf_depth < 2 {
            return None;
        }

        // `hash_account` slices the userhash into 4x16 hex chunks; 64 is the
        // only length that does not panic.
        let empty_leaf = hash_account(
            &vec![0i64; asset_count],
            &"0".repeat(64),
            0u64,
        );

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

        Some(empty)
    }

    fn verify_recursive<'a>(
        node: &'a Node,
        current_depth: usize,
        leaf_depth: usize,
        empty_hashes: &[Vec<u8>],
    ) -> Option<&'a Vec<u8>> {
        let node_hash = node.hash.as_ref()?;

        // Leaf hash correctness is established by the ZK proof, not here.
        if current_depth == leaf_depth {
            return node.children.is_none().then_some(node_hash);
        }

        match &node.children {
            // A `children=None` stub carrying an arbitrary hash is the
            // hollow-tree attack; accept only when the hash matches the
            // canonical empty-subtree hash for this depth, and never at
            // the root.
            None => {
                if current_depth == 1 {
                    return None;
                }
                let expected = empty_hashes.get(current_depth)?;
                (node_hash == expected).then_some(node_hash)
            }
            // Strict child-hash collection — no `filter_map`; a missing child
            // hash must reject the parent.
            Some(children) => {
                let expected_arity = if current_depth == leaf_depth - 1 {
                    BATCH_SIZE
                } else {
                    RECURSIVE_SIZE
                };
                if children.len() != expected_arity {
                    return None;
                }
                let mut child_hashes: Vec<Vec<u8>> = Vec::with_capacity(children.len());
                for child in children {
                    let h = Self::verify_recursive(child, current_depth + 1, leaf_depth, empty_hashes)?;
                    child_hashes.push(h.clone());
                }
                let computed = hash_n_subhashes::<F, D>(&child_hashes).to_bytes();
                (&computed == node_hash).then_some(node_hash)
            }
        }
    }

    /// Verify the tree's structural integrity for the given `asset_count`.
    /// Does not compare the root hash against any external commitment —
    /// callers must do that separately.
    pub fn verify(&self, asset_count: usize) -> bool {
        let Some(empty) = Self::compute_empty_hashes(asset_count, self.depth) else {
            return false;
        };
        Self::verify_recursive(&self.root, 1, self.depth, &empty).is_some()
    }

    pub fn prove_inclusion(&self, path: Vec<usize>) -> MerkleProof {
        // get the hashes from the left and right nodes
        let mut merkle_proof: Option<MerkleProof> = None;

        let mut current_node = &self.root;

        for i in 0..path.len()-1 {
            // get the left and right hashes related to the leaf path node
            let index = path[i+1]; // we use +1 to skip the root node (always 0 but it is included in the path)

            let nodes = current_node.children.as_ref().unwrap();
            let hashes = nodes.iter().map(|node| node.hash.clone().unwrap()).collect::<Vec<_>>();

            // split the hashes into left and right using our index as pivot
            let left_hashes_temp = hashes[0..index].to_vec();
            let right_hashes_temp = hashes[index + 1..].to_vec();

            current_node = &nodes[index];

            if merkle_proof.is_none() {
                merkle_proof = Some(MerkleProof {
                    left_hashes: left_hashes_temp,
                    right_hashes: right_hashes_temp,
                    parent_hashes: None,
                });
            } else {
                merkle_proof = Some(MerkleProof {
                    left_hashes: left_hashes_temp,
                    right_hashes: right_hashes_temp,
                    parent_hashes: Some(Box::new(merkle_proof.unwrap())),
                });
            }
        }

        merkle_proof.unwrap()

    }

}

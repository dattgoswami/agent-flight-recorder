//! RFC 6962 / RFC 9162 Merkle trees (Certificate Transparency construction).
//!
//! Leaves are the exact canonical event lines (without trailing newline).
//! `leaf = SHA-256(0x00 || data)`, `node = SHA-256(0x01 || left || right)`,
//! split at the largest power of two strictly less than n. This gives every
//! event an O(log n) inclusion proof against the episode's signed root —
//! the basis for selective disclosure ("prove event 7 without revealing the
//! other 400").

use sha2::{Digest, Sha256};

pub type Hash32 = [u8; 32];

pub fn sha256(data: &[u8]) -> Hash32 {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

/// RFC 6962 leaf hash: SHA-256(0x00 || data).
pub fn leaf_hash(data: &[u8]) -> Hash32 {
    let mut h = Sha256::new();
    h.update([0x00u8]);
    h.update(data);
    h.finalize().into()
}

/// RFC 6962 interior node hash: SHA-256(0x01 || left || right).
pub fn node_hash(left: &Hash32, right: &Hash32) -> Hash32 {
    let mut h = Sha256::new();
    h.update([0x01u8]);
    h.update(left);
    h.update(right);
    h.finalize().into()
}

/// Largest power of two strictly less than n (n >= 2).
fn split_point(n: usize) -> usize {
    debug_assert!(n >= 2);
    let mut k = 1usize;
    while (k << 1) < n {
        k <<= 1;
    }
    k
}

/// Merkle Tree Hash over pre-computed leaf hashes.
/// Empty tree: SHA-256 of the empty string, per RFC 6962 §2.1.
pub fn root(leaves: &[Hash32]) -> Hash32 {
    match leaves.len() {
        0 => sha256(b""),
        1 => leaves[0],
        n => {
            let k = split_point(n);
            node_hash(&root(&leaves[..k]), &root(&leaves[k..]))
        }
    }
}

/// RFC 6962 audit path for the leaf at `index` (0-based).
pub fn inclusion_path(index: usize, leaves: &[Hash32]) -> Vec<Hash32> {
    assert!(index < leaves.len(), "index out of range");
    if leaves.len() == 1 {
        return Vec::new();
    }
    let k = split_point(leaves.len());
    if index < k {
        let mut path = inclusion_path(index, &leaves[..k]);
        path.push(root(&leaves[k..]));
        path
    } else {
        let mut path = inclusion_path(index - k, &leaves[k..]);
        path.push(root(&leaves[..k]));
        path
    }
}

/// RFC 9162 §2.1.3.2 inclusion-proof verification.
/// `leaf` is the leaf *hash* (already 0x00-prefixed-hashed).
pub fn verify_inclusion(
    leaf: &Hash32,
    index: u64,
    tree_size: u64,
    path: &[Hash32],
    expected_root: &Hash32,
) -> bool {
    if index >= tree_size {
        return false;
    }
    let mut fn_ = index;
    let mut sn = tree_size - 1;
    let mut r = *leaf;
    for p in path {
        if sn == 0 {
            return false;
        }
        if fn_ & 1 == 1 || fn_ == sn {
            r = node_hash(p, &r);
            if fn_ & 1 == 0 {
                loop {
                    fn_ >>= 1;
                    sn >>= 1;
                    if fn_ & 1 == 1 || fn_ == 0 {
                        break;
                    }
                }
            }
        } else {
            r = node_hash(&r, p);
        }
        fn_ >>= 1;
        sn >>= 1;
    }
    sn == 0 && r == *expected_root
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_tree_root_is_sha256_of_empty_string() {
        assert_eq!(
            hex::encode(root(&[])),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn single_empty_leaf_matches_rfc6962_vector() {
        let leaves = vec![leaf_hash(b"")];
        assert_eq!(
            hex::encode(root(&leaves)),
            "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d"
        );
    }

    #[test]
    fn rfc9162_eight_leaf_test_tree() {
        // The RFC 6962/9162 test tree used across CT implementations.
        let raw: Vec<Vec<u8>> = vec![
            vec![],
            vec![0x00],
            vec![0x10],
            vec![0x20, 0x21],
            vec![0x30, 0x31],
            vec![0x40, 0x41, 0x42, 0x43],
            vec![0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57],
            vec![
                0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x6b, 0x6c,
                0x6d, 0x6e, 0x6f,
            ],
        ];
        let leaves: Vec<Hash32> = raw.iter().map(|d| leaf_hash(d)).collect();
        assert_eq!(
            hex::encode(root(&leaves)),
            "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328"
        );
    }

    #[test]
    fn inclusion_proofs_roundtrip_all_sizes() {
        // Property check: every leaf of every tree size 1..=64 proves against
        // the root, and fails against wrong index / root / leaf.
        for size in 1usize..=64 {
            let leaves: Vec<Hash32> = (0..size)
                .map(|i| leaf_hash(format!("event-{i}").as_bytes()))
                .collect();
            let r = root(&leaves);
            for i in 0..size {
                let path = inclusion_path(i, &leaves);
                assert!(
                    verify_inclusion(&leaves[i], i as u64, size as u64, &path, &r),
                    "size={size} index={i} should verify"
                );
                // wrong leaf
                let bogus = leaf_hash(b"tampered");
                if bogus != leaves[i] {
                    assert!(!verify_inclusion(&bogus, i as u64, size as u64, &path, &r));
                }
                // wrong index (when distinguishable)
                if size > 1 {
                    let j = (i + 1) % size;
                    assert!(
                        !verify_inclusion(&leaves[i], j as u64, size as u64, &path, &r),
                        "size={size} index={i} misattributed to {j} must fail"
                    );
                }
                // wrong root
                let mut bad_root = r;
                bad_root[0] ^= 0xff;
                assert!(!verify_inclusion(
                    &leaves[i],
                    i as u64,
                    size as u64,
                    &path,
                    &bad_root
                ));
                // index beyond tree
                assert!(!verify_inclusion(
                    &leaves[i],
                    size as u64,
                    size as u64,
                    &path,
                    &r
                ));
            }
        }
    }
}

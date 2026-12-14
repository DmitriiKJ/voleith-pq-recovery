//! secp256k1 public keys as hash preimages: the relations, format checks and the out-of-circuit hashes.

use ripemd::Ripemd160;
use sha2::{Digest, Sha256};

/// Length of a compressed public key: a prefix 02 or 03 and the x coordinate.
pub const COMPRESSED_LEN: usize = 33;
/// Length of an uncompressed public key: the prefix 04 and both coordinates.
pub const UNCOMPRESSED_LEN: usize = 65;

/// Which hash of the public key the statement reveals.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Relation {
    /// `RIPEMD160(SHA256(pk))`, the hash that a P2PKH or P2WPKH output carries. The proof covers both hashes.
    Hash160,
    /// `SHA256(pk)`. The proof covers SHA-256 only; whoever checks it applies RIPEMD-160 to this value and
    /// compares the result with the output.
    Sha256,
    /// `RIPEMD160(d)` for a secret 32-byte `d`, which the owner computes as `SHA256(pk)`. The proof covers
    /// RIPEMD-160 only, and neither `d` nor the form of the key is revealed. The statement no longer says that
    /// `d` is the hash of a key: any 32-byte preimage satisfies it. It is unsafe wherever `SHA256(pk)` may
    /// become public, as it does with [`Relation::Sha256`].
    Ripemd160,
    /// `RIPEMD160(SHA256(x * G))` for a secret private key `x`: the proof covers the scalar multiplication on
    /// secp256k1 and both hashes, so knowing the public key is not enough to make it. The statement shows whether
    /// the key behind the hash is serialized in 33 or 65 bytes.
    PrivKey,
    /// The last hop of a BIP32 derivation, for an output whose public key is known: the statement shows the
    /// private keys of the output and of its parent, and the proof covers HMAC-SHA512 under the parent's secret
    /// chain code. See [`crate::bip32`].
    Bip32,
    /// The same with the two chaining values of HMAC-SHA512 after its key blocks as the secret: half the circuit,
    /// for a stronger assumption on SHA-512.
    Bip32Midstate,
    /// A hardened last hop with the parent's private key kept secret too: the statement shows only the child's
    /// private key and the index.
    Bip32Hardened,
    /// The same with the HMAC midstates as the secret in place of the chain code.
    Bip32HardenedMidstate,
    /// An experiment, not an approach: the first step of BIP32, from the seed to the master key, with the inner
    /// digest of its HMAC as the secret. The key of that HMAC is the constant "Bitcoin seed", so one compression
    /// of SHA-512 is the whole circuit. The statement shows the master private key. See [`crate::bip32`].
    MasterDigest,
}

/// The public hash of a statement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    Hash160([u8; 20]),
    Sha256([u8; 32]),
    /// The same 20-byte hash as [`Target::Hash160`], proved from the SHA-256 digest instead of the key.
    Ripemd160([u8; 20]),
    /// The same 20-byte hash again, proved from the private key.
    PrivKey([u8; 20]),
    /// The keys of a derivation, as [`crate::bip32::ChildKey::to_bytes`] writes them: the child's private key, the
    /// parent's, and the index.
    Bip32([u8; 68]),
    Bip32Midstate([u8; 68]),
    /// The child's private key and the hardened index, as [`crate::bip32::HardenedKey::to_bytes`] writes them.
    Bip32Hardened([u8; 36]),
    Bip32HardenedMidstate([u8; 36]),
    /// The master private key.
    MasterDigest([u8; 32]),
}

impl Target {
    /// The hash of `pk` that `relation` reveals.
    pub fn of(relation: Relation, pk: &[u8]) -> Target {
        match relation {
            Relation::Hash160 => Target::Hash160(hash160(pk)),
            Relation::Sha256 => Target::Sha256(sha256(pk)),
            Relation::Ripemd160 => Target::Ripemd160(hash160(pk)),
            Relation::PrivKey => Target::PrivKey(hash160(pk)),
            Relation::Bip32
            | Relation::Bip32Midstate
            | Relation::Bip32Hardened
            | Relation::Bip32HardenedMidstate
            | Relation::MasterDigest => panic!("the statement of {relation:?} is made of private keys: see bip32::ChildKey"),
        }
    }

    pub fn relation(&self) -> Relation {
        match self {
            Target::Hash160(_) => Relation::Hash160,
            Target::Sha256(_) => Relation::Sha256,
            Target::Ripemd160(_) => Relation::Ripemd160,
            Target::PrivKey(_) => Relation::PrivKey,
            Target::Bip32(_) => Relation::Bip32,
            Target::Bip32Midstate(_) => Relation::Bip32Midstate,
            Target::Bip32Hardened(_) => Relation::Bip32Hardened,
            Target::Bip32HardenedMidstate(_) => Relation::Bip32HardenedMidstate,
            Target::MasterDigest(_) => Relation::MasterDigest,
        }
    }

    pub fn bytes(&self) -> &[u8] {
        match self {
            Target::Hash160(h) | Target::Ripemd160(h) | Target::PrivKey(h) => h,
            Target::Sha256(h) | Target::MasterDigest(h) => h,
            Target::Bip32(k) | Target::Bip32Midstate(k) => k,
            Target::Bip32Hardened(k) | Target::Bip32HardenedMidstate(k) => k,
        }
    }

    /// The 20-byte hash that the output carries: the target itself, or RIPEMD-160 of it.
    pub fn hash160(&self) -> [u8; 20] {
        match self {
            Target::Hash160(h) | Target::Ripemd160(h) | Target::PrivKey(h) => *h,
            Target::Sha256(d) => Ripemd160::digest(d).into(),
            // Of the compressed key; `ChildKey::public_key` gives the other form. Zeros for keys that are not valid.
            Target::Bip32(_) | Target::Bip32Midstate(_) => {
                crate::bip32::ChildKey::of(self).and_then(|k| k.public_key(true)).map_or([0; 20], |pk| hash160(&pk))
            }
            Target::Bip32Hardened(_) | Target::Bip32HardenedMidstate(_) => {
                crate::bip32::HardenedKey::of(self).and_then(|k| k.public_key(true)).map_or([0; 20], |pk| hash160(&pk))
            }
            Target::MasterDigest(k) => crate::bip32::public_key(k, true).map_or([0; 20], |pk| hash160(&pk)),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The public key is neither 33 nor 65 bytes long.
    BadLength(usize),
    /// The first byte is not 02 or 03 (33 bytes) or 04 (65 bytes).
    BadPrefix(u8),
    /// The private key is zero, not below the group order, or one of the few just below it that the circuit
    /// leaves out (the top 127 bits all ones).
    BadPrivateKey,
    /// The relation is for hardened indices and the index is not one.
    NotHardened,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::BadLength(n) => write!(f, "public key has length {n}, expected 33 or 65"),
            Error::BadPrefix(b) => write!(f, "public key starts with {b:#04x}, expected 02 or 03 (33 bytes) or 04 (65 bytes)"),
            Error::BadPrivateKey => write!(f, "private key out of range"),
            Error::NotHardened => write!(f, "the index is not hardened"),
        }
    }
}

impl std::error::Error for Error {}

/// Whether `len` is the length of a serialized secp256k1 public key.
pub fn is_valid_len(len: usize) -> bool {
    len == COMPRESSED_LEN || len == UNCOMPRESSED_LEN
}

/// The secret that the circuit of `relation` takes for the key `pk`, and the length that its statement shows:
/// the key and its length, or for [`Relation::Ripemd160`] the digest `SHA256(pk)` and no length at all (zero).
pub fn witness_of(relation: Relation, pk: &[u8]) -> (Vec<u8>, usize) {
    match relation {
        Relation::Ripemd160 => (sha256(pk).to_vec(), 0),
        Relation::Bip32
        | Relation::Bip32Midstate
        | Relation::Bip32Hardened
        | Relation::Bip32HardenedMidstate
        | Relation::MasterDigest => panic!("the witness of {relation:?} is the chain code or a digest: see bip32"),
        Relation::PrivKey => panic!("the witness of Relation::PrivKey is the private key, which the public key does not give"),
        _ => (pk.to_vec(), pk.len()),
    }
}

/// Whether `len` is a length that a statement of `relation` may show.
pub fn is_valid_statement_len(relation: Relation, len: usize) -> bool {
    match relation {
        Relation::Sha256 | Relation::Hash160 | Relation::PrivKey => is_valid_len(len),
        _ => len == 0,
    }
}

/// Whether a statement is well formed: its length fits the relation and, for the relations on a derived key, the
/// keys are valid.
pub fn is_valid_statement(target: &Target, len: usize) -> bool {
    is_valid_statement_len(target.relation(), len)
        && crate::bip32::ChildKey::of(target).is_none_or(|k| k.hmac_inputs().is_some())
        && crate::bip32::HardenedKey::of(target).is_none_or(|k| k.is_valid())
        && !matches!(target, Target::MasterDigest(k) if !crate::bip32::is_valid_key(k))
}

/// Checks the length and the prefix byte of a serialized public key. It does not check that the point is on the
/// curve: the relation is knowledge of a hash preimage of this form, whatever it encodes.
pub fn check_format(pk: &[u8]) -> Result<(), Error> {
    match (pk.len(), pk.first()) {
        (COMPRESSED_LEN, Some(2 | 3)) | (UNCOMPRESSED_LEN, Some(4)) => Ok(()),
        (COMPRESSED_LEN | UNCOMPRESSED_LEN, Some(&b)) => Err(Error::BadPrefix(b)),
        (n, _) => Err(Error::BadLength(n)),
    }
}

pub fn sha256(pk: &[u8]) -> [u8; 32] {
    Sha256::digest(pk).into()
}

/// `RIPEMD160(SHA256(pk))`.
pub fn hash160(pk: &[u8]) -> [u8; 20] {
    Ripemd160::digest(Sha256::digest(pk)).into()
}

/// The secp256k1 generator, compressed and uncompressed: real public keys (of the private key 1) for tests.
pub const GENERATOR: [u8; 33] = [
    0x02, 0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b, 0x07,
    0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98,
];
pub const GENERATOR_UNCOMPRESSED: [u8; 65] = [
    0x04, 0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b, 0x07,
    0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98,
    0x48, 0x3a, 0xda, 0x77, 0x26, 0xa3, 0xc4, 0x65, 0x5d, 0xa4, 0xfb, 0xfc, 0x0e, 0x11, 0x08, 0xa8,
    0xfd, 0x17, 0xb4, 0x48, 0xa6, 0x85, 0x54, 0x19, 0x9c, 0x47, 0xd0, 0x8f, 0xfb, 0x10, 0xd4, 0xb8,
];

/// Deterministically builds a string with the format of a public key of the given length from a seed.
/// It is not a point of the curve. For tests and benchmarks only.
pub fn test_pubkey(len: usize, seed: u64) -> Vec<u8> {
    assert!(is_valid_len(len));
    let mut pk = Vec::with_capacity(len + 32);
    let mut counter = 0u64;
    while pk.len() < len {
        let mut h = Sha256::new();
        h.update(seed.to_le_bytes());
        h.update(counter.to_le_bytes());
        pk.extend_from_slice(&h.finalize());
        counter += 1;
    }
    pk.truncate(len);
    pk[0] = if len == UNCOMPRESSED_LEN { 4 } else { 2 + (pk[0] & 1) };
    pk
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    /// The hashes behind the addresses of the private key 1.
    #[test]
    fn generator_vectors() {
        assert_eq!(hex(&hash160(&GENERATOR)), "751e76e8199196d454941c45d1b3a323f1433bd6");
        assert_eq!(hex(&hash160(&GENERATOR_UNCOMPRESSED)), "91b24bf9f5288532960ac687abb035127b1d28a5");
        assert_eq!(Target::of(Relation::Sha256, &GENERATOR).hash160(), hash160(&GENERATOR));
        assert_eq!(Target::of(Relation::Ripemd160, &GENERATOR).hash160(), hash160(&GENERATOR));
        assert_eq!(witness_of(Relation::Ripemd160, &GENERATOR), (sha256(&GENERATOR).to_vec(), 0));
        assert_eq!(check_format(&GENERATOR), Ok(()));
        assert_eq!(check_format(&GENERATOR_UNCOMPRESSED), Ok(()));
    }

    #[test]
    fn format() {
        assert_eq!(check_format(&[2; 32]), Err(Error::BadLength(32)));
        assert_eq!(check_format(&[]), Err(Error::BadLength(0)));
        assert_eq!(check_format(&[4; 33]), Err(Error::BadPrefix(4)));
        assert_eq!(check_format(&[2; 65]), Err(Error::BadPrefix(2)));
        for len in [COMPRESSED_LEN, UNCOMPRESSED_LEN] {
            for seed in 0..8 {
                let pk = test_pubkey(len, seed);
                assert_eq!(pk.len(), len);
                assert_eq!(check_format(&pk), Ok(()));
            }
        }
    }
}

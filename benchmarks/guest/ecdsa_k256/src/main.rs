use core::hint::black_box;

use ecdsa::RecoveryId;
use hex_literal::hex;
use openvm as _;
use openvm::io::reveal_bytes32;
#[cfg(target_os = "zkvm")]
use openvm_k256::ecdsa::{Signature, VerifyingKey};
// required by the `init!` / `moduli_init!` macros
#[allow(unused_imports)]
use openvm_k256::Secp256k1Point;
use openvm_sha2::sha256;

openvm::init!("openvm_init.rs");

struct Vector {
    pk: [u8; 33],
    msg: &'static [u8],
    sig: [u8; 64],
    recid: RecoveryId,
}

const VECTORS: &[Vector] = &[
    Vector {
        pk: hex!("021a7a569e91dbf60581509c7fc946d1003b60c7dee85299538db6353538d59574"),
        msg: b"example message",
        sig: hex!(
            "ce53abb3721bafc561408ce8ff99c909f7f0b18a2f788649d6470162ab1aa032\
             3971edc523a6d6453f3fb6128d318d9db1a5ff3386feb1047d9816e780039d52"
        ),
        recid: RecoveryId::new(false, false),
    },
    Vector {
        pk: hex!("036d6caac248af96f6afa7f904f550253a0f3ef3f5aa2fe6838a95b216691468e2"),
        msg: b"example message",
        sig: hex!(
            "46c05b6368a44b8810d79859441d819b8e7cdc8bfd371e35c53196f4bcacdb51\
             35c7facce2a97b95eacba8a586d87b7958aaf8368ab29cee481f76e871dbd9cb"
        ),
        recid: RecoveryId::new(true, false),
    },
];

const ITERATIONS: usize = 20;

pub fn main() {
    // Hash-chain of recovered public keys so all iterations contribute to the
    // public output.
    let mut chain = [0u8; 32];

    for _ in 0..black_box(ITERATIONS) {
        for v in VECTORS {
            let digest = sha256(v.msg);
            #[cfg(target_os = "zkvm")]
            let pk_bytes = {
                let sig = Signature::try_from(v.sig.as_slice()).unwrap();
                let pk = VerifyingKey::recover_from_prehash(&digest, &sig, v.recid).unwrap();
                pk.to_sec1_bytes(true)
            };
            #[cfg(not(target_os = "zkvm"))]
            let pk_bytes = {
                let msg = libsecp256k1::Message::parse(&digest);
                let sig = libsecp256k1::Signature::parse_standard_slice(&v.sig).unwrap();
                let recid = libsecp256k1::RecoveryId::parse(v.recid.to_byte()).unwrap();
                libsecp256k1::recover(&msg, &sig, &recid)
                    .unwrap()
                    .serialize_compressed()
            };
            let pk_slice: &[u8] = pk_bytes.as_ref();
            assert_eq!(pk_slice, &v.pk[..]);

            let mut buf = [0u8; 32 + 33];
            buf[..32].copy_from_slice(&chain);
            buf[32..].copy_from_slice(pk_slice);
            chain = sha256(&buf);
        }
    }

    reveal_bytes32(chain);
}

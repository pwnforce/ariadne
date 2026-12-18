use core::hint::black_box;

use base64::Engine;
use openvm as _;
use openvm::io::reveal_bytes32;
use rsa::{
    pkcs1v15::{Signature, SigningKey, VerifyingKey},
    signature::{SignatureEncoding, SignerMut, Verifier},
    traits::PublicKeyParts,
    BigUint, RsaPrivateKey, RsaPublicKey,
};
use sha2::{Digest, Sha256};

// Throw-away RSA-2048 key material derived from risc0's example JWK
// (examples/jwt-validator/src/lib.rs).  Not for production use.
const JWK_N_B64URL: &str = "zcQwXx3EevOSkfH0VSWqtfmWTL4c2oIzW6u83qKO1W7XjLgTqpryL5vNCaxbVTkpU-GZctit0n6kj570tfny_sy6pb2q9wlvFBmDVyD-nL5oNjP5s3qEfvy15Bl9vMGFf3zycqMaVg_7VRVwK5d8QzpnVC0AGT10QdHnyGCadfPJqazTuVRp1f3ecK7bg7596sgVb8d9Wpaz2XPykQPfphsEb40vcp1tPN95-eRCgA24PwfUaKYHQQFMEQY_atJWbffyJ91zsBRy8fEQdfuQVZIRVQgO7FTsmLmQAHxR1dl2jP8B6zonWmtqWoMHoZfa-kmTPB4wNHa8EaLvtQ1060qYFmQWWumfNFnG7HNq2gTHt1cN1HCwstRGIaU_ZHubM_FKH_gLfJPKNW0KWML9mQQzf4AVov0Yfvk89WxY8ilSRx6KodJuIKKqwVh_58PJPLmBqszEfkTjtyxPwP8X8xRXfSz-vTU6vESCk3O6TRknoJkC2BJZ_ONQ0U5dxLcx";
const JWK_E_B64URL: &str = "AQAB";
const JWK_D_B64URL: &str = "YuO1XZkYSwDRgauXQe6q1u8fET3S7x7g4N8uE49rdt7g3-O9q-Hwn_nQNiRr9o7Uslf7X8sL6txraQy7TdPUuSkaULpRNo2FoVLLoO2eACWwPtCG4n9wuvjnz7qCh9s3tfgOKxMA_riKkS8O7BxPH54rd7Ry1i6HN3TSYKYwxZxG4HFLhcewX6Q1KdGXdP7xVAsZ5lEpCQbhY5IKUzBZ5WIZpSTk10AadkVuwS622QT-9efk6PBWDyM48_udMdDo1HEcHsAdxrUMRdw_5uzVajQzZhNAmALXHCPT79P0qahzdYlUSHauT1XxU7z-KoCYVqt3z6epgYDcKmLzGkqIkSXUHxcVN-MTSGNET_dhio0tHG-jV3wB5jfsgayoIZCeTPF-F-nDwn8Cyz18uee_Y7U53NTtEXGqB9npZyu7SibTztwSeLs6zH965d1VTmUCxH8CWqizugfQY8ibNgVCd42naAuWbOmxYEjyelmHf_BS0Vb7NwpW9cuaODOjpjCz";
const JWK_P_B64URL: &str = "-TQVt9yl_0S0uvUM37L3WSDPkOn_gy34zpAEllhgx1HQUg_pVbqEDwKzEIpBlZfbrcszMlmiJhKL6q4y0_a6e3O5QnfB1vrGTjhLcfcaUK6o-I7bxabrpZmvLIsTqSdAgUijXe8yhQFIoCjc1MPD7icRPc-V7P9IYE2ls9X6sgo4lUZjQAuQtOo8ndlZ3uqP2sMKRR3CS7tHiF1r_zq_NXcf98Sve-1rRnqT6GpGcJRcvVFu2wy8TyCPMAvWh903";
const JWK_Q_B64URL: &str = "02DUlUJrcTQ-mHMmg-V5qjxrtTKMmjqXpN0pgkXhM8_DWCrqKL9sXb1MKXQcbAZYr-lWmtBwzXeF4Qn66dRHpjlQLhSA947UxjuEtbhWx3wKGG460ZH026qcRr3QspcKZuiX2zISHb8suMl2lhDDSggCAjybs0l72pNHPIny9pucnwqc9ihrbeu68LlUpnQtS-Okt4j5ndVc1l1Vwv2PFt2PxrLmQkqdwRMla1F7r0vtgM7NIZz9XPszSrkxTILX";

fn b64url_to_biguint(s: &str) -> BigUint {
    let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let bytes = engine.decode(s).expect("b64url decode");
    BigUint::from_bytes_be(&bytes)
}

fn b64url_encode(bytes: &[u8]) -> String {
    let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    engine.encode(bytes)
}

pub fn main() {
    // Build RSA keys from JWK components.
    let n = b64url_to_biguint(JWK_N_B64URL);
    let e = b64url_to_biguint(JWK_E_B64URL);
    let d = b64url_to_biguint(JWK_D_B64URL);
    let p = b64url_to_biguint(JWK_P_B64URL);
    let q = b64url_to_biguint(JWK_Q_B64URL);

    let priv_key = RsaPrivateKey::from_components(n.clone(), e.clone(), d, vec![p, q])
        .expect("private key");
    let pub_key = RsaPublicKey::new(priv_key.n().clone(), priv_key.e().clone())
        .expect("public key");

    // Build a JWT: header.payload.signature (RS256).
    let header_json = r#"{"alg":"RS256","typ":"JWT"}"#;
    let payload_json = r#"{"subject":"Hello, world!"}"#;
    let header_b64 = b64url_encode(header_json.as_bytes());
    let payload_b64 = b64url_encode(payload_json.as_bytes());
    let signing_input = black_box(format!("{header_b64}.{payload_b64}"));

    // --- sign ---
    let mut signer: SigningKey<Sha256> = SigningKey::<Sha256>::new(priv_key);
    let sig: Signature = signer.sign(signing_input.as_bytes());
    let sig_bytes = sig.to_bytes();
    let sig_b64 = b64url_encode(&sig_bytes);
    let token = format!("{signing_input}.{sig_b64}");

    // --- verify ---
    let verifier: VerifyingKey<Sha256> = VerifyingKey::<Sha256>::new(pub_key);
    let parts: Vec<&str> = token.split('.').collect();
    assert_eq!(parts.len(), 3);
    let msg = format!("{}.{}", parts[0], parts[1]);
    let sig_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(parts[2])
        .expect("sig b64");
    let sig = Signature::try_from(sig_bytes.as_slice()).expect("sig decode");
    verifier.verify(msg.as_bytes(), &sig).expect("verify failed");

    // Publish SHA-256 of the full token as the public commitment.
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    let digest: [u8; 32] = hasher.finalize().into();
    reveal_bytes32(digest);
}

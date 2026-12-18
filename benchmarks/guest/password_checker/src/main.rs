use core::hint::black_box;

use openvm as _;
use openvm::io::reveal_bytes32;
use pbkdf2::pbkdf2_hmac_array;
use sha2::Sha256;

const PASSWORD: &str = "S3cur3-P@ssw0rd!";
const SALT: &[u8; 16] = b"0123456789abcdef";
const PBKDF2_ITERATIONS: u32 = 1_000;

struct PasswordPolicy {
    min_length: usize,
    max_length: usize,
    min_numeric: usize,
    min_uppercase: usize,
    min_lowercase: usize,
    min_special: usize,
}

const POLICY: PasswordPolicy = PasswordPolicy {
    min_length: 8,
    max_length: 64,
    min_numeric: 1,
    min_uppercase: 1,
    min_lowercase: 1,
    min_special: 1,
};

fn password_metrics(pw: &str) -> (usize, usize, usize, usize) {
    let (mut n, mut u, mut l, mut s) = (0, 0, 0, 0);
    for ch in pw.chars() {
        if ch.is_ascii_digit() {
            n += 1;
        }
        if ch.is_ascii_uppercase() {
            u += 1;
        }
        if ch.is_ascii_lowercase() {
            l += 1;
        }
        if ch.is_ascii_punctuation() {
            s += 1;
        }
    }
    (n, u, l, s)
}

fn is_valid(policy: &PasswordPolicy, pw: &str) -> bool {
    let (n, u, l, s) = password_metrics(pw);
    pw.len() >= policy.min_length
        && pw.len() <= policy.max_length
        && n >= policy.min_numeric
        && u >= policy.min_uppercase
        && l >= policy.min_lowercase
        && s >= policy.min_special
}

pub fn main() {
    let pw = black_box(PASSWORD);
    assert!(is_valid(&POLICY, pw), "password did not meet policy");

    let hash: [u8; 32] = pbkdf2_hmac_array::<Sha256, 32>(
        pw.as_bytes(),
        &black_box(*SALT),
        PBKDF2_ITERATIONS,
    );

    reveal_bytes32(hash);
}

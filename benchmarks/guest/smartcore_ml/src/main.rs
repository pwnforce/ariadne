use core::hint::black_box;

use openvm as _;
use openvm::io::reveal_bytes32;
use openvm_sha2::sha256;
use smartcore::{
    linalg::basic::matrix::DenseMatrix, tree::decision_tree_classifier::DecisionTreeClassifier,
};

const MODEL: &[u8] = include_bytes!("../tree_model.bin");
const DATA: &[u8] = include_bytes!("../tree_model_data.bin");

type Model = DecisionTreeClassifier<f64, u32, DenseMatrix<f64>, Vec<u32>>;

pub fn main() {
    let model_bytes = black_box(MODEL);
    let data_bytes = black_box(DATA);

    let model: Model = rmp_serde::from_slice(model_bytes).expect("model deserialize");
    let data: DenseMatrix<f64> = rmp_serde::from_slice(data_bytes).expect("data deserialize");

    let y_hat = model.predict(&data).expect("predict failed");

    // Hash the prediction vector into a 32-byte commitment.
    let mut buf: Vec<u8> = Vec::with_capacity(y_hat.len() * 4);
    for v in &y_hat {
        buf.extend_from_slice(&v.to_le_bytes());
    }
    let digest = sha256(&buf);
    reveal_bytes32(digest);
    black_box(y_hat.len());
}

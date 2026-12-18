use core::hint::black_box;

use openvm as _;
use openvm::io::reveal_bytes32;
use openvm_sha2::sha256;

#[derive(Clone, Copy)]
struct VotingMachineState {
    polls_open: bool,
    voter_bitfield: u32,
    count: u32,
}

impl VotingMachineState {
    fn vote(&mut self, voter: u32, vote_yes: bool) -> bool {
        let mask = 1u32 << voter;
        if self.polls_open && (self.voter_bitfield & mask) == 0 {
            self.voter_bitfield |= mask;
            if vote_yes {
                self.count += 1;
            }
            true
        } else {
            false
        }
    }

    fn serialize(&self) -> [u8; 9] {
        let mut buf = [0u8; 9];
        buf[0] = self.polls_open as u8;
        buf[1..5].copy_from_slice(&self.voter_bitfield.to_le_bytes());
        buf[5..9].copy_from_slice(&self.count.to_le_bytes());
        buf
    }
}

const N_VOTERS: u32 = 32;
const N_ROUNDS: u32 = 500;

pub fn main() {
    let mut state = VotingMachineState {
        polls_open: true,
        voter_bitfield: 0,
        count: 0,
    };

    // Deterministic hash-chain of per-ballot commitments.
    let mut chain = [0u8; 32];

    for round in 0..black_box(N_ROUNDS) {
        // Each round: every voter submits a ballot; only the first submission
        // per voter is counted, so repeat rounds stress the "vote already
        // counted" path too.
        for voter in 0..N_VOTERS {
            let vote_yes = ((round.wrapping_mul(0x9E3779B1) ^ voter) & 1) == 1;

            let old_hash = sha256(&state.serialize());
            let counted = state.vote(voter, vote_yes);
            let new_hash = sha256(&state.serialize());

            let mut buf = [0u8; 32 + 32 + 32 + 4 + 4 + 1];
            buf[..32].copy_from_slice(&chain);
            buf[32..64].copy_from_slice(&old_hash);
            buf[64..96].copy_from_slice(&new_hash);
            buf[96..100].copy_from_slice(&voter.to_le_bytes());
            buf[100..104].copy_from_slice(&round.to_le_bytes());
            buf[104] = counted as u8;
            chain = sha256(&buf);
        }
    }

    // Freeze the polls.
    state.polls_open = false;
    let final_state_hash = sha256(&state.serialize());
    let mut buf = [0u8; 64];
    buf[..32].copy_from_slice(&chain);
    buf[32..].copy_from_slice(&final_state_hash);
    let commit = sha256(&buf);

    reveal_bytes32(commit);
    black_box(state.count);
}

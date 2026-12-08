//! The small spread measurement, on every `cargo test`: all 2^16 inputs into chaos_amp, and how each byte of the state is filled.
//!
//! chaos_amp is deterministic, so these numbers never move unless the function does; a change that narrows the state's spread fails here before it ships.
//! The larger sizes (2^32 inputs, and the repeat count) run from `cargo run --release --example chaos_spread`; SPAGHETTIFY.md §5.4 carries their figures.

#[path = "../examples/chaos_spread/stats.rs"]
#[allow(dead_code)]
mod stats;

use stats::{milli, spread, tally, windows, Feed};

#[test]
fn sixteen_bits_in_fill_every_byte_of_the_state() {
    for feed in [Feed::Raw, Feed::Xof] {
        let counts = tally(feed, 0, 1 << 16, 1);
        let mut worst = 0i128;
        for w in 0..windows(1) {
            let s = spread(&counts[w << 8..(w + 1) << 8], 1 << 8);
            assert_eq!(s.empty, 0, "{feed:?} feed, byte {w}: {} of 256 values never appear", s.empty);
            if s.z_milli.abs() > worst.abs() {
                worst = s.z_milli;
            }
        }
        println!("{feed:?} feed: every byte takes all 256 values; the furthest byte sits {} sd from an even spread", milli(worst));
        // Six standard deviations either way: of 48 bytes drawn from an even spread, none is expected past four.
        assert!(worst.abs() < 6000, "{feed:?} feed: a byte of the state sits {} sd from an even spread", milli(worst));
    }
}

/// A stated property, not a fault: absorption folds each 4-byte chunk's top byte into its bottom byte, so 512 input bits enter a 384-bit state and every state has 2^128 blocks behind it.
/// Two blocks that differ by the same value in a chunk's top and bottom bytes are one state. `spaghettify` never hands chaos_amp a chosen block (BLAKE3-XOF stands in front, and the input itself reaches the finalizer), so this costs it nothing; anything calling chaos_amp on a block an attacker chooses must not expect distinct blocks to give distinct states.
#[test]
fn the_absorb_fold_gives_one_state_to_many_blocks() {
    let mut a = [0u8; 64];
    for (i, byte) in a.iter_mut().enumerate() {
        *byte = (i * 7 + 3) as u8;
    }
    let mut b = a;
    // Chunk 5: the same value XORed into its bottom byte and its top byte.
    b[20] ^= 0x5a;
    b[23] ^= 0x5a;
    assert_ne!(a, b);
    assert_eq!(ihi::chaos_amp(&a), ihi::chaos_amp(&b));
}

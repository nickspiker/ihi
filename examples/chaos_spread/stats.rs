//! Shared counting for the chaos_amp spread measurements: the example runs the big sizes, `tests/chaos_spread.rs` runs the small one on every `cargo test`.
//!
//! Integer arithmetic only, as everywhere in this crate: a chi-square is carried in thousandths, never as a float.

use ihi::chaos_amp;

/// How the counter reaches chaos_amp.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Feed {
    /// The counter's bytes in the low three bytes of successive 4-byte chunks of an otherwise zero block: the harshest input there is, almost every input bit clear and neighbours differing in one bit.
    /// Never a chunk's top byte: absorption XOR-folds that byte into the chunk's bottom byte (512 input bits into a 384-bit state), so a counter laid across both would measure the fold, four blocks to a state, and not the mixing.
    Raw,
    /// The counter thru BLAKE3-XOF first, which is what `spaghettify` does to every input.
    Xof,
}

/// The 64-byte block chaos_amp is given for one counter value.
pub fn block(feed: Feed, counter: u64) -> [u8; 64] {
    let mut b = [0u8; 64];
    match feed {
        Feed::Raw => {
            for (k, byte) in counter.to_le_bytes().into_iter().enumerate() {
                b[k / 3 * 4 + k % 3] = byte;
            }
        }
        Feed::Xof => {
            let mut h = blake3::Hasher::new();
            h.update(&counter.to_le_bytes());
            h.finalize_xof().fill(&mut b);
        }
    }
    b
}

/// The windows a 48-byte state has at `width` bytes each: one starting at every byte offset that leaves room for it.
pub const fn windows(width: usize) -> usize {
    (1 << 5) + (1 << 4) + 1 - width
}

/// Count, for every counter in `from..to`, the value each window of the state takes.
/// The result holds `windows(width)` tables of `1 << (width * 8)` counts, one after another.
pub fn tally(feed: Feed, from: u64, to: u64, width: usize) -> Vec<u32> {
    let bins = 1usize << (width * 8);
    let n = windows(width);
    let mut counts = vec![0u32; n * bins];
    for counter in from..to {
        let state = chaos_amp(&block(feed, counter));
        for w in 0..n {
            let mut v = 0usize;
            for k in 0..width {
                v |= (state[w + k] as usize) << (k * 8);
            }
            counts[w * bins + v] += 1;
        }
    }
    counts
}

/// What one table of counts looks like beside an even spread.
#[derive(Clone, Copy, Debug)]
pub struct Spread {
    pub min: u32,
    pub max: u32,
    /// Values the window never took.
    pub empty: usize,
    /// Chi-square in thousandths: the sum of squared distances from the expected count, over the expected count.
    pub chi_milli: u128,
    /// How many standard deviations (in thousandths) that chi-square sits from the value an even spread gives, `bins - 1`.
    pub z_milli: i128,
}

/// Integer square root, rounded down.
pub fn isqrt(n: u128) -> u128 {
    let mut lo = 0u128;
    let mut hi = 1u128 << 64;
    while hi - lo > 1 {
        let mid = lo + (hi - lo) / 2;
        if mid * mid <= n {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    lo
}

/// Measure one table against `expected` counts a bin.
pub fn spread(table: &[u32], expected: u64) -> Spread {
    let mut min = u32::MAX;
    let mut max = 0u32;
    let mut empty = 0usize;
    let mut squares = 0u128;
    for &c in table {
        if c < min {
            min = c;
        }
        if c > max {
            max = c;
        }
        if c == 0 {
            empty += 1;
        }
        let d = c as i128 - expected as i128;
        squares += (d * d) as u128;
    }
    let chi_milli = squares * 1000 / expected as u128;
    let free = table.len() as u128 - 1;
    // An even spread's chi-square has mean `free` and variance `2 * free`.
    let sd_milli = isqrt(2 * free * 1_000_000);
    let z_milli = (chi_milli as i128 - (free * 1000) as i128) * 1000 / sd_milli as i128;
    Spread { min, max, empty, chi_milli, z_milli }
}

/// A thousandths value as text.
pub fn milli(v: i128) -> String {
    let sign = if v < 0 { "-" } else { "" };
    let a = v.unsigned_abs();
    format!("{sign}{}.{:03}", a / 1000, a % 1000)
}

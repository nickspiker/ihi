//! How evenly chaos_amp's 48-byte state is spread, shown with numbers. Run with:
//!
//!     cargo run --release --example chaos_spread            (16 → 8 and 32 → 16, then the repeat count)
//!     cargo run --release --example chaos_spread -- quick   (16 → 8 and the repeat count only)
//!
//! Two measurements, each on two feeds (the raw counter, and the counter thru BLAKE3-XOF as `spaghettify` feeds it):
//!
//! 0. EXHAUSTIVE WINDOWS: every input of 2n bits, and how often each n-bit window of the state takes each of its 2^n values. An even spread puts 2^n in every bin.
//! 1. REPEATS: 2^26 inputs, the state cut to 36 bits at several places, and how many pairs of inputs agree there. An even spread gives 2^51 / 2^36 = 32768 pairs, give or take 181.
//!
//! Neither is a proof of anything. They show what the function does at sizes that can be counted in full, beside what an evenly spread function would do.

#[path = "stats.rs"]
mod stats;

use ihi::chaos_amp;
use stats::{block, milli, spread, tally, windows, Feed};

/// Run `tally` over `0..total` on every core and add the tables up.
fn tally_all(feed: Feed, total: u64, width: usize) -> Vec<u32> {
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get()) as u64;
    let step = total / threads + 1;
    let mut sum = vec![0u32; windows(width) << (width * 8)];
    std::thread::scope(|s| {
        let handles: Vec<_> = (0..threads)
            .map(|t| {
                // WHY the two `min`: the range is cut into equal steps rounded up, so the last steps would run past `total` and count inputs outside the exhaustive set. PROOF: with total = 2^16 on 32 threads, step = 2049 and 32 × 2049 = 65568 > 65536. Nothing is indexed by these; they only end the last thread's count at the set's edge.
                let from = (t * step).min(total);
                let to = ((t + 1) * step).min(total);
                s.spawn(move || tally(feed, from, to, width))
            })
            .collect();
        for h in handles {
            for (a, b) in sum.iter_mut().zip(h.join().unwrap()) {
                *a += b;
            }
        }
    });
    sum
}

fn exhaustive(feed: Feed, width: usize) {
    let bits = width * 16;
    let total = 1u64 << bits;
    let bins = 1usize << (width * 8);
    let expected = total / bins as u64;
    let started = std::time::Instant::now();
    let counts = tally_all(feed, total, width);
    println!("\n{feed:?} feed: all 2^{bits} inputs, every {}-bit window of the state ({} windows, {bins} bins each, {expected} expected a bin) — {:.1?}", width * 8, windows(width), started.elapsed());
    println!("  an even spread: chi-square {} give or take {}, no empty bin", bins - 1, milli(stats::isqrt(2 * (bins as u128 - 1) * 1_000_000) as i128));
    println!("  window   min    max  empty  chi-square  sd from even");
    let mut worst = 0i128;
    let mut chi_sum = 0u128;
    for w in 0..windows(width) {
        let s = spread(&counts[w * bins..(w + 1) * bins], expected);
        println!("  {w:>6} {:>5} {:>6} {:>6} {:>11} {:>13}", s.min, s.max, s.empty, milli(s.chi_milli as i128), milli(s.z_milli));
        if s.z_milli.abs() > worst.abs() {
            worst = s.z_milli;
        }
        chi_sum += s.chi_milli;
    }
    println!("  mean chi-square {}, furthest window {} sd", milli((chi_sum / windows(width) as u128) as i128), milli(worst));
}

/// Pairs of equal values in a sorted list.
fn pairs(sorted: &[u64]) -> u64 {
    let mut total = 0u64;
    let mut run = 1u64;
    for i in 1..sorted.len() {
        if sorted[i] == sorted[i - 1] {
            run += 1;
        } else {
            total += run * (run - 1) / 2;
            run = 1;
        }
    }
    total + run * (run - 1) / 2
}

fn repeats(feed: Feed) {
    const INPUTS: usize = 1 << 26;
    const CUT: u32 = (1 << 5) + (1 << 2);
    // Where each cut starts, in bytes: spread across the 48-byte state.
    const AT: [usize; 4] = [0, 13, 27, 40];
    let started = std::time::Instant::now();
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get());
    let step = INPUTS / threads + 1;
    // One list a cut, and one more of whole 64-bit words to count repeats where none are expected.
    let mut lists: Vec<Vec<u64>> = (0..AT.len() + 1).map(|_| vec![0u64; INPUTS]).collect();
    std::thread::scope(|s| {
        let mut rest: Vec<&mut [u64]> = lists.iter_mut().map(|l| l.as_mut_slice()).collect();
        let mut from = 0usize;
        while from < INPUTS {
            // WHY `min`: the last slice is whatever is left of the lists, shorter than a step; `split_at_mut(step)` past the end would panic.
            let len = step.min(INPUTS - from);
            let mut mine: Vec<&mut [u64]> = Vec::new();
            let mut next: Vec<&mut [u64]> = Vec::new();
            for r in rest {
                let (a, b) = r.split_at_mut(len);
                mine.push(a);
                next.push(b);
            }
            rest = next;
            s.spawn(move || {
                for i in 0..len {
                    let state = chaos_amp(&block(feed, (from + i) as u64));
                    for (c, at) in AT.iter().enumerate() {
                        let mut word = [0u8; 8];
                        word.copy_from_slice(&state[*at..*at + 8]);
                        mine[c][i] = u64::from_le_bytes(word) & ((1u64 << CUT) - 1);
                    }
                    let mut word = [0u8; 8];
                    word.copy_from_slice(&state[20..28]);
                    mine[AT.len()][i] = u64::from_le_bytes(word);
                }
            });
            from += len;
        }
    });
    println!("\n{feed:?} feed: 2^26 inputs, pairs agreeing on a {CUT}-bit cut of the state — {:.1?}", started.elapsed());
    println!("  an even spread: 32768 pairs give or take 181");
    for (c, at) in AT.iter().enumerate() {
        lists[c].sort_unstable();
        let got = pairs(&lists[c]);
        println!("  cut at byte {at:>2}: {got} pairs ({} sd from even)", milli((got as i128 - 32768) * 1000 * 1000 / 181_019));
    }
    lists[AT.len()].sort_unstable();
    println!("  whole 64-bit word at byte 20: {} pairs (an even spread: 0, one chance in 8192 of any)", pairs(&lists[AT.len()]));
}

fn main() {
    let quick = std::env::args().any(|a| a == "quick");
    for feed in [Feed::Raw, Feed::Xof] {
        exhaustive(feed, 1);
    }
    if !quick {
        for feed in [Feed::Raw, Feed::Xof] {
            exhaustive(feed, 2);
        }
    }
    for feed in [Feed::Raw, Feed::Xof] {
        repeats(feed);
    }
}

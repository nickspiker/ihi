//! Identity crypto primitives, `no_std`, pure integer arithmetic.
//!
//! - [`chaos_amp`]: the 64-byte to 48-byte mixing core, bit-exact with PIPE's Verilog.
//! - [`spaghettify`]: arbitrary input to 32 bytes, BLAKE3-XOF absorb, [`chaos_amp`], then [`smear_hash_parts`] over the chaos state and the input.
//! - [`smear_hash`], [`smear_hash_parts`]: BLAKE3 ⊕ SHA3-256 ⊕ SHA-512.
//! - `handle_proof` (feature `proof`): the memory-hard proof over a handle's hash.
//! - `handle_to_hash`, `handle_to_proof`, `proof_to_filename`, `handle_to_filename` (feature `handle`, default, implies `proof`): the pipeline from a handle string, thru vsf's `x` text encoder.
//! - `keyring` (feature `keyring`, default): the constant-size device-set commitment, a Merkle root and inclusion proofs over [`spaghettify`] leaves.
//!
//! `proof`, `handle` and `keyring` use `alloc`; the rest needs no allocator.
#![no_std]

#[cfg(any(feature = "proof", feature = "keyring"))]
extern crate alloc;

mod chaos_amp;
#[cfg(feature = "proof")]
mod handle;
#[cfg(feature = "keyring")]
pub mod keyring;
mod smear;
mod spaghettify;

pub use chaos_amp::chaos_amp;
#[doc(hidden)]
pub use chaos_amp::_round_consts_for_test;
#[cfg(feature = "proof")]
pub use handle::handle_proof;
#[cfg(feature = "handle")]
pub use handle::{handle_to_filename, handle_to_hash, handle_to_proof, proof_to_filename};
pub use smear::{smear_hash, smear_hash_parts};
pub use spaghettify::spaghettify;

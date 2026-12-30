//! Hide the 16-byte AEAD salt inside a v6 shaped salt block.
//!
//! Callers pass blocks of the profile's salt-block length, which is always in
//! `SALT_LEN + 0x10..=SALT_LEN + 0x80`, so every permuted index is in bounds.

use super::prf::{PRF_ADD_A, PRF_ADD_B, PRF_COEF_A, PRF_COEF_B, prf32, splitmix64};
use crate::{MAX_SALT_BLOCK_LEN, SALT_LEN};

/// Domain mixed into the handshake salt shuffle and mask.
pub(crate) const MIX_HANDSHAKE_DOMAIN: u32 = 0x51a7;

const SALT_NS_XOR: u64 = 0xdaa6_6d2c_7ddf_743f;

fn salt_shuffle_prf(ns_salt: u64, domain: u32, i: u32) -> u32 {
    let rdx = u64::from(i)
        .wrapping_mul(PRF_COEF_B)
        .wrapping_add(PRF_ADD_B);
    let rdi = ns_salt ^ SALT_NS_XOR;
    let rdx = rdx ^ rdi;
    let rsi = u64::from(domain)
        .wrapping_mul(PRF_COEF_A)
        .wrapping_add(PRF_ADD_A);
    let y = splitmix64(rdx ^ rsi);
    (y ^ (y >> 32)) as u32
}

pub(crate) fn shuffle_perm(ns_salt: u64, rounds: u8, out: &mut [u8]) {
    let len = out.len();
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = i as u8;
    }
    for round in 0..u32::from(rounds.max(1)) {
        let domain = MIX_HANDSHAKE_DOMAIN.wrapping_add(round);
        for i in 0..len {
            let span = (len - i) as u64;
            let raw = u64::from(salt_shuffle_prf(ns_salt, domain, i as u32));
            out.swap(i, i + (raw % span) as usize);
        }
    }
}

fn mask(ns_salt: u64, mix_stride: u8, i: u32) -> u8 {
    let prf = prf32(ns_salt, 2, u64::from(MIX_HANDSHAKE_DOMAIN), u64::from(i));
    (i as u8).wrapping_mul(mix_stride) ^ (prf as u8)
}

/// Block positions holding salt bytes `0..SALT_LEN`, in order.
fn salt_positions(ns_salt: u64, rounds: u8, len: usize) -> [u8; SALT_LEN] {
    debug_assert!((SALT_LEN..=MAX_SALT_BLOCK_LEN).contains(&len));
    let mut perm = [0u8; MAX_SALT_BLOCK_LEN];
    shuffle_perm(ns_salt, rounds, &mut perm[..len]);
    *perm.first_chunk().expect("salt block holds the salt")
}

pub(crate) fn extract(ns_salt: u64, mix_stride: u8, rounds: u8, block: &[u8]) -> [u8; SALT_LEN] {
    let positions = salt_positions(ns_salt, rounds, block.len());
    let mut salt = [0u8; SALT_LEN];
    for (i, (byte, position)) in salt.iter_mut().zip(positions).enumerate() {
        *byte = mask(ns_salt, mix_stride, i as u32) ^ block[usize::from(position)];
    }
    salt
}

pub(crate) fn write(
    ns_salt: u64,
    mix_stride: u8,
    rounds: u8,
    block: &mut [u8],
    salt: &[u8; SALT_LEN],
) {
    let positions = salt_positions(ns_salt, rounds, block.len());
    for (i, (byte, position)) in salt.iter().zip(positions).enumerate() {
        block[usize::from(position)] = mask(ns_salt, mix_stride, i as u32) ^ byte;
    }
}

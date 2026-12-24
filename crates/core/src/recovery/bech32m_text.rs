//! The Bech32m text form of a recovery card and a recovery secret key.

use alloc::string::String;
use alloc::vec::Vec;

use bech32::primitives::checksum::{Checksum, Engine};
use bech32::{Bech32, Bech32m, ByteIterExt, Fe32, Fe32IterExt, Hrp};
use zeroize::Zeroizing;

use crate::error::RecoveryError;

use super::{MAX_CARD_INPUT_BYTES, RECOVERY_CARD_HRP, RECOVERY_SECRET_KEY_HRP};

pub(super) const CARD_DATA_FE_LEN: usize = 55;
const CARD_CHECKSUM_FE_LEN: usize = 6;
pub(super) const CARD_TOTAL_FE_LEN: usize = CARD_DATA_FE_LEN + CARD_CHECKSUM_FE_LEN;
pub(super) const CARD_CANONICAL_LEN: usize = RECOVERY_CARD_HRP.len() + 1 + CARD_TOTAL_FE_LEN;
pub(super) const CARD_GROUPED_LEN: usize =
    CARD_CANONICAL_LEN + CARD_TOTAL_FE_LEN.div_ceil(PRINTABLE_GROUP_LEN);
pub(super) const CARD_TRAILING_PAD_MASK: u8 = 0b0000_0111;

pub(super) const SECRET_KEY_DATA_FE_LEN: usize = 53;
pub(super) const SECRET_KEY_TOTAL_FE_LEN: usize = SECRET_KEY_DATA_FE_LEN + CARD_CHECKSUM_FE_LEN;
pub(super) const SECRET_KEY_CANONICAL_LEN: usize =
    RECOVERY_SECRET_KEY_HRP.len() + 1 + SECRET_KEY_TOTAL_FE_LEN;
pub(super) const SECRET_KEY_GROUPED_LEN: usize =
    SECRET_KEY_CANONICAL_LEN + SECRET_KEY_TOTAL_FE_LEN.div_ceil(PRINTABLE_GROUP_LEN);
pub(super) const SECRET_KEY_TRAILING_PAD_MASK: u8 = 0b0000_0001;

const PRINTABLE_GROUP_LEN: usize = 4;

pub(super) const CARD_HRP: Hrp = Hrp::parse_unchecked(RECOVERY_CARD_HRP);
pub(super) const SECRET_KEY_HRP: Hrp = Hrp::parse_unchecked(RECOVERY_SECRET_KEY_HRP);

const ALL_FE32: [Fe32; 32] = [
    Fe32::Q,
    Fe32::P,
    Fe32::Z,
    Fe32::R,
    Fe32::Y,
    Fe32::_9,
    Fe32::X,
    Fe32::_8,
    Fe32::G,
    Fe32::F,
    Fe32::_2,
    Fe32::T,
    Fe32::V,
    Fe32::D,
    Fe32::W,
    Fe32::_0,
    Fe32::S,
    Fe32::_3,
    Fe32::J,
    Fe32::N,
    Fe32::_5,
    Fe32::_4,
    Fe32::K,
    Fe32::H,
    Fe32::C,
    Fe32::E,
    Fe32::_6,
    Fe32::M,
    Fe32::U,
    Fe32::A,
    Fe32::_7,
    Fe32::L,
];

#[derive(Clone, Copy)]
pub(super) struct CardProfile {
    pub(super) expected_hrp: Hrp,
    pub(super) expected_hrp_str: &'static str,
    pub(super) data_fe_len: usize,
    pub(super) total_fe_len: usize,
    pub(super) trailing_pad_mask: u8,
}

struct NormalizedCard {
    text: Zeroizing<String>,
    norm_to_orig: Vec<usize>,
}

pub(super) fn encode_bech32m_lower(
    hrp: Hrp,
    payload: &[u8],
    exact_len: usize,
) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(exact_len));
    for ch in payload
        .iter()
        .copied()
        .bytes_to_fes()
        .with_checksum::<Bech32m>(&hrp)
        .chars()
    {
        out.push(ch);
    }
    out
}

pub(super) fn encode_bech32m_grouped_upper(
    hrp: Hrp,
    payload: &[u8],
    exact_len: usize,
) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(exact_len));

    for ch in hrp.as_str().chars() {
        out.push(ch.to_ascii_uppercase());
    }
    out.push('1');

    let prefix_len = hrp.len() + 1;
    for (body_idx, ch) in payload
        .iter()
        .copied()
        .bytes_to_fes()
        .with_checksum::<Bech32m>(&hrp)
        .chars()
        .skip(prefix_len)
        .enumerate()
    {
        if body_idx % PRINTABLE_GROUP_LEN == 0 {
            out.push('-');
        }
        out.push(ch.to_ascii_uppercase());
    }
    out
}

fn normalize_card_input(encoded: &str) -> Result<NormalizedCard, RecoveryError> {
    if encoded.len() > MAX_CARD_INPUT_BYTES {
        return Err(RecoveryError::CardInputTooLong);
    }
    let mut text = Zeroizing::new(String::with_capacity(encoded.len()));
    let mut norm_to_orig = Vec::with_capacity(encoded.len());
    let mut saw_lower = false;
    let mut saw_upper = false;

    for (orig_idx, ch) in encoded.chars().enumerate() {
        if matches!(ch, '-' | ' ' | '\t' | '\r' | '\n') {
            continue;
        }
        if !(33..=126).contains(&(ch as u32)) {
            return Err(RecoveryError::InvalidCardCharacter { position: orig_idx });
        }
        saw_lower |= ch.is_ascii_lowercase();
        saw_upper |= ch.is_ascii_uppercase();
        text.push(ch.to_ascii_lowercase());
        norm_to_orig.push(orig_idx);
    }

    if text.is_empty() {
        return Err(RecoveryError::InvalidCardFormat);
    }
    if saw_lower && saw_upper {
        return Err(RecoveryError::MixedCaseCard);
    }
    Ok(NormalizedCard { text, norm_to_orig })
}

pub(super) fn decode_bech32m_payload(
    encoded: &str,
    profile: CardProfile,
    out: &mut [u8],
) -> Result<(), RecoveryError> {
    let normalized = normalize_card_input(encoded)?;
    let Some(sep_idx) = normalized.text.find('1') else {
        return Err(RecoveryError::InvalidCardFormat);
    };
    let hrp_str = &normalized.text[..sep_idx];
    if hrp_str != profile.expected_hrp_str {
        return Err(RecoveryError::WrongCardHrp {
            expected: profile.expected_hrp_str,
        });
    }

    let body = &normalized.text[sep_idx + 1..];
    let mut fe_raw = Zeroizing::new(Vec::with_capacity(body.len()));
    for (body_idx, ch) in body.chars().enumerate() {
        let Ok(fe) = Fe32::from_char(ch) else {
            return Err(RecoveryError::InvalidCardCharacter {
                position: normalized.norm_to_orig[sep_idx + 1 + body_idx],
            });
        };
        fe_raw.push(fe.to_u8());
    }

    if fe_raw.len() != profile.total_fe_len {
        return Err(RecoveryError::InvalidCardPayload);
    }

    verify_bech32m_checksum(
        profile.expected_hrp,
        &fe_raw,
        &normalized.norm_to_orig[sep_idx + 1..],
    )?;

    let last_data_fe = fe_raw[profile.data_fe_len - 1];
    if (last_data_fe & profile.trailing_pad_mask) != 0 {
        return Err(RecoveryError::InvalidCardPadding);
    }

    unpack_fe32_bytes(&fe_raw[..profile.data_fe_len], out)
}

fn verify_bech32m_checksum(
    expected_hrp: Hrp,
    fe_raw: &[u8],
    body_orig_indices: &[usize],
) -> Result<(), RecoveryError> {
    let mut base_engine = Engine::<Bech32m>::new();
    base_engine.input_hrp(expected_hrp);

    let mut engine = base_engine;
    for &raw in fe_raw {
        engine.input_fe(ALL_FE32[usize::from(raw)]);
    }
    let residue = *engine.residue();
    if residue == Bech32m::TARGET_RESIDUE {
        return Ok(());
    }
    if residue == Bech32::TARGET_RESIDUE {
        return Err(RecoveryError::InvalidCardChecksum {
            suspected_position: None,
        });
    }

    let suspected_position =
        locate_single_char_typo(base_engine, fe_raw).map(|pos| body_orig_indices[pos]);
    Err(RecoveryError::InvalidCardChecksum { suspected_position })
}

fn locate_single_char_typo(base_engine: Engine<Bech32m>, fe_raw: &[u8]) -> Option<usize> {
    let mut prefix = base_engine;
    let mut matched_pos: Option<usize> = None;

    for (pos, &orig_raw) in fe_raw.iter().enumerate() {
        let orig_fe = ALL_FE32[usize::from(orig_raw)];
        for alt in ALL_FE32 {
            if alt == orig_fe {
                continue;
            }
            if substitution_matches_target(prefix, alt, &fe_raw[pos + 1..]) {
                if matched_pos.is_some() {
                    return None;
                }
                matched_pos = Some(pos);
            }
        }
        prefix.input_fe(orig_fe);
    }
    matched_pos
}

fn substitution_matches_target(mut engine: Engine<Bech32m>, candidate: Fe32, tail: &[u8]) -> bool {
    engine.input_fe(candidate);
    for &raw in tail {
        engine.input_fe(ALL_FE32[usize::from(raw)]);
    }
    *engine.residue() == Bech32m::TARGET_RESIDUE
}

fn unpack_fe32_bytes(data_fe_raw: &[u8], out: &mut [u8]) -> Result<(), RecoveryError> {
    let mut written = 0usize;
    for byte in data_fe_raw
        .iter()
        .map(|&raw| ALL_FE32[usize::from(raw)])
        .fes_to_bytes()
    {
        if written >= out.len() {
            return Err(RecoveryError::InvalidCardPayload);
        }
        out[written] = byte;
        written += 1;
    }
    if written != out.len() {
        return Err(RecoveryError::InvalidCardPayload);
    }
    Ok(())
}

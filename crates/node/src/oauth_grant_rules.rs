//! The rules every grant store applies, whatever keeps its records.

use std::num::NonZeroU32;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use selo_actors::OAuthGrantStoreRefusal;
use selo_core::CommandSaid;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// Fewest characters of a PKCE code verifier (RFC 7636, section 4.1).
const MIN_VERIFIER_CHARS: usize = 43;

/// Most characters of a PKCE code verifier (RFC 7636, section 4.1).
const MAX_VERIFIER_CHARS: usize = 128;

/// Refuse one more record beside the `held` ones when only `most` are allowed.
pub(crate) fn room_beside(
    held: impl TryInto<u32>,
    most: NonZeroU32,
) -> Result<(), OAuthGrantStoreRefusal> {
    if held.try_into().is_ok_and(|held| held < most.get()) {
        Ok(())
    } else {
        Err(OAuthGrantStoreRefusal::QuotaExceeded)
    }
}

/// Let `redemption_id` use up a grant that `consumed_by` records the use of.
///
/// The redemption that used the grant up may ask again; any other is refused.
pub(crate) fn redeem_as(
    consumed_by: &mut Option<CommandSaid>,
    redemption_id: &CommandSaid,
) -> Result<(), OAuthGrantStoreRefusal> {
    if consumed_by.get_or_insert_with(|| redemption_id.clone()) == redemption_id {
        Ok(())
    } else {
        Err(OAuthGrantStoreRefusal::AlreadyRedeemed)
    }
}

/// Whether `verifier` is a code verifier RFC 7636, section 4.1, allows.
fn is_well_formed_verifier(verifier: &str) -> bool {
    (MIN_VERIFIER_CHARS..=MAX_VERIFIER_CHARS).contains(&verifier.len())
        && verifier
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~'))
}

/// Check that `verifier` opens the PKCE `S256` `challenge` (RFC 7636, section 4.6).
pub(crate) fn open_challenge(
    verifier: &str,
    challenge: &str,
) -> Result<(), OAuthGrantStoreRefusal> {
    let opened = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    if is_well_formed_verifier(verifier)
        && bool::from(opened.as_bytes().ct_eq(challenge.as_bytes()))
    {
        Ok(())
    } else {
        Err(OAuthGrantStoreRefusal::PkceVerificationFailed)
    }
}

/// Whether a poll at `now` comes less than `interval` after the one at `last`. A clock that
/// went back measures no interval, so the device is told to wait.
pub(crate) fn is_too_soon(last_unix_s: u64, now_unix_s: u64, interval_secs: u64) -> bool {
    now_unix_s
        .checked_sub(last_unix_s)
        .is_none_or(|elapsed| elapsed < interval_secs)
}

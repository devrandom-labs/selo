//! Openings attached to a blinded registry update (`bup`): what its issuer discloses, in the
//! same frame, about the state the update commits to.

use alloc::boxed::Box;
use alloc::vec::Vec;

use cesr::core::matter::code::{DigestCode, NoncerCode};
use cesr::core::matter::error::ValidationError;
use cesr::core::primitives::{Labeler, LabelerTextError, Noncer};
use cesr_stream::group::{BlindedStateQuadruple, BoundStateSextuple};
use keri::BlindableRegistryRejection;
use keri_codec::{BlidCommitment, BlindableTelMessage};
use keri_events::{
    BlidAttributeBlock, KeyStateBinding, Said, TransactionDisclosure, TransactionState,
};

use crate::error::VerifyError;

/// An opening attached to a registry update that states no transaction.
#[derive(Debug, thiserror::Error)]
pub enum BlindedOpeningError {
    /// A credential or key event is named by a nonce that is not a digest.
    #[error(
        "blinded opening names a credential or key event by something other than a digest: {0}"
    )]
    NotADigest(#[source] ValidationError),
    /// The transaction state is not text.
    #[error("blinded opening holds a transaction state that is not text: {0}")]
    StateText(#[source] LabelerTextError),
    /// The opening is bound to a sequence number without naming the key event there.
    #[error("blinded opening is bound to sequence number {sn} but names no key event")]
    UnnamedKeyEvent {
        /// The sequence number.
        sn: u128,
    },
}

/// An opening attached to a registry update, and the commitment it hashes to.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedBlidOpening {
    /// The commitment the opening states and hashes to.
    pub blid: Said<'static>,
    /// What the issuer disclosed.
    pub block: BlidAttributeBlock<'static>,
}

/// The openings attached to `message`, the unbound ones (`-a`) first, each checked against the
/// commitment it states.
///
/// That commitment need not be the one `message` itself makes: the caller compares the two.
///
/// # Errors
/// Returns [`VerifyError::BlindedOpening`] if an opening states no transaction, or
/// [`VerifyError::BlindableRegistry`] if one does not hash to the commitment it states.
pub fn verified_attached_openings(
    message: &BlindableTelMessage<'_>,
) -> Result<Vec<VerifiedBlidOpening>, VerifyError> {
    let unbound = message.blinded_quadruples().iter().map(|set| &set.blid);
    let bound = message.bound_sextuples().iter().map(|set| &set.blid);
    unbound
        .chain(bound)
        .zip(attached_openings(message))
        .map(|(stated, opening)| {
            let block = opening.map_err(|source| VerifyError::BlindedOpening(Box::new(source)))?;
            let blid = Said::from_matter(stated.clone());
            block.verify_blid(&blid).map_err(|source| {
                VerifyError::BlindableRegistry(Box::new(BlindableRegistryRejection::from(source)))
            })?;
            Ok(VerifiedBlidOpening { blid, block })
        })
        .collect()
}

/// The openings attached to `message`, the unbound ones (`-a`) first.
pub(crate) fn attached_openings<'m>(
    message: &'m BlindableTelMessage<'_>,
) -> impl Iterator<Item = Result<BlidAttributeBlock<'static>, BlindedOpeningError>> + 'm {
    let unbound = message.blinded_quadruples().iter().map(open_unbound);
    let bound = message.bound_sextuples().iter().map(open_bound);
    unbound.chain(bound)
}

fn open_unbound(
    attached: &BlindedStateQuadruple<'static>,
) -> Result<BlidAttributeBlock<'static>, BlindedOpeningError> {
    Ok(BlidAttributeBlock {
        uuid: attached.uuid.clone(),
        disclosure: disclosure(&attached.acdc, &attached.state)?,
        binding: None,
    })
}

fn open_bound(
    attached: &BoundStateSextuple<'static>,
) -> Result<BlidAttributeBlock<'static>, BlindedOpeningError> {
    let binding = match named_digest(&attached.bound_said)? {
        Some(said) => KeyStateBinding::Event {
            sn: attached.bound_sn,
            said,
        },
        None if attached.bound_sn.value() == 0 => KeyStateBinding::Placeholder,
        None => {
            return Err(BlindedOpeningError::UnnamedKeyEvent {
                sn: attached.bound_sn.value(),
            });
        }
    };
    Ok(BlidAttributeBlock {
        uuid: attached.uuid.clone(),
        disclosure: disclosure(&attached.acdc, &attached.state)?,
        binding: Some(binding),
    })
}

fn disclosure(
    acdc: &Noncer<'static>,
    state: &Labeler<'static>,
) -> Result<TransactionDisclosure<'static>, BlindedOpeningError> {
    let text = state.text().map_err(BlindedOpeningError::StateText)?;
    Ok(TransactionDisclosure {
        acdc: named_digest(acdc)?,
        // The only text refused is the empty one, which stands for no state.
        state: TransactionState::new(text)
            .ok()
            .map(TransactionState::into_static),
    })
}

/// The digest `nonce` holds, or `None` for the empty nonce, which stands for no digest.
fn named_digest(nonce: &Noncer<'static>) -> Result<Option<Said<'static>>, BlindedOpeningError> {
    if nonce.code() == &NoncerCode::Empty {
        return Ok(None);
    }
    nonce
        .to_wide()
        .narrow::<DigestCode>()
        .map(|digest| Some(Said::from_matter(digest.into_static())))
        .map_err(BlindedOpeningError::NotADigest)
}

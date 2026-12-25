//! Root credential issuers a caller trusts.

use keri_events::Identifier;
use smallvec::SmallVec;

use crate::qualified_text::parse_identifier;

/// AID of the GLEIF Internal Root, the undelegated delegator of
/// [`GLEIF_EXTERNAL_ROOT_AID`].
pub const GLEIF_INTERNAL_ROOT_AID: &str = "EDP1vHcw_wc4M__Fj53-cJaBnZZASd-aMTaSyWEQ-PC2";

/// AID of the GLEIF External Root, which issues Qualified vLEI Issuer credentials.
pub const GLEIF_EXTERNAL_ROOT_AID: &str = "EINmHd5g7iV-UldkkkKyBIH052bIyxZNBn9pq-zNrYoS";

/// Identifiers trusted to issue credentials that rest on no other authority.
///
/// Membership confers root *issuer* authority only. A delegated identifier in this set is
/// still verified against its delegator's key event log; pinning its prefix never stands in
/// for that log.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TrustedRootSet {
    roots: SmallVec<[Identifier<'static>; 4]>,
}

impl TrustedRootSet {
    /// Trust exactly `roots`.
    #[must_use]
    pub fn from_identifiers(roots: impl IntoIterator<Item = Identifier<'static>>) -> Self {
        Self {
            roots: roots.into_iter().collect(),
        }
    }

    /// Trust the GLEIF production roots, [`GLEIF_INTERNAL_ROOT_AID`] and
    /// [`GLEIF_EXTERNAL_ROOT_AID`].
    #[must_use]
    pub fn gleif_production() -> Self {
        Self::from_identifiers(
            [GLEIF_INTERNAL_ROOT_AID, GLEIF_EXTERNAL_ROOT_AID]
                .into_iter()
                .filter_map(parse_identifier),
        )
    }

    /// The trusted identifiers.
    #[must_use]
    pub fn as_slice(&self) -> &[Identifier<'static>] {
        &self.roots
    }

    /// Whether no identifier is trusted.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.roots.is_empty()
    }
}

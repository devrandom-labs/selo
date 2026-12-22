//! The conformance laws every Selo storage backend is held to.
//!
//! A law is one async function over a store contract of `selo-actors`. It runs the
//! operations of one scenario on a fresh store and asserts the exact outcome of each. A
//! backend proves itself by handing every law a fresh store: [`receipt_store_laws!`] and
//! [`escrow_store_laws!`] stamp one test per law from a [`StoreFixture`].

pub mod escrow_store_laws;
pub mod receipt_store_laws;
mod samples;
mod settlement;

use std::error::Error;
use std::future::Future;

pub use escrow_store_laws::escrow_law_limits;
pub use samples::{controller, event_said, frame};
pub use settlement::{ConformanceError, Refused, completed, rejected};

/// A fresh, empty store and whatever keeps it running.
pub trait StoreFixture {
    /// The store under test.
    type Store;
    /// Why the fixture did not retire cleanly.
    type Failure: Error + 'static;

    /// The store under test.
    fn store(&mut self) -> &mut Self::Store;

    /// Stop whatever runs the store, and report anything that failed while it ran.
    fn retire(self) -> impl Future<Output = Result<(), Self::Failure>>;
}

/// Stamp one `#[tokio::test]` for each named law of the module `$laws`, each on the fresh
/// fixture `$fresh` resolves to.
#[macro_export]
macro_rules! law_tests {
    ($laws:ident, $fresh:expr; $($law:ident),+ $(,)?) => {
        $(
            #[tokio::test]
            async fn $law(
            ) -> ::core::result::Result<(), ::std::boxed::Box<dyn ::std::error::Error>> {
                let mut fixture = $fresh.await?;
                $crate::$laws::$law($crate::StoreFixture::store(&mut fixture)).await?;
                $crate::StoreFixture::retire(fixture).await?;
                ::core::result::Result::Ok(())
            }
        )+
    };
}

/// Stamp one `#[tokio::test]` for each law of a receipt store, each on the fresh
/// [`StoreFixture`] the future `$fresh` resolves to.
#[macro_export]
macro_rules! receipt_store_laws {
    ($fresh:expr) => {
        $crate::law_tests! {
            receipt_store_laws, $fresh;
            placed_receipt_is_read_back,
            replayed_placement_keeps_the_first_receipt,
            second_event_at_a_position_is_refused,
            unplaced_position_reads_absent,
            supersession_replaces_the_receipt_and_discards_later_positions,
            replayed_supersession_keeps_the_superseding_receipt,
            supersession_of_an_empty_position_is_refused,
            supersession_naming_an_unrecorded_event_is_refused,
            range_is_ascending_bounded_and_scoped_to_its_subject,
            positions_order_numerically_up_to_the_largest_sequence_number,
        }
    };
}

/// Stamp one `#[tokio::test]` for each law of an escrow store, each on the fresh
/// [`StoreFixture`] the future `$fresh` resolves to.
///
/// The store must be built with [`escrow_law_limits`].
#[macro_export]
macro_rules! escrow_store_laws {
    ($fresh:expr) => {
        $crate::law_tests! {
            escrow_store_laws, $fresh;
            parked_event_is_read_back_under_its_awaited_controller,
            replayed_parking_keeps_the_first_and_spends_no_quota,
            controller_quota_refuses_the_next_event_and_hands_it_back,
            full_escrow_refuses_a_controller_under_its_quota,
            parked_events_read_by_ascending_sequence_number_then_said,
            released_event_is_gone_and_returns_its_quota,
            eviction_removes_exactly_the_events_parked_for_their_time_to_live,
            one_eviction_counts_every_expired_event_of_every_controller,
            replayed_parking_keeps_the_first_parked_time,
        }
    };
}

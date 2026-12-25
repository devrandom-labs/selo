//! The conformance laws every Selo storage backend is held to.
//!
//! A law is one async function over a store contract of `selo-actors`. It runs the
//! operations of one scenario on a fresh store and asserts the exact outcome of each. A
//! backend proves itself by handing every law a fresh store: [`receipt_store_laws!`],
//! [`escrow_store_laws!`], [`relay_queue_laws!`], [`oauth_grant_store_laws!`] and
//! [`mesh_directory_store_laws!`] stamp one test per law from a [`StoreFixture`].

pub mod escrow_store_laws;
pub mod external_relay_queue_laws;
pub mod mesh_directory_store_laws;
pub mod oauth_grant_store_laws;
pub mod receipt_store_laws;
pub mod relay_queue_laws;
mod samples;
mod settlement;

use std::error::Error;
use std::future::Future;

pub use escrow_store_laws::escrow_law_limits;
pub use oauth_grant_store_laws::oauth_law_limits;
pub use relay_queue_laws::relay_law_policy;
pub use samples::{controller, device, event_said, frame, mailbox_envelope, mailbox_envelope_from};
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
            stale_branch_generation_is_refused_on_vacated_later_position,
            delayed_supersession_preserves_newer_branch_receipts_at_later_positions,
            recovery_landing_on_empty_position_discards_older_branch_receipts,
            delayed_generation_one_supersession_preserves_generation_two_receipts,
            resubmitting_older_live_event_with_higher_observed_log_generation_preserves_later_receipts,
            recovery_landing_on_empty_position_after_higher_generation_prunes_older_intermediate_receipts,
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
            unanchored_delegations_cap_at_half_controller_quota_leaving_room_for_controller,
        }
    };
}

/// Stamp one `#[tokio::test]` for each law of a relay queue, each on the fresh
/// [`StoreFixture`] the future `$fresh` resolves to.
///
/// The queue must be built with [`relay_law_policy`].
#[macro_export]
macro_rules! relay_queue_laws {
    ($fresh:expr) => {
        $crate::law_tests! {
            relay_queue_laws, $fresh;
            queued_envelope_is_fetched_whole_at_the_first_position,
            positions_rise_and_are_never_given_twice,
            replayed_envelope_keeps_its_position_and_spends_no_budget,
            owner_slice_holds_its_budget_and_no_more,
            full_open_slice_refuses_no_trusted_sender_and_not_the_owner,
            trusted_sender_at_its_cap_is_refused_while_another_still_queues,
            open_sender_at_its_cap_is_refused_while_another_still_queues,
            owner_slice_stays_open_when_the_trusted_and_open_slices_are_full,
            acknowledgement_returns_bytes_to_the_slice_and_to_the_sender,
            one_acknowledgement_gives_back_all_that_a_sender_queued,
            sender_is_counted_apart_in_each_class_it_sends_as,
            acknowledged_envelopes_are_gone_and_return_their_budget,
            replayed_acknowledgement_deletes_nothing_more,
            acknowledged_envelope_queues_anew_when_sent_again,
            fetch_pages_after_its_cursor_in_ascending_position_order,
            fetch_holds_no_more_than_one_reply_carries,
            mailboxes_of_two_devices_share_nothing,
        }
    };
}

/// Stamp one `#[tokio::test]` for each law of an OAuth grant store, each on the fresh
/// [`StoreFixture`] the future `$fresh` resolves to.
///
/// The store must be built with [`oauth_law_limits`].
#[macro_export]
macro_rules! oauth_grant_store_laws {
    ($fresh:expr) => {
        $crate::law_tests! {
            oauth_grant_store_laws, $fresh;
            staged_par_is_consumed_once_and_refuses_replay,
            par_consumption_refuses_mismatched_client_without_burning,
            expired_par_is_refused_as_not_found_or_expired,
            issued_auth_code_redeems_with_matching_pkce_s256,
            auth_code_wrong_pkce_or_binding_refuses_without_burning_code,
            sixteen_concurrent_redemptions_yield_one_winner_and_fifteen_already_redeemed,
            retrying_winning_redemption_id_returns_same_grant_idempotently,
            challenge_nonce_burns_once_until_expiry,
            dpop_jti_is_scoped_per_jkt_thumbprint_and_rejects_same_jkt_replay,
            per_client_active_grant_cap_isolates_noisy_client_from_other_clients,
            device_flow_pending_slow_down_approval_and_single_winner_poll,
            device_flow_denial_reports_access_denied,
            vlei_presentation_stored_read_by_said_and_listed_by_holder,
            expired_vlei_presentation_is_hidden_before_sweep,
            eviction_sweeps_only_expired_records_and_reclaims_client_quota,
            global_table_caps_refuse_overflow_across_all_six_tables,
        }
    };
}

/// Stamp one `#[tokio::test]` for each external-sender replay law of a relay queue, each on
/// the fresh [`StoreFixture`] the future `$fresh` resolves to.
///
/// The queue must be built with [`relay_law_policy`].
#[macro_export]
macro_rules! external_relay_queue_laws {
    ($fresh:expr) => {
        $crate::law_tests! {
            external_relay_queue_laws, $fresh;
            same_external_envelope_retry_deduplicates_before_and_after_ack,
            distinct_ciphertext_replaying_exn_said_refuses_across_ack_with_zero_quota_charge,
            evict_expired_external_replays_returns_exact_count_and_frees_only_expired_tombstones,
        }
    };
}

/// Stamp one `#[tokio::test]` for each law of a mesh directory store, each on the fresh
/// [`StoreFixture`] the future `$fresh` resolves to.
#[macro_export]
macro_rules! mesh_directory_store_laws {
    ($fresh:expr) => {
        $crate::law_tests! {
            mesh_directory_store_laws, $fresh;
            empty_directory_loads_no_kels_revocations_or_tombstones,
            verified_kel_persists_and_reloads_with_weighted_threshold_and_receipts,
            newer_verified_kel_overwrites_subject_without_disturbing_other_subjects,
            terminal_revocation_persists_and_clears_matching_pending_tombstone,
            pending_tombstone_promotes_atomically_when_matching_delegated_kel_arrives,
            pending_tombstone_from_unrelated_controller_never_revokes_device_on_kel_arrival,
        }
    };
}

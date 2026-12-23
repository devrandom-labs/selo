//! The laws of an escrow store: an event parks once, under the controller it waits on,
//! within that controller's quota and the escrow's cap, until it is released or expires.
//!
//! Every law runs on a store built with [`escrow_law_limits`].
//!
//! A law returns an error when an operation settles as another outcome than the one it
//! requires, and panics, showing both values, when an operation completes with another
//! value than the one it requires.

use std::num::NonZeroU32;
use std::time::Duration;

use selo_actors::{
    EscrowEviction, EscrowLimits, EscrowParkRefusal, EscrowParking, EscrowRelease, EscrowSlot,
    EscrowStore, EvictExpired, ParkEvent, ParkedEvent, ParkedEvents, ReadParked, ReleaseParked,
    StoreInstant,
};
use selo_bombay::EscrowCause;
use selo_core::SequenceNo;

use crate::samples::{controller, event_said, frame};
use crate::settlement::{ConformanceError, completed, rejected};

/// The quota of one awaited controller in the store every law runs on.
const PER_CONTROLLER: u32 = 3;
/// The cap of the store every law runs on.
const TOTAL: u32 = 5;
/// The time to live of the store every law runs on.
const TIME_TO_LIVE: Duration = Duration::from_secs(60);
/// The time to live, in the milliseconds a [`StoreInstant`] counts.
const TIME_TO_LIVE_MILLIS: u64 = 60_000;
/// When the laws park their first events.
const START: u64 = 1_000_000;

const ALICE: u8 = 1;
const BOB: u8 = 2;
const CAROL: u8 = 3;

/// The limits a store must be built with for the laws of this module to hold on it.
///
/// # Errors
/// Returns [`ConformanceError::SampleQuota`] if a limit is zero.
pub fn escrow_law_limits() -> Result<EscrowLimits, ConformanceError> {
    Ok(EscrowLimits {
        per_controller: NonZeroU32::new(PER_CONTROLLER).ok_or(ConformanceError::SampleQuota)?,
        total: NonZeroU32::new(TOTAL).ok_or(ConformanceError::SampleQuota)?,
        time_to_live: TIME_TO_LIVE,
    })
}

const fn at(millis_after_start: u64) -> StoreInstant {
    StoreInstant::from_unix_millis(START + millis_after_start)
}

fn event(awaited: u8, sn: u128, said: u8) -> Result<ParkedEvent, ConformanceError> {
    Ok(ParkedEvent {
        slot: EscrowSlot {
            awaited: controller(awaited)?,
            sn: SequenceNo::new(sn),
            event_said: event_said(said)?,
        },
        cause: EscrowCause::OutOfOrder,
        frame: frame(said)?,
    })
}

fn other_refusal(reason: &impl std::fmt::Debug) -> ConformanceError {
    ConformanceError::OtherRefusal {
        reason: format!("{reason:?}"),
    }
}

/// Park `event` at `parked_at` and require `parking`.
async fn parks_at<Store: EscrowStore>(
    store: &mut Store,
    event: &ParkedEvent,
    parked_at: StoreInstant,
    parking: EscrowParking,
) -> Result<(), ConformanceError> {
    let asked = ParkEvent {
        event: event.clone(),
        parked_at,
    };
    assert_eq!(completed(store, asked).await?, parking);
    Ok(())
}

/// Park `event` at the start and require its slot to have been empty.
async fn parks<Store: EscrowStore>(
    store: &mut Store,
    event: &ParkedEvent,
) -> Result<(), ConformanceError> {
    parks_at(store, event, at(0), EscrowParking::Parked).await
}

/// Read the events parked under `awaited` and require exactly `events`, in that order.
async fn holds<Store: EscrowStore>(
    store: &mut Store,
    awaited: u8,
    events: Vec<ParkedEvent>,
) -> Result<(), ConformanceError> {
    let read = ReadParked {
        awaited: controller(awaited)?,
    };
    assert_eq!(completed(store, read).await?, ParkedEvents { events });
    Ok(())
}

/// Release `event` and require `release`.
async fn releases<Store: EscrowStore>(
    store: &mut Store,
    event: &ParkedEvent,
    release: EscrowRelease,
) -> Result<(), ConformanceError> {
    let asked = ReleaseParked {
        slot: event.slot.clone(),
    };
    assert_eq!(completed(store, asked).await?, release);
    Ok(())
}

/// Evict at `now` and require exactly `evicted` events to go.
async fn evicts<Store: EscrowStore>(
    store: &mut Store,
    now: StoreInstant,
    evicted: usize,
) -> Result<(), ConformanceError> {
    assert_eq!(
        completed(store, EvictExpired { now }).await?,
        EscrowEviction { evicted }
    );
    Ok(())
}

/// A parked event is read back, whole, under the controller it waits on and no other.
///
/// # Errors
/// Returns the [`ConformanceError`] of the first operation that did not settle as required.
///
/// # Panics
/// Panics, showing both values, when an operation completes with another value than the
/// one the law requires.
pub async fn parked_event_is_read_back_under_its_awaited_controller<Store: EscrowStore>(
    store: &mut Store,
) -> Result<(), ConformanceError> {
    let waiting = ParkedEvent {
        cause: EscrowCause::UnanchoredDelegation,
        ..event(ALICE, 4, 10)?
    };

    parks(store, &waiting).await?;
    holds(store, ALICE, vec![waiting]).await?;
    holds(store, BOB, Vec::new()).await
}

/// Parking an event that is parked already keeps the first one whole, and spends none of
/// the controller's quota.
///
/// # Errors
/// Returns the [`ConformanceError`] of the first operation that did not settle as required.
///
/// # Panics
/// Panics, showing both values, when an operation completes with another value than the
/// one the law requires.
pub async fn replayed_parking_keeps_the_first_and_spends_no_quota<Store: EscrowStore>(
    store: &mut Store,
) -> Result<(), ConformanceError> {
    let first = event(ALICE, 4, 10)?;
    let replay = ParkedEvent {
        cause: EscrowCause::PartialSignatures,
        frame: frame(0xEE)?,
        ..first.clone()
    };
    let second = event(ALICE, 5, 11)?;
    let third = event(ALICE, 6, 12)?;

    parks(store, &first).await?;
    parks_at(store, &replay, at(1), EscrowParking::AlreadyParked).await?;
    parks(store, &second).await?;
    parks(store, &third).await?;
    parks_at(store, &replay, at(2), EscrowParking::AlreadyParked).await?;
    holds(store, ALICE, vec![first, second, third]).await
}

/// A controller at its quota is refused its next event, which is handed back, while
/// another controller still parks.
///
/// # Errors
/// Returns the [`ConformanceError`] of the first operation that did not settle as required.
///
/// # Panics
/// Panics, showing both values, when an operation completes with another value than the
/// one the law requires.
pub async fn controller_quota_refuses_the_next_event_and_hands_it_back<Store: EscrowStore>(
    store: &mut Store,
) -> Result<(), ConformanceError> {
    let within = [
        event(ALICE, 4, 10)?,
        event(ALICE, 5, 11)?,
        event(ALICE, 6, 12)?,
    ];
    let past_quota = ParkEvent {
        event: event(ALICE, 7, 13)?,
        parked_at: at(0),
    };

    for parked in &within {
        parks(store, parked).await?;
    }
    let refused = rejected(store, past_quota.clone()).await?;
    let EscrowParkRefusal::ControllerQuotaExceeded { limit } = refused.reason else {
        return Err(other_refusal(&refused.reason));
    };
    assert_eq!(limit.get(), PER_CONTROLLER);
    assert_eq!(refused.operation, past_quota);

    parks(store, &event(BOB, 7, 13)?).await?;
    holds(store, ALICE, within.to_vec()).await
}

/// A full escrow refuses a controller under its quota, names the quota first for a
/// controller at its quota, and parks again once an event is released.
///
/// # Errors
/// Returns the [`ConformanceError`] of the first operation that did not settle as required.
///
/// # Panics
/// Panics, showing both values, when an operation completes with another value than the
/// one the law requires.
pub async fn full_escrow_refuses_a_controller_under_its_quota<Store: EscrowStore>(
    store: &mut Store,
) -> Result<(), ConformanceError> {
    let bobs_first = event(BOB, 1, 20)?;
    let carols = event(CAROL, 1, 30)?;
    let filling = [
        event(ALICE, 4, 10)?,
        event(ALICE, 5, 11)?,
        event(ALICE, 6, 12)?,
        bobs_first.clone(),
        event(BOB, 2, 21)?,
    ];
    let park = |event: ParkedEvent| ParkEvent {
        event,
        parked_at: at(0),
    };

    for parked in &filling {
        parks(store, parked).await?;
    }

    let refused = rejected(store, park(carols.clone())).await?;
    let EscrowParkRefusal::EscrowFull { limit } = refused.reason else {
        return Err(other_refusal(&refused.reason));
    };
    assert_eq!(limit.get(), TOTAL);
    assert_eq!(refused.operation, park(carols.clone()));

    let refused = rejected(store, park(event(ALICE, 7, 13)?)).await?;
    let EscrowParkRefusal::ControllerQuotaExceeded { limit } = refused.reason else {
        return Err(other_refusal(&refused.reason));
    };
    assert_eq!(limit.get(), PER_CONTROLLER);

    releases(store, &bobs_first, EscrowRelease::Released).await?;
    parks(store, &carols).await?;
    holds(store, CAROL, vec![carols]).await
}

/// Parked events read by the number their sequence number is, up to the largest one, and
/// by SAID where two share a sequence number.
///
/// # Errors
/// Returns the [`ConformanceError`] of the first operation that did not settle as required.
///
/// # Panics
/// Panics, showing both values, when an operation completes with another value than the
/// one the law requires.
pub async fn parked_events_read_by_ascending_sequence_number_then_said<Store: EscrowStore>(
    store: &mut Store,
) -> Result<(), ConformanceError> {
    let largest = event(ALICE, u128::MAX, 10)?;
    let wide = event(ALICE, 256, 11)?;
    let narrow = event(ALICE, 9, 12)?;
    let later_said = event(BOB, 7, 21)?;
    let earlier_said = event(BOB, 7, 20)?;

    for parked in [&largest, &wide, &narrow, &later_said, &earlier_said] {
        parks(store, parked).await?;
    }

    holds(store, ALICE, vec![narrow, wide, largest]).await?;
    holds(store, BOB, vec![earlier_said, later_said]).await
}

/// A released event is gone and its quota is free again; releasing it again, or releasing
/// an event that was never parked, finds nothing.
///
/// # Errors
/// Returns the [`ConformanceError`] of the first operation that did not settle as required.
///
/// # Panics
/// Panics, showing both values, when an operation completes with another value than the
/// one the law requires.
pub async fn released_event_is_gone_and_returns_its_quota<Store: EscrowStore>(
    store: &mut Store,
) -> Result<(), ConformanceError> {
    let first = event(ALICE, 4, 10)?;
    let released = event(ALICE, 5, 11)?;
    let last = event(ALICE, 6, 12)?;
    let newcomer = event(ALICE, 7, 13)?;

    for parked in [&first, &released, &last] {
        parks(store, parked).await?;
    }
    releases(store, &released, EscrowRelease::Released).await?;
    holds(store, ALICE, vec![first.clone(), last.clone()]).await?;

    parks(store, &newcomer).await?;
    releases(store, &released, EscrowRelease::NotParked).await?;
    releases(store, &event(BOB, 5, 11)?, EscrowRelease::NotParked).await?;
    holds(store, ALICE, vec![first, last, newcomer]).await
}

/// An eviction removes exactly the events parked for their time to live or longer, counts
/// them, frees their quota, and removes nothing when its time is before an event's.
///
/// # Errors
/// Returns the [`ConformanceError`] of the first operation that did not settle as required.
///
/// # Panics
/// Panics, showing both values, when an operation completes with another value than the
/// one the law requires.
pub async fn eviction_removes_exactly_the_events_parked_for_their_time_to_live<
    Store: EscrowStore,
>(
    store: &mut Store,
) -> Result<(), ConformanceError> {
    let oldest = event(ALICE, 4, 10)?;
    let younger = event(ALICE, 5, 11)?;
    let youngest = event(BOB, 1, 20)?;

    parks_at(store, &oldest, at(0), EscrowParking::Parked).await?;
    parks_at(store, &younger, at(1), EscrowParking::Parked).await?;
    parks_at(
        store,
        &youngest,
        at(TIME_TO_LIVE_MILLIS),
        EscrowParking::Parked,
    )
    .await?;

    evicts(store, StoreInstant::from_unix_millis(0), 0).await?;
    evicts(store, at(TIME_TO_LIVE_MILLIS - 1), 0).await?;
    evicts(store, at(TIME_TO_LIVE_MILLIS), 1).await?;
    holds(store, ALICE, vec![younger]).await?;

    evicts(store, at(TIME_TO_LIVE_MILLIS + 1), 1).await?;
    holds(store, ALICE, Vec::new()).await?;
    holds(store, BOB, vec![youngest]).await?;

    for parked in [
        event(ALICE, 6, 12)?,
        event(ALICE, 7, 13)?,
        event(ALICE, 8, 14)?,
    ] {
        parks_at(
            store,
            &parked,
            at(TIME_TO_LIVE_MILLIS + 1),
            EscrowParking::Parked,
        )
        .await?;
    }
    Ok(())
}

/// One eviction removes, and counts, every expired event of every controller, and leaves
/// the events that have not expired.
///
/// # Errors
/// Returns the [`ConformanceError`] of the first operation that did not settle as required.
///
/// # Panics
/// Panics, showing both values, when an operation completes with another value than the
/// one the law requires.
pub async fn one_eviction_counts_every_expired_event_of_every_controller<Store: EscrowStore>(
    store: &mut Store,
) -> Result<(), ConformanceError> {
    let expiring = [
        event(ALICE, 4, 10)?,
        event(ALICE, 5, 11)?,
        event(ALICE, 6, 12)?,
        event(BOB, 1, 20)?,
    ];
    let staying = event(BOB, 2, 21)?;

    for parked in &expiring {
        parks(store, parked).await?;
    }
    parks_at(store, &staying, at(1), EscrowParking::Parked).await?;

    evicts(store, at(TIME_TO_LIVE_MILLIS), 4).await?;
    holds(store, ALICE, Vec::new()).await?;
    holds(store, BOB, vec![staying]).await
}

/// Parking an event again does not restart its time to live.
///
/// # Errors
/// Returns the [`ConformanceError`] of the first operation that did not settle as required.
///
/// # Panics
/// Panics, showing both values, when an operation completes with another value than the
/// one the law requires.
pub async fn replayed_parking_keeps_the_first_parked_time<Store: EscrowStore>(
    store: &mut Store,
) -> Result<(), ConformanceError> {
    let parked = event(ALICE, 4, 10)?;
    let replayed_at = at(TIME_TO_LIVE_MILLIS - 1);

    parks_at(store, &parked, at(0), EscrowParking::Parked).await?;
    parks_at(store, &parked, replayed_at, EscrowParking::AlreadyParked).await?;

    evicts(store, at(TIME_TO_LIVE_MILLIS), 1).await?;
    holds(store, ALICE, Vec::new()).await
}

/// Unanchored delegations parked under one awaited controller cap at half of its
/// per-controller quota (minimum one), leaving room for the controller's own out-of-order
/// events.
///
/// # Errors
/// Returns the [`ConformanceError`] of the first operation that did not settle as required.
///
/// # Panics
/// Panics, showing both values, when an operation completes with another value than the
/// one the law requires.
pub async fn unanchored_delegations_cap_at_half_controller_quota_leaving_room_for_controller<
    Store: EscrowStore,
>(
    store: &mut Store,
) -> Result<(), ConformanceError> {
    let first_dip = ParkedEvent {
        cause: EscrowCause::UnanchoredDelegation,
        ..event(ALICE, 0, 40)?
    };
    let second_dip = ParkedEvent {
        cause: EscrowCause::UnanchoredDelegation,
        ..event(ALICE, 0, 41)?
    };
    let own_first = event(ALICE, 2, 42)?;
    let own_second = event(ALICE, 3, 43)?;

    parks(store, &first_dip).await?;
    let refused = rejected(
        store,
        ParkEvent {
            event: second_dip,
            parked_at: at(0),
        },
    )
    .await?;
    let EscrowParkRefusal::ControllerQuotaExceeded { limit } = refused.reason else {
        return Err(other_refusal(&refused.reason));
    };
    assert_eq!(limit.get(), (PER_CONTROLLER / 2).max(1));

    parks(store, &own_first).await?;
    parks(store, &own_second).await?;
    holds(store, ALICE, vec![first_dip, own_first, own_second]).await
}

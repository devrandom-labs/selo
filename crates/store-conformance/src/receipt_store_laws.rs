//! The laws of a receipt store: one live receipt for each position of each KEL, the first
//! one kept, and replaced only by a superseding recovery.
//!
//! A law returns an error when an operation settles as another outcome than the one it
//! requires, and panics, showing both values, when an operation completes with another
//! value than the one it requires.

use selo_actors::{
    PlaceReceipt, ReadReceipt, ReadReceiptRange, ReceiptCoordinate, ReceiptLookup,
    ReceiptPlacement, ReceiptPlacementRefusal, ReceiptRange, ReceiptStore, ReceiptSupersession,
    ReceiptSupersessionRefusal, RecordedReceipt, SupersedeReceipt,
};
use selo_bombay::{KelRangeLimit, MAX_KEL_RANGE_EVENTS};
use selo_core::{CesrFrame, SequenceNo};

use crate::samples::{controller, event_said, frame};
use crate::settlement::{ConformanceError, completed, rejected};

const ALICE: u8 = 1;
const BOB: u8 = 2;

fn coordinate(subject: u8, sn: u128, event: u8) -> Result<ReceiptCoordinate, ConformanceError> {
    Ok(ReceiptCoordinate {
        subject: controller(subject)?,
        sn: SequenceNo::new(sn),
        event_said: event_said(event)?,
    })
}

fn recorded(coordinate: &ReceiptCoordinate, receipt: &CesrFrame) -> RecordedReceipt {
    RecordedReceipt {
        sn: coordinate.sn,
        event_said: coordinate.event_said.clone(),
        receipt: receipt.clone(),
    }
}

fn other_refusal(reason: &impl std::fmt::Debug) -> ConformanceError {
    ConformanceError::OtherRefusal {
        reason: format!("{reason:?}"),
    }
}

/// Place `receipt` for `event` at `branch_generation` and require `placement`.
async fn places_at<Store: ReceiptStore>(
    store: &mut Store,
    event: &ReceiptCoordinate,
    branch_generation: u64,
    receipt: &CesrFrame,
    placement: ReceiptPlacement,
) -> Result<(), ConformanceError> {
    let placed = completed(
        store,
        PlaceReceipt {
            coordinate: event.clone(),
            branch_generation,
            observed_log_generation: branch_generation,
            receipt: receipt.clone(),
        },
    )
    .await?;
    assert_eq!(placed, placement);
    Ok(())
}

/// Place `receipt` for `event` at generation `0` and require `placement`.
async fn places<Store: ReceiptStore>(
    store: &mut Store,
    event: &ReceiptCoordinate,
    receipt: &CesrFrame,
    placement: ReceiptPlacement,
) -> Result<(), ConformanceError> {
    places_at(store, event, 0, receipt, placement).await
}

/// Place `receipt` for `event` at generation `0` and require the position to have been empty.
async fn stores<Store: ReceiptStore>(
    store: &mut Store,
    event: &ReceiptCoordinate,
    receipt: &CesrFrame,
) -> Result<(), ConformanceError> {
    places_at(store, event, 0, receipt, ReceiptPlacement::Stored).await
}

/// Place `receipt` for `event` at `branch_generation` and require the position to have been empty.
async fn stores_at<Store: ReceiptStore>(
    store: &mut Store,
    event: &ReceiptCoordinate,
    branch_generation: u64,
    receipt: &CesrFrame,
) -> Result<(), ConformanceError> {
    places_at(
        store,
        event,
        branch_generation,
        receipt,
        ReceiptPlacement::Stored,
    )
    .await
}

/// Read the receipt of `event` and require `lookup`.
async fn holds<Store: ReceiptStore>(
    store: &mut Store,
    event: &ReceiptCoordinate,
    lookup: ReceiptLookup,
) -> Result<(), ConformanceError> {
    let found = completed(
        store,
        ReadReceipt {
            coordinate: event.clone(),
        },
    )
    .await?;
    assert_eq!(found, lookup);
    Ok(())
}

/// Read the receipt of `event` and require `receipt`.
async fn holds_receipt<Store: ReceiptStore>(
    store: &mut Store,
    event: &ReceiptCoordinate,
    receipt: &CesrFrame,
) -> Result<(), ConformanceError> {
    holds(
        store,
        event,
        ReceiptLookup::Present {
            receipt: receipt.clone(),
        },
    )
    .await
}

/// Supersede and require `supersession`.
async fn supersedes<Store: ReceiptStore>(
    store: &mut Store,
    asked: SupersedeReceipt,
    supersession: ReceiptSupersession,
) -> Result<(), ConformanceError> {
    assert_eq!(completed(store, asked).await?, supersession);
    Ok(())
}

/// The window of one range read.
struct RangeWindow {
    subject: u8,
    from_sn: u128,
    limit: u16,
}

/// Read `window` and require exactly `receipts`, in that order.
async fn ranges<Store: ReceiptStore>(
    store: &mut Store,
    window: RangeWindow,
    receipts: Vec<RecordedReceipt>,
) -> Result<(), ConformanceError> {
    let read = completed(
        store,
        ReadReceiptRange {
            subject: controller(window.subject)?,
            from_sn: SequenceNo::new(window.from_sn),
            limit: KelRangeLimit::new(window.limit)?,
        },
    )
    .await?;
    assert_eq!(read, ReceiptRange { receipts });
    Ok(())
}

/// A placed receipt is the receipt read back for its event.
///
/// # Errors
/// Returns the [`ConformanceError`] of the first operation that did not settle as required.
///
/// # Panics
/// Panics, showing both values, when an operation completes with another value than the
/// one the law requires.
pub async fn placed_receipt_is_read_back<Store: ReceiptStore>(
    store: &mut Store,
) -> Result<(), ConformanceError> {
    let event = coordinate(ALICE, 0, 10)?;
    let receipt = frame(0xA1)?;

    stores(store, &event, &receipt).await?;
    holds_receipt(store, &event, &receipt).await
}

/// Placing a receipt for an event that already has one keeps the first receipt.
///
/// # Errors
/// Returns the [`ConformanceError`] of the first operation that did not settle as required.
///
/// # Panics
/// Panics, showing both values, when an operation completes with another value than the
/// one the law requires.
pub async fn replayed_placement_keeps_the_first_receipt<Store: ReceiptStore>(
    store: &mut Store,
) -> Result<(), ConformanceError> {
    let event = coordinate(ALICE, 3, 10)?;
    let first = frame(0xA1)?;
    let kept_first = ReceiptPlacement::AlreadyStored {
        receipt: first.clone(),
    };

    stores(store, &event, &first).await?;
    places(store, &event, &frame(0xA2)?, kept_first).await?;
    holds_receipt(store, &event, &first).await
}

/// A position that holds one event's receipt refuses a receipt for another event, hands the
/// refused placement back, and keeps what it held.
///
/// # Errors
/// Returns the [`ConformanceError`] of the first operation that did not settle as required.
///
/// # Panics
/// Panics, showing both values, when an operation completes with another value than the
/// one the law requires.
pub async fn second_event_at_a_position_is_refused<Store: ReceiptStore>(
    store: &mut Store,
) -> Result<(), ConformanceError> {
    let first_seen = coordinate(ALICE, 4, 10)?;
    let rival = coordinate(ALICE, 4, 11)?;
    let first_receipt = frame(0xA1)?;
    let rival_placement = PlaceReceipt {
        coordinate: rival.clone(),
        branch_generation: 0,
        observed_log_generation: 0,
        receipt: frame(0xA2)?,
    };
    let first_seen_stands = ReceiptLookup::OtherEventRecorded {
        recorded: first_seen.event_said.clone(),
    };

    stores(store, &first_seen, &first_receipt).await?;
    let refused = rejected(store, rival_placement.clone()).await?;
    let ReceiptPlacementRefusal::OtherEventRecorded { recorded } = refused.reason else {
        return Err(other_refusal(&refused.reason));
    };
    assert_eq!(recorded, first_seen.event_said);
    assert_eq!(refused.operation, rival_placement);

    holds(store, &rival, first_seen_stands).await?;
    holds_receipt(store, &first_seen, &first_receipt).await
}

/// A position nothing was placed at reads absent, whatever its neighbours hold.
///
/// # Errors
/// Returns the [`ConformanceError`] of the first operation that did not settle as required.
///
/// # Panics
/// Panics, showing both values, when an operation completes with another value than the
/// one the law requires.
pub async fn unplaced_position_reads_absent<Store: ReceiptStore>(
    store: &mut Store,
) -> Result<(), ConformanceError> {
    holds(store, &coordinate(ALICE, 0, 10)?, ReceiptLookup::Absent).await?;

    stores(store, &coordinate(ALICE, 5, 10)?, &frame(0xA1)?).await?;
    holds(store, &coordinate(ALICE, 4, 10)?, ReceiptLookup::Absent).await?;
    holds(store, &coordinate(ALICE, 6, 10)?, ReceiptLookup::Absent).await?;
    holds(store, &coordinate(BOB, 5, 10)?, ReceiptLookup::Absent).await
}

/// Superseding replaces the receipt at its position, discards the receipts of the later
/// positions of that KEL, and leaves earlier positions and other KELs alone.
///
/// # Errors
/// Returns the [`ConformanceError`] of the first operation that did not settle as required.
///
/// # Panics
/// Panics, showing both values, when an operation completes with another value than the
/// one the law requires.
pub async fn supersession_replaces_the_receipt_and_discards_later_positions<Store: ReceiptStore>(
    store: &mut Store,
) -> Result<(), ConformanceError> {
    let earlier = coordinate(ALICE, 0, 10)?;
    let superseded = coordinate(ALICE, 1, 11)?;
    let later = coordinate(ALICE, 2, 12)?;
    let latest = coordinate(ALICE, 3, 13)?;
    let other_kel = coordinate(BOB, 2, 14)?;
    let superseding = coordinate(ALICE, 1, 15)?;
    let kept = frame(0xA0)?;
    let other_kel_receipt = frame(0xB2)?;
    let superseding_receipt = frame(0xC1)?;
    let superseding_stands = ReceiptLookup::OtherEventRecorded {
        recorded: superseding.event_said.clone(),
    };

    stores(store, &earlier, &kept).await?;
    stores(store, &superseded, &frame(0xA1)?).await?;
    stores(store, &later, &frame(0xA2)?).await?;
    stores(store, &latest, &frame(0xA3)?).await?;
    stores(store, &other_kel, &other_kel_receipt).await?;

    let supersession = SupersedeReceipt {
        coordinate: superseding.clone(),
        branch_generation: 1,
        superseded: superseded.event_said.clone(),
        receipt: superseding_receipt.clone(),
    };
    supersedes(store, supersession, ReceiptSupersession::Superseded).await?;

    holds_receipt(store, &superseding, &superseding_receipt).await?;
    holds(store, &superseded, superseding_stands).await?;
    holds(store, &later, ReceiptLookup::Absent).await?;
    holds(store, &latest, ReceiptLookup::Absent).await?;
    holds_receipt(store, &earlier, &kept).await?;
    holds_receipt(store, &other_kel, &other_kel_receipt).await
}

/// Superseding again with the same superseding event keeps the receipt stored first, and
/// discards nothing placed since.
///
/// # Errors
/// Returns the [`ConformanceError`] of the first operation that did not settle as required.
///
/// # Panics
/// Panics, showing both values, when an operation completes with another value than the
/// one the law requires.
pub async fn replayed_supersession_keeps_the_superseding_receipt<Store: ReceiptStore>(
    store: &mut Store,
) -> Result<(), ConformanceError> {
    let superseded = coordinate(ALICE, 1, 11)?;
    let superseding = coordinate(ALICE, 1, 15)?;
    let successor = coordinate(ALICE, 2, 16)?;
    let superseding_receipt = frame(0xC1)?;
    let successor_receipt = frame(0xC2)?;
    let supersession = SupersedeReceipt {
        coordinate: superseding.clone(),
        branch_generation: 1,
        superseded: superseded.event_said.clone(),
        receipt: superseding_receipt.clone(),
    };
    let replay = SupersedeReceipt {
        receipt: frame(0xC9)?,
        ..supersession.clone()
    };
    let kept_first = ReceiptSupersession::AlreadySuperseding {
        receipt: superseding_receipt.clone(),
    };

    stores(store, &superseded, &frame(0xA1)?).await?;
    supersedes(store, supersession, ReceiptSupersession::Superseded).await?;
    stores_at(store, &successor, 1, &successor_receipt).await?;

    supersedes(store, replay, kept_first).await?;
    holds_receipt(store, &superseding, &superseding_receipt).await?;
    holds_receipt(store, &successor, &successor_receipt).await
}

/// Superseding at a position that holds no receipt is refused, and places nothing.
///
/// # Errors
/// Returns the [`ConformanceError`] of the first operation that did not settle as required.
///
/// # Panics
/// Panics, showing both values, when an operation completes with another value than the
/// one the law requires.
pub async fn supersession_of_an_empty_position_is_refused<Store: ReceiptStore>(
    store: &mut Store,
) -> Result<(), ConformanceError> {
    let superseding = coordinate(ALICE, 1, 15)?;
    let supersession = SupersedeReceipt {
        coordinate: superseding.clone(),
        branch_generation: 1,
        superseded: event_said(11)?,
        receipt: frame(0xC1)?,
    };

    let refused = rejected(store, supersession.clone()).await?;
    let ReceiptSupersessionRefusal::NothingRecorded = refused.reason else {
        return Err(other_refusal(&refused.reason));
    };
    assert_eq!(refused.operation, supersession);
    holds(store, &superseding, ReceiptLookup::Absent).await
}

/// Superseding an event other than the one the position holds is refused, and the position
/// and its successors keep what they held.
///
/// # Errors
/// Returns the [`ConformanceError`] of the first operation that did not settle as required.
///
/// # Panics
/// Panics, showing both values, when an operation completes with another value than the
/// one the law requires.
pub async fn supersession_naming_an_unrecorded_event_is_refused<Store: ReceiptStore>(
    store: &mut Store,
) -> Result<(), ConformanceError> {
    let held = coordinate(ALICE, 1, 11)?;
    let successor = coordinate(ALICE, 2, 12)?;
    let held_receipt = frame(0xA1)?;
    let successor_receipt = frame(0xA2)?;
    let supersession = SupersedeReceipt {
        coordinate: coordinate(ALICE, 1, 15)?,
        branch_generation: 1,
        superseded: event_said(19)?,
        receipt: frame(0xC1)?,
    };

    stores(store, &held, &held_receipt).await?;
    stores(store, &successor, &successor_receipt).await?;

    let refused = rejected(store, supersession.clone()).await?;
    let ReceiptSupersessionRefusal::OtherEventRecorded { recorded } = refused.reason else {
        return Err(other_refusal(&refused.reason));
    };
    assert_eq!(recorded, held.event_said);
    assert_eq!(refused.operation, supersession);
    holds_receipt(store, &held, &held_receipt).await?;
    holds_receipt(store, &successor, &successor_receipt).await
}

/// A range holds the receipts of one KEL from its first sequence number on, in ascending
/// order, and never more than its limit.
///
/// # Errors
/// Returns the [`ConformanceError`] of the first operation that did not settle as required.
///
/// # Panics
/// Panics, showing both values, when an operation completes with another value than the
/// one the law requires.
pub async fn range_is_ascending_bounded_and_scoped_to_its_subject<Store: ReceiptStore>(
    store: &mut Store,
) -> Result<(), ConformanceError> {
    let receipt = frame(0xA1)?;
    let events = [
        coordinate(ALICE, 0, 10)?,
        coordinate(ALICE, 1, 11)?,
        coordinate(ALICE, 2, 12)?,
        coordinate(ALICE, 3, 13)?,
        coordinate(ALICE, 4, 14)?,
    ];
    let stored: Vec<RecordedReceipt> = events
        .iter()
        .map(|event| recorded(event, &receipt))
        .collect();
    let window = |from_sn, limit| RangeWindow {
        subject: ALICE,
        from_sn,
        limit,
    };

    for position in [3_usize, 0, 4, 1, 2] {
        stores(store, &events[position], &receipt).await?;
    }
    stores(store, &coordinate(BOB, 2, 20)?, &frame(0xB2)?).await?;

    ranges(store, window(1, 3), stored[1..4].to_vec()).await?;
    ranges(store, window(4, 1), stored[4..].to_vec()).await?;
    ranges(store, window(0, MAX_KEL_RANGE_EVENTS), stored).await?;
    ranges(store, window(5, MAX_KEL_RANGE_EVENTS), Vec::new()).await
}

/// Positions order by the number their sequence number is, across every width a sequence
/// number takes, up to the largest one.
///
/// # Errors
/// Returns the [`ConformanceError`] of the first operation that did not settle as required.
///
/// # Panics
/// Panics, showing both values, when an operation completes with another value than the
/// one the law requires.
pub async fn positions_order_numerically_up_to_the_largest_sequence_number<Store: ReceiptStore>(
    store: &mut Store,
) -> Result<(), ConformanceError> {
    let ascending = [
        9_u128,
        10,
        255,
        256,
        u128::from(u64::MAX),
        u128::from(u64::MAX) + 1,
        u128::MAX - 1,
        u128::MAX,
    ];
    let receipt = frame(0xA1)?;
    let events: Vec<ReceiptCoordinate> = ascending
        .iter()
        .zip(10_u8..)
        .map(|(sn, event)| coordinate(ALICE, *sn, event))
        .collect::<Result<_, _>>()?;
    let stored: Vec<RecordedReceipt> = events
        .iter()
        .map(|event| recorded(event, &receipt))
        .collect();
    let window = |from_sn| RangeWindow {
        subject: ALICE,
        from_sn,
        limit: MAX_KEL_RANGE_EVENTS,
    };

    for event in events.iter().rev() {
        stores(store, event, &receipt).await?;
    }

    ranges(store, window(u128::MAX), stored[7..].to_vec()).await?;
    ranges(store, window(0), stored).await
}

/// A delayed receipt from a superseded branch generation cannot populate a later position
/// vacated by a superseding recovery (`Sharp Edge #1` orphaned-receipt race).
///
/// # Errors
/// Returns the [`ConformanceError`] of the first operation that did not settle as required.
///
/// # Panics
/// Panics, showing both values, when an operation completes with another value than the
/// one the law requires.
pub async fn stale_branch_generation_is_refused_on_vacated_later_position<Store: ReceiptStore>(
    store: &mut Store,
) -> Result<(), ConformanceError> {
    let superseded = coordinate(ALICE, 1, 11)?;
    let superseding = coordinate(ALICE, 1, 15)?;
    let delayed_old_branch = coordinate(ALICE, 2, 12)?;

    stores(store, &superseded, &frame(0xA1)?).await?;
    supersedes(
        store,
        SupersedeReceipt {
            coordinate: superseding,
            branch_generation: 1,
            superseded: superseded.event_said,
            receipt: frame(0xC1)?,
        },
        ReceiptSupersession::Superseded,
    )
    .await?;

    let refused = rejected(
        store,
        PlaceReceipt {
            coordinate: delayed_old_branch.clone(),
            branch_generation: 0,
            observed_log_generation: 0,
            receipt: frame(0xA2)?,
        },
    )
    .await?;
    let ReceiptPlacementRefusal::StaleBranchGeneration { current, offered } = refused.reason else {
        return Err(other_refusal(&refused.reason));
    };
    assert_eq!((current, offered), (1, 0));
    holds(store, &delayed_old_branch, ReceiptLookup::Absent).await
}

/// A delayed supersession landing after a successor on the same superseding branch was
/// already receipted preserves that newer-branch successor while discarding older-branch
/// receipts (`Sharp Edge #1` lost-receipt race).
///
/// # Errors
/// Returns the [`ConformanceError`] of the first operation that did not settle as required.
///
/// # Panics
/// Panics, showing both values, when an operation completes with another value than the
/// one the law requires.
pub async fn delayed_supersession_preserves_newer_branch_receipts_at_later_positions<
    Store: ReceiptStore,
>(
    store: &mut Store,
) -> Result<(), ConformanceError> {
    let superseded = coordinate(ALICE, 1, 11)?;
    let superseding = coordinate(ALICE, 1, 15)?;
    let live_new_branch = coordinate(ALICE, 2, 16)?;
    let obsolete_old_branch = coordinate(ALICE, 3, 13)?;
    let live_receipt = frame(0xD2)?;
    let superseding_receipt = frame(0xC1)?;

    stores(store, &superseded, &frame(0xA1)?).await?;
    stores(store, &obsolete_old_branch, &frame(0xA3)?).await?;
    // The new branch (generation 1) receipts sn = 2 before sn = 1's supersession lands.
    stores_at(store, &live_new_branch, 1, &live_receipt).await?;

    supersedes(
        store,
        SupersedeReceipt {
            coordinate: superseding.clone(),
            branch_generation: 1,
            superseded: superseded.event_said,
            receipt: superseding_receipt.clone(),
        },
        ReceiptSupersession::Superseded,
    )
    .await?;

    holds_receipt(store, &superseding, &superseding_receipt).await?;
    holds_receipt(store, &live_new_branch, &live_receipt).await?;
    holds(store, &obsolete_old_branch, ReceiptLookup::Absent).await
}

/// A recovery landing on an empty position still advances the subject's branch generation
/// and discards obsolete older-branch receipts at later positions (`Sharp Edge #1`).
///
/// # Errors
/// Returns the [`ConformanceError`] of the first operation that did not settle as required.
///
/// # Panics
/// Panics, showing both values, when an operation completes with another value than the
/// one the law requires.
pub async fn recovery_landing_on_empty_position_discards_older_branch_receipts<
    Store: ReceiptStore,
>(
    store: &mut Store,
) -> Result<(), ConformanceError> {
    let old_later = coordinate(ALICE, 2, 12)?;
    let recovery = coordinate(ALICE, 1, 15)?;
    let recovery_receipt = frame(0xC1)?;

    // Only sn = 2 had been receipted before the recovery landed at sn = 1.
    stores(store, &old_later, &frame(0xA2)?).await?;
    stores_at(store, &recovery, 1, &recovery_receipt).await?;

    holds_receipt(store, &recovery, &recovery_receipt).await?;
    holds(store, &old_later, ReceiptLookup::Absent).await
}

/// A delayed generation-1 supersession landing after a generation-2 recovery preserves both
/// generation-1 and generation-2 receipts at later positions while still superseding
/// generation-0 (`Sharp Edge #1` multi-generation race).
///
/// # Errors
/// Returns the [`ConformanceError`] of the first operation that did not settle as required.
///
/// # Panics
/// Panics, showing both values, when an operation completes with another value than the
/// one the law requires.
pub async fn delayed_generation_one_supersession_preserves_generation_two_receipts<
    Store: ReceiptStore,
>(
    store: &mut Store,
) -> Result<(), ConformanceError> {
    let gen0_sn1 = coordinate(ALICE, 1, 11)?;
    let gen1_sn1 = coordinate(ALICE, 1, 15)?;
    let gen1_sn2 = coordinate(ALICE, 2, 16)?;
    let gen2_sn3 = coordinate(ALICE, 3, 17)?;
    let gen1_sn1_receipt = frame(0xC1)?;
    let gen1_sn2_receipt = frame(0xC2)?;
    let gen2_sn3_receipt = frame(0xD3)?;

    stores(store, &gen0_sn1, &frame(0xA1)?).await?;
    stores_at(store, &gen1_sn2, 1, &gen1_sn2_receipt).await?;
    stores_at(store, &gen2_sn3, 2, &gen2_sn3_receipt).await?;

    supersedes(
        store,
        SupersedeReceipt {
            coordinate: gen1_sn1.clone(),
            branch_generation: 1,
            superseded: gen0_sn1.event_said,
            receipt: gen1_sn1_receipt.clone(),
        },
        ReceiptSupersession::Superseded,
    )
    .await?;

    holds_receipt(store, &gen1_sn1, &gen1_sn1_receipt).await?;
    holds_receipt(store, &gen1_sn2, &gen1_sn2_receipt).await?;
    holds_receipt(store, &gen2_sn3, &gen2_sn3_receipt).await
}

/// Resubmitting an older live event (e.g. `icp` at `sn = 0`, `branch_generation = 0`) while
/// the KEL is two supersession generations ahead (`observed_log_generation = 2`) must pass
/// the staleness fence without advancing the store generation or deleting live later-branch
/// receipts (`branch_generation = 1`) whose successor's receipt is still in flight.
///
/// # Errors
/// Returns the [`ConformanceError`] of the first operation that did not settle as required.
///
/// # Panics
/// Panics, showing both values, when an operation completes with another value than the
/// one the law requires.
pub async fn resubmitting_older_live_event_with_higher_observed_log_generation_preserves_later_receipts<
    Store: ReceiptStore,
>(
    store: &mut Store,
) -> Result<(), ConformanceError> {
    let icp = coordinate(ALICE, 0, 10)?;
    let rot1 = coordinate(ALICE, 1, 15)?;
    let ixn2 = coordinate(ALICE, 2, 16)?;
    let icp_receipt = frame(0xA0)?;
    let rot1_receipt = frame(0xC1)?;
    let ixn2_receipt = frame(0xC2)?;

    stores(store, &icp, &icp_receipt).await?;
    stores_at(store, &rot1, 1, &rot1_receipt).await?;
    stores_at(store, &ixn2, 1, &ixn2_receipt).await?;

    // A gen-2 recovery committed at sn=3 (receipt still in flight); icp is retried with
    // record branch_generation = 0 and observed_log_generation = 2.
    let replayed = completed(
        store,
        PlaceReceipt {
            coordinate: icp.clone(),
            branch_generation: 0,
            observed_log_generation: 2,
            receipt: frame(0xB0)?,
        },
    )
    .await?;
    assert_eq!(
        replayed,
        ReceiptPlacement::AlreadyStored {
            receipt: icp_receipt.clone(),
        }
    );

    holds_receipt(store, &icp, &icp_receipt).await?;
    holds_receipt(store, &rot1, &rot1_receipt).await?;
    holds_receipt(store, &ixn2, &ixn2_receipt).await
}

/// A generation-1 recovery landing on an empty position after a generation-2 recovery has
/// already advanced the store still prunes obsolete generation-0 intermediate receipts while
/// preserving the generation-2 receipt.
///
/// # Errors
/// Returns the [`ConformanceError`] of the first operation that did not settle as required.
///
/// # Panics
/// Panics, showing both values, when an operation completes with another value than the
/// one the law requires.
pub async fn recovery_landing_on_empty_position_after_higher_generation_prunes_older_intermediate_receipts<
    Store: ReceiptStore,
>(
    store: &mut Store,
) -> Result<(), ConformanceError> {
    let old_sn2 = coordinate(ALICE, 2, 12)?;
    let gen1_sn1 = coordinate(ALICE, 1, 15)?;
    let gen2_sn3 = coordinate(ALICE, 3, 17)?;
    let gen1_receipt = frame(0xC1)?;
    let gen2_receipt = frame(0xD3)?;

    stores(store, &old_sn2, &frame(0xA2)?).await?;
    stores_at(store, &gen2_sn3, 2, &gen2_receipt).await?;

    let placed = completed(
        store,
        PlaceReceipt {
            coordinate: gen1_sn1.clone(),
            branch_generation: 1,
            observed_log_generation: 2,
            receipt: gen1_receipt.clone(),
        },
    )
    .await?;
    assert_eq!(placed, ReceiptPlacement::Stored);

    holds_receipt(store, &gen1_sn1, &gen1_receipt).await?;
    holds(store, &old_sn2, ReceiptLookup::Absent).await?;
    holds_receipt(store, &gen2_sn3, &gen2_receipt).await
}

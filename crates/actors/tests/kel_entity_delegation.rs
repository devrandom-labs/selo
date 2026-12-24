//! What a witness's KEL aggregate decides for delegated identifiers: a delegated inception or
//! rotation commits only on a seal in the delegator's committed log.

mod kel_fixtures;

use std::error::Error;

use kel_fixtures::{
    ControllerKey, RotationSpec, WitnessKey, WitnessSet, WitnessedLog, committed_record,
    controller_key, delegated_inception, delegated_rotation, digest_seal, event_seal, inception,
    inception_forbidding_delegation, interaction, pre_verified, rotation, signed_frame, subject_of,
    witness_key,
};
use keri::{DelegationError, KeyState, KeyStateSnapshot, Rejection};
use keri_codec::SerializedEvent;
use keri_events::Seal;
use selo_actors::{
    DelegationAnchor, KelLedgerEvent, KelLogHealth, KelRejection, SupersededKelTransition,
    WitnessAdmissionPolicy,
};
use selo_bombay::EscrowCause;
use selo_core::{CesrFrame, ControllerAid, PreVerifiedEventError, SequenceNo};
use selo_verify::VerifyError;

type TestOutcome = Result<(), Box<dyn Error>>;

type Incept =
    fn(&ControllerKey, &ControllerKey, WitnessSet) -> Result<SerializedEvent, Box<dyn Error>>;

/// A delegator's log as `witness` keeps it, holding its inception, and the keys of the
/// identifier it delegates.
struct Delegation {
    witness: WitnessKey,
    witnesses: WitnessSet,
    delegator: ControllerAid,
    delegator_key: ControllerKey,
    delegator_log: WitnessedLog,
    delegator_head: SerializedEvent,
    delegator_sn: u128,
    keys: [ControllerKey; 3],
}

fn delegation_by(incept: Incept) -> Result<Delegation, Box<dyn Error>> {
    let witness = witness_key(40)?;
    let witnesses = WitnessSet::of(&[&witness], 1);
    let (delegator_key, delegator_next) = (controller_key(20)?, controller_key(21)?);
    let icp = incept(&delegator_key, &delegator_next, witnesses.clone())?;
    let delegator = subject_of(&icp);
    let mut delegator_log = WitnessedLog::new(
        delegator.clone(),
        &witness,
        WitnessAdmissionPolicy::DesignatedWitnessOnly,
    );
    delegator_log.submit(&signed_frame(&icp, &delegator_key, &[])?)?;
    Ok(Delegation {
        witness,
        witnesses,
        delegator,
        delegator_key,
        delegator_log,
        delegator_head: icp,
        delegator_sn: 0,
        keys: [controller_key(1)?, controller_key(2)?, controller_key(3)?],
    })
}

fn delegation() -> Result<Delegation, Box<dyn Error>> {
    delegation_by(inception)
}

impl Delegation {
    /// The inception of the delegated identifier.
    fn dip(&self) -> Result<SerializedEvent, Box<dyn Error>> {
        delegated_inception(
            &self.delegator,
            &self.keys[0],
            &self.keys[1],
            self.witnesses.clone(),
        )
    }

    /// The delegated identifier's rotation at `sn` onto `prior`, revealing its second key.
    fn drt(
        &self,
        delegate: &ControllerAid,
        prior: &SerializedEvent,
        sn: u128,
        next: &ControllerKey,
    ) -> Result<SerializedEvent, Box<dyn Error>> {
        delegated_rotation(RotationSpec {
            subject: delegate,
            prior: prior.said(),
            sn,
            revealed: &self.keys[1],
            next,
            prior_witnesses: self.witnesses.witnesses.clone(),
            removed_witnesses: vec![],
            witness_threshold: 1,
        })
    }

    /// Commit an interaction of the delegator anchoring `seals`.
    fn anchor(&mut self, seals: Vec<Seal<'static>>) -> TestOutcome {
        let sn = self.delegator_sn + 1;
        let ixn = interaction(&self.delegator_head, &self.delegator, sn, seals)?;
        self.delegator_log
            .submit(&signed_frame(&ixn, &self.delegator_key, &[])?)?;
        self.delegator_head = ixn;
        self.delegator_sn = sn;
        Ok(())
    }

    /// Commit the delegator's seal of `delegated`, the delegate's event at `sn`.
    fn seal(
        &mut self,
        delegated: &SerializedEvent,
        delegate: &ControllerAid,
        sn: u128,
    ) -> TestOutcome {
        self.anchor(vec![event_seal(delegated, delegate, sn)])
    }

    /// What the witness holds of the delegator's log for the delegate's event in `frame`.
    fn anchor_for(&self, frame: &CesrFrame) -> Result<Option<DelegationAnchor>, Box<dyn Error>> {
        let delegated = pre_verified(frame, Some(&self.delegator))?;
        Ok(self.delegator_log.state.anchor_for(&delegated)?)
    }

    /// The empty log of `delegate` as the witness keeps it.
    fn delegate_log(&self, delegate: &ControllerAid) -> WitnessedLog {
        WitnessedLog::new(
            delegate.clone(),
            &self.witness,
            WitnessAdmissionPolicy::DesignatedWitnessOnly,
        )
    }
}

/// A delegation whose delegate's sealed inception is committed.
struct Delegated {
    delegation: Delegation,
    delegate: ControllerAid,
    log: WitnessedLog,
    dip: SerializedEvent,
    dip_frame: CesrFrame,
}

fn delegated() -> Result<Delegated, Box<dyn Error>> {
    let mut delegation = delegation()?;
    let dip = delegation.dip()?;
    let delegate = subject_of(&dip);
    let dip_frame = signed_frame(&dip, &delegation.keys[0], &[])?;
    delegation.seal(&dip, &delegate, 0)?;
    let mut log = delegation.delegate_log(&delegate);
    log.submit_delegated(&dip_frame, delegation.anchor_for(&dip_frame)?)?;
    Ok(Delegated {
        delegation,
        delegate,
        log,
        dip,
        dip_frame,
    })
}

fn held_as_unanchored(
    held: &Result<Vec<KelLedgerEvent>, KelRejection>,
    expected: &DelegationError,
) -> bool {
    matches!(
        held,
        Err(KelRejection::AwaitingEvidence {
            cause: EscrowCause::UnanchoredDelegation,
            awaited: Rejection::Delegation(awaited),
        }) if awaited == expected
    )
}

fn delegator_of(log: &WitnessedLog) -> Option<ControllerAid> {
    log.state
        .key_state()
        .map(KeyStateSnapshot::view)
        .as_ref()
        .and_then(KeyState::delegator)
        .and_then(|delegator| ControllerAid::new(delegator.clone().into_static()).ok())
}

#[test]
fn delegated_inception_its_delegator_sealed_commits_under_that_delegator() -> TestOutcome {
    let mut delegation = delegation()?;
    let dip = delegation.dip()?;
    let delegate = subject_of(&dip);
    let frame = signed_frame(&dip, &delegation.keys[0], &[])?;
    delegation.seal(&dip, &delegate, 0)?;
    let mut log = delegation.delegate_log(&delegate);

    let decided = log.submit_delegated(&frame, delegation.anchor_for(&frame)?)?;

    assert_eq!(
        decided,
        vec![KelLedgerEvent::EventCommitted(committed_record(
            &dip, 0, &frame
        ))]
    );
    assert_eq!(delegator_of(&log), Some(delegation.delegator.clone()));
    Ok(())
}

#[test]
fn seal_committed_before_the_delegators_latest_event_still_anchors() -> TestOutcome {
    let mut delegation = delegation()?;
    let dip = delegation.dip()?;
    let delegate = subject_of(&dip);
    let frame = signed_frame(&dip, &delegation.keys[0], &[])?;
    delegation.seal(&dip, &delegate, 0)?;
    delegation.anchor(vec![digest_seal(b"later business of the delegator")?])?;
    let mut log = delegation.delegate_log(&delegate);

    let decided = log.submit_delegated(&frame, delegation.anchor_for(&frame)?)?;

    assert_eq!(
        decided,
        vec![KelLedgerEvent::EventCommitted(committed_record(
            &dip, 0, &frame
        ))]
    );
    Ok(())
}

#[test]
fn fully_receipted_sealed_inception_commits_at_a_witness_it_does_not_name() -> TestOutcome {
    let mut delegation = delegation()?;
    let dip = delegation.dip()?;
    let delegate = subject_of(&dip);
    let receipt = delegation.witness.receipt(&dip, 0)?;
    let frame = signed_frame(&dip, &delegation.keys[0], &[receipt])?;
    delegation.seal(&dip, &delegate, 0)?;
    let unnamed = witness_key(41)?;
    let mut log = WitnessedLog::new(
        delegate,
        &unnamed,
        WitnessAdmissionPolicy::AcceptAnyValidEvent,
    );

    let decided = log.submit_delegated(&frame, delegation.anchor_for(&frame)?)?;

    assert_eq!(
        decided,
        vec![KelLedgerEvent::EventCommitted(committed_record(
            &dip, 0, &frame
        ))]
    );
    Ok(())
}

#[test]
fn delegated_inception_submitted_without_the_delegators_log_is_held_as_unanchored() -> TestOutcome {
    let delegation = delegation()?;
    let dip = delegation.dip()?;
    let mut log = delegation.delegate_log(&subject_of(&dip));

    let held = log.submit(&signed_frame(&dip, &delegation.keys[0], &[])?);

    assert!(
        held_as_unanchored(&held, &DelegationError::EvidenceRequired),
        "nothing of the delegator's log was supplied, and the log answered {held:?}"
    );
    assert!(log.state.is_empty());
    Ok(())
}

#[test]
fn delegated_inception_its_controller_did_not_sign_is_refused_before_any_anchor_is_sought()
-> TestOutcome {
    let delegation = delegation()?;
    let dip = delegation.dip()?;
    let stranger = controller_key(9)?;
    let mut log = delegation.delegate_log(&subject_of(&dip));

    let refused = log.submit(&signed_frame(&dip, &stranger, &[])?);

    assert!(
        matches!(
            refused,
            Err(KelRejection::Refused(Rejection::MissingSignatures {
                verified: 0
            }))
        ),
        "an event nobody entitled signed waits for nothing, and the log answered {refused:?}"
    );
    assert!(log.state.is_empty());
    Ok(())
}

#[test]
fn delegated_inception_its_delegator_has_not_sealed_is_held_as_unanchored() -> TestOutcome {
    let mut delegation = delegation()?;
    let dip = delegation.dip()?;
    let frame = signed_frame(&dip, &delegation.keys[0], &[])?;
    delegation.anchor(vec![digest_seal(b"something else")?])?;
    let mut log = delegation.delegate_log(&subject_of(&dip));

    let held = log.submit_delegated(&frame, delegation.anchor_for(&frame)?);

    assert!(
        held_as_unanchored(&held, &DelegationError::SealNotFound),
        "the delegator's log holds no seal of the event, and the log answered {held:?}"
    );
    assert!(log.state.is_empty());
    Ok(())
}

#[test]
fn delegator_that_forbids_delegation_refuses_the_event_before_any_seal_is_sought() -> TestOutcome {
    let delegation = delegation_by(inception_forbidding_delegation)?;
    let dip = delegation.dip()?;
    let frame = signed_frame(&dip, &delegation.keys[0], &[])?;
    let mut log = delegation.delegate_log(&subject_of(&dip));

    let refused = log.submit_delegated(&frame, delegation.anchor_for(&frame)?);

    assert!(
        matches!(
            refused,
            Err(KelRejection::Refused(Rejection::Delegation(
                DelegationError::Denied
            )))
        ),
        "no seal can cure a delegator that does not delegate, and the log answered {refused:?}"
    );
    assert!(log.state.is_empty());
    Ok(())
}

#[test]
fn log_of_an_identifier_the_event_does_not_name_as_delegator_is_held_as_a_mismatch() -> TestOutcome
{
    let delegation = delegation()?;
    let dip = delegation.dip()?;
    let frame = signed_frame(&dip, &delegation.keys[0], &[])?;
    let (bystander_key, bystander_next) = (controller_key(30)?, controller_key(31)?);
    let bystander_icp = inception(
        &bystander_key,
        &bystander_next,
        delegation.witnesses.clone(),
    )?;
    let mut bystander_log = WitnessedLog::new(
        subject_of(&bystander_icp),
        &delegation.witness,
        WitnessAdmissionPolicy::DesignatedWitnessOnly,
    );
    bystander_log.submit(&signed_frame(&bystander_icp, &bystander_key, &[])?)?;
    let foreign_anchor = bystander_log
        .state
        .anchor_for(&pre_verified(&frame, None)?)?;
    let mut log = delegation.delegate_log(&subject_of(&dip));

    let held = log.submit_delegated(&frame, foreign_anchor);

    assert!(
        held_as_unanchored(&held, &DelegationError::DelegatorMismatch),
        "the supplied log is not the named delegator's, and the log answered {held:?}"
    );
    assert!(log.state.is_empty());
    Ok(())
}

/// A delegation whose delegator sealed one delegated inception, and a second delegated
/// inception it never sealed.
struct MisdirectedSeal {
    delegation: Delegation,
    anchor_of_the_sealed_event: Option<DelegationAnchor>,
    unsealed: SerializedEvent,
}

fn misdirected_seal() -> Result<MisdirectedSeal, Box<dyn Error>> {
    let mut delegation = delegation()?;
    let sealed = delegation.dip()?;
    let sealed_frame = signed_frame(&sealed, &delegation.keys[0], &[])?;
    delegation.seal(&sealed, &subject_of(&sealed), 0)?;
    let anchor_of_the_sealed_event = delegation.anchor_for(&sealed_frame)?;
    let unsealed = delegated_inception(
        &delegation.delegator,
        &delegation.keys[1],
        &delegation.keys[2],
        delegation.witnesses.clone(),
    )?;
    Ok(MisdirectedSeal {
        delegation,
        anchor_of_the_sealed_event,
        unsealed,
    })
}

#[test]
fn seal_of_another_delegated_event_does_not_anchor_an_event_below_its_receipt_threshold()
-> TestOutcome {
    let MisdirectedSeal {
        delegation,
        anchor_of_the_sealed_event,
        unsealed,
    } = misdirected_seal()?;
    let mut log = delegation.delegate_log(&subject_of(&unsealed));

    let held = log.submit_delegated(
        &signed_frame(&unsealed, &delegation.keys[1], &[])?,
        anchor_of_the_sealed_event,
    );

    assert!(
        held_as_unanchored(&held, &DelegationError::SealNotFound),
        "a receipt shortfall does not stand in for the delegator's seal, and the log answered \
         {held:?}"
    );
    assert!(log.state.is_empty());
    Ok(())
}

#[test]
fn seal_of_another_delegated_event_does_not_anchor_a_fully_receipted_event() -> TestOutcome {
    let MisdirectedSeal {
        delegation,
        anchor_of_the_sealed_event,
        unsealed,
    } = misdirected_seal()?;
    let receipt = delegation.witness.receipt(&unsealed, 0)?;
    let mut log = delegation.delegate_log(&subject_of(&unsealed));

    let held = log.submit_delegated(
        &signed_frame(&unsealed, &delegation.keys[1], &[receipt])?,
        anchor_of_the_sealed_event,
    );

    assert!(
        held_as_unanchored(&held, &DelegationError::SealNotFound),
        "the supplied seal names another event, and the log answered {held:?}"
    );
    assert!(log.state.is_empty());
    Ok(())
}

#[test]
fn delegated_rotation_its_delegator_sealed_commits_and_rotates_the_keys() -> TestOutcome {
    let Delegated {
        mut delegation,
        delegate,
        mut log,
        dip,
        ..
    } = delegated()?;
    let drt = delegation.drt(&delegate, &dip, 1, &delegation.keys[2])?;
    let frame = signed_frame(&drt, &delegation.keys[1], &[])?;
    delegation.seal(&drt, &delegate, 1)?;

    let decided = log.submit_delegated(&frame, delegation.anchor_for(&frame)?)?;

    assert_eq!(
        decided,
        vec![KelLedgerEvent::EventCommitted(committed_record(
            &drt, 1, &frame
        ))]
    );
    assert_eq!(
        log.state
            .key_state()
            .map(KeyStateSnapshot::view)
            .as_ref()
            .map(KeyState::keys),
        Some([delegation.keys[1].verifying.clone()].as_slice())
    );
    assert_eq!(delegator_of(&log), Some(delegation.delegator.clone()));
    Ok(())
}

#[test]
fn delegated_rotation_its_delegator_has_not_sealed_is_held_as_unanchored() -> TestOutcome {
    let Delegated {
        delegation,
        delegate,
        mut log,
        dip,
        ..
    } = delegated()?;
    let drt = delegation.drt(&delegate, &dip, 1, &delegation.keys[2])?;
    let frame = signed_frame(&drt, &delegation.keys[1], &[])?;

    let held = log.submit_delegated(&frame, delegation.anchor_for(&frame)?);

    assert!(
        held_as_unanchored(&held, &DelegationError::SealNotFound),
        "the delegator sealed the inception only, and the log answered {held:?}"
    );
    assert_eq!(log.state.len(), 1);
    Ok(())
}

#[test]
fn delegated_rotation_ahead_of_the_log_is_held_for_the_events_before_it() -> TestOutcome {
    let Delegated {
        delegation,
        delegate,
        mut log,
        dip,
        ..
    } = delegated()?;
    let drt = delegation.drt(&delegate, &dip, 2, &delegation.keys[2])?;

    let held = log.submit(&signed_frame(&drt, &delegation.keys[1], &[])?);

    assert!(
        matches!(
            held,
            Err(KelRejection::AwaitingEvidence {
                cause: EscrowCause::OutOfOrder,
                awaited: Rejection::OutOfOrder {
                    expected: 1,
                    actual: 2
                },
            })
        ),
        "the event before it is what the rotation waits on first, and the log answered {held:?}"
    );
    assert_eq!(log.state.len(), 1);
    Ok(())
}

#[test]
fn rotation_that_is_not_delegated_is_inadmissible_to_a_delegated_identifiers_log() -> TestOutcome {
    let Delegated {
        delegation,
        delegate,
        mut log,
        dip,
        ..
    } = delegated()?;
    let rot = rotation(RotationSpec {
        subject: &delegate,
        prior: dip.said(),
        sn: 1,
        revealed: &delegation.keys[1],
        next: &delegation.keys[2],
        prior_witnesses: delegation.witnesses.witnesses.clone(),
        removed_witnesses: vec![],
        witness_threshold: 1,
    })?;

    let refused = log.submit(&signed_frame(&rot, &delegation.keys[1], &[])?);

    assert!(
        matches!(
            refused,
            Err(KelRejection::Inadmissible(
                PreVerifiedEventError::DelegatorOnNonDelegatedEvent
            ))
        ),
        "a delegated identifier rotates only with its delegator, and the log answered {refused:?}"
    );
    assert_eq!(log.state.len(), 1);
    Ok(())
}

#[test]
fn resubmitting_a_committed_delegated_inception_decides_nothing_with_or_without_its_anchor()
-> TestOutcome {
    let Delegated {
        delegation,
        mut log,
        dip_frame,
        ..
    } = delegated()?;

    let with_anchor = log.submit_delegated(&dip_frame, delegation.anchor_for(&dip_frame)?)?;
    let without_anchor = log.submit(&dip_frame)?;

    assert_eq!(with_anchor, vec![]);
    assert_eq!(without_anchor, vec![]);
    assert_eq!(log.state.len(), 1);
    Ok(())
}

#[test]
fn resubmitting_a_committed_delegated_rotation_decides_nothing_without_its_anchor() -> TestOutcome {
    let Delegated {
        mut delegation,
        delegate,
        mut log,
        dip,
        ..
    } = delegated()?;
    let drt = delegation.drt(&delegate, &dip, 1, &delegation.keys[2])?;
    let frame = signed_frame(&drt, &delegation.keys[1], &[])?;
    delegation.seal(&drt, &delegate, 1)?;
    log.submit_delegated(&frame, delegation.anchor_for(&frame)?)?;

    let again = log.submit(&frame)?;

    assert_eq!(again, vec![]);
    assert_eq!(log.state.len(), 2);
    Ok(())
}

#[test]
fn sealed_delegated_rotation_supersedes_an_interaction_at_its_sequence_number() -> TestOutcome {
    let Delegated {
        mut delegation,
        delegate,
        mut log,
        dip,
        ..
    } = delegated()?;
    let ixn = interaction(&dip, &delegate, 1, vec![])?;
    log.submit(&signed_frame(&ixn, &delegation.keys[0], &[])?)?;
    let drt = delegation.drt(&delegate, &dip, 1, &delegation.keys[2])?;
    let frame = signed_frame(&drt, &delegation.keys[1], &[])?;
    delegation.seal(&drt, &delegate, 1)?;

    let decided = log.submit_delegated(&frame, delegation.anchor_for(&frame)?)?;

    assert_eq!(
        decided,
        vec![KelLedgerEvent::EventSuperseded(SupersededKelTransition {
            from_sn: SequenceNo::new(1),
            replacement: committed_record(&drt, 1, &frame),
        })]
    );
    assert_eq!(log.state.len(), 2);
    Ok(())
}

#[test]
fn unsealed_delegated_rotation_supersedes_nothing() -> TestOutcome {
    let Delegated {
        delegation,
        delegate,
        mut log,
        dip,
        ..
    } = delegated()?;
    let ixn = interaction(&dip, &delegate, 1, vec![])?;
    let ixn_frame = signed_frame(&ixn, &delegation.keys[0], &[])?;
    log.submit(&ixn_frame)?;
    let drt = delegation.drt(&delegate, &dip, 1, &delegation.keys[2])?;
    let frame = signed_frame(&drt, &delegation.keys[1], &[])?;

    let held = log.submit_delegated(&frame, delegation.anchor_for(&frame)?);

    assert!(
        held_as_unanchored(&held, &DelegationError::SealNotFound),
        "a recovery the delegator has not sealed waits for the seal, and the log answered \
         {held:?}"
    );
    assert_eq!(
        log.state.record_at(SequenceNo::new(1)),
        Some(&committed_record(&ixn, 1, &ixn_frame))
    );
    Ok(())
}

/// A delegated log holding a sealed inception and a sealed rotation, with a second rotation
/// contesting the first.
struct ContestedRotation {
    delegation: Delegation,
    log: WitnessedLog,
    rival: SerializedEvent,
}

fn contested_rotation() -> Result<ContestedRotation, Box<dyn Error>> {
    let Delegated {
        mut delegation,
        delegate,
        mut log,
        dip,
        ..
    } = delegated()?;
    let drt = delegation.drt(&delegate, &dip, 1, &delegation.keys[2])?;
    let frame = signed_frame(&drt, &delegation.keys[1], &[])?;
    delegation.seal(&drt, &delegate, 1)?;
    log.submit_delegated(&frame, delegation.anchor_for(&frame)?)?;
    let rival = delegation.drt(&delegate, &dip, 1, &delegation.keys[0])?;
    Ok(ContestedRotation {
        delegation,
        log,
        rival,
    })
}

#[test]
fn second_delegated_rotation_at_a_committed_position_waits_for_delegation_evidence() -> TestOutcome
{
    let ContestedRotation {
        delegation,
        mut log,
        rival,
    } = contested_rotation()?;
    let frame = signed_frame(&rival, &delegation.keys[1], &[])?;

    let held = log.submit_delegated(&frame, delegation.anchor_for(&frame)?);

    assert!(
        held_as_unanchored(&held, &DelegationError::EvidenceRequired),
        "which delegated rotation stands is the delegator's to decide, and the log answered \
         {held:?}"
    );
    assert_eq!(log.state.len(), 2);
    Ok(())
}

#[test]
fn second_delegated_rotation_the_controller_did_not_sign_is_refused() -> TestOutcome {
    let ContestedRotation {
        delegation,
        mut log,
        rival,
    } = contested_rotation()?;
    let stranger = controller_key(9)?;
    let frame = signed_frame(&rival, &stranger, &[])?;

    let refused = log.submit_delegated(&frame, delegation.anchor_for(&frame)?);

    assert!(
        matches!(
            refused,
            Err(KelRejection::Unauthenticated(VerifyError::Rejected(
                Rejection::MissingSignatures { verified: 0 }
            )))
        ),
        "an unsigned contest waits for nothing, and the log answered {refused:?}"
    );
    assert_eq!(log.state.len(), 2);
    Ok(())
}

#[test]
fn log_without_an_inception_holds_nothing_of_a_delegator() -> TestOutcome {
    let delegation = delegation()?;
    let dip = delegation.dip()?;
    let frame = signed_frame(&dip, &delegation.keys[0], &[])?;
    let never_incepted = delegation.delegate_log(&delegation.delegator);

    let anchor = never_incepted
        .state
        .anchor_for(&pre_verified(&frame, None)?)?;

    assert!(anchor.is_none());
    Ok(())
}

#[test]
fn corrupted_log_anchors_nothing() -> TestOutcome {
    let mut delegation = delegation()?;
    let dip = delegation.dip()?;
    let frame = signed_frame(&dip, &delegation.keys[0], &[])?;
    delegation.seal(&dip, &subject_of(&dip), 0)?;
    let head_frame = signed_frame(&delegation.delegator_head, &delegation.delegator_key, &[])?;
    delegation
        .delegator_log
        .replay(&[KelLedgerEvent::EventCommitted(committed_record(
            &delegation.delegator_head,
            0,
            &head_frame,
        ))]);

    let anchor = delegation
        .delegator_log
        .state
        .anchor_for(&pre_verified(&frame, None)?);

    assert_eq!(
        delegation.delegator_log.state.health(),
        KelLogHealth::Corrupted
    );
    assert!(
        matches!(anchor, Err(KelRejection::LogCorrupted)),
        "a log that failed to replay vouches for no seal, and it answered {anchor:?}"
    );
    Ok(())
}

#[test]
fn replaying_a_delegated_log_keeps_its_delegator() -> TestOutcome {
    let Delegated {
        delegation,
        delegate,
        dip,
        dip_frame,
        ..
    } = delegated()?;
    let mut reopened = delegation.delegate_log(&delegate);

    reopened.replay(&[KelLedgerEvent::EventCommitted(committed_record(
        &dip, 0, &dip_frame,
    ))]);

    assert_eq!(reopened.state.health(), KelLogHealth::Sound);
    assert_eq!(delegator_of(&reopened), Some(delegation.delegator.clone()));
    Ok(())
}

#[test]
fn sealed_delegated_rotation_supersedes_earlier_sealed_delegated_rotation_and_outranks_replay()
-> TestOutcome {
    // Rule B1: later delegating event supersedes earlier delegating event.
    let Delegated {
        mut delegation,
        delegate,
        mut log,
        dip,
        ..
    } = delegated()?;
    let incumbent_drt = delegation.drt(&delegate, &dip, 1, &delegation.keys[2])?;
    let incumbent_frame = signed_frame(&incumbent_drt, &delegation.keys[1], &[])?;
    delegation.seal(&incumbent_drt, &delegate, 1)?;
    log.submit_delegated(&incumbent_frame, delegation.anchor_for(&incumbent_frame)?)?;

    let challenger_drt = delegation.drt(&delegate, &dip, 1, &delegation.keys[0])?;
    let challenger_frame = signed_frame(&challenger_drt, &delegation.keys[1], &[])?;
    delegation.seal(&challenger_drt, &delegate, 1)?;

    let verifier = selo_verify::Verifier::new(selo_verify::VerificationPolicy::standard());
    let incumbent_parsed = verifier.parse_event_frame(incumbent_frame.shared().clone())?;
    let contest_anchor = delegation.delegator_log.state.anchor_for_contest(
        &pre_verified(&challenger_frame, Some(&delegation.delegator))?,
        Some(incumbent_parsed.event()),
    )?;
    let decided = log.submit_delegated(&challenger_frame, contest_anchor)?;
    assert_eq!(
        decided,
        vec![KelLedgerEvent::EventSuperseded(SupersededKelTransition {
            from_sn: SequenceNo::new(1),
            replacement: committed_record(&challenger_drt, 1, &challenger_frame),
        })]
    );

    // Rule B2: same delegating event sealing [incumbent, challenger] -> later seal supersedes
    // and replaying the earlier-indexed seal returns RecoveryOutranked (Yields).
    let Delegated {
        mut delegation,
        delegate,
        mut log,
        dip,
        ..
    } = delegated()?;
    let inc = delegation.drt(&delegate, &dip, 1, &delegation.keys[2])?;
    let inc_frame = signed_frame(&inc, &delegation.keys[1], &[])?;
    let chal = delegation.drt(&delegate, &dip, 1, &delegation.keys[0])?;
    let chal_frame = signed_frame(&chal, &delegation.keys[1], &[])?;
    delegation.anchor(vec![
        event_seal(&inc, &delegate, 1),
        event_seal(&chal, &delegate, 1),
    ])?;
    log.submit_delegated(&inc_frame, delegation.anchor_for(&inc_frame)?)?;

    let inc_parsed = verifier.parse_event_frame(inc_frame.shared().clone())?;
    let b2_anchor = delegation.delegator_log.state.anchor_for_contest(
        &pre_verified(&chal_frame, Some(&delegation.delegator))?,
        Some(inc_parsed.event()),
    )?;
    let b2_decided = log.submit_delegated(&chal_frame, b2_anchor)?;
    assert_eq!(
        b2_decided,
        vec![KelLedgerEvent::EventSuperseded(SupersededKelTransition {
            from_sn: SequenceNo::new(1),
            replacement: committed_record(&chal, 1, &chal_frame),
        })]
    );

    let chal_parsed = verifier.parse_event_frame(chal_frame.shared().clone())?;
    let replay_anchor = delegation.delegator_log.state.anchor_for_contest(
        &pre_verified(&inc_frame, Some(&delegation.delegator))?,
        Some(chal_parsed.event()),
    )?;
    let outranked = log.submit_delegated(&inc_frame, replay_anchor);
    assert!(
        matches!(outranked, Err(KelRejection::RecoveryOutranked { sn, .. }) if sn == SequenceNo::new(1)),
        "expected RecoveryOutranked for Rule B2 superseded drt, got {outranked:?}"
    );
    Ok(())
}

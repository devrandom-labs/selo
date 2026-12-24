//! The witness's signature over an event its hosted log holds: a receipt is signed only from
//! a proof, verifies under the witness's key at the witness's place, and never leaves the
//! signer unverified.

mod kel_fixtures;

use std::convert::Infallible;
use std::error::Error;
use std::future::Future;
use std::num::NonZeroU32;
use std::time::Duration;

use bombay::actors::external::{Outcome, Service};
use bombay::behavior::OwnedItem;
use bombay::durable::{ConfiguredStore, Entities, StoreConfig};
use bombay::{App, HostedAggregate, RunningApp};
use cesr::core::primitives::{Cigar, Siger};
use cesr::crypto::{SignatureError, VerificationError};
use kel_fixtures::{
    WitnessKey, WitnessSet, controller_key, inception, interaction, signed_frame, subject_of,
    witness_key, witness_pair,
};
use keri_codec::SerializedEvent;
use keri_events::VerifyingKey;
use mnesis_inmemory::InMemoryStore;
use mnesis_store::Store;
use selo_actors::{
    CommitKelEvent, CommittedKelProof, CustodyWitnessSigner, KelCborCodec, KelCommitGate,
    KelCommitUncertainty, KelEntity, KelEventLimit, ReceiptCoordinate, SignWitnessReceipt,
    SignedWitnessReceipt, SoftwareWitnessSigner, WitnessAdmissionPolicy, WitnessCommitTerms,
    WitnessSigningRefusal,
};
use selo_bombay::SeloIdentityError;
use selo_core::{
    CesrFrame, ControllerAid, CustodyError, EventSaid, KeyAlgorithm, SecretSeed, SequenceNo,
    Signer, SoftwareKeyPair,
};
use selo_verify::{VerificationPolicy, VerifiedReceipt, Verifier};
use tokio::time::timeout;

type TestOutcome = Result<(), Box<dyn Error>>;

type KelApp = RunningApp<
    (HostedAggregate<KelEntity, InMemoryStore, KelCborCodec>, ()),
    ConfiguredStore<InMemoryStore, KelCborCodec>,
>;

type Gate = KelCommitGate<Entities<KelEntity, InMemoryStore, KelCborCodec>>;

type Signed = Outcome<SignWitnessReceipt, Infallible>;

async fn within<Work: Future>(work: Work) -> Result<Work::Output, Box<dyn Error>> {
    Ok(timeout(Duration::from_secs(10), work).await?)
}

async fn started() -> Result<KelApp, Box<dyn Error>> {
    let store = Store::new(InMemoryStore::new());
    let config = StoreConfig::new(store).codec(KelCborCodec::default());
    Ok(within(App::new().store(config).actor(KelEntity).start()).await??)
}

/// Run `operation` on `backend`, the one way an actor's interpreter runs it.
async fn settle<Backend, Operation, Uncertainty>(
    backend: &mut Backend,
    operation: Operation,
) -> Result<Outcome<Operation, Uncertainty>, Box<dyn Error>>
where
    Backend: Service<Operation, Uncertainty>,
    Operation: OwnedItem,
{
    within(Backend::run(backend.prepare(), operation)).await
}

/// The proof `witness` gets for committing `frame` to the log of `subject` under `admission`.
async fn committed(
    app: &KelApp,
    witness: &WitnessKey,
    admission: WitnessAdmissionPolicy,
    subject: &ControllerAid,
    frame: &CesrFrame,
) -> Result<CommittedKelProof, Box<dyn Error>> {
    let mut gate: Gate = KelCommitGate::new(
        app.entities::<KelEntity, _>(),
        WitnessCommitTerms {
            witness: witness.aid.clone(),
            admission,
            event_limit: KelEventLimit::new(NonZeroU32::MAX),
        },
    );
    let asked = CommitKelEvent {
        subject: subject.clone(),
        frame: frame.clone(),
    };
    let settled: Outcome<CommitKelEvent, KelCommitUncertainty> = settle(&mut gate, asked).await?;
    match settled {
        Outcome::Completed(proof) => Ok(proof),
        Outcome::Rejected { reason, .. } => {
            Err(format!("the event must commit, and was refused: {reason:?}").into())
        }
        Outcome::Uncertain { reason, .. } => {
            Err(format!("the event must commit, and is uncertain: {reason:?}").into())
        }
    }
}

fn receipt(signed: Signed) -> Result<SignedWitnessReceipt, Box<dyn Error>> {
    match signed {
        Outcome::Completed(receipt) => Ok(receipt),
        Outcome::Rejected { reason, .. } => {
            Err(format!("the receipt must be signed, and was refused: {reason:?}").into())
        }
        Outcome::Uncertain { reason, .. } => match reason {},
    }
}

/// A refused signing: the operation handed back with its proof, and why it was refused.
struct Refused {
    operation: SignWitnessReceipt,
    reason: WitnessSigningRefusal,
}

fn refused(signed: Signed) -> Result<Refused, Box<dyn Error>> {
    match signed {
        Outcome::Rejected { operation, reason } => Ok(Refused { operation, reason }),
        Outcome::Completed(receipt) => {
            Err(format!("the signing must be refused, and answered {receipt:?}").into())
        }
        Outcome::Uncertain { reason, .. } => match reason {},
    }
}

fn coordinate_of(subject: &ControllerAid, event: &SerializedEvent, sn: u128) -> ReceiptCoordinate {
    ReceiptCoordinate {
        subject: subject.clone(),
        sn: SequenceNo::new(sn),
        event_said: EventSaid::new(event.said().clone()),
    }
}

/// The counter of the one signature group `receipt` attaches: the four characters after the
/// receipt body and the counter that opens its attachments.
fn signature_group(receipt: &CesrFrame) -> Result<&str, Box<dyn Error>> {
    let wire = receipt.as_bytes();
    let body_end = wire
        .iter()
        .position(|byte| *byte == b'}')
        .ok_or("the receipt has no body")?;
    let group_start = body_end
        .checked_add(5)
        .ok_or("the receipt body is too long")?;
    let group_end = group_start
        .checked_add(4)
        .ok_or("the receipt is too long")?;
    let counter = wire
        .get(group_start..group_end)
        .ok_or("the receipt attaches no signature group")?;
    Ok(std::str::from_utf8(counter)?)
}

/// `receipt` checked as a detached receipt of the event at `sn` of `receipted_log`, whose
/// frames each carry enough receipts for the log to verify.
fn verified_receipt_at(
    receipted_log: &[&CesrFrame],
    sn: u128,
    receipt: &CesrFrame,
) -> Result<VerifiedReceipt, Box<dyn Error>> {
    let verifier = Verifier::new(VerificationPolicy::standard());
    let stream = receipted_log
        .iter()
        .flat_map(|frame| frame.as_bytes().iter().copied())
        .collect::<Vec<u8>>();
    let log = verifier.verify_kel_stream(&stream)?;
    let event = log
        .event_at(sn)
        .ok_or("the verified log holds no event at the receipted position")?;
    Ok(verifier.verify_detached_receipt(event, receipt.shared())?)
}

/// `receipt` checked as a detached receipt of the inception that `receipted_inception`
/// carries with enough receipts to stand as a verified log.
fn verified_receipt(
    receipted_inception: &CesrFrame,
    receipt: &CesrFrame,
) -> Result<VerifiedReceipt, Box<dyn Error>> {
    verified_receipt_at(&[receipted_inception], 0, receipt)
}

/// An inception naming two witnesses, of which one must receipt, as each of them first sees
/// it and as a verifier holds it once the first witness receipted it.
struct Witnessed {
    subject: ControllerAid,
    icp: SerializedEvent,
    first_seen: CesrFrame,
    receipted: CesrFrame,
}

fn witnessed(first: &WitnessKey, second: &WitnessKey) -> Result<Witnessed, Box<dyn Error>> {
    let (current, next) = (controller_key(1)?, controller_key(2)?);
    let icp = inception(&current, &next, WitnessSet::of(&[first, second], 1))?;
    Ok(Witnessed {
        subject: subject_of(&icp),
        first_seen: signed_frame(&icp, &current, &[])?,
        receipted: signed_frame(&icp, &current, &[first.receipt(&icp, 0)?])?,
        icp,
    })
}

#[tokio::test]
async fn named_witness_signs_a_receipt_that_verifies_at_its_place_in_the_witness_set() -> TestOutcome
{
    let (first, second) = (witness_key(40)?, witness_key(41)?);
    let event = witnessed(&first, &second)?;
    let app = started().await?;
    let proof = committed(
        &app,
        &second,
        WitnessAdmissionPolicy::DesignatedWitnessOnly,
        &event.subject,
        &event.first_seen,
    )
    .await?;
    let mut signer = SoftwareWitnessSigner::new(witness_pair(41)?)?;

    let answer = receipt(settle(&mut signer, SignWitnessReceipt { proof }).await?)?;

    assert_eq!(signer.witness(), &second.aid);
    assert_eq!(
        answer.coordinate,
        coordinate_of(&event.subject, &event.icp, 0)
    );
    assert_eq!(signature_group(&answer.receipt)?, "-BAB");
    let verified = verified_receipt(&event.receipted, &answer.receipt)?;
    assert_eq!(verified.witness_aids(), [second.prefix()]);
    assert_eq!(verified.non_witness_endorsers(), []);
    within(app.shutdown()).await??;
    Ok(())
}

#[tokio::test]
async fn receipt_of_a_later_event_names_that_events_position_and_digest() -> TestOutcome {
    let (first, second) = (witness_key(40)?, witness_key(41)?);
    let event = witnessed(&first, &second)?;
    let current = controller_key(1)?;
    let ixn = interaction(&event.icp, &event.subject, 1, Vec::new())?;
    let receipted_ixn = signed_frame(&ixn, &current, &[first.receipt(&ixn, 0)?])?;
    let app = started().await?;
    let admission = WitnessAdmissionPolicy::DesignatedWitnessOnly;
    committed(&app, &second, admission, &event.subject, &event.first_seen).await?;
    let first_seen_ixn = signed_frame(&ixn, &current, &[])?;
    let proof = committed(&app, &second, admission, &event.subject, &first_seen_ixn).await?;
    let mut signer = SoftwareWitnessSigner::new(witness_pair(41)?)?;

    let answer = receipt(settle(&mut signer, SignWitnessReceipt { proof }).await?)?;

    assert_eq!(answer.coordinate, coordinate_of(&event.subject, &ixn, 1));
    let verified = verified_receipt_at(&[&event.receipted, &receipted_ixn], 1, &answer.receipt)?;
    assert_eq!(verified.coordinate().sn().value(), 1);
    assert_eq!(verified.coordinate().said(), ixn.said());
    assert_eq!(verified.coordinate().aid(), event.subject.as_identifier());
    assert_eq!(verified.witness_aids(), [second.prefix()]);
    within(app.shutdown()).await??;
    Ok(())
}

#[tokio::test]
async fn witness_the_event_does_not_name_signs_a_receipt_that_verifies_as_an_endorsement()
-> TestOutcome {
    let (first, second, outsider) = (witness_key(40)?, witness_key(41)?, witness_key(42)?);
    let event = witnessed(&first, &second)?;
    let app = started().await?;
    let proof = committed(
        &app,
        &outsider,
        WitnessAdmissionPolicy::AcceptAnyValidEvent,
        &event.subject,
        &event.receipted,
    )
    .await?;
    let mut signer = SoftwareWitnessSigner::new(witness_pair(42)?)?;

    let answer = receipt(settle(&mut signer, SignWitnessReceipt { proof }).await?)?;

    assert_eq!(
        answer.coordinate,
        coordinate_of(&event.subject, &event.icp, 0)
    );
    assert_eq!(signature_group(&answer.receipt)?, "-CAB");
    let verified = verified_receipt(&event.receipted, &answer.receipt)?;
    assert_eq!(verified.witness_aids(), []);
    assert_eq!(verified.non_witness_endorsers(), [outsider.prefix()]);
    within(app.shutdown()).await??;
    Ok(())
}

#[tokio::test]
async fn witness_at_place_64_signs_a_receipt_that_verifies_there() -> TestOutcome {
    let (current, next) = (controller_key(1)?, controller_key(2)?);
    let witnesses = (100..=164)
        .map(witness_key)
        .collect::<Result<Vec<WitnessKey>, _>>()?;
    let named: Vec<&WitnessKey> = witnesses.iter().collect();
    let (first, last) = (
        named.first().ok_or("no first witness")?,
        named.last().ok_or("no last witness")?,
    );
    let icp = inception(&current, &next, WitnessSet::of(&named, 1))?;
    let subject = subject_of(&icp);
    let receipted = signed_frame(&icp, &current, &[first.receipt(&icp, 0)?])?;
    let app = started().await?;
    let proof = committed(
        &app,
        last,
        WitnessAdmissionPolicy::DesignatedWitnessOnly,
        &subject,
        &signed_frame(&icp, &current, &[])?,
    )
    .await?;
    let mut signer = SoftwareWitnessSigner::new(witness_pair(164)?)?;

    let answer = receipt(settle(&mut signer, SignWitnessReceipt { proof }).await?)?;

    assert_eq!(named.len(), 65);
    assert_eq!(signature_group(&answer.receipt)?, "-BAB");
    let verified = verified_receipt(&receipted, &answer.receipt)?;
    assert_eq!(verified.witness_aids(), [last.prefix()]);
    within(app.shutdown()).await??;
    Ok(())
}

#[test]
fn key_that_can_rotate_is_refused_as_a_witness_key() -> TestOutcome {
    let mut seed = [7; 32];
    let rotating =
        SoftwareKeyPair::from_seed(KeyAlgorithm::Ed25519, SecretSeed::from_bytes(&mut seed)?)?;

    let refused = SoftwareWitnessSigner::new(rotating);

    assert!(
        matches!(refused, Err(SeloIdentityError::UnsupportedInfraKey)),
        "a witness is named by its key, and the signer answered {refused:?}"
    );
    Ok(())
}

#[tokio::test]
async fn proof_made_for_another_witness_is_refused_and_handed_back_intact() -> TestOutcome {
    let (first, second) = (witness_key(40)?, witness_key(41)?);
    let event = witnessed(&first, &second)?;
    let app = started().await?;
    let proof = committed(
        &app,
        &first,
        WitnessAdmissionPolicy::DesignatedWitnessOnly,
        &event.subject,
        &event.first_seen,
    )
    .await?;
    let mut other_signer = SoftwareWitnessSigner::new(witness_pair(41)?)?;
    let mut own_signer = SoftwareWitnessSigner::new(witness_pair(40)?)?;

    let refusal = refused(settle(&mut other_signer, SignWitnessReceipt { proof }).await?)?;
    let answer = receipt(settle(&mut own_signer, refusal.operation).await?)?;

    assert!(
        matches!(
            &refusal.reason,
            WitnessSigningRefusal::OtherWitness { proved_for } if *proved_for == first.aid
        ),
        "the proof is for the first witness, and the signer answered {:?}",
        refusal.reason
    );
    let verified = verified_receipt(&event.receipted, &answer.receipt)?;
    assert_eq!(verified.witness_aids(), [first.prefix()]);
    within(app.shutdown()).await??;
    Ok(())
}

/// How a scripted key custody answers a signing.
#[derive(Clone, Copy)]
enum ScriptedSigning {
    /// It fails.
    Fails,
    /// It signs with another key than the one it names.
    SignsWithAnotherKey,
    /// It signs at the place after the one asked for.
    SignsAtTheNextPlace,
}

/// A key custody that names the key of `named` and signs as scripted.
struct ScriptedCustody {
    named: SoftwareKeyPair,
    other: SoftwareKeyPair,
    signing: ScriptedSigning,
}

impl ScriptedCustody {
    fn naming(seed_byte: u8, signing: ScriptedSigning) -> Result<Self, Box<dyn Error>> {
        Ok(Self {
            named: witness_pair(seed_byte)?,
            other: witness_pair(99)?,
            signing,
        })
    }
}

impl Signer for ScriptedCustody {
    type Error = CustodyError;

    fn current_verifying_key(&self) -> Result<VerifyingKey<'static>, Self::Error> {
        self.named.current_verifying_key()
    }

    fn sign_indexed(
        &self,
        payload: &[u8],
        index: u32,
        ondex: Option<u32>,
    ) -> Result<Siger<'static>, Self::Error> {
        match self.signing {
            ScriptedSigning::Fails => Err(CustodyError::ActiveKeyUnavailable),
            ScriptedSigning::SignsWithAnotherKey => self.other.sign_indexed(payload, index, ondex),
            ScriptedSigning::SignsAtTheNextPlace => self.named.sign_indexed(payload, 1, ondex),
        }
    }

    fn sign_unindexed(&self, payload: &[u8]) -> Result<Cigar<'static>, Self::Error> {
        match self.signing {
            ScriptedSigning::Fails => Err(CustodyError::ActiveKeyUnavailable),
            ScriptedSigning::SignsWithAnotherKey | ScriptedSigning::SignsAtTheNextPlace => {
                self.other.sign_unindexed(payload)
            }
        }
    }
}

/// What a signer over a custody that signs as `signing` answers the first of two named
/// witnesses with, for the event it committed.
async fn refusal_of_named_witness(signing: ScriptedSigning) -> Result<Refused, Box<dyn Error>> {
    let (first, second) = (witness_key(40)?, witness_key(41)?);
    let event = witnessed(&first, &second)?;
    let app = started().await?;
    let proof = committed(
        &app,
        &first,
        WitnessAdmissionPolicy::DesignatedWitnessOnly,
        &event.subject,
        &event.first_seen,
    )
    .await?;
    let mut signer = CustodyWitnessSigner::new(ScriptedCustody::naming(40, signing)?)?;
    let refusal = refused(settle(&mut signer, SignWitnessReceipt { proof }).await?)?;
    within(app.shutdown()).await??;
    Ok(refusal)
}

/// What a signer over a custody that signs as `signing` answers a witness the event does
/// not name with, for the event it committed.
async fn refusal_of_unnamed_witness(signing: ScriptedSigning) -> Result<Refused, Box<dyn Error>> {
    let (first, second, outsider) = (witness_key(40)?, witness_key(41)?, witness_key(42)?);
    let event = witnessed(&first, &second)?;
    let app = started().await?;
    let proof = committed(
        &app,
        &outsider,
        WitnessAdmissionPolicy::AcceptAnyValidEvent,
        &event.subject,
        &event.receipted,
    )
    .await?;
    let mut signer = CustodyWitnessSigner::new(ScriptedCustody::naming(42, signing)?)?;
    let refusal = refused(settle(&mut signer, SignWitnessReceipt { proof }).await?)?;
    within(app.shutdown()).await??;
    Ok(refusal)
}

fn custody_unavailable(reason: &WitnessSigningRefusal) -> bool {
    let WitnessSigningRefusal::Custody(fault) = reason else {
        return false;
    };
    matches!(
        fault
            .source()
            .and_then(|cause| cause.downcast_ref::<CustodyError>()),
        Some(CustodyError::ActiveKeyUnavailable)
    )
}

const fn signature_invalid(reason: &WitnessSigningRefusal) -> bool {
    matches!(
        reason,
        WitnessSigningRefusal::UnverifiedSignature(VerificationError::Signature(
            SignatureError::Invalid
        ))
    )
}

#[tokio::test]
async fn custody_that_fails_refuses_the_receipt_of_a_named_witness() -> TestOutcome {
    let refusal = Box::pin(refusal_of_named_witness(ScriptedSigning::Fails)).await?;

    assert!(
        custody_unavailable(&refusal.reason),
        "the custody failed, and the signer answered {:?}",
        refusal.reason
    );
    assert_eq!(refusal.operation.proof.witness_index(), Some(0));
    Ok(())
}

#[tokio::test]
async fn custody_that_fails_refuses_the_receipt_of_an_unnamed_witness() -> TestOutcome {
    let refusal = Box::pin(refusal_of_unnamed_witness(ScriptedSigning::Fails)).await?;

    assert!(
        custody_unavailable(&refusal.reason),
        "the custody failed, and the signer answered {:?}",
        refusal.reason
    );
    Ok(())
}

#[tokio::test]
async fn indexed_signature_by_another_key_never_leaves_the_signer() -> TestOutcome {
    let refusal = Box::pin(refusal_of_named_witness(
        ScriptedSigning::SignsWithAnotherKey,
    ))
    .await?;

    assert!(
        signature_invalid(&refusal.reason),
        "another key signed, and the signer answered {:?}",
        refusal.reason
    );
    Ok(())
}

#[tokio::test]
async fn unindexed_signature_by_another_key_never_leaves_the_signer() -> TestOutcome {
    let refusal = Box::pin(refusal_of_unnamed_witness(
        ScriptedSigning::SignsWithAnotherKey,
    ))
    .await?;

    assert!(
        signature_invalid(&refusal.reason),
        "another key signed, and the signer answered {:?}",
        refusal.reason
    );
    Ok(())
}

#[tokio::test]
async fn signature_at_another_place_than_the_witnesss_never_leaves_the_signer() -> TestOutcome {
    let refusal = Box::pin(refusal_of_named_witness(
        ScriptedSigning::SignsAtTheNextPlace,
    ))
    .await?;

    assert!(
        matches!(
            refusal.reason,
            WitnessSigningRefusal::MisplacedSignature {
                place: 0,
                signed: 1
            }
        ),
        "the custody signed at the next place, and the signer answered {:?}",
        refusal.reason
    );
    Ok(())
}

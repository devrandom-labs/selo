use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use bytes::Bytes;
use futures::TryStreamExt;
use futures::executor::block_on;
use keri_codec::EventMessage;
use keri_events::Identifier;
use mnesis::Version;
use mnesis_fjall::FjallStore;
use mnesis_inmemory::InMemoryStore;
use mnesis_store::RawEventStore;
use mnesis_store::envelope::{PendingBatch, pending_envelope};
use selo_kel::{
    CommandId, DeliveryError, DeliveryOutcome, PrepareRotationError, PrepareWorkflowError,
    PreparedRotation, PromotionFailure, PromotionIntent, PromotionSink, ReceiveOutcome,
    RotationError, RotationPreparer, RotationRequest, accept_candidate, acceptance_streams,
    deliver_intent, prepare_rotation, promote_rotation, receipt_stream, submit_rotation,
};
use selo_naming::Aid;

fn issuer_aid() -> Result<Aid, Box<dyn std::error::Error>> {
    let (message, _) = EventMessage::parse(include_bytes!("corpus/issuer-icp.cesr"))?;
    Ok(Aid::new(match message.event().prefix() {
        Identifier::Basic(prefix) => prefix.to_qb64(),
        Identifier::SelfAddressing(said) => said.to_qb64(),
    })?)
}

#[test]
fn outbox_without_the_matching_committed_rotation_marker_cannot_promote()
-> Result<(), Box<dyn std::error::Error>> {
    block_on(async {
        let source = InMemoryStore::new();
        let aid = issuer_aid()?;
        let command = CommandId::new([0xF3; 16]);
        accept_candidate(
            &source,
            aid.clone(),
            CommandId::new([0xF4; 16]),
            include_bytes!("corpus/issuer-icp.cesr").to_vec(),
            b"incept".to_vec(),
        )
        .await?;
        submit_rotation(
            &source,
            aid.clone(),
            command,
            PreparedRotation::new(
                include_bytes!("corpus/issuer-rot.cesr").to_vec(),
                vec![0x77; 16],
            )?,
        )
        .await?;
        let (_, _, outbox) = acceptance_streams(&aid, command);
        let rows: Vec<_> = source
            .read_stream(&outbox, Version::INITIAL)
            .await?
            .try_collect()
            .await?;
        assert_eq!(rows.len(), 1);
        let forged = InMemoryStore::new();
        let envelope = pending_envelope(Version::INITIAL)
            .event_type("selo.intent.pending")
            .payload(Bytes::copy_from_slice(rows[0].payload()))
            .build()?;
        forged
            .append(&outbox, None, PendingBatch::of(&envelope))
            .await?;
        let device = Device::new(true);
        let result = promote_rotation(&forged, command, &device).await;
        assert!(matches!(
            result,
            Err(DeliveryError::Sink(PromotionFailure::InvalidClaim))
        ));
        assert!(device.promotions()?.is_empty());
        let forged_receipt = deliver_intent(&forged, command, |_, _| async {
            Ok::<_, Denied>(b"forged-acknowledgement".to_vec())
        })
        .await?;
        assert!(matches!(forged_receipt, DeliveryOutcome::Recorded(_)));
        let bypass = promote_rotation(&forged, command, &device).await;
        assert!(matches!(
            bypass,
            Err(DeliveryError::Sink(PromotionFailure::InvalidClaim))
        ));
        assert!(device.promotions()?.is_empty());
        Ok(())
    })
}

#[test]
fn rejected_or_misaddressed_rotation_cannot_promote_a_device()
-> Result<(), Box<dyn std::error::Error>> {
    block_on(async {
        let store = InMemoryStore::new();
        let aid = issuer_aid()?;
        let command = CommandId::new([0xF2; 16]);
        let wrong_kind = PreparedRotation::new(
            include_bytes!("corpus/issuer-icp.cesr").to_vec(),
            vec![0x77; 16],
        );
        assert!(matches!(wrong_kind, Err(PrepareRotationError::WrongKind)));
        let prepared = PreparedRotation::new(
            include_bytes!("corpus/issuer-rot.cesr").to_vec(),
            vec![0x77; 16],
        )?;
        let addressed_elsewhere = Aid::new(format!("A{}", &aid.as_str()[1..]))?;
        let wrong_aid = submit_rotation(&store, addressed_elsewhere, command, prepared).await;
        assert!(matches!(wrong_aid, Err(RotationError::WrongAid)));
        let (_, marker, outbox) = acceptance_streams(&aid, command);
        for key in [marker, outbox] {
            let rows: Vec<_> = store
                .read_stream(&key, Version::INITIAL)
                .await?
                .try_collect()
                .await?;
            assert!(rows.is_empty());
        }
        let valid_shape = PreparedRotation::new(
            include_bytes!("corpus/issuer-rot.cesr").to_vec(),
            vec![0x77; 16],
        )?;
        let missing_prior = submit_rotation(&store, aid.clone(), command, valid_shape).await;
        assert!(matches!(missing_prior, Err(RotationError::Receive(_))));
        let device = Device::new(true);
        assert!(promote_rotation(&store, command, &device).await.is_err());
        assert!(device.promotions()?.is_empty());
        Ok(())
    })
}

#[derive(Debug, thiserror::Error)]
#[error("device has not approved this exact rotation")]
struct Denied;

struct Device {
    approved: Mutex<bool>,
    promoted: Mutex<Vec<CommandId>>,
}

struct SignerDevice {
    approved: Mutex<bool>,
}

struct StaleSigner;

impl RotationPreparer for StaleSigner {
    type Error = Denied;

    async fn prepare(&self, _request: RotationRequest) -> Result<PreparedRotation, Self::Error> {
        PreparedRotation::new(
            include_bytes!("corpus/issuer-rot.cesr").to_vec(),
            vec![0x77; 16],
        )
        .map_err(|_| Denied)
    }
}

impl RotationPreparer for SignerDevice {
    type Error = Denied;

    async fn prepare(&self, request: RotationRequest) -> Result<PreparedRotation, Self::Error> {
        if !*self.approved.lock().map_err(|_| Denied)?
            || request.aid().as_str() != "ECltvnQDY1L-6_eyUXErNh5GGao2Sv3zKgsqwUhs9mDj"
            || request.prior_said().as_str() != "ECltvnQDY1L-6_eyUXErNh5GGao2Sv3zKgsqwUhs9mDj"
            || request.next_sn() != 1
        {
            return Err(Denied);
        }
        PreparedRotation::new(
            include_bytes!("corpus/issuer-rot.cesr").to_vec(),
            vec![0x77; 16],
        )
        .map_err(|_| Denied)
    }
}

#[test]
fn remote_preparer_sees_only_the_accepted_head_and_cannot_sign_without_approval()
-> Result<(), Box<dyn std::error::Error>> {
    block_on(async {
        let store = InMemoryStore::new();
        let aid = issuer_aid()?;
        accept_candidate(
            &store,
            aid.clone(),
            CommandId::new([0xF5; 16]),
            include_bytes!("corpus/issuer-icp.cesr").to_vec(),
            b"incept".to_vec(),
        )
        .await?;
        let signer = SignerDevice {
            approved: Mutex::new(false),
        };
        let command = CommandId::new([0xF6; 16]);
        let denied = prepare_rotation(&store, aid.clone(), command, &signer).await;
        assert!(matches!(denied, Err(PrepareWorkflowError::Device(_))));
        let (_, marker, outbox) = acceptance_streams(&aid, command);
        for key in [marker, outbox] {
            let rows: Vec<_> = store
                .read_stream(&key, Version::INITIAL)
                .await?
                .try_collect()
                .await?;
            assert!(rows.is_empty());
        }
        *signer.approved.lock().map_err(|_| "signer lock poisoned")? = true;
        let prepared = prepare_rotation(&store, aid.clone(), command, &signer).await?;
        assert_eq!(prepared.aid(), &aid);
        assert_eq!(prepared.next_sn(), 1);
        drop(prepared);
        let (_, marker, outbox) = acceptance_streams(&aid, command);
        for key in [marker, outbox] {
            let rows: Vec<_> = store
                .read_stream(&key, Version::INITIAL)
                .await?
                .try_collect()
                .await?;
            assert!(rows.is_empty());
        }
        let prepared = prepare_rotation(&store, aid.clone(), command, &signer).await?;
        let accepted = submit_rotation(&store, aid.clone(), command, prepared).await?;
        assert!(matches!(accepted, ReceiveOutcome::Committed(_)));
        let stale_frame = prepare_rotation(
            &store,
            aid.clone(),
            CommandId::new([0xF8; 16]),
            &StaleSigner,
        )
        .await;
        assert!(matches!(
            stale_frame,
            Err(PrepareWorkflowError::MismatchedPrepared)
        ));
        let stale = prepare_rotation(&store, aid, CommandId::new([0xF7; 16]), &signer).await;
        assert!(matches!(stale, Err(PrepareWorkflowError::Device(_))));
        Ok(())
    })
}

impl Device {
    fn new(approved: bool) -> Self {
        Self {
            approved: Mutex::new(approved),
            promoted: Mutex::new(Vec::new()),
        }
    }

    fn approvals(&self, approved: bool) -> Result<(), Box<dyn std::error::Error>> {
        *self.approved.lock().map_err(|_| "device lock poisoned")? = approved;
        Ok(())
    }

    fn promotions(&self) -> Result<Vec<CommandId>, Box<dyn std::error::Error>> {
        Ok(self
            .promoted
            .lock()
            .map_err(|_| "device lock poisoned")?
            .clone())
    }
}

impl PromotionSink for Device {
    type Error = Denied;

    async fn promote(
        &self,
        command: CommandId,
        intent: PromotionIntent,
    ) -> Result<Vec<u8>, Self::Error> {
        if !*self.approved.lock().map_err(|_| Denied)?
            || intent.ticket() != [0x77; 16]
            || intent.aid().as_str() != "ECltvnQDY1L-6_eyUXErNh5GGao2Sv3zKgsqwUhs9mDj"
            || intent.said().as_str() != "EO0J6ONpqpoCP1kO8DH4bkadBAZ_TGxZzN0-8HF0Wt5g"
        {
            return Err(Denied);
        }
        let mut promoted = self.promoted.lock().map_err(|_| Denied)?;
        if !promoted.contains(&command) {
            promoted.push(command);
        }
        Ok(b"device-promoted".to_vec())
    }
}

struct LostAcknowledgementDevice {
    inner: Device,
    lose_first_reply: AtomicBool,
    calls: AtomicUsize,
}

impl PromotionSink for LostAcknowledgementDevice {
    type Error = Denied;

    async fn promote(
        &self,
        command: CommandId,
        intent: PromotionIntent,
    ) -> Result<Vec<u8>, Self::Error> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let acknowledgement = self.inner.promote(command, intent).await?;
        if self.lose_first_reply.swap(false, Ordering::SeqCst) {
            return Err(Denied);
        }
        Ok(acknowledgement)
    }
}

#[test]
fn lost_device_acknowledgement_retries_one_promotion_after_store_restart()
-> Result<(), Box<dyn std::error::Error>> {
    block_on(async {
        let directory = tempfile::tempdir()?;
        let aid = issuer_aid()?;
        let command = CommandId::new([0xF8; 16]);
        let device = LostAcknowledgementDevice {
            inner: Device::new(true),
            lose_first_reply: AtomicBool::new(true),
            calls: AtomicUsize::new(0),
        };
        {
            let store = FjallStore::builder(directory.path()).open()?;
            accept_candidate(
                &store,
                aid.clone(),
                CommandId::new([0xF9; 16]),
                include_bytes!("corpus/issuer-icp.cesr").to_vec(),
                b"inception".to_vec(),
            )
            .await?;
            let prepared = PreparedRotation::new(
                include_bytes!("corpus/issuer-rot.cesr").to_vec(),
                vec![0x77; 16],
            )?;
            submit_rotation(&store, aid, command, prepared).await?;
            let lost = promote_rotation(&store, command, &device).await;
            assert!(matches!(
                lost,
                Err(DeliveryError::Sink(PromotionFailure::Device(_)))
            ));
            assert_eq!(device.inner.promotions()?, vec![command]);
            let receipts: Vec<_> = store
                .read_stream(&receipt_stream(command), Version::INITIAL)
                .await?
                .try_collect()
                .await?;
            assert!(receipts.is_empty());
        }
        {
            let store = FjallStore::builder(directory.path()).open()?;
            assert!(matches!(
                promote_rotation(&store, command, &device).await?,
                DeliveryOutcome::Recorded(_)
            ));
            assert!(matches!(
                promote_rotation(&store, command, &device).await?,
                DeliveryOutcome::PreviouslyRecorded
            ));
            assert_eq!(device.inner.promotions()?, vec![command]);
            assert_eq!(device.calls.load(Ordering::SeqCst), 2);
            let receipts: Vec<_> = store
                .read_stream(&receipt_stream(command), Version::INITIAL)
                .await?
                .try_collect()
                .await?;
            assert_eq!(receipts.len(), 1);
            let (_, _, outbox) = acceptance_streams(&issuer_aid()?, command);
            let intents: Vec<_> = store
                .read_stream(&outbox, Version::INITIAL)
                .await?
                .try_collect()
                .await?;
            assert_eq!(intents.len(), 1);
            let mut expected_receipt = blake3::hash(intents[0].payload()).as_bytes().to_vec();
            expected_receipt.extend_from_slice(b"device-promoted");
            assert_eq!(receipts[0].payload(), expected_receipt);
        }
        Ok(())
    })
}

#[test]
fn signed_rotation_promotes_device_only_after_durable_acceptance_and_restart()
-> Result<(), Box<dyn std::error::Error>> {
    block_on(async {
        let directory = tempfile::tempdir()?;
        let aid = issuer_aid()?;
        let rotation_id = CommandId::new([0xF1; 16]);
        let device = Device::new(false);
        {
            let store = FjallStore::builder(directory.path()).open()?;
            let inception = accept_candidate(
                &store,
                aid.clone(),
                CommandId::new([0xF0; 16]),
                include_bytes!("corpus/issuer-icp.cesr").to_vec(),
                b"inception".to_vec(),
            )
            .await?;
            assert!(matches!(inception, ReceiveOutcome::Committed(_)));
            let prepared = PreparedRotation::new(
                include_bytes!("corpus/issuer-rot.cesr").to_vec(),
                vec![0x77; 16],
            )?;
            let accepted = submit_rotation(&store, aid.clone(), rotation_id, prepared).await?;
            assert!(matches!(accepted, ReceiveOutcome::Committed(_)));
            assert!(device.promotions()?.is_empty());
            let receipt: Vec<_> = store
                .read_stream(&receipt_stream(rotation_id), Version::INITIAL)
                .await?
                .try_collect()
                .await?;
            assert!(receipt.is_empty());
        }
        {
            let store = FjallStore::builder(directory.path()).open()?;
            let denied = promote_rotation(&store, rotation_id, &device).await;
            assert!(denied.is_err());
            assert!(device.promotions()?.is_empty());
            device.approvals(true)?;
            let promoted = promote_rotation(&store, rotation_id, &device).await?;
            assert!(matches!(promoted, DeliveryOutcome::Recorded(_)));
            let repeated = promote_rotation(&store, rotation_id, &device).await?;
            assert!(matches!(repeated, DeliveryOutcome::PreviouslyRecorded));
            assert_eq!(device.promotions()?, vec![rotation_id]);
        }
        Ok(())
    })
}

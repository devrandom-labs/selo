//! What a relay does with an envelope offered to a device's mailbox, over the in-memory relay
//! queue and an allowlist a controller's directory holds: the envelope is charged to the
//! slice its sender fills, queued, and announced once it is queued, and every refusal names
//! the step it stopped at.

mod directory_fixtures;
mod kel_fixtures;

use std::collections::BTreeMap;
use std::error::Error;
use std::future::{Future, ready};
use std::io;

use bombay::actors::external::{Outcome, Service};
use bombay::prelude::*;
use directory_fixtures::{ADD, KeptDirectory, RootController};
use selo_actors::{
    AnnounceWake, DeliverEnvelope, Delivered, DeliveryRefusal, EnqueueEnvelope, FetchEnvelopes,
    InMemoryRelayQueue, InMemoryRelayTable, MailboxDelivery, MailboxOwnerRefusal, MailboxOwnership,
    MailboxQuotaPolicy, MailboxQuotaRefusal, RelayEnqueueRefusal, ResolveMailboxOwner, StoreFault,
    WakeAnnouncement,
};
use selo_bombay::{
    EnqueueDisposition, MailboxBatch, MailboxCursor, MailboxEnqueue, MailboxFetch,
    MailboxFetchLimit, MailboxSeq, RelayEnqueueReceipt, RelayRefusal, RelayWakeSignal,
    TRUSTED_MAILBOX_SENDER_ROLE,
};
use selo_core::{DeviceNodeAid, EnvelopeSaid, SenderAid};
use selo_store_conformance::{completed, controller, device, mailbox_envelope_from};

type TestOutcome = Result<(), Box<dyn Error>>;

/// One sample envelope, sealed bytes and all.
const ENVELOPE_BYTES: u32 = 60_000;

/// Each slice holds one sample envelope, and so does each sender's share of it.
const ONE_ENVELOPE_EACH: MailboxQuotaPolicy = MailboxQuotaPolicy {
    owner_reserved_bytes: ENVELOPE_BYTES,
    trusted_reserved_bytes: ENVELOPE_BYTES,
    trusted_per_sender_cap_bytes: ENVELOPE_BYTES,
    open_external_bytes: ENVELOPE_BYTES,
    open_per_sender_cap_bytes: ENVELOPE_BYTES,
};

const PHONE: u8 = 1;
const STRANGER: u8 = 70;
const ALLOWLISTED_ORG: u8 = 71;

/// The devices whose owners are known, as a relay would learn them from the registrar.
#[derive(Clone)]
struct KnownOwners {
    owned: BTreeMap<DeviceNodeAid, MailboxOwnership>,
}

impl Service<ResolveMailboxOwner, StoreFault> for KnownOwners {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    fn run(
        known: Self,
        operation: ResolveMailboxOwner,
    ) -> impl Future<Output = Outcome<ResolveMailboxOwner, StoreFault>> + Send + 'static {
        ready(match known.owned.get(&operation.device) {
            Some(ownership) => Outcome::Completed(ownership.clone()),
            None => Outcome::Rejected {
                operation,
                reason: MailboxOwnerRefusal::UnknownDevice,
            },
        })
    }
}

fn backend_down() -> StoreFault {
    StoreFault::new(io::Error::other("the backend is down"))
}

/// A backend that cannot say what became of anything it is asked.
#[derive(Clone)]
struct Unreachable;

impl Service<ResolveMailboxOwner, StoreFault> for Unreachable {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        Self
    }

    fn run(
        _unreachable: Self,
        operation: ResolveMailboxOwner,
    ) -> impl Future<Output = Outcome<ResolveMailboxOwner, StoreFault>> + Send + 'static {
        ready(Outcome::Uncertain {
            operation,
            reason: backend_down(),
        })
    }
}

impl Service<EnqueueEnvelope, StoreFault> for Unreachable {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        Self
    }

    fn run(
        _unreachable: Self,
        operation: EnqueueEnvelope,
    ) -> impl Future<Output = Outcome<EnqueueEnvelope, StoreFault>> + Send + 'static {
        ready(Outcome::Uncertain {
            operation,
            reason: backend_down(),
        })
    }
}

impl Service<AnnounceWake, StoreFault> for Unreachable {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        Self
    }

    fn run(
        _unreachable: Self,
        operation: AnnounceWake,
    ) -> impl Future<Output = Outcome<AnnounceWake, StoreFault>> + Send + 'static {
        ready(Outcome::Uncertain {
            operation,
            reason: backend_down(),
        })
    }
}

/// One announced wake, and what its recipient's mailbox held when it was announced.
#[derive(Clone, Debug, Eq, PartialEq)]
struct AnnouncedWake {
    signal: RelayWakeSignal,
    queued_when_announced: MailboxBatch,
}

/// Keeps every wake announced, in order.
#[derive(Default)]
struct WakeLog {
    announced: Vec<AnnouncedWake>,
}

#[bombay::actor]
impl WakeLog {
    fn record(&mut self, wake: AnnouncedWake) {
        self.announced.push(wake);
    }

    fn announced(&self) -> Vec<AnnouncedWake> {
        self.announced.clone()
    }
}

fn whole_mailbox(recipient: &DeviceNodeAid) -> Result<FetchEnvelopes, Box<dyn Error>> {
    Ok(FetchEnvelopes {
        recipient: recipient.clone(),
        fetch: MailboxFetch {
            after: MailboxCursor::Start,
            limit: MailboxFetchLimit::new(16)?,
        },
    })
}

/// A wake outlet that reads the recipient's mailbox as it announces, and keeps both.
#[derive(Clone)]
struct RecordingWakes {
    log: ActorRef<WakeLog>,
    queue: InMemoryRelayQueue,
}

impl RecordingWakes {
    async fn record(mut self, signal: RelayWakeSignal) -> Result<(), Box<dyn Error + Send + Sync>> {
        let asked = FetchEnvelopes {
            recipient: signal.recipient_node_aid.clone(),
            fetch: MailboxFetch {
                after: MailboxCursor::Start,
                limit: MailboxFetchLimit::new(16)?,
            },
        };
        let queued_when_announced = completed(&mut self.queue, asked).await?;
        self.log
            .record(AnnouncedWake {
                signal,
                queued_when_announced,
            })
            .await?;
        Ok(())
    }
}

impl Service<AnnounceWake, StoreFault> for RecordingWakes {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(wakes: Self, operation: AnnounceWake) -> Outcome<AnnounceWake, StoreFault> {
        match wakes.record(operation.signal.clone()).await {
            Ok(()) => Outcome::Completed(()),
            Err(_unrecorded) => Outcome::Rejected {
                operation,
                reason: backend_down(),
            },
        }
    }
}

/// `envelope` with the SAID its sealed bytes derive.
fn bound(mut envelope: MailboxEnqueue) -> Result<MailboxEnqueue, Box<dyn Error>> {
    envelope.envelope_said = EnvelopeSaid::derive(&envelope.sealed_envelope)?;
    Ok(envelope)
}

/// The envelope numbered `said` that the sample controller numbered `sender` seals to the
/// phone.
fn sealed_by_sample(sender: u8, said: u8) -> Result<MailboxEnqueue, Box<dyn Error>> {
    bound(mailbox_envelope_from(sender, PHONE, said)?)
}

/// A relay whose queue holds one envelope per slice, the phone it serves, the controller
/// that owns the phone and allowlists one organization, and the wakes it announced.
struct Relay {
    app: RunningApp<(WakeLog, (StopOnShutdown<InMemoryRelayTable>, ()))>,
    queue: InMemoryRelayQueue,
    owners: KnownOwners,
    owner: SenderAid,
    phone: DeviceNodeAid,
}

type Delivery<Owners, Queue, Wakes> = MailboxDelivery<Owners, Queue, Wakes>;

impl Relay {
    async fn start() -> Result<Self, Box<dyn Error>> {
        let app = App::new()
            .actor(InMemoryRelayTable::new(ONE_ENVELOPE_EACH).stop_on_shutdown())
            .actor(WakeLog::default())
            .start()
            .await?;
        let table = app
            .endpoint::<StopOnShutdown<InMemoryRelayTable>, _>()
            .ok_or("the relay table was not registered as a single actor")?;
        let root = RootController::incept(1)?;
        let mut directory = KeptDirectory::of(&root);
        directory.publish(
            &root.replies(
                ADD,
                TRUSTED_MAILBOX_SENDER_ROLE,
                controller(ALLOWLISTED_ORG)?.as_identifier(),
                1,
            )?,
            root.key_state()?,
        )?;
        let phone = device(PHONE)?;
        Ok(Self {
            app,
            queue: InMemoryRelayQueue::new(table),
            owners: KnownOwners {
                owned: BTreeMap::from([(
                    phone.clone(),
                    MailboxOwnership {
                        owner: root.aid.clone(),
                        trusted_senders: directory.state.trusted_mailbox_senders(),
                    },
                )]),
            },
            owner: SenderAid::from(root.aid.clone()),
            phone,
        })
    }

    fn wakes(&self) -> RecordingWakes {
        RecordingWakes {
            log: self.app.actor(),
            queue: self.queue.clone(),
        }
    }

    fn delivery(&self) -> Delivery<KnownOwners, InMemoryRelayQueue, RecordingWakes> {
        MailboxDelivery {
            owners: self.owners.clone(),
            queue: self.queue.clone(),
            wakes: self.wakes(),
        }
    }

    /// The envelope numbered `said` that the phone's owner seals to it.
    fn sealed_by_owner(&self, said: u8) -> Result<MailboxEnqueue, Box<dyn Error>> {
        let mut envelope = mailbox_envelope_from(STRANGER, PHONE, said)?;
        envelope.sender_aid = self.owner.clone();
        bound(envelope)
    }

    async fn queued(&mut self) -> Result<MailboxBatch, Box<dyn Error>> {
        Ok(completed(&mut self.queue, whole_mailbox(&self.phone)?).await?)
    }

    async fn announced(&self) -> Result<Vec<AnnouncedWake>, Box<dyn Error>> {
        let log: ActorRef<WakeLog> = self.app.actor();
        Ok(log.announced().await?)
    }
}

async fn deliver<Backend>(
    delivery: &mut Backend,
    envelope: &MailboxEnqueue,
) -> Outcome<DeliverEnvelope, StoreFault>
where
    Backend: Service<DeliverEnvelope, StoreFault>,
{
    Backend::run(
        delivery.prepare(),
        DeliverEnvelope {
            envelope: envelope.clone(),
        },
    )
    .await
}

fn delivered(outcome: Outcome<DeliverEnvelope, StoreFault>) -> Result<Delivered, Box<dyn Error>> {
    match outcome {
        Outcome::Completed(delivered) => Ok(delivered),
        Outcome::Rejected { reason, .. } => Err(format!("delivery refused: {reason:?}").into()),
        Outcome::Uncertain { reason, .. } => Err(format!("delivery uncertain: {reason:?}").into()),
    }
}

fn refused(
    outcome: Outcome<DeliverEnvelope, StoreFault>,
) -> Result<DeliveryRefusal, Box<dyn Error>> {
    match outcome {
        Outcome::Rejected { reason, .. } => Ok(reason),
        Outcome::Completed(delivered) => Err(format!("delivered: {delivered:?}").into()),
        Outcome::Uncertain { reason, .. } => Err(format!("delivery uncertain: {reason:?}").into()),
    }
}

fn position(seq: u64) -> Result<MailboxSeq, Box<dyn Error>> {
    Ok(MailboxSeq::new(seq.try_into()?))
}

fn enqueued_at(seq: u64) -> Result<RelayEnqueueReceipt, Box<dyn Error>> {
    Ok(RelayEnqueueReceipt {
        seq: position(seq)?,
        disposition: EnqueueDisposition::Enqueued,
    })
}

#[tokio::test]
async fn offered_envelope_is_queued_and_its_wake_announced_once_it_is_queued() -> TestOutcome {
    let mut relay = Relay::start().await?;
    let envelope = sealed_by_sample(STRANGER, 10)?;

    let outcome = delivered(deliver(&mut relay.delivery(), &envelope).await)?;

    assert_eq!(outcome.receipt, enqueued_at(1)?);
    assert!(
        matches!(outcome.wake, WakeAnnouncement::Announced),
        "{:?}",
        outcome.wake
    );
    let queued = MailboxBatch::new(vec![envelope.queued_at(MailboxSeq::FIRST)])?;
    assert_eq!(
        relay.announced().await?,
        vec![AnnouncedWake {
            signal: RelayWakeSignal::for_enqueue(&envelope),
            queued_when_announced: queued.clone(),
        }]
    );
    assert_eq!(relay.queued().await?, queued);
    relay.app.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn envelope_is_charged_to_the_slice_its_sender_fills_for_the_owner() -> TestOutcome {
    let relay = Relay::start().await?;
    let mut delivery = relay.delivery();

    let stranger = delivered(deliver(&mut delivery, &sealed_by_sample(STRANGER, 10)?).await)?;
    let stranger_again = refused(deliver(&mut delivery, &sealed_by_sample(STRANGER, 11)?).await)?;
    let org = delivered(deliver(&mut delivery, &sealed_by_sample(ALLOWLISTED_ORG, 12)?).await)?;
    let org_again = refused(deliver(&mut delivery, &sealed_by_sample(ALLOWLISTED_ORG, 13)?).await)?;
    let owner = delivered(deliver(&mut delivery, &relay.sealed_by_owner(14)?).await)?;
    let owner_again = refused(deliver(&mut delivery, &relay.sealed_by_owner(15)?).await)?;

    assert_eq!(
        [stranger.receipt, org.receipt, owner.receipt],
        [enqueued_at(1)?, enqueued_at(2)?, enqueued_at(3)?]
    );
    assert!(
        matches!(
            stranger_again,
            DeliveryRefusal::Queue(RelayEnqueueRefusal::OverQuota(
                MailboxQuotaRefusal::OpenSenderCapReached {
                    cap_bytes: ENVELOPE_BYTES
                }
            ))
        ),
        "{stranger_again:?}"
    );
    assert!(
        matches!(
            org_again,
            DeliveryRefusal::Queue(RelayEnqueueRefusal::OverQuota(
                MailboxQuotaRefusal::TrustedSenderCapReached {
                    cap_bytes: ENVELOPE_BYTES
                }
            ))
        ),
        "{org_again:?}"
    );
    assert!(
        matches!(
            owner_again,
            DeliveryRefusal::Queue(RelayEnqueueRefusal::OverQuota(
                MailboxQuotaRefusal::OwnerSliceFull {
                    budget_bytes: ENVELOPE_BYTES
                }
            ))
        ),
        "{owner_again:?}"
    );
    assert_eq!(
        [
            stranger_again.to_wire(),
            org_again.to_wire(),
            owner_again.to_wire()
        ],
        [
            RelayRefusal::ExternalQuotaExceeded,
            RelayRefusal::TrustedQuotaExceeded,
            RelayRefusal::OwnerQuotaExceeded
        ]
    );
    assert_eq!(relay.announced().await?.len(), 3);
    relay.app.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn repeated_envelope_keeps_its_position_and_is_not_announced_again() -> TestOutcome {
    let mut relay = Relay::start().await?;
    let envelope = sealed_by_sample(STRANGER, 10)?;
    let mut delivery = relay.delivery();
    delivered(deliver(&mut delivery, &envelope).await)?;

    let repeated = delivered(deliver(&mut delivery, &envelope).await)?;

    assert_eq!(
        repeated.receipt,
        RelayEnqueueReceipt {
            seq: MailboxSeq::FIRST,
            disposition: EnqueueDisposition::Deduplicated,
        }
    );
    assert!(
        matches!(repeated.wake, WakeAnnouncement::AlreadyQueued),
        "{:?}",
        repeated.wake
    );
    assert_eq!(relay.announced().await?.len(), 1);
    assert_eq!(relay.queued().await?.items().len(), 1);
    relay.app.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn envelope_stating_a_said_its_sealed_bytes_do_not_derive_is_refused_unasked() -> TestOutcome
{
    let mut relay = Relay::start().await?;
    let genuine = sealed_by_sample(STRANGER, 10)?;
    let mut forged = sealed_by_sample(STRANGER, 11)?;
    forged.envelope_said = genuine.envelope_said.clone();

    let refusal = refused(deliver(&mut relay.delivery(), &forged).await)?;

    let DeliveryRefusal::EnvelopeSaidMismatch { derived } = &refusal else {
        return Err(format!("a forged SAID answered {refusal:?}").into());
    };
    assert_eq!(derived, &EnvelopeSaid::derive(&forged.sealed_envelope)?);
    assert_eq!(refusal.to_wire(), RelayRefusal::EnvelopeSaidMismatch);
    assert_eq!(relay.queued().await?.items().len(), 0);
    assert_eq!(relay.announced().await?, vec![]);
    relay.app.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn device_nobody_is_known_to_own_has_no_mailbox() -> TestOutcome {
    let mut relay = Relay::start().await?;
    let mut delivery = MailboxDelivery {
        owners: KnownOwners {
            owned: BTreeMap::new(),
        },
        queue: relay.queue.clone(),
        wakes: relay.wakes(),
    };

    let refusal = refused(deliver(&mut delivery, &sealed_by_sample(STRANGER, 10)?).await)?;

    assert!(
        matches!(
            refusal,
            DeliveryRefusal::Owner(MailboxOwnerRefusal::UnknownDevice)
        ),
        "{refusal:?}"
    );
    assert_eq!(refusal.to_wire(), RelayRefusal::UnknownRecipient);
    assert_eq!(relay.queued().await?.items().len(), 0);
    assert_eq!(relay.announced().await?, vec![]);
    relay.app.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn owner_lookup_that_fails_refuses_the_envelope_and_queues_nothing() -> TestOutcome {
    let mut relay = Relay::start().await?;
    let mut delivery = MailboxDelivery {
        owners: Unreachable,
        queue: relay.queue.clone(),
        wakes: relay.wakes(),
    };

    let refusal = refused(deliver(&mut delivery, &sealed_by_sample(STRANGER, 10)?).await)?;

    assert!(
        matches!(
            refusal,
            DeliveryRefusal::Owner(MailboxOwnerRefusal::Unavailable(_))
        ),
        "{refusal:?}"
    );
    assert_eq!(refusal.to_wire(), RelayRefusal::Unavailable);
    assert_eq!(relay.queued().await?.items().len(), 0);
    assert_eq!(relay.announced().await?, vec![]);
    relay.app.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn queue_that_cannot_say_whether_it_queued_leaves_delivery_uncertain() -> TestOutcome {
    let relay = Relay::start().await?;
    let envelope = sealed_by_sample(STRANGER, 10)?;
    let mut delivery = MailboxDelivery {
        owners: relay.owners.clone(),
        queue: Unreachable,
        wakes: relay.wakes(),
    };

    let outcome = deliver(&mut delivery, &envelope).await;

    let Outcome::Uncertain { operation, .. } = outcome else {
        return Err("an unreachable queue settled the delivery".into());
    };
    assert_eq!(operation, DeliverEnvelope { envelope });
    assert_eq!(relay.announced().await?, vec![]);
    relay.app.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn wake_that_cannot_be_announced_leaves_the_envelope_queued_and_says_so() -> TestOutcome {
    let mut relay = Relay::start().await?;
    let envelope = sealed_by_sample(STRANGER, 10)?;
    let mut delivery = MailboxDelivery {
        owners: relay.owners.clone(),
        queue: relay.queue.clone(),
        wakes: Unreachable,
    };

    let outcome = delivered(deliver(&mut delivery, &envelope).await)?;

    assert_eq!(outcome.receipt, enqueued_at(1)?);
    assert!(
        matches!(outcome.wake, WakeAnnouncement::Unconfirmed(_)),
        "{:?}",
        outcome.wake
    );
    assert_eq!(
        relay.queued().await?,
        MailboxBatch::new(vec![envelope.queued_at(MailboxSeq::FIRST)])?
    );
    relay.app.shutdown().await?;
    Ok(())
}

#[test]
fn queue_refusals_that_are_not_quota_tell_the_sender_only_that_the_relay_is_unavailable() {
    assert_eq!(
        [
            DeliveryRefusal::Queue(RelayEnqueueRefusal::PositionsExhausted).to_wire(),
            DeliveryRefusal::Queue(RelayEnqueueRefusal::Unavailable(backend_down())).to_wire(),
        ],
        [RelayRefusal::Unavailable, RelayRefusal::Unavailable]
    );
}

#[test]
fn quota_refusal_tells_the_sender_which_slice_refused_and_not_which_bound() {
    let over = |refusal| DeliveryRefusal::Queue(RelayEnqueueRefusal::OverQuota(refusal)).to_wire();

    assert_eq!(
        [
            over(MailboxQuotaRefusal::OwnerSliceFull { budget_bytes: 1 }),
            over(MailboxQuotaRefusal::TrustedSliceFull { budget_bytes: 1 }),
            over(MailboxQuotaRefusal::TrustedSenderCapReached { cap_bytes: 1 }),
            over(MailboxQuotaRefusal::OpenSliceFull { budget_bytes: 1 }),
            over(MailboxQuotaRefusal::OpenSenderCapReached { cap_bytes: 1 }),
        ],
        [
            RelayRefusal::OwnerQuotaExceeded,
            RelayRefusal::TrustedQuotaExceeded,
            RelayRefusal::TrustedQuotaExceeded,
            RelayRefusal::ExternalQuotaExceeded,
            RelayRefusal::ExternalQuotaExceeded,
        ]
    );
}

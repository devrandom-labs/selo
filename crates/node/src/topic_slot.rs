//! Pure-Bombay deferred topic publisher slots and local no-op announcers.
//!
//! Mesh [`TopicPublisher`] handles are opened on [`bombay::RunningApp`] right after
//! startup completes. Storing the optional publisher inside a tiny pure Bombay
//! [`Behavior`] keeps zero `Mutex`/`RwLock` state while allowing
//! [`selo_actors::PublishingWitnessReceipting`] and [`selo_actors::MailboxBackend`]
//! to publish onto the live mTLS Zenoh mesh as soon as the topic publisher is attached.

use std::future::{Future, ready};
use std::io;
use std::sync::Arc;

use bombay::actors::external::{Outcome, Service};
use bombay::behavior::{
    Actions, ActiveTurn, Behavior, BehaviorActed, BehaviorBase, InitializationTurn,
    InterpreterRequests, MessageProtocol, Never, NoBirths, User,
};
use bombay::prelude::{ActorRef, LocalCallError, MailAddr, StopOnShutdown};
use bombay::remote::{MeshIdentity, TopicPublisher};
use bombay::{Reply, ReplyToCaller};
use selo_actors::{AnnounceWake, AnnounceWitnessReceipt, StoreFault};
use selo_bombay::{RelayWakeSignal, WitnessReceipted};

type OptionalPublisher<Payload, Id> = Option<Arc<TopicPublisher<Payload, Id>>>;

/// Commands accepted by a [`TopicPublisherSlot`] actor.
#[derive(Debug)]
pub enum TopicSlotCommand<Payload, Id: MeshIdentity> {
    /// Store the live [`TopicPublisher`] opened after application startup.
    Attach {
        /// Opened topic publisher handle.
        publisher: Arc<TopicPublisher<Payload, Id>>,
        /// Acknowledges completion.
        reply: Reply<OptionalPublisher<Payload, Id>>,
    },
    /// Clear the stored publisher before mesh shutdown.
    Detach {
        /// Acknowledges completion.
        reply: Reply<OptionalPublisher<Payload, Id>>,
    },
    /// Read the currently attached publisher, if any.
    Current {
        /// Receives the optional publisher handle.
        reply: Reply<OptionalPublisher<Payload, Id>>,
    },
}

/// Pure-Bombay [`Behavior`] holding one optional [`TopicPublisher`] inside its mailbox.
#[derive(Debug)]
pub struct TopicPublisherSlot<Payload, Id: MeshIdentity> {
    publisher: OptionalPublisher<Payload, Id>,
}

impl<Payload, Id: MeshIdentity> Default for TopicPublisherSlot<Payload, Id> {
    fn default() -> Self {
        Self { publisher: None }
    }
}

impl<Payload, Id: MeshIdentity> BehaviorBase for TopicPublisherSlot<Payload, Id> {
    type Base = Self;

    fn base(&self) -> &Self {
        self
    }
}

impl<Payload: Send + Sync + 'static, Id: MeshIdentity + 'static> Behavior
    for TopicPublisherSlot<Payload, Id>
{
    type Protocol = MessageProtocol<MailAddr, TopicSlotCommand<Payload, Id>>;
    type Event = User<MailAddr, TopicSlotCommand<Payload, Id>>;
    type Sends = InterpreterRequests<ReplyToCaller<OptionalPublisher<Payload, Id>>>;
    type Ph = Never;
    type Birth = NoBirths;
    type Error = Never;

    fn init(&mut self, _: InitializationTurn) -> BehaviorActed<Self> {
        Ok(Actions::cont())
    }

    fn transition(&mut self, _: ActiveTurn, event: Self::Event) -> BehaviorActed<Self> {
        let answer = match event.message {
            TopicSlotCommand::Attach { publisher, reply } => {
                self.publisher = Some(publisher);
                reply.respond(None)
            }
            TopicSlotCommand::Detach { reply } => {
                self.publisher = None;
                reply.respond(None)
            }
            TopicSlotCommand::Current { reply } => {
                reply.respond(self.publisher.as_ref().map(Arc::clone))
            }
        };
        Ok(Actions::cont().with_send(answer))
    }
}

/// Registered slot actor type for `selo/witness/receipted` publishers.
pub type ReceiptTopicSlot<Id> = StopOnShutdown<TopicPublisherSlot<WitnessReceipted, Id>>;

/// Registered slot actor type for `selo/relay/wake` publishers.
pub type WakeTopicSlot<Id> = StopOnShutdown<TopicPublisherSlot<RelayWakeSignal, Id>>;

/// Typed handle for attaching, reading, and detaching a [`TopicPublisherSlot`].
#[derive(Debug)]
pub struct TopicSlotHandle<Payload: Send + Sync + 'static, Id: MeshIdentity + 'static> {
    actor: ActorRef<StopOnShutdown<TopicPublisherSlot<Payload, Id>>>,
}

impl<Payload: Send + Sync + 'static, Id: MeshIdentity + 'static> Clone
    for TopicSlotHandle<Payload, Id>
{
    fn clone(&self) -> Self {
        Self {
            actor: self.actor.clone(),
        }
    }
}

impl<Payload: Send + Sync + 'static, Id: MeshIdentity + 'static> TopicSlotHandle<Payload, Id> {
    /// Wrap a running slot actor reference.
    #[must_use]
    pub const fn new(actor: ActorRef<StopOnShutdown<TopicPublisherSlot<Payload, Id>>>) -> Self {
        Self { actor }
    }

    /// Attach `publisher` to the slot actor.
    ///
    /// # Errors
    /// Returns [`LocalCallError`] if the slot actor has stopped.
    pub async fn attach(
        &self,
        publisher: Arc<TopicPublisher<Payload, Id>>,
    ) -> Result<(), LocalCallError> {
        let _ack = ActorRef::local(&self.actor)
            .call(move |reply| TopicSlotCommand::Attach { publisher, reply })
            .await?;
        Ok(())
    }

    /// Release any attached publisher from the slot actor.
    ///
    /// # Errors
    /// Returns [`LocalCallError`] if the slot actor has stopped.
    pub async fn detach(&self) -> Result<(), LocalCallError> {
        let _ack = ActorRef::local(&self.actor)
            .call(|reply| TopicSlotCommand::Detach { reply })
            .await?;
        Ok(())
    }

    /// Read the currently attached publisher, if any.
    ///
    /// # Errors
    /// Returns [`LocalCallError`] if the slot actor has stopped.
    pub async fn current(
        &self,
    ) -> Result<Option<Arc<TopicPublisher<Payload, Id>>>, LocalCallError> {
        ActorRef::local(&self.actor)
            .call(|reply| TopicSlotCommand::Current { reply })
            .await
    }
}

/// Publishes [`AnnounceWitnessReceipt`] through a [`ReceiptTopicSlot`] actor.
#[derive(Debug)]
pub struct DeferredReceiptAnnouncer<Id: MeshIdentity + 'static> {
    slot: TopicSlotHandle<WitnessReceipted, Id>,
}

impl<Id: MeshIdentity + 'static> Clone for DeferredReceiptAnnouncer<Id> {
    fn clone(&self) -> Self {
        Self {
            slot: self.slot.clone(),
        }
    }
}

impl<Id: MeshIdentity + 'static> DeferredReceiptAnnouncer<Id> {
    /// Route receipt announcements through `slot`.
    #[must_use]
    pub const fn new(slot: ActorRef<ReceiptTopicSlot<Id>>) -> Self {
        Self {
            slot: TopicSlotHandle::new(slot),
        }
    }
}

impl<Id: MeshIdentity + 'static> Service<AnnounceWitnessReceipt, StoreFault>
    for DeferredReceiptAnnouncer<Id>
{
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(
        announcer: Self,
        operation: AnnounceWitnessReceipt,
    ) -> Outcome<AnnounceWitnessReceipt, StoreFault> {
        let publisher = match announcer.slot.current().await {
            Ok(Some(publisher)) => publisher,
            Ok(None) => {
                return Outcome::Uncertain {
                    operation,
                    reason: StoreFault::new(io::Error::other(
                        "witness receipt topic publisher not attached",
                    )),
                };
            }
            Err(err) => {
                return Outcome::Uncertain {
                    operation,
                    reason: StoreFault::new(err),
                };
            }
        };
        match publisher.publish(&operation.notice).await {
            Ok(_receipt) => Outcome::Completed(()),
            Err(err) => Outcome::Uncertain {
                operation,
                reason: StoreFault::new(err),
            },
        }
    }
}

/// Publishes [`AnnounceWake`] through a [`WakeTopicSlot`] actor.
#[derive(Debug)]
pub struct DeferredWakeAnnouncer<Id: MeshIdentity + 'static> {
    slot: TopicSlotHandle<RelayWakeSignal, Id>,
}

impl<Id: MeshIdentity + 'static> Clone for DeferredWakeAnnouncer<Id> {
    fn clone(&self) -> Self {
        Self {
            slot: self.slot.clone(),
        }
    }
}

impl<Id: MeshIdentity + 'static> DeferredWakeAnnouncer<Id> {
    /// Route wake announcements through `slot`.
    #[must_use]
    pub const fn new(slot: ActorRef<WakeTopicSlot<Id>>) -> Self {
        Self {
            slot: TopicSlotHandle::new(slot),
        }
    }
}

impl<Id: MeshIdentity + 'static> Service<AnnounceWake, StoreFault> for DeferredWakeAnnouncer<Id> {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(announcer: Self, operation: AnnounceWake) -> Outcome<AnnounceWake, StoreFault> {
        let publisher = match announcer.slot.current().await {
            Ok(Some(publisher)) => publisher,
            Ok(None) => {
                return Outcome::Uncertain {
                    operation,
                    reason: StoreFault::new(io::Error::other(
                        "relay wake topic publisher not attached",
                    )),
                };
            }
            Err(err) => {
                return Outcome::Uncertain {
                    operation,
                    reason: StoreFault::new(err),
                };
            }
        };
        match publisher.publish(&operation.signal).await {
            Ok(_receipt) => Outcome::Completed(()),
            Err(err) => Outcome::Uncertain {
                operation,
                reason: StoreFault::new(err),
            },
        }
    }
}

/// Local-only receipt announcer used when a node runs without a mesh topic publisher.
#[derive(Clone, Copy, Debug, Default)]
pub struct LocalSilentReceiptAnnouncer;

impl Service<AnnounceWitnessReceipt, StoreFault> for LocalSilentReceiptAnnouncer {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        *self
    }

    fn run(
        _announcer: Self,
        _operation: AnnounceWitnessReceipt,
    ) -> impl Future<Output = Outcome<AnnounceWitnessReceipt, StoreFault>> + Send + 'static {
        ready(Outcome::Completed(()))
    }
}

/// Local-only wake announcer used when a node runs without a mesh topic publisher.
#[derive(Clone, Copy, Debug, Default)]
pub struct LocalSilentWakeAnnouncer;

impl Service<AnnounceWake, StoreFault> for LocalSilentWakeAnnouncer {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        *self
    }

    fn run(
        _announcer: Self,
        _operation: AnnounceWake,
    ) -> impl Future<Output = Outcome<AnnounceWake, StoreFault>> + Send + 'static {
        ready(Outcome::Completed(()))
    }
}

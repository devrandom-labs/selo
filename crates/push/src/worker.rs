//! Stateless `selo-push` Bombay application wiring (`selo/relay/wake` subscriber +
//! keyed [`DevicePushPacer`] virtual actors + [`PushDispatchWorker`]).

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use bombay::MailboxCapacity;
use bombay::ports::identity::{
    ActorName, ConcreteSegmentError, IdentityNameError, NodeAid, TopicName,
};
use bombay::ports::topic::TopicSubscriberConfig;
use bombay::prelude::{
    ActorExt, App, LocalCallError, ShutdownError, StartupError, StopHandle, StopOnShutdown,
    VirtualActorPolicy, VirtualActors, VirtualActorsSpec,
};
use bombay::remote::{MeshIdentity, TopicRecv, TopicSubscriber};
use selo_actors::{GapFreeTopicCatchUp, SequencedTopicEvent, system_clock};
use selo_bombay::{RelayWakeSignal, SeloTopic};
use selo_core::DeviceNodeAid;

use crate::pacer::{DevicePushPacer, PushClock, PushDispatchWorker, PushDisposition};
use crate::policy::PushPacerPolicy;
use crate::transport::PushTransport;

/// Default maximum concurrent outbound push provider requests in flight.
pub const DEFAULT_PUSH_IN_FLIGHT: usize = 64;

/// Default bounded stash capacity for gap-free `selo/relay/wake` replay catch-up.
pub const DEFAULT_CATCH_UP_STASH: usize = 128;

/// Default timeout waiting for topic subscription admission from the relay node.
pub const DEFAULT_ADMISSION_TIMEOUT: Duration = Duration::from_secs(10);

/// Local anchor actor required by Bombay's `App::topic_subscriber` registration.
#[derive(Default)]
pub struct WakeSubscriberAnchor;

#[bombay::actor]
impl WakeSubscriberAnchor {
    /// Readiness probe confirming the anchor actor is active.
    #[must_use]
    pub const fn active(&self) -> bool {
        true
    }
}

/// Configuration for a stateless [`PushWorkerNode`].
#[derive(Clone, Debug)]
pub struct PushWorkerConfig {
    /// Per-device [`selo_core::WakeClass`] rate-limit and dedup policy.
    pub policy: PushPacerPolicy,
    /// Virtual-actor lifecycle policy for keyed [`DevicePushPacer`]s.
    pub virtual_actor_policy: VirtualActorPolicy,
    /// Maximum concurrent outbound provider dispatches in flight.
    pub in_flight: MailboxCapacity,
    /// Bounded stash size for gap-free topic replay catch-up.
    pub catch_up_stash: usize,
    /// Timeout waiting for `selo/relay/wake` topic admission from the relay.
    pub admission_timeout: Duration,
    /// Wall clock reading instants for rolling `BackgroundSync` rate limits.
    pub clock: PushClock,
    /// Actor name assigned to the `selo/relay/wake` topic subscriber.
    pub subscriber_actor_name: Box<str>,
}

impl PushWorkerConfig {
    /// Standard production defaults for a stateless push worker.
    #[must_use]
    pub fn standard() -> Self {
        let in_flight = MailboxCapacity::new(DEFAULT_PUSH_IN_FLIGHT).unwrap_or_default();
        Self {
            policy: PushPacerPolicy::standard(),
            virtual_actor_policy: VirtualActorPolicy::standard(),
            in_flight,
            catch_up_stash: DEFAULT_CATCH_UP_STASH,
            admission_timeout: DEFAULT_ADMISSION_TIMEOUT,
            clock: system_clock,
            subscriber_actor_name: Box::from("selo-push-wake-subscriber"),
        }
    }
}

impl Default for PushWorkerConfig {
    fn default() -> Self {
        Self::standard()
    }
}

/// Failure starting a stateless [`PushWorkerNode`].
#[derive(Debug, thiserror::Error)]
pub enum PushStartupError {
    /// Starting the Bombay application or joining the mTLS mesh failed.
    #[error("Bombay application startup failed: {0}")]
    App(#[from] StartupError),
    /// The `selo/relay/wake` topic name failed validation.
    #[error("invalid Selo wake topic name: {0}")]
    TopicName(#[from] ConcreteSegmentError),
    /// The configured topic subscriber actor name failed Bombay validation.
    #[error("invalid topic subscriber actor name: {0:?}")]
    ActorName(IdentityNameError),
    /// Subscribing to `selo/relay/wake` or requesting topic admission failed.
    #[error("failed to subscribe or admit selo/relay/wake topic: {reason}")]
    TopicSubscription {
        /// Diagnostic description from the mesh transport.
        reason: String,
    },
}

/// Failure shutting down a running [`PushWorkerNode`].
#[derive(Debug, thiserror::Error)]
pub enum PushShutdownError {
    /// Bombay actor/mesh retirement failed.
    #[error("Bombay push worker shutdown failed: {0}")]
    App(#[from] ShutdownError),
}

/// Failure processing one wake event from the `selo/relay/wake` stream.
#[derive(Debug, thiserror::Error)]
pub enum PushReceiveError {
    /// The local [`DevicePushPacer`] actor did not answer.
    #[error("device push pacer call failed: {0}")]
    PacerCall(#[from] LocalCallError),
}

/// Sealed static lifecycle capability implemented for a started push worker's Bombay app.
pub trait PushLifecycle: Send {
    /// Obtain a [`StopHandle`] requesting graceful worker stop.
    fn stop_handle(&self) -> StopHandle;
    /// Cancel-safe wait until stop is requested or an actor terminates.
    fn wait_stopped(&mut self) -> impl Future<Output = ()> + Send;
    /// Drain and retire every actor and mesh session.
    fn shutdown_app(self) -> impl Future<Output = Result<(), ShutdownError>> + Send;
}

enum StopWatch<Stopped> {
    Running(Pin<Box<Stopped>>),
    Stopped,
}

struct AppLifecycle<Stopped, Shut> {
    stop_handle: StopHandle,
    stopped: StopWatch<Stopped>,
    shutdown: Shut,
}

impl<Stopped, Shut, ShutFut> PushLifecycle for AppLifecycle<Stopped, Shut>
where
    Stopped: Future<Output = ()> + Send,
    Shut: FnOnce() -> ShutFut + Send,
    ShutFut: Future<Output = Result<(), ShutdownError>> + Send,
{
    fn stop_handle(&self) -> StopHandle {
        self.stop_handle.clone()
    }

    async fn wait_stopped(&mut self) {
        if let StopWatch::Running(stopped) = &mut self.stopped {
            stopped.as_mut().await;
            self.stopped = StopWatch::Stopped;
        }
    }

    fn shutdown_app(self) -> impl Future<Output = Result<(), ShutdownError>> + Send {
        (self.shutdown)()
    }
}

/// Running stateless `selo-push` worker subscribed to `selo/relay/wake`.
pub struct PushWorkerNode<S, Id: MeshIdentity + 'static> {
    app: S,
    pacers: VirtualActors<DevicePushPacer, DeviceNodeAid>,
    wake_subscriber: TopicSubscriber<RelayWakeSignal, Id>,
    catch_up: GapFreeTopicCatchUp<RelayWakeSignal>,
}

impl<S: PushLifecycle, Id: MeshIdentity + 'static> PushWorkerNode<S, Id> {
    /// Handle requesting graceful stop.
    #[must_use]
    pub fn stop_handle(&self) -> StopHandle {
        self.app.stop_handle()
    }

    /// Cancel-safe wait until stop is requested or a worker actor terminates.
    pub async fn wait_stopped(&mut self) {
        self.app.wait_stopped().await;
    }

    /// Keyed per-device [`DevicePushPacer`] virtual actors.
    #[must_use]
    pub const fn pacers(&self) -> &VirtualActors<DevicePushPacer, DeviceNodeAid> {
        &self.pacers
    }

    /// Receive the next `selo/relay/wake` delivery and route it through the recipient
    /// device's [`DevicePushPacer`], returning `None` when the subscription closes.
    ///
    /// # Errors
    /// Returns [`PushReceiveError`] if the local pacer actor cannot be reached.
    pub async fn next_wake_disposition(
        &mut self,
    ) -> Result<Option<PushDisposition>, PushReceiveError> {
        loop {
            match self.wake_subscriber.recv().await {
                TopicRecv::Delivered(delivery) => {
                    let sequence = delivery.binding().sequence;
                    let signal = delivery.into_payload();
                    if let Some(admitted) = self.catch_up.on_live_delivery(SequencedTopicEvent {
                        sequence,
                        payload: signal,
                    }) {
                        let recipient = admitted.recipient_node_aid.clone();
                        let disposition = self.pacers.for_key(&recipient).deliver(admitted).await?;
                        return Ok(Some(disposition));
                    }
                }
                TopicRecv::Ended(_) | TopicRecv::CheckpointLoadFailed { .. } => return Ok(None),
                TopicRecv::RejectedProvenance { .. } => {}
            }
        }
    }

    /// Gracefully drop the topic subscription and shut down the mesh and actors.
    ///
    /// # Errors
    /// Returns [`PushShutdownError`] if actor or mesh retirement fails.
    pub async fn shutdown(self) -> Result<(), PushShutdownError> {
        let Self {
            app,
            pacers,
            wake_subscriber,
            catch_up,
        } = self;
        drop(catch_up);
        drop(wake_subscriber);
        drop(pacers);
        app.shutdown_app().await?;
        Ok(())
    }
}

/// Start a stateless `selo-push` worker joined to the mTLS Zenoh mesh, admitted to
/// `selo/relay/wake` published by `relay_node`.
///
/// # Errors
/// Returns [`PushStartupError`] if mesh startup, topic subscription, or admission fails.
pub async fn start_push_worker<Id, Transport>(
    config: PushWorkerConfig,
    identity: Id,
    relay_node: &NodeAid,
    transport: Transport,
) -> Result<PushWorkerNode<impl PushLifecycle + use<Id, Transport>, Id>, PushStartupError>
where
    Id: MeshIdentity + 'static,
    Transport: PushTransport,
{
    let wake_topic = TopicName::try_from(SeloTopic::RelayWakeSignal)?;
    let subscriber_actor =
        ActorName::try_from(config.subscriber_actor_name).map_err(PushStartupError::ActorName)?;

    let policy = config.policy;
    let clock = config.clock;
    let virtual_policy = config.virtual_actor_policy;
    let in_flight = config.in_flight;

    let app = App::new()
        .identity(identity)
        .actor(WakeSubscriberAnchor)
        .actor(
            PushDispatchWorker::new(in_flight)
                .stop_on_shutdown()
                .with_interpreter(move || transport.clone()),
        )
        .actor_with(move |ctx| {
            let worker = ctx.actor::<StopOnShutdown<PushDispatchWorker>, _>();
            VirtualActorsSpec::<DevicePushPacer, DeviceNodeAid, _>::with_factory(
                virtual_policy,
                move |_device: &DeviceNodeAid| DevicePushPacer::new(policy, clock, worker.clone()),
            )
        })
        .start()
        .await?;

    let setup = async {
        let wake_subscriber = app
            .topic_subscriber::<WakeSubscriberAnchor, RelayWakeSignal, _>(
                wake_topic.clone(),
                TopicSubscriberConfig::standard().with_actor_name(subscriber_actor),
            )
            .await
            .map_err(|err| PushStartupError::TopicSubscription {
                reason: err.to_string(),
            })?;
        let admission = app
            .request_topic_subscription_admission(
                relay_node,
                &wake_topic,
                None,
                config.admission_timeout,
            )
            .await
            .map_err(|err| PushStartupError::TopicSubscription {
                reason: err.to_string(),
            })?;
        Ok::<_, PushStartupError>((wake_subscriber, admission))
    }
    .await;

    let (wake_subscriber, admission) = match setup {
        Ok(pair) => pair,
        Err(err) => {
            let _ = app.shutdown().await;
            return Err(err);
        }
    };

    let mut catch_up = GapFreeTopicCatchUp::new(config.catch_up_stash);
    let _ = catch_up.observe_admission(admission.completeness);

    let pacers = app.virtual_actors::<DevicePushPacer, DeviceNodeAid, _>();
    let stop_handle = app.stop_handle();
    let stopped = Box::pin(app.stopped());

    Ok(PushWorkerNode {
        app: AppLifecycle {
            stop_handle,
            stopped: StopWatch::Running(stopped),
            shutdown: move || app.shutdown(),
        },
        pacers,
        wake_subscriber,
        catch_up,
    })
}

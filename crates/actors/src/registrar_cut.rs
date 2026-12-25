//! Announcing that a controller withdrew one of its devices.
//!
//! The withdrawal is durable before it is announced, and the announcement carries no
//! authority: a node that misses it still learns of the withdrawal from the directory.

use std::future::{Future, ready};
use std::sync::Arc;

use bombay::actors::external::{Outcome, Service};
use bombay::behavior::{Never, OwnedItem};
use bombay::remote::{MeshIdentity, TopicPublisher};
use selo_bombay::RegistrarCutNotice;

use crate::store_fault::StoreFault;

/// Announce a device withdrawal the registrar has recorded.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AnnounceRegistrarCut {
    /// The withdrawal.
    pub notice: RegistrarCutNotice,
}

impl OwnedItem for AnnounceRegistrarCut {
    type Accepted = ();
    type Rejection = StoreFault;
    type Prerequisite = Never;
}

/// Announces recorded device withdrawals to the rest of the deployment.
pub trait RegistrarCutAnnouncer: Service<AnnounceRegistrarCut, StoreFault> {}

impl<Announcer> RegistrarCutAnnouncer for Announcer where
    Announcer: Service<AnnounceRegistrarCut, StoreFault>
{
}

/// The announcer of a registrar with no mesh to announce on.
#[derive(Clone, Copy, Debug)]
pub struct NoOpCutAnnouncer;

impl Service<AnnounceRegistrarCut, StoreFault> for NoOpCutAnnouncer {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        *self
    }

    fn run(
        _announcer: Self,
        _operation: AnnounceRegistrarCut,
    ) -> impl Future<Output = Outcome<AnnounceRegistrarCut, StoreFault>> + Send + 'static {
        ready(Outcome::Completed(()))
    }
}

/// Publishes withdrawals on [`RegistrarCutNotice::TOPIC`].
#[derive(Debug)]
pub struct TopicRegistrarCutAnnouncer<Id: MeshIdentity> {
    publisher: Arc<TopicPublisher<RegistrarCutNotice, Id>>,
}

impl<Id: MeshIdentity> Clone for TopicRegistrarCutAnnouncer<Id> {
    fn clone(&self) -> Self {
        Self {
            publisher: Arc::clone(&self.publisher),
        }
    }
}

impl<Id: MeshIdentity> TopicRegistrarCutAnnouncer<Id> {
    /// Announce withdrawals through `publisher`.
    #[must_use]
    pub const fn new(publisher: Arc<TopicPublisher<RegistrarCutNotice, Id>>) -> Self {
        Self { publisher }
    }
}

impl<Id: MeshIdentity + 'static> Service<AnnounceRegistrarCut, StoreFault>
    for TopicRegistrarCutAnnouncer<Id>
{
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(
        announcer: Self,
        operation: AnnounceRegistrarCut,
    ) -> Outcome<AnnounceRegistrarCut, StoreFault> {
        match announcer.publisher.publish(&operation.notice).await {
            Ok(_receipt) => Outcome::Completed(()),
            Err(fault) => Outcome::Uncertain {
                operation,
                reason: StoreFault::new(fault),
            },
        }
    }
}

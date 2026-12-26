//! Publishing committed outbox intents on mesh topics.
//!
//! An intent is durable with the event it announces, so a hub that stops between the two
//! still announces the event once it runs again.

use std::sync::Arc;

use bombay::ports::outbox::{
    ExternalEffectContract, OutboxDispatch, OutboxDraft, OutboxTransportPort, OwnedOutboxIntent,
    OwnedOutboxRoute, PublicationConfirmation, PublicationOutcome, PublicationRefusal,
};
use bombay::remote::{MeshIdentity, TopicPublisher};
use mnesis_store::SerdeFormat;
use selo_bombay::{TEL_REVOKED_TOPIC, TelFrameSubmission, TelRegistryRefusal, TelRevokedNotice};
use selo_core::EventSaid;

use crate::cbor::Cbor;
use crate::store_fault::StoreFault;
use crate::tel_entities::OfferedTelEvent;

/// Outbox destination of a [`TelRevokedNotice`].
pub const TEL_REVOKED_OUTBOX_ROUTE: &str = TEL_REVOKED_TOPIC;

/// The notice to publish with `offered`, or none if it revokes nothing.
pub(crate) fn revocation_announcement(
    submission: &TelFrameSubmission,
    offered: &OfferedTelEvent<'_>,
    subject_said: &EventSaid,
) -> Result<Vec<OutboxDraft>, TelRegistryRefusal> {
    let stated = &offered.stated;
    let Some(revoked_at_dt) = &stated.revoked_at_dt else {
        return Ok(Vec::new());
    };
    let notice = TelRevokedNotice::new(
        stated.registry_said.clone(),
        subject_said.clone(),
        submission.issuer.clone(),
        stated.tel_sn,
        stated.tel_event_said.clone(),
        revoked_at_dt.clone(),
    );
    let payload = Cbor
        .serialize(&notice)
        .map_err(|_unwritten| TelRegistryRefusal::Unavailable)?;
    let route = OwnedOutboxRoute::External {
        destination: TEL_REVOKED_OUTBOX_ROUTE.as_bytes().into(),
        contract: ExternalEffectContract::Idempotent,
    };
    Ok(vec![OutboxDraft::new(route, payload)])
}

/// Publishes outbox intents routed to [`TEL_REVOKED_OUTBOX_ROUTE`] on that topic.
#[derive(Debug)]
pub struct SeloTopicOutboxTransport<Id: MeshIdentity> {
    revocations: Arc<TopicPublisher<TelRevokedNotice, Id>>,
}

impl<Id: MeshIdentity> Clone for SeloTopicOutboxTransport<Id> {
    fn clone(&self) -> Self {
        Self {
            revocations: Arc::clone(&self.revocations),
        }
    }
}

impl<Id: MeshIdentity> SeloTopicOutboxTransport<Id> {
    /// Publish revocation notices through `revocations`.
    #[must_use]
    pub const fn new(revocations: Arc<TopicPublisher<TelRevokedNotice, Id>>) -> Self {
        Self { revocations }
    }
}

/// The notice `intent` carries, or `None` when it is routed elsewhere or carries no notice.
fn revocation_carried(intent: &OwnedOutboxIntent) -> Option<TelRevokedNotice> {
    let OwnedOutboxRoute::External { destination, .. } = intent.route() else {
        return None;
    };
    (destination.as_ref() == TEL_REVOKED_OUTBOX_ROUTE.as_bytes())
        .then(|| Cbor.deserialize(intent.payload()).ok())
        .flatten()
}

impl<Id: MeshIdentity + 'static> OutboxTransportPort for SeloTopicOutboxTransport<Id> {
    type Error = StoreFault;

    /// An intent this transport can never publish is refused for good, so it does not hold back
    /// the intents behind it. A mesh failure leaves the attempt uncertain, and the outbox
    /// publishes the notice again.
    async fn publish(&self, dispatch: &OutboxDispatch) -> Result<PublicationOutcome, Self::Error> {
        let Some(notice) = revocation_carried(dispatch.intent()) else {
            return Ok(PublicationOutcome::Refused(
                PublicationRefusal::RecordedRejection,
            ));
        };
        self.revocations
            .publish(&notice)
            .await
            .map(|_receipt| {
                PublicationOutcome::Confirmed(PublicationConfirmation::ExternalEffectConfirmed)
            })
            .map_err(StoreFault::new)
    }
}

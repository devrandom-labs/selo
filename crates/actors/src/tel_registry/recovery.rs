//! Finds where a blindable registry breaks off once its issuer recovered its key event log.

use std::convert::Infallible;

use bombay::actors::external::Service;
use mnesis::Version;
use mnesis_store::inbox::PolicyInbox;
use mnesis_store::{Decoded, DecodedStreamExt, RawEventStore};
use selo_bombay::{TelCommittedRecord, TelRegistryRefusal};
use selo_core::EventSaid;
use selo_verify::VerifiedKel;

use super::ResolveIssuerVerifiedKel;
use super::backend::TelRegistryBackend;
use crate::cbor::KelCborCodec;
use crate::store_fault::StoreFault;
use crate::tel_entities::{BlindableRecoveryBase, TelRegistryEvent, anchor_stands};

impl<Store, KeyStates> TelRegistryBackend<Store, KeyStates>
where
    Store: PolicyInbox + RawEventStore + Send + Sync + 'static,
    KeyStates: Service<ResolveIssuerVerifiedKel, StoreFault> + Clone + 'static,
{
    /// Where the registry `registry_said` breaks off under `issuer_kel`, or none if its
    /// inception does not stand either.
    ///
    /// The registry's state keeps only its latest event, so this reads the registry's whole
    /// stream. Only a registry whose latest event no longer stands needs it.
    pub(super) async fn recovery_base(
        &mut self,
        registry_said: &EventSaid,
        issuer_kel: &VerifiedKel,
    ) -> Result<Option<Box<BlindableRecoveryBase>>, TelRegistryRefusal> {
        let mut chain = StandingChain::default();
        self.stored_events(registry_said, Version::INITIAL)
            .await?
            .for_each_decoded(
                KelCborCodec::default(),
                |stored: Decoded<TelRegistryEvent>| {
                    chain.take(stored.event, issuer_kel);
                    Ok::<(), Infallible>(())
                },
            )
            .await
            .map_err(|_unread| TelRegistryRefusal::Unavailable)?;
        Ok(chain.broken_off())
    }
}

/// The unbroken run of a registry's events that still stand, followed in the order they were
/// committed. It holds two events however many the registry has.
#[derive(Default)]
struct StandingChain {
    /// Last event of the run.
    surviving: Option<Box<TelCommittedRecord>>,
    /// The earliest event since then that does not stand.
    first_orphan: Option<Box<TelCommittedRecord>>,
}

impl StandingChain {
    fn take(&mut self, event: TelRegistryEvent, issuer_kel: &VerifiedKel) {
        let (TelRegistryEvent::RegistryIncepted { record }
        | TelRegistryEvent::BlindableAdvanced { record }) = event
        else {
            return;
        };
        if anchor_stands(&record.anchor, issuer_kel) {
            if self.is_extended_by(&record) {
                self.surviving = Some(record);
                self.first_orphan = None;
            }
        } else if self
            .first_orphan
            .as_ref()
            .is_none_or(|orphan| record.tel_sn <= orphan.tel_sn)
        {
            self.first_orphan = Some(record);
        }
    }

    /// Whether `record` starts the run, is its next event, or commits its last one again.
    fn is_extended_by(&self, record: &TelCommittedRecord) -> bool {
        self.surviving
            .as_ref()
            .map_or(record.tel_sn == 0, |surviving| {
                record.tel_event_said == surviving.tel_event_said
                    || record.prior_tel_said.as_ref() == Some(&surviving.tel_event_said)
            })
    }

    fn broken_off(self) -> Option<Box<BlindableRecoveryBase>> {
        self.surviving
            .zip(self.first_orphan)
            .map(|(surviving, orphan)| {
                Box::new(BlindableRecoveryBase {
                    surviving: *surviving,
                    first_orphan_anchor: orphan.anchor,
                })
            })
    }
}

//! What a remote key custody's last signature says about the custody.
//!
//! A health check asks for no signature, so a custody that serves its public key but no longer
//! signs passes it. The last signature a witness asked for shows that, and every clone of the
//! custody shares its record: the clone that signs keeps the fault, and the clone the custody
//! watch checks reports it.

use std::convert::Infallible;
use std::sync::Arc;

use bombay::actors::external::Outcome;
use selo_actors::{SignEventBody, SigningFault, WitnessSigningRefusal};
use tokio::sync::watch;

use super::KmsCustodyError;
use crate::instruments;

/// The fault of a custody's last signature, until a check reports it or a signature succeeds.
#[derive(Clone, Debug)]
pub(super) struct SigningRecord {
    custody: &'static str,
    last_fault: watch::Sender<Option<Arc<KmsCustodyError>>>,
}

impl SigningRecord {
    /// The record of a custody of the kind `custody` that was asked for no signature yet.
    pub(super) fn new(custody: &'static str) -> Self {
        Self {
            custody,
            last_fault: watch::Sender::new(None),
        }
    }

    /// Record how the signature `operation` asked for ended, and answer it.
    pub(super) fn settle(
        &self,
        operation: SignEventBody,
        signed: Result<Vec<u8>, KmsCustodyError>,
    ) -> Outcome<SignEventBody, Infallible> {
        match signed {
            Ok(raw_signature) => {
                self.last_fault.send_replace(None);
                Outcome::Completed(raw_signature)
            }
            Err(fault) => {
                let fault = Arc::new(fault);
                instruments::signature_failed(self.custody, &fault);
                self.last_fault.send_replace(Some(Arc::clone(&fault)));
                Outcome::Rejected {
                    operation,
                    reason: WitnessSigningRefusal::Custody(SigningFault::new(fault)),
                }
            }
        }
    }

    /// Fail with the fault of the last signature, if no check has reported it yet.
    ///
    /// # Errors
    /// Returns [`KmsCustodyError::Signing`] with that fault.
    pub(super) fn reported(&self) -> Result<(), KmsCustodyError> {
        self.last_fault
            .send_replace(None)
            .map_or(Ok(()), |fault| Err(KmsCustodyError::Signing(fault)))
    }
}

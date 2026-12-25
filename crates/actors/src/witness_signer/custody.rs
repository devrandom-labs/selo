//! A witness signer over a key custody that signs where the node runs.

use std::convert::Infallible;
use std::future::{Future, ready};
use std::sync::Arc;

use bombay::actors::external::{Outcome, Service};
use selo_bombay::{SeloIdentityError, bootstrap_witness_infra_aid};
use selo_core::{InfraNodeAid, Signer, SoftwareKeyPair};

use super::receipt_frame::WitnessEndorsement;
use super::{
    SignWitnessReceipt, SignedWitnessReceipt, SigningFault, WitnessSigningRefusal, proved_event,
    signed_receipt, verify_under,
};
use crate::kel_commit_gate::CommittedKelProof;

/// A witness signer over a key custody that signs where the node runs: a software key, a
/// secure enclave, a local hardware module.
///
/// The custody signs on the runtime thread that runs the signing and holds that thread until
/// it answers, so it must answer promptly.
#[derive(Debug)]
pub struct CustodyWitnessSigner<Custody> {
    witness: InfraNodeAid,
    custody: Arc<Custody>,
}

/// A witness signer over a key held in the node's memory.
pub type SoftwareWitnessSigner = CustodyWitnessSigner<SoftwareKeyPair>;

impl<Custody> Clone for CustodyWitnessSigner<Custody> {
    fn clone(&self) -> Self {
        Self {
            witness: self.witness.clone(),
            custody: Arc::clone(&self.custody),
        }
    }
}

impl<Custody> CustodyWitnessSigner<Custody>
where
    Custody: Signer,
    Custody::Error: Send + Sync + 'static,
{
    /// Sign as the witness the key of `custody` names.
    ///
    /// # Errors
    /// Returns [`SeloIdentityError::UnsupportedInfraKey`] if the key can rotate or is of an
    /// algorithm no witness is named by, and [`SeloIdentityError::SignerFailed`] if the
    /// custody does not answer with its key.
    pub fn new(custody: Custody) -> Result<Self, SeloIdentityError> {
        let verifying_key =
            custody
                .current_verifying_key()
                .map_err(|source| SeloIdentityError::SignerFailed {
                    source: Box::new(source),
                })?;
        Ok(Self {
            witness: bootstrap_witness_infra_aid(&verifying_key)?,
            custody: Arc::new(custody),
        })
    }

    /// The witness this signer signs as.
    #[must_use]
    pub const fn witness(&self) -> &InfraNodeAid {
        &self.witness
    }

    fn receipt_of(
        &self,
        proof: &CommittedKelProof,
    ) -> Result<SignedWitnessReceipt, WitnessSigningRefusal> {
        let event = proved_event(proof, &self.witness)?;
        let endorsement = proof.witness_index().map_or_else(
            || self.unplaced_endorsement(event.body()),
            |place| self.placed_endorsement(event.body(), place),
        )?;
        signed_receipt(proof, &self.witness, &endorsement)
    }

    /// Sign `event_body` at the witness's `place` in the witness set governing the event.
    fn placed_endorsement(
        &self,
        event_body: &[u8],
        place: u32,
    ) -> Result<WitnessEndorsement, WitnessSigningRefusal> {
        let signature = self
            .custody
            .sign_indexed(event_body, place, None)
            .map_err(|fault| WitnessSigningRefusal::Custody(SigningFault::new(fault)))?;
        if signature.index() != place {
            return Err(WitnessSigningRefusal::MisplacedSignature {
                place,
                signed: signature.index(),
            });
        }
        verify_under(&self.witness, event_body, &signature)?;
        Ok(WitnessEndorsement::Placed(signature))
    }

    /// Sign `event_body` as a witness the governing witness set does not name.
    fn unplaced_endorsement(
        &self,
        event_body: &[u8],
    ) -> Result<WitnessEndorsement, WitnessSigningRefusal> {
        let signature = self
            .custody
            .sign_unindexed(event_body)
            .map_err(|fault| WitnessSigningRefusal::Custody(SigningFault::new(fault)))?;
        verify_under(&self.witness, event_body, &signature)?;
        Ok(WitnessEndorsement::Unplaced(signature))
    }
}

impl<Custody> Service<SignWitnessReceipt, Infallible> for CustodyWitnessSigner<Custody>
where
    Custody: Signer + Send + Sync + 'static,
    Custody::Error: Send + Sync + 'static,
{
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    fn run(
        signer: Self,
        operation: SignWitnessReceipt,
    ) -> impl Future<Output = Outcome<SignWitnessReceipt, Infallible>> + Send + 'static {
        ready(match signer.receipt_of(&operation.proof) {
            Ok(receipt) => Outcome::Completed(receipt),
            Err(reason) => Outcome::Rejected { operation, reason },
        })
    }
}

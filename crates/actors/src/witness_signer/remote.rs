//! A witness signer over a key custody the node reaches by asking.

use std::convert::Infallible;

use bombay::actors::external::{Outcome, Service};
use bytes::Bytes;
use cesr::core::indexer::IndexerBuilder;
use cesr::core::indexer::code::IndexMode;
use cesr::core::matter::builder::MatterBuilder;
use cesr::core::primitives::{Cigar, Siger};
use cesr::crypto::{SignatureAlgorithm, SignatureError, VerificationError};
use keri_events::VerifyingKey;
use selo_bombay::{SeloIdentityError, bootstrap_witness_infra_aid};
use selo_core::InfraNodeAid;

use super::receipt_frame::WitnessEndorsement;
use super::{
    ReceiptFramingFault, SignEventBody, SignWitnessReceipt, SignedWitnessReceipt,
    WitnessSigningRefusal, proved_event, signed_receipt, verify_under,
};
use crate::backend_call::asked;
use crate::kel_commit_gate::CommittedKelProof;

/// A witness signer over a key custody the node reaches by asking: a cloud key service, or a
/// hardware module behind a sidecar.
///
/// The custody answers with raw signature bytes and is not believed: the signer is given the
/// witness's verifying key and checks every signature under it.
#[derive(Clone, Debug)]
pub struct RemoteCustodyWitnessSigner<C> {
    custody: C,
    verifying_key: VerifyingKey<'static>,
    witness: InfraNodeAid,
    max_body_bytes: usize,
}

impl<C> RemoteCustodyWitnessSigner<C> {
    /// Sign as the witness `verifying_key` names, asking `custody` for signatures over event
    /// bodies of at most `max_body_bytes`.
    ///
    /// # Errors
    /// Returns [`SeloIdentityError::UnsupportedInfraKey`] if the key can rotate or is of an
    /// algorithm no witness is named by.
    pub fn new(
        custody: C,
        verifying_key: VerifyingKey<'static>,
        max_body_bytes: usize,
    ) -> Result<Self, SeloIdentityError> {
        let witness = bootstrap_witness_infra_aid(&verifying_key)?;
        Ok(Self {
            custody,
            verifying_key,
            witness,
            max_body_bytes,
        })
    }

    /// The witness this signer signs as.
    #[must_use]
    pub const fn witness(&self) -> &InfraNodeAid {
        &self.witness
    }

    /// The key every signature is checked under.
    #[must_use]
    pub const fn verifying_key(&self) -> &VerifyingKey<'static> {
        &self.verifying_key
    }

    /// Largest event body the custody is asked to sign.
    #[must_use]
    pub const fn max_body_bytes(&self) -> usize {
        self.max_body_bytes
    }
}

impl<C> RemoteCustodyWitnessSigner<C>
where
    C: Service<SignEventBody, Infallible> + 'static,
{
    /// The body of the event `proof` proves committed, if this witness's custody signs it.
    fn signable_body(&self, proof: &CommittedKelProof) -> Result<Bytes, WitnessSigningRefusal> {
        let event = proved_event(proof, &self.witness)?;
        let body = event.body();
        if body.len() > self.max_body_bytes {
            return Err(WitnessSigningRefusal::PayloadTooLarge {
                body_bytes: body.len(),
                max_body_bytes: self.max_body_bytes,
            });
        }
        Ok(Bytes::copy_from_slice(body))
    }

    /// The signature the custody answers with over `event_body`, unchecked.
    async fn raw_signature(&mut self, event_body: Bytes) -> Result<Vec<u8>, WitnessSigningRefusal> {
        match asked(&mut self.custody, SignEventBody { body: event_body }).await {
            Outcome::Completed(raw_signature) => Ok(raw_signature),
            Outcome::Rejected { reason, .. } => Err(reason),
            Outcome::Uncertain { reason, .. } => match reason {},
        }
    }

    /// The signature `raw` over `event_body`, once it verifies under the witness's key.
    ///
    /// It is indexed at `place` in the witness set governing the event, or unindexed for a
    /// witness that set does not name.
    fn endorsement(
        &self,
        event_body: &[u8],
        place: Option<u32>,
        raw: Vec<u8>,
    ) -> Result<WitnessEndorsement, WitnessSigningRefusal> {
        let algorithm = self.algorithm(raw.len())?;
        if let Some(place) = place {
            let signature =
                placed_signature(algorithm, place, raw).map_err(WitnessSigningRefusal::Framing)?;
            verify_under(&self.witness, event_body, &signature)?;
            Ok(WitnessEndorsement::Placed(signature))
        } else {
            let signature =
                unplaced_signature(algorithm, raw).map_err(WitnessSigningRefusal::Framing)?;
            verify_under(&self.witness, event_body, &signature)?;
            Ok(WitnessEndorsement::Unplaced(signature))
        }
    }

    /// The algorithm of the witness's key, whose signatures have exactly `signature_bytes`.
    ///
    /// The length is checked here because the unindexed encoding drops bytes past the ones
    /// it holds, which would admit a signature followed by anything.
    fn algorithm(
        &self,
        signature_bytes: usize,
    ) -> Result<SignatureAlgorithm, WitnessSigningRefusal> {
        let verkey = *self.verifying_key.code();
        let algorithm = SignatureAlgorithm::from_verkey(verkey).ok_or(
            WitnessSigningRefusal::UnverifiedSignature(VerificationError::UnsupportedAlgorithm {
                verkey,
            }),
        )?;
        let expected = algorithm.indexed_code(IndexMode::CurrentOnly).raw_size();
        if signature_bytes == expected {
            Ok(algorithm)
        } else {
            Err(WitnessSigningRefusal::UnverifiedSignature(
                VerificationError::Signature(SignatureError::InvalidSignatureLength {
                    expected,
                    actual: signature_bytes,
                }),
            ))
        }
    }

    async fn receipt_of(
        &mut self,
        proof: &CommittedKelProof,
    ) -> Result<SignedWitnessReceipt, WitnessSigningRefusal> {
        let event_body = self.signable_body(proof)?;
        let raw = self.raw_signature(event_body.clone()).await?;
        let endorsement = self.endorsement(&event_body, proof.witness_index(), raw)?;
        signed_receipt(proof, &self.witness, &endorsement)
    }
}

fn placed_signature(
    algorithm: SignatureAlgorithm,
    place: u32,
    raw: Vec<u8>,
) -> Result<Siger<'static>, ReceiptFramingFault> {
    let code = algorithm
        .indexed_code(IndexMode::CurrentOnly)
        .for_index(place);
    IndexerBuilder::new()
        .with_code(code)
        .with_index(place)
        .and_then(|indexer| indexer.with_raw(raw))
        .map(Siger::new)
        .map_err(ReceiptFramingFault::PlacedSignature)
}

fn unplaced_signature(
    algorithm: SignatureAlgorithm,
    raw: Vec<u8>,
) -> Result<Cigar<'static>, ReceiptFramingFault> {
    let signature = MatterBuilder::new()
        .with_code(algorithm.signature_code())
        .with_raw(raw)
        .map_err(|source| ReceiptFramingFault::UnplacedSignature(source.into()))?;
    signature
        .build()
        .map_err(ReceiptFramingFault::UnplacedSignature)
}

impl<C> Service<SignWitnessReceipt, Infallible> for RemoteCustodyWitnessSigner<C>
where
    C: Service<SignEventBody, Infallible> + Clone + 'static,
{
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(
        mut signer: Self,
        operation: SignWitnessReceipt,
    ) -> Outcome<SignWitnessReceipt, Infallible> {
        match signer.receipt_of(&operation.proof).await {
            Ok(receipt) => Outcome::Completed(receipt),
            Err(reason) => Outcome::Rejected { operation, reason },
        }
    }
}

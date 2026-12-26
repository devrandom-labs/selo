//! The witness's signature over an event its hosted log holds.
//!
//! A receipt is signed only from a [`CommittedKelProof`], so a witness cannot receipt an
//! event its log does not hold. A witness keeps the first receipt it stores for an event and
//! never replaces it, so a signer answers only with a receipt whose signature it verified
//! under the witness's own key: a bad signature that left the signer would stand for good.

mod custody;
mod receipt_frame;
mod remote;

use std::convert::Infallible;

use bombay::actors::external::Service;
use bombay::behavior::{Never, OwnedItem};
use bytes::Bytes;
use cesr::core::indexer::error::IndexerValidationError;
use cesr::core::matter::error::MatterBuildError;
use cesr::crypto::{Signature, VerificationError, verify};
use cesr_stream::ParseError;
use keri_codec::{CodecError, FrameError, ParsedCesrFrame};
use selo_core::{CesrFrame, FrameValidationError, InfraNodeAid};
use selo_verify::VerifyError;

pub use self::custody::{CustodyWitnessSigner, SoftwareWitnessSigner};
use self::receipt_frame::{WitnessEndorsement, receipt_frame};
pub use self::remote::RemoteCustodyWitnessSigner;
use crate::kel_commit_gate::CommittedKelProof;
use crate::kel_entity::parse_key_event;
use crate::receipt_store::ReceiptCoordinate;

/// Largest event body a custody of classical keys is asked to sign, which is the largest frame
/// a witness admits.
pub const DEFAULT_CLASSIC_MAX_SIGNABLE_BODY_BYTES: usize = 131_072;

/// Largest event body Google Cloud KMS signs with a key it is sent the body itself for, which
/// is an Ed25519 or an ML-DSA-65 key
/// (<https://cloud.google.com/kms/docs/create-validate-signatures>).
pub const GCP_KMS_RAW_DATA_MAX_SIGNABLE_BODY_BYTES: usize = 65_536;

/// Largest event body Google Cloud KMS signs with an ML-DSA-65 key.
pub const GCP_KMS_ML_DSA_65_MAX_SIGNABLE_BODY_BYTES: usize =
    GCP_KMS_RAW_DATA_MAX_SIGNABLE_BODY_BYTES;

/// Sign the serialized `body` of one key event with a key held outside the node.
///
/// The answer is the raw signature, with no CESR code around it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignEventBody {
    /// The exact bytes to sign.
    pub body: Bytes,
}

impl OwnedItem for SignEventBody {
    type Accepted = Vec<u8>;
    type Rejection = WitnessSigningRefusal;
    type Prerequisite = Never;
}

/// Sign this witness's receipt of the event `proof` proves committed.
#[derive(Debug)]
pub struct SignWitnessReceipt {
    /// Proof that the witness's hosted log holds the event.
    pub proof: CommittedKelProof,
}

/// A witness's signed receipt of one committed event.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedWitnessReceipt {
    /// The event the receipt covers.
    pub coordinate: ReceiptCoordinate,
    /// Commit-time supersession branch generation copied from the [`CommittedKelProof`].
    pub branch_generation: u64,
    /// Subject-wide log branch generation observed when the [`CommittedKelProof`] was issued.
    pub observed_log_generation: u64,
    /// The receipt message with the witness's signature attached.
    pub receipt: CesrFrame,
}

/// The witness's key custody failed, and this is the custody's own error.
#[derive(Debug, thiserror::Error)]
#[error("the witness key custody failed")]
pub struct SigningFault(#[source] Box<dyn std::error::Error + Send + Sync>);

impl SigningFault {
    /// Report `cause` as the custody's failure.
    pub fn new(cause: impl std::error::Error + Send + Sync + 'static) -> Self {
        Self(Box::new(cause))
    }
}

/// Why a signed signature could not be framed as a receipt message.
#[derive(Debug, thiserror::Error)]
pub enum ReceiptFramingFault {
    /// The receipt body did not serialize.
    #[error("the receipt body did not serialize")]
    Body(#[from] CodecError),
    /// The signature does not encode at the witness's place in the witness set.
    #[error("the signature does not encode at the witness's place")]
    PlacedSignature(#[source] IndexerValidationError),
    /// The signature does not encode without a place.
    #[error("the signature does not encode without a place")]
    UnplacedSignature(#[source] MatterBuildError),
    /// The signature did not encode as an attachment group.
    #[error("the signature did not encode as an attachment group")]
    SignatureGroup(#[from] ParseError),
    /// The receipt and its signature did not frame as one message.
    #[error("the receipt and its signature did not frame as one message")]
    Message(#[from] FrameError),
    /// The framed receipt is not a frame this node carries.
    #[error("the framed receipt is not a frame this node carries")]
    Frame(#[from] FrameValidationError),
}

/// Why no receipt was signed. The operation is handed back with its proof.
#[derive(Debug, thiserror::Error)]
pub enum WitnessSigningRefusal {
    /// The proof was made for the hosted log of another witness.
    #[error("the proof was made for witness {proved_for}")]
    OtherWitness {
        /// The witness the proof was made for.
        proved_for: InfraNodeAid,
    },
    /// The frame the proof carries does not parse as one signed key event.
    #[error("the committed frame does not parse as one signed key event")]
    CommittedFrame(#[source] VerifyError),
    /// The event body is larger than the witness's key custody signs.
    #[error(
        "the event body has {body_bytes} bytes, and the custody signs at most {max_body_bytes}"
    )]
    PayloadTooLarge {
        /// Size of the event body.
        body_bytes: usize,
        /// Largest body the custody signs.
        max_body_bytes: usize,
    },
    /// The witness's key custody did not sign.
    #[error("the witness key custody did not sign")]
    Custody(#[source] SigningFault),
    /// The custody signed at another place than the witness's place in the witness set.
    #[error("the signature is indexed {signed}, and the witness's place is {place}")]
    MisplacedSignature {
        /// Place of the witness in the witness set governing the event.
        place: u32,
        /// Place the signature is indexed at.
        signed: u32,
    },
    /// The signature does not verify under the witness's own key.
    #[error("the signature does not verify under the witness's key")]
    UnverifiedSignature(#[source] VerificationError),
    /// The signature could not be framed as a receipt message.
    #[error("the signed receipt could not be framed")]
    Framing(#[source] ReceiptFramingFault),
}

/// The event `proof` proves committed, once `proof` is known to be made for `witness`.
fn proved_event(
    proof: &CommittedKelProof,
    witness: &InfraNodeAid,
) -> Result<ParsedCesrFrame, WitnessSigningRefusal> {
    if proof.witness() != witness {
        return Err(WitnessSigningRefusal::OtherWitness {
            proved_for: proof.witness().clone(),
        });
    }
    parse_key_event(proof.frame()).map_err(WitnessSigningRefusal::CommittedFrame)
}

/// Check that `signature` is the signature of `witness` over `event_body`.
fn verify_under<S: Signature>(
    witness: &InfraNodeAid,
    event_body: &[u8],
    signature: &S,
) -> Result<(), WitnessSigningRefusal> {
    verify(witness.as_basic_prefix().as_matter(), event_body, signature)
        .map_err(WitnessSigningRefusal::UnverifiedSignature)
}

/// The receipt by `witness` of the event `proof` proves committed, carrying `endorsement`.
fn signed_receipt(
    proof: &CommittedKelProof,
    witness: &InfraNodeAid,
    endorsement: &WitnessEndorsement,
) -> Result<SignedWitnessReceipt, WitnessSigningRefusal> {
    let receipt = receipt_frame(proof.coordinate(), witness, endorsement)
        .map_err(WitnessSigningRefusal::Framing)?;
    Ok(SignedWitnessReceipt {
        coordinate: proof.coordinate().clone(),
        branch_generation: proof.branch_generation(),
        observed_log_generation: proof.log_branch_generation(),
        receipt,
    })
}

impl OwnedItem for SignWitnessReceipt {
    type Accepted = SignedWitnessReceipt;
    type Rejection = WitnessSigningRefusal;
    type Prerequisite = Never;
}

/// A signer of one witness's receipts.
///
/// A completed signing answers with a receipt whose signature the signer verified under the
/// witness's own key. Signing changes nothing durable, so it is never uncertain: a signer
/// that cannot say whether it signed refuses, and the operation is signed again.
pub trait WitnessSigner: Service<SignWitnessReceipt, Infallible> {}

impl<Backend> WitnessSigner for Backend where Backend: Service<SignWitnessReceipt, Infallible> {}

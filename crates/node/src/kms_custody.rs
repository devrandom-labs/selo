//! Witness signing keys the node does not hold: behind the PKCS#11 sidecar's Unix domain
//! socket, or in Google Cloud KMS.
//!
//! Every custody is told which witness it must sign as, and does not open unless the key it
//! reaches is that witness's key. Nothing a custody answers is believed on its own: the
//! [`RemoteCustodyWitnessSigner`] over it checks every signature under that key.

#[cfg(feature = "gcp-kms")]
mod gcp;
mod health;
mod signing;
mod uds;
mod watch;

use std::borrow::Cow;
use std::convert::Infallible;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use bombay::actors::external::{Outcome, Service};
use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::VerKeyCode;
use cesr::crypto::{MlDsaParameterSet, SignatureAlgorithm};
use keri_events::VerifyingKey;
use selo_actors::{
    DEFAULT_CLASSIC_MAX_SIGNABLE_BODY_BYTES, RemoteCustodyWitnessSigner, SignWitnessReceipt,
    SoftwareWitnessSigner,
};
use selo_bombay::{SeloIdentityError, bootstrap_witness_infra_aid};
use selo_core::{InfraNodeAid, KmsSignatureAlgorithm};
use tokio::time::error::Elapsed;

#[cfg(feature = "gcp-kms")]
pub use self::gcp::{GcpKmsConfig, GcpKmsRawCustody};
pub use self::health::{
    KmsCustodyStanding, KmsHealthCheck, KmsHealthProbeActor, KmsStandingChanged,
};
pub use self::uds::{UdsKmsConfig, UdsKmsRawCustody};
pub use self::watch::{
    CustodyWatch, DEFAULT_CUSTODY_PROBE_INTERVAL, KmsCustodyProbe, NothingWaiting, RecoveryWaker,
    StandingReaction, WitnessKeyCustody,
};

/// Why a key custody did not open, did not answer, or answered with something unusable.
#[derive(Debug, thiserror::Error)]
pub enum KmsCustodyError {
    /// The custody was not reached, or the connection to it broke.
    #[error("the key custody was not reached")]
    Unreachable(#[from] io::Error),
    /// The custody did not answer in time.
    #[error("the key custody did not answer within {timeout:?}")]
    TimedOut {
        /// How long the node waited.
        timeout: Duration,
        /// The expired wait.
        #[source]
        source: Elapsed,
    },
    /// The request to the custody did not encode.
    #[error("the request to the key custody did not encode")]
    RequestEncoding(#[source] ciborium::ser::Error<io::Error>),
    /// The custody's answer does not decode.
    #[error("the answer of the key custody does not decode")]
    AnswerDecoding(#[source] ciborium::de::Error<io::Error>),
    /// The custody speaks another version of the wire protocol.
    #[error("the key custody answered with wire version {answered}, not {expected}")]
    WireVersion {
        /// The version this node speaks.
        expected: u8,
        /// The version of the answer.
        answered: u8,
    },
    /// The answer belongs to another request.
    #[error("the key custody answered request {answered}, not {expected}")]
    OtherRequest {
        /// The request the node made.
        expected: u64,
        /// The request the answer names.
        answered: u64,
    },
    /// The custody answered a request with the answer to another kind of request.
    #[error("the key custody did not answer with {expected}")]
    UnexpectedAnswer {
        /// The answer the request calls for.
        expected: &'static str,
    },
    /// The custody refused the request.
    #[error("the key custody refused: {reason}")]
    Refused {
        /// The custody's own reason.
        reason: String,
    },
    /// The custody's key is of an algorithm no witness signs with.
    #[error("the key custody holds a key of an algorithm no witness signs with: {algorithm}")]
    UnsupportedAlgorithm {
        /// The algorithm the custody names.
        algorithm: String,
    },
    /// The custody's public key does not read as a key of its algorithm.
    #[error("the public key of the key custody does not read: {detail}")]
    MalformedPublicKey {
        /// What is wrong with it.
        detail: String,
    },
    /// The custody signs with another algorithm than its key was found to have.
    #[error("the key custody now signs with {answered:?}, not {expected:?}")]
    OtherAlgorithm {
        /// The algorithm of the pinned key.
        expected: KmsSignatureAlgorithm,
        /// The algorithm the custody names.
        answered: KmsSignatureAlgorithm,
    },
    /// The custody's key is the key of another witness.
    #[error("the key custody signs as {found}, not as the expected witness {expected}")]
    OtherWitness {
        /// The witness the node is told to sign as.
        expected: Box<InfraNodeAid>,
        /// The witness the custody's key names.
        found: Box<InfraNodeAid>,
    },
    /// The custody's key names no witness.
    #[error("the custody's key names no witness")]
    Identity(#[source] SeloIdentityError),
    /// A checksum of the exchange is missing or does not match.
    #[error("the {covered} was damaged between the node and the key custody")]
    Checksum {
        /// What the checksum covers.
        covered: &'static str,
    },
    /// The last signature asked of the custody failed.
    #[error("the last signature asked of the key custody failed")]
    Signing(#[source] Arc<Self>),
    /// The signature is not one its algorithm makes.
    #[error("the key custody answered with a malformed signature: {detail}")]
    MalformedSignature {
        /// What is wrong with it.
        detail: String,
    },
    /// The HTTP exchange with a local Cloud KMS emulator failed.
    #[cfg(feature = "gcp-kms")]
    #[error("the HTTP exchange with the Cloud KMS emulator failed")]
    Http(#[from] reqwest::Error),
    /// A JSON body of the Cloud KMS REST interface did not encode or decode.
    #[cfg(feature = "gcp-kms")]
    #[error("a JSON body of the Cloud KMS REST interface does not read")]
    Json(#[source] serde_json::Error),
    /// The Cloud KMS client was not built.
    #[cfg(feature = "gcp-kms")]
    #[error("the Cloud KMS client was not built")]
    ClientBuilder(#[source] google_cloud_gax::client_builder::Error),
    /// The Cloud KMS client failed.
    #[cfg(feature = "gcp-kms")]
    #[error("the Cloud KMS client failed")]
    Service(#[from] google_cloud_kms_v1::Error),
}

/// The signer of a witness's receipts an operator chose.
#[derive(Clone, Debug)]
pub enum ConfiguredWitnessSigner {
    /// A key held in the node's memory.
    Software(SoftwareWitnessSigner),
    /// A key behind the PKCS#11 sidecar.
    UdsKms(Box<RemoteCustodyWitnessSigner<UdsKmsRawCustody>>),
    /// A key in Google Cloud KMS.
    #[cfg(feature = "gcp-kms")]
    GcpKms(Box<RemoteCustodyWitnessSigner<GcpKmsRawCustody>>),
}

impl ConfiguredWitnessSigner {
    /// The witness this signer signs as.
    #[must_use]
    pub const fn witness(&self) -> &InfraNodeAid {
        match self {
            Self::Software(signer) => signer.witness(),
            Self::UdsKms(signer) => signer.witness(),
            #[cfg(feature = "gcp-kms")]
            Self::GcpKms(signer) => signer.witness(),
        }
    }

    /// Largest event body this signer signs. A witness commits no larger event, as it could
    /// never receipt it.
    #[must_use]
    pub const fn max_signable_body_bytes(&self) -> usize {
        match self {
            Self::Software(_) => DEFAULT_CLASSIC_MAX_SIGNABLE_BODY_BYTES,
            Self::UdsKms(signer) => signer.max_body_bytes(),
            #[cfg(feature = "gcp-kms")]
            Self::GcpKms(signer) => signer.max_body_bytes(),
        }
    }
}

impl Service<SignWitnessReceipt, Infallible> for ConfiguredWitnessSigner {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(
        signer: Self,
        operation: SignWitnessReceipt,
    ) -> Outcome<SignWitnessReceipt, Infallible> {
        match signer {
            Self::Software(mut software) => {
                SoftwareWitnessSigner::run(software.prepare(), operation).await
            }
            Self::UdsKms(mut remote) => {
                RemoteCustodyWitnessSigner::run(remote.prepare(), operation).await
            }
            #[cfg(feature = "gcp-kms")]
            Self::GcpKms(mut remote) => {
                RemoteCustodyWitnessSigner::run(remote.prepare(), operation).await
            }
        }
    }
}

/// The signature algorithm keys of `algorithm` sign with.
const fn signature_algorithm(algorithm: KmsSignatureAlgorithm) -> SignatureAlgorithm {
    match algorithm {
        KmsSignatureAlgorithm::Ed25519 => SignatureAlgorithm::Ed25519,
        KmsSignatureAlgorithm::EcdsaP256LowS => SignatureAlgorithm::Secp256r1,
        KmsSignatureAlgorithm::MlDsa65 => SignatureAlgorithm::MlDsa(MlDsaParameterSet::MlDsa65),
    }
}

/// The non-transferable verifying key of `algorithm` whose raw bytes are `raw`.
fn verifying_key_of(
    algorithm: KmsSignatureAlgorithm,
    raw: Vec<u8>,
) -> Result<VerifyingKey<'static>, KmsCustodyError> {
    let malformed = |detail: String| KmsCustodyError::MalformedPublicKey { detail };
    let code: VerKeyCode = signature_algorithm(algorithm).nontransferable_verkey_code();
    MatterBuilder::new()
        .with_code(code)
        .with_raw(Cow::Owned(raw))
        .map_err(|error| malformed(error.to_string()))?
        .build()
        .map(VerifyingKey::from_matter)
        .map_err(|error| malformed(error.to_string()))
}

/// `verifying_key`, once it is the key of `expected`.
fn pinned_to(
    expected: &InfraNodeAid,
    verifying_key: VerifyingKey<'static>,
) -> Result<VerifyingKey<'static>, KmsCustodyError> {
    let found = bootstrap_witness_infra_aid(&verifying_key).map_err(KmsCustodyError::Identity)?;
    if &found == expected {
        Ok(verifying_key)
    } else {
        Err(KmsCustodyError::OtherWitness {
            expected: Box::new(expected.clone()),
            found: Box::new(found),
        })
    }
}

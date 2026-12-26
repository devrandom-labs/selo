//! A signing key behind the `selo-kms-pkcs11` sidecar.
//!
//! Every request opens its own connection, so a sidecar that is killed and started again at
//! the same socket is reached again by the next request, with nothing to reconnect.

use std::convert::Infallible;
use std::io;
use std::path::PathBuf;
use std::time::Duration;

use bombay::actors::external::{Outcome, Service};
use bytes::Bytes;
use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::VerKeyCode;
use futures_util::{SinkExt as _, StreamExt as _};
use keri_events::VerifyingKey;
use selo_actors::{DEFAULT_CLASSIC_MAX_SIGNABLE_BODY_BYTES, SignEventBody, StoreFault};
use selo_core::{
    InfraNodeAid, KMS_UDS_WIRE_VERSION, KmsSignatureAlgorithm, KmsWireEnvelope, KmsWireReply,
    KmsWireRequest, MAX_KMS_UDS_FRAME_BYTES,
};
use tokio::net::UnixStream;
use tokio::time::timeout;
use tokio_util::codec::LengthDelimitedCodec;

use super::signing::SigningRecord;
use super::{KmsCustodyError, KmsHealthCheck, pinned_to, signature_algorithm};

/// The request number of every exchange: one connection carries one request.
const REQUEST_ID: u64 = 1;

/// Where the sidecar listens, and the key the node signs with through it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UdsKmsConfig {
    /// Unix domain socket of the sidecar.
    pub socket_path: PathBuf,
    /// Label the sidecar holds the key under.
    pub key_label: String,
    /// The witness the key must be the key of.
    pub expected_witness: InfraNodeAid,
    /// Longest the node waits for one answer.
    pub request_timeout: Duration,
}

/// A signing key the node reaches over the sidecar's Unix domain socket.
#[derive(Clone, Debug)]
pub struct UdsKmsRawCustody {
    config: UdsKmsConfig,
    algorithm: KmsSignatureAlgorithm,
    verifying_key: VerifyingKey<'static>,
    signing: SigningRecord,
}

/// The public key the sidecar serves under a label.
struct ServedKey {
    algorithm: KmsSignatureAlgorithm,
    verifying_key: VerifyingKey<'static>,
}

impl UdsKmsRawCustody {
    /// Ask the sidecar for its public key, and check that it is the expected witness's.
    ///
    /// # Errors
    /// Returns [`KmsCustodyError::OtherWitness`] if the key is another witness's,
    /// [`KmsCustodyError::Refused`] if the sidecar refuses the label, and the error of the
    /// exchange if the sidecar is not reached or answers with something unusable.
    pub async fn connect_and_verify(config: UdsKmsConfig) -> Result<Self, KmsCustodyError> {
        let ServedKey {
            algorithm,
            verifying_key,
        } = served_key(&config).await?;
        let verifying_key = pinned_to(&config.expected_witness, verifying_key)?;
        Ok(Self {
            config,
            algorithm,
            verifying_key,
            signing: SigningRecord::new("uds-kms"),
        })
    }

    /// How the sidecar is reached.
    #[must_use]
    pub const fn config(&self) -> &UdsKmsConfig {
        &self.config
    }

    /// The public half of the signing key.
    #[must_use]
    pub const fn verifying_key(&self) -> &VerifyingKey<'static> {
        &self.verifying_key
    }

    /// Largest event body to ask this key to sign: the witness's own limit, or less if the
    /// sidecar's frame would not hold the body beside the key's label.
    #[must_use]
    pub fn max_signable_body_bytes(&self) -> usize {
        largest_body_beside(&self.config.key_label)
    }

    /// Ask the sidecar whether the key can sign right now, and whether the key under the label
    /// is still the pinned one: a sidecar that restarted over another token can hold another
    /// key of the same algorithm there. A signature that failed since the last check is
    /// reported first, once.
    ///
    /// # Errors
    /// Returns [`KmsCustodyError::Signing`] if the last signature failed since the last check,
    /// [`KmsCustodyError::OtherWitness`] or [`KmsCustodyError::OtherAlgorithm`] if the key under
    /// the label is no longer the pinned one, and the error of the exchange if the sidecar is
    /// not reached, refuses, or answers with something unusable.
    pub async fn health_check(&self) -> Result<(), KmsCustodyError> {
        self.signing.reported()?;
        let served = served_key(&self.config).await?;
        self.same_algorithm(served.algorithm)?;
        pinned_to(&self.config.expected_witness, served.verifying_key)?;
        let request = KmsWireRequest::HealthCheck {
            key_label: self.config.key_label.clone(),
        };
        match exchange(&self.config, request).await? {
            KmsWireReply::Healthy { algorithm, .. } => self.same_algorithm(algorithm),
            _ => Err(KmsCustodyError::UnexpectedAnswer {
                expected: "a health report",
            }),
        }
    }

    /// The raw signature over `body`.
    async fn sign(&self, body: &Bytes) -> Result<Vec<u8>, KmsCustodyError> {
        let request = KmsWireRequest::Sign {
            key_label: self.config.key_label.clone(),
            payload: body.to_vec(),
        };
        match exchange(&self.config, request).await? {
            KmsWireReply::Signed {
                algorithm,
                raw_signature,
            } => self.same_algorithm(algorithm).map(|()| raw_signature),
            _ => Err(KmsCustodyError::UnexpectedAnswer {
                expected: "a signature",
            }),
        }
    }

    fn same_algorithm(&self, answered: KmsSignatureAlgorithm) -> Result<(), KmsCustodyError> {
        if answered == self.algorithm {
            Ok(())
        } else {
            Err(KmsCustodyError::OtherAlgorithm {
                expected: self.algorithm,
                answered,
            })
        }
    }
}

/// Most bytes a signing request's envelope adds to its body and key label.
const SIGN_ENVELOPE_BYTES: usize = 128;

/// Largest body a signing request naming `key_label` carries within one frame.
fn largest_body_beside(key_label: &str) -> usize {
    MAX_KMS_UDS_FRAME_BYTES
        .checked_sub(SIGN_ENVELOPE_BYTES)
        .and_then(|room| room.checked_sub(key_label.len()))
        .map_or(0, |room| room.min(DEFAULT_CLASSIC_MAX_SIGNABLE_BODY_BYTES))
}

/// The public key the sidecar at `config` serves under its label.
async fn served_key(config: &UdsKmsConfig) -> Result<ServedKey, KmsCustodyError> {
    let request = KmsWireRequest::PublicKey {
        key_label: config.key_label.clone(),
    };
    match exchange(config, request).await? {
        KmsWireReply::PublicKey {
            algorithm,
            verifying_key_qb64,
        } => Ok(ServedKey {
            algorithm,
            verifying_key: read_verifying_key(algorithm, &verifying_key_qb64)?,
        }),
        _ => Err(KmsCustodyError::UnexpectedAnswer {
            expected: "a public key",
        }),
    }
}

/// The verifying key `qb64` encodes, once its code is the one keys of `algorithm` carry.
fn read_verifying_key(
    algorithm: KmsSignatureAlgorithm,
    qb64: &str,
) -> Result<VerifyingKey<'static>, KmsCustodyError> {
    let malformed = |detail: String| KmsCustodyError::MalformedPublicKey { detail };
    let matter = MatterBuilder::new()
        .from_qualified_base64(qb64.as_bytes())
        .map_err(|error| malformed(error.to_string()))?
        .narrow::<VerKeyCode>()
        .map_err(|error| malformed(error.to_string()))?
        .into_static();
    if matter.to_qb64() != qb64 {
        return Err(malformed(String::from("the key is not in canonical form")));
    }
    let expected = signature_algorithm(algorithm).nontransferable_verkey_code();
    if *matter.code() == expected {
        Ok(VerifyingKey::from_matter(matter))
    } else {
        Err(malformed(format!(
            "the key is coded {:?}, not {expected:?}",
            matter.code()
        )))
    }
}

/// The sidecar's answer to `request`, on a connection of its own.
async fn exchange(
    config: &UdsKmsConfig,
    request: KmsWireRequest,
) -> Result<KmsWireReply, KmsCustodyError> {
    timeout(config.request_timeout, exchange_unbounded(config, request))
        .await
        .map_err(|source| KmsCustodyError::TimedOut {
            timeout: config.request_timeout,
            source,
        })?
}

/// `message` in the envelope the sidecar reads.
fn encoded(message: KmsWireRequest) -> Result<Bytes, KmsCustodyError> {
    let envelope = KmsWireEnvelope {
        version: KMS_UDS_WIRE_VERSION,
        request_id: REQUEST_ID,
        message,
    };
    let mut encoded = Vec::new();
    ciborium::into_writer(&envelope, &mut encoded).map_err(KmsCustodyError::RequestEncoding)?;
    Ok(Bytes::from(encoded))
}

async fn exchange_unbounded(
    config: &UdsKmsConfig,
    message: KmsWireRequest,
) -> Result<KmsWireReply, KmsCustodyError> {
    let stream = UnixStream::connect(&config.socket_path).await?;
    let mut framed = LengthDelimitedCodec::builder()
        .max_frame_length(MAX_KMS_UDS_FRAME_BYTES)
        .new_framed(stream);
    framed.send(encoded(message)?).await?;
    let frame = framed
        .next()
        .await
        .ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))??;
    let answer: KmsWireEnvelope<KmsWireReply> =
        ciborium::from_reader(frame.as_ref()).map_err(KmsCustodyError::AnswerDecoding)?;
    if answer.version != KMS_UDS_WIRE_VERSION {
        return Err(KmsCustodyError::WireVersion {
            expected: KMS_UDS_WIRE_VERSION,
            answered: answer.version,
        });
    }
    if answer.request_id != REQUEST_ID {
        return Err(KmsCustodyError::OtherRequest {
            expected: REQUEST_ID,
            answered: answer.request_id,
        });
    }
    match answer.message {
        KmsWireReply::Refused { reason } => Err(KmsCustodyError::Refused { reason }),
        reply => Ok(reply),
    }
}

impl Service<SignEventBody, Infallible> for UdsKmsRawCustody {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(custody: Self, operation: SignEventBody) -> Outcome<SignEventBody, Infallible> {
        let signed = custody.sign(&operation.body).await;
        custody.signing.settle(operation, signed)
    }
}

impl Service<KmsHealthCheck, StoreFault> for UdsKmsRawCustody {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(custody: Self, operation: KmsHealthCheck) -> Outcome<KmsHealthCheck, StoreFault> {
        match custody.health_check().await {
            Ok(()) => Outcome::Completed(()),
            Err(fault) => Outcome::Rejected {
                operation,
                reason: StoreFault::new(fault),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use selo_core::{KmsWireRequest, MAX_KMS_UDS_FRAME_BYTES};

    use super::{
        DEFAULT_CLASSIC_MAX_SIGNABLE_BODY_BYTES, KmsCustodyError, encoded, largest_body_beside,
    };

    fn largest_request(key_label: &str) -> Result<usize, KmsCustodyError> {
        encoded(KmsWireRequest::Sign {
            key_label: key_label.to_owned(),
            payload: vec![0xFF; largest_body_beside(key_label)],
        })
        .map(|frame| frame.len())
    }

    #[test]
    fn a_body_at_the_cap_fits_the_sidecars_frame_whatever_the_label() -> Result<(), KmsCustodyError>
    {
        let label_filling_half = "k".repeat(MAX_KMS_UDS_FRAME_BYTES / 2);
        assert_eq!(
            largest_body_beside("witness"),
            DEFAULT_CLASSIC_MAX_SIGNABLE_BODY_BYTES
        );
        assert_eq!(largest_body_beside(&label_filling_half), 130_944);
        assert_eq!(largest_body_beside(&"k".repeat(MAX_KMS_UDS_FRAME_BYTES)), 0);
        for label in ["", "witness", label_filling_half.as_str()] {
            let frame = largest_request(label)?;
            assert!(
                frame <= MAX_KMS_UDS_FRAME_BYTES,
                "a {}-byte label makes a frame of {frame} bytes",
                label.len()
            );
        }
        Ok(())
    }
}

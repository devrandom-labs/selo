//! A signing key in Google Cloud KMS.
//!
//! The service is reached through its client library, which authenticates with Application
//! Default Credentials. An `http://` endpoint override names a local emulator instead: no
//! credentials are sent to it, so it is spoken to over the same REST interface without the
//! client library, whose credentials cannot be left out. Both carry the same request and
//! response messages, and every answer passes the same checks.

use std::convert::Infallible;
use std::time::Duration;

use bombay::actors::external::{Outcome, Service};
use bytes::Bytes;
use cesr::crypto::Secp256r1;
use crc::{CRC_32_ISCSI, Crc};
use google_cloud_kms_v1::client::KeyManagementService;
use google_cloud_kms_v1::model::crypto_key_version::CryptoKeyVersionAlgorithm;
use google_cloud_kms_v1::model::{
    AsymmetricSignRequest, AsymmetricSignResponse, Digest, GetPublicKeyRequest, PublicKey,
};
use keri_events::VerifyingKey;
use pkcs8::der::Document;
use pkcs8::{ObjectIdentifier, SubjectPublicKeyInfoRef};
use reqwest::header::CONTENT_TYPE;
use selo_actors::{
    DEFAULT_CLASSIC_MAX_SIGNABLE_BODY_BYTES, GCP_KMS_RAW_DATA_MAX_SIGNABLE_BODY_BYTES,
    SignEventBody, StoreFault,
};
use selo_core::{InfraNodeAid, KmsSignatureAlgorithm};
use sha2::{Digest as _, Sha256};
use tokio::time::timeout;

use super::signing::SigningRecord;
use super::{KmsCustodyError, KmsHealthCheck, pinned_to, verifying_key_of};
use crate::telemetry::install_ring_crypto;

const CRC32C: Crc<u32> = Crc::<u32>::new(&CRC_32_ISCSI);
const ED25519_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");
const EC_PUBLIC_KEY_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const SECP256R1_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
const ML_DSA_65_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.18");
const EMULATOR_SCHEME: &str = "http://";

/// The key version a node signs with, and how its service is reached.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GcpKmsConfig {
    /// Full resource name of the key version, ending in `/cryptoKeyVersions/<n>`.
    pub key_version_name: String,
    /// The witness the key must be the key of.
    pub expected_witness: InfraNodeAid,
    /// Service URL to use instead of Google's own. An `http://` URL names a local emulator,
    /// which is sent no credentials.
    pub endpoint_override: Option<String>,
    /// Longest the node waits for one answer.
    pub request_timeout: Duration,
}

/// How the key version's service is reached.
#[derive(Clone, Debug)]
enum KmsTransport {
    /// Google's service, or one at an `https://` override, through the client library.
    Service(KeyManagementService),
    /// A local emulator at an `http://` URL, over the REST interface.
    Emulator {
        http: reqwest::Client,
        base_url: String,
    },
}

impl KmsTransport {
    async fn open(config: &GcpKmsConfig) -> Result<Self, KmsCustodyError> {
        install_ring_crypto();
        if let Some(base) = config
            .endpoint_override
            .as_deref()
            .filter(|url| url.starts_with(EMULATOR_SCHEME))
        {
            let http = reqwest::Client::builder()
                .timeout(config.request_timeout)
                .build()?;
            return Ok(Self::Emulator {
                http,
                base_url: base.trim_end_matches('/').to_owned(),
            });
        }
        let builder = KeyManagementService::builder();
        let builder = match &config.endpoint_override {
            Some(endpoint) => builder.with_endpoint(endpoint),
            None => builder,
        };
        builder
            .build()
            .await
            .map(Self::Service)
            .map_err(KmsCustodyError::ClientBuilder)
    }

    async fn public_key(&self, name: &str) -> Result<PublicKey, KmsCustodyError> {
        match self {
            Self::Service(client) => Ok(client
                .get_public_key()
                .with_request(GetPublicKeyRequest::new().set_name(name))
                .send()
                .await?),
            Self::Emulator { http, base_url } => {
                let answer = http
                    .get(format!("{base_url}/v1/{name}/publicKey"))
                    .send()
                    .await?;
                read_json(answer).await
            }
        }
    }

    async fn sign(
        &self,
        request: AsymmetricSignRequest,
    ) -> Result<AsymmetricSignResponse, KmsCustodyError> {
        match self {
            Self::Service(client) => Ok(client
                .asymmetric_sign()
                .with_request(request)
                .send()
                .await?),
            Self::Emulator { http, base_url } => {
                let url = format!("{base_url}/v1/{}:asymmetricSign", request.name);
                let answer = http
                    .post(url)
                    .header(CONTENT_TYPE, "application/json")
                    .body(serde_json::to_vec(&request).map_err(KmsCustodyError::Json)?)
                    .send()
                    .await?;
                read_json(answer).await
            }
        }
    }
}

/// The JSON message `answer` carries, or the emulator's refusal.
async fn read_json<Message: serde::de::DeserializeOwned>(
    answer: reqwest::Response,
) -> Result<Message, KmsCustodyError> {
    let status = answer.status();
    let body = answer.bytes().await?;
    if status.is_success() {
        serde_json::from_slice(&body).map_err(KmsCustodyError::Json)
    } else {
        Err(KmsCustodyError::Refused {
            reason: format!("HTTP {status}: {}", String::from_utf8_lossy(&body)),
        })
    }
}

/// A signing key the node reaches over the REST interface of Google Cloud KMS.
#[derive(Clone, Debug)]
pub struct GcpKmsRawCustody {
    config: GcpKmsConfig,
    transport: KmsTransport,
    algorithm: KmsSignatureAlgorithm,
    verifying_key: VerifyingKey<'static>,
    signing: SigningRecord,
}

/// The public half of a custody's key, once it is the expected witness's.
struct PinnedKey {
    algorithm: KmsSignatureAlgorithm,
    verifying_key: VerifyingKey<'static>,
}

impl GcpKmsRawCustody {
    /// Fetch the public key, and check that it is the expected witness's.
    ///
    /// # Errors
    /// Returns [`KmsCustodyError::Checksum`] if the key's checksum does not match,
    /// [`KmsCustodyError::UnsupportedAlgorithm`] for a key no witness signs with,
    /// [`KmsCustodyError::OtherWitness`] if the key is another witness's, and the error of
    /// the exchange if the service is not reached or answers with something unusable.
    pub async fn connect_and_verify(config: GcpKmsConfig) -> Result<Self, KmsCustodyError> {
        let transport = KmsTransport::open(&config).await?;
        let PinnedKey {
            algorithm,
            verifying_key,
        } = fetch_pinned_key(&config, &transport).await?;
        Ok(Self {
            config,
            transport,
            algorithm,
            verifying_key,
            signing: SigningRecord::new("gcp-kms"),
        })
    }

    /// The key version, and how its service is reached.
    #[must_use]
    pub const fn config(&self) -> &GcpKmsConfig {
        &self.config
    }

    /// The public half of the signing key.
    #[must_use]
    pub const fn verifying_key(&self) -> &VerifyingKey<'static> {
        &self.verifying_key
    }

    /// Largest event body to ask this key to sign.
    ///
    /// An Ed25519 or ML-DSA-65 key is sent the body itself, which the service takes up to
    /// 64 KiB of (<https://cloud.google.com/kms/docs/create-validate-signatures>). A P-256 key
    /// is sent a SHA-256 digest, so only the witness's own limit holds.
    #[must_use]
    pub const fn max_signable_body_bytes(&self) -> usize {
        match self.algorithm {
            KmsSignatureAlgorithm::Ed25519 | KmsSignatureAlgorithm::MlDsa65 => {
                GCP_KMS_RAW_DATA_MAX_SIGNABLE_BODY_BYTES
            }
            KmsSignatureAlgorithm::EcdsaP256LowS => DEFAULT_CLASSIC_MAX_SIGNABLE_BODY_BYTES,
        }
    }

    /// The raw signature `response` carries, once every checksum of the exchange holds.
    ///
    /// The service must have confirmed the checksum of what it was sent, and the signature must
    /// match its own. An ECDSA signature is turned from DER into 64 bytes with a low S.
    ///
    /// # Errors
    /// Returns [`KmsCustodyError::Checksum`] if a checksum is missing, unconfirmed, or does not
    /// match, and [`KmsCustodyError::MalformedSignature`] for a DER signature that does not read.
    pub fn verify_crc32c_and_normalize_signature(
        algorithm: KmsSignatureAlgorithm,
        response: &AsymmetricSignResponse,
    ) -> Result<Vec<u8>, KmsCustodyError> {
        let (request_confirmed, covered) = match algorithm {
            KmsSignatureAlgorithm::EcdsaP256LowS => {
                (response.verified_digest_crc32c, "request digest")
            }
            KmsSignatureAlgorithm::Ed25519 | KmsSignatureAlgorithm::MlDsa65 => {
                (response.verified_data_crc32c, "request data")
            }
        };
        if !request_confirmed {
            return Err(KmsCustodyError::Checksum { covered });
        }
        if response.signature_crc32c != Some(crc32c(&response.signature)) {
            return Err(KmsCustodyError::Checksum {
                covered: "signature",
            });
        }
        match algorithm {
            KmsSignatureAlgorithm::EcdsaP256LowS => {
                Secp256r1::signature_from_der_low_s(&response.signature)
                    .map(|raw| raw.to_vec())
                    .map_err(|error| KmsCustodyError::MalformedSignature {
                        detail: error.to_string(),
                    })
            }
            KmsSignatureAlgorithm::Ed25519 | KmsSignatureAlgorithm::MlDsa65 => {
                Ok(response.signature.to_vec())
            }
        }
    }

    /// Check that the key version is there to sign with: the service is reached, serves the
    /// public key, which it does only for an enabled key version, and that key is still the
    /// pinned one.
    ///
    /// Nothing is signed, as the witness key signs key events only. A permission to sign that
    /// was withdrawn therefore shows in the last signature asked of the key: if it failed, this
    /// check reports that fault, once.
    ///
    /// # Errors
    /// Returns [`KmsCustodyError::Signing`] if the last signature failed since the last check,
    /// [`KmsCustodyError::OtherWitness`] if the key version now holds another key, and the
    /// error of the exchange if the service is not reached or answers with something unusable.
    pub async fn health_check(&self) -> Result<(), KmsCustodyError> {
        self.signing.reported()?;
        let served = fetch_pinned_key(&self.config, &self.transport).await?;
        if served.algorithm == self.algorithm {
            Ok(())
        } else {
            Err(KmsCustodyError::OtherAlgorithm {
                expected: self.algorithm,
                answered: served.algorithm,
            })
        }
    }

    async fn sign(&self, body: &Bytes) -> Result<Vec<u8>, KmsCustodyError> {
        let name = &self.config.key_version_name;
        let request = AsymmetricSignRequest::new().set_name(name.clone());
        let request = match self.algorithm {
            KmsSignatureAlgorithm::EcdsaP256LowS => {
                let digest = Bytes::from(Sha256::digest(body).to_vec());
                let digest_crc = crc32c(&digest);
                request
                    .set_digest(Digest::new().set_sha256(digest))
                    .set_digest_crc32c(digest_crc)
            }
            KmsSignatureAlgorithm::Ed25519 | KmsSignatureAlgorithm::MlDsa65 => {
                request.set_data(body.clone()).set_data_crc32c(crc32c(body))
            }
        };
        let response = within(&self.config, self.transport.sign(request)).await?;
        if &response.name != name {
            return Err(KmsCustodyError::UnexpectedAnswer {
                expected: "the signature of the configured key version",
            });
        }
        Self::verify_crc32c_and_normalize_signature(self.algorithm, &response)
    }
}

/// The CRC-32C of `bytes`, as the service's messages carry it.
fn crc32c(bytes: &[u8]) -> i64 {
    i64::from(CRC32C.checksum(bytes))
}

async fn within<Answer>(
    config: &GcpKmsConfig,
    exchange: impl Future<Output = Result<Answer, KmsCustodyError>>,
) -> Result<Answer, KmsCustodyError> {
    timeout(config.request_timeout, exchange)
        .await
        .map_err(|source| KmsCustodyError::TimedOut {
            timeout: config.request_timeout,
            source,
        })?
}

/// The key version's algorithm and public key, once its checksum holds and it is the key of
/// the expected witness.
async fn fetch_pinned_key(
    config: &GcpKmsConfig,
    transport: &KmsTransport,
) -> Result<PinnedKey, KmsCustodyError> {
    let public_key = within(config, transport.public_key(&config.key_version_name)).await?;
    if public_key.pem_crc32c != Some(crc32c(public_key.pem.as_bytes())) {
        return Err(KmsCustodyError::Checksum {
            covered: "public key",
        });
    }
    let algorithm = witness_algorithm(&public_key.algorithm)?;
    let raw = raw_public_key(algorithm, &public_key.pem)?;
    let verifying_key = pinned_to(&config.expected_witness, verifying_key_of(algorithm, raw)?)?;
    Ok(PinnedKey {
        algorithm,
        verifying_key,
    })
}

/// The witness signature algorithm of a key version of `algorithm`.
fn witness_algorithm(
    algorithm: &CryptoKeyVersionAlgorithm,
) -> Result<KmsSignatureAlgorithm, KmsCustodyError> {
    match algorithm {
        CryptoKeyVersionAlgorithm::EcSignEd25519 => Ok(KmsSignatureAlgorithm::Ed25519),
        CryptoKeyVersionAlgorithm::EcSignP256Sha256 => Ok(KmsSignatureAlgorithm::EcdsaP256LowS),
        CryptoKeyVersionAlgorithm::PqSignMlDsa65 => Ok(KmsSignatureAlgorithm::MlDsa65),
        other => Err(KmsCustodyError::UnsupportedAlgorithm {
            algorithm: format!("{other:?}"),
        }),
    }
}

/// The raw public key of `algorithm` the PEM `SubjectPublicKeyInfo` holds: 32 bytes for
/// Ed25519 (RFC 8410), a compressed SEC1 point for P-256 (RFC 5480), and 1952 bytes for
/// ML-DSA-65 (RFC 9881).
fn raw_public_key(algorithm: KmsSignatureAlgorithm, pem: &str) -> Result<Vec<u8>, KmsCustodyError> {
    let malformed = |detail: String| KmsCustodyError::MalformedPublicKey { detail };
    let (_label, document) =
        Document::from_pem(pem).map_err(|error| malformed(error.to_string()))?;
    let info = SubjectPublicKeyInfoRef::try_from(document.as_bytes())
        .map_err(|error| malformed(error.to_string()))?;
    let key = info
        .subject_public_key
        .as_bytes()
        .ok_or_else(|| malformed(String::from("the key has unused bits")))?;
    let oid = info.algorithm.oid;
    match algorithm {
        KmsSignatureAlgorithm::Ed25519 if oid == ED25519_OID => Ok(key.to_vec()),
        KmsSignatureAlgorithm::MlDsa65 if oid == ML_DSA_65_OID => Ok(key.to_vec()),
        KmsSignatureAlgorithm::EcdsaP256LowS
            if oid == EC_PUBLIC_KEY_OID
                && info.algorithm.parameters_oid().ok() == Some(SECP256R1_OID) =>
        {
            Secp256r1::compress_sec1_public_key(key)
                .map(|point| point.to_vec())
                .map_err(|error| malformed(error.to_string()))
        }
        _ => Err(malformed(format!(
            "a key of OID {oid} is not a {algorithm:?} key"
        ))),
    }
}

impl Service<SignEventBody, Infallible> for GcpKmsRawCustody {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(custody: Self, operation: SignEventBody) -> Outcome<SignEventBody, Infallible> {
        let signed = custody.sign(&operation.body).await;
        custody.signing.settle(operation, signed)
    }
}

impl Service<KmsHealthCheck, StoreFault> for GcpKmsRawCustody {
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

//! CBOR messages exchanged with a key-management sidecar over a Unix domain socket.
//!
//! The types carry no socket, no clock and no policy, so the node that asks and the sidecar
//! that holds the key compile the same definition. Payloads and signatures travel as native
//! byte strings: a sequence of integers would nearly double a post-quantum signature.

use alloc::string::String;
use alloc::vec::Vec;

use serde::{Deserialize, Serialize};

/// Version of the envelope and message layout both ends must agree on.
pub const KMS_UDS_WIRE_VERSION: u8 = 1;

/// Largest encoded envelope either end reads from the socket (`256 KiB`).
///
/// It holds the largest signable event body with room for the envelope around it.
pub const MAX_KMS_UDS_FRAME_BYTES: usize = 262_144;

/// One message on the socket, matched to its answer by `request_id`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KmsWireEnvelope<M> {
    /// Layout version, [`KMS_UDS_WIRE_VERSION`] for this definition.
    pub version: u8,
    /// Number the asking end chose, echoed by the answer.
    pub request_id: u64,
    /// The request or reply carried.
    pub message: M,
}

/// What a node asks of the sidecar about one labelled key.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum KmsWireRequest {
    /// Return the public half of the key.
    PublicKey {
        /// Label the key is held under.
        key_label: String,
    },
    /// Sign `payload` with the key.
    Sign {
        /// Label the key is held under.
        key_label: String,
        /// Exact message bytes to sign, not a digest of them.
        #[serde(with = "serde_bytes")]
        payload: Vec<u8>,
    },
    /// Report whether the key can sign right now.
    HealthCheck {
        /// Label the key is held under.
        key_label: String,
    },
}

/// Signature algorithm of a key the sidecar holds.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum KmsSignatureAlgorithm {
    /// Ed25519.
    Ed25519,
    /// ECDSA over P-256, with every signature normalized to low-S.
    EcdsaP256LowS,
    /// ML-DSA-65.
    MlDsa65,
}

/// What the sidecar answers.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum KmsWireReply {
    /// The public half of the key.
    PublicKey {
        /// Algorithm the key signs with.
        algorithm: KmsSignatureAlgorithm,
        /// The verifying key in canonical qualified Base64.
        verifying_key_qb64: String,
    },
    /// The payload was signed.
    Signed {
        /// Algorithm the signature was made with.
        algorithm: KmsSignatureAlgorithm,
        /// The signature bytes, with no CESR code around them.
        #[serde(with = "serde_bytes")]
        raw_signature: Vec<u8>,
    },
    /// The key can sign.
    Healthy {
        /// Algorithm the key signs with.
        algorithm: KmsSignatureAlgorithm,
        /// Where the key is held, for an operator to read.
        slot_description: String,
    },
    /// The sidecar did not serve the request.
    Refused {
        /// Why, for an operator to read.
        reason: String,
    },
}

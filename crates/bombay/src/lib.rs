//! Bombay `MeshIdentity` / `IdentityPort` integration and typed mTLS mesh RPC contracts.
//!
//! All KERI/CESR payloads inside Bombay RPC messages travel as opaque validated
//! [`CesrFrame`] bytes (HLD §3.2) so outer JSON framing never breaks SAIDs or
//! cryptographic signatures.

mod identity;
mod proof_wire;

use bombay::ports::identity::NodeAid;
use selo_core::{CesrFrame, WakeClass};
use serde::{Deserialize, Serialize};

pub use identity::{
    DelegationSource, InfraNodeAid, InfraTrustStatus, KeyDirectory, KeyLookupError, MeshAuthority,
    ResolvedKeyAuthority, SeloIdentityError, SeloIdentityProvider, SeloMeshConfig,
    SeloMeshIdentity, StaticDelegationSource, TopicAuthorityStatus, TopicPublicationGrant,
    VerifiedKelDirectory, bootstrap_infra_node_aid, verify_deployment_roots,
};
pub use proof_wire::{
    DELEGATION_GRANT_DOMAIN, MAX_ADV_ENDPOINTS, MAX_ADV_PROTOCOLS, MAX_DELEGATION_DEPTH,
    MAX_ENDPOINT_STR_BYTES, MAX_IDENTITY_STR_BYTES, MAX_PROOF_ENVELOPE_BYTES, MAX_PROTECTED_BYTES,
    MAX_SCOPES_PER_GRANT, PROOF_DOMAIN, PROOF_WIRE_VERSION, ProofEnvelope, ProofEnvelopeBody,
    ProofSignature, SignedDelegationGrant, decode_proof_envelope,
    delegation_grant_signing_transcript, encode_proof_envelope, proof_signing_transcript,
};

mod serde_node_aid {
    use bombay::ports::identity::NodeAid;
    use serde::{Deserialize, Deserializer, Serializer, de};

    pub(crate) fn serialize<S: Serializer>(aid: &NodeAid, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&aid.to_string())
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<NodeAid, D::Error> {
        let raw = String::deserialize(d)?;
        raw.parse().map_err(de::Error::custom)
    }
}

/// Request submitting one canonical KERI event frame to a `WitnessRpc` actor.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct WitnessSubmitRequest {
    /// Exact canonical signed KERI event bytes.
    pub event_frame: CesrFrame,
}

/// Receipt response returned by a Witness only after durable commit (`SyncAll` / `synchronous_commit = on`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct WitnessReceiptResponse {
    /// Non-transferable Witness `NodeAid` that issued the receipt.
    #[serde(with = "serde_node_aid")]
    pub witness_aid: NodeAid,
    /// Exact canonical CESR `rct` receipt bytes.
    pub receipt_frame: Vec<u8>,
}

/// Request claiming a normalized human-readable handle (e.g. `alice@selo.id`) on `RegistrarRpc`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct HandleClaimRequest {
    /// Normalized handle string.
    pub handle: String,
    /// Controller-signed BADA `rpy` frame binding the handle bidirectionally to the AID.
    pub signed_reply: Vec<u8>,
}

/// Request enqueuing an end-to-end-encrypted message onto `RelayRpc` (HLD §5.2).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RelayEnqueueRequest {
    /// Target recipient `NodeAid`.
    #[serde(with = "serde_node_aid")]
    pub recipient_aid: NodeAid,
    /// Deterministic idempotency key (canonical SAID of the inner command envelope).
    pub command_id: String,
    /// Arbitrary-size `X-Wing` + `AES-256-GCM` ciphertext stored in Relay until acked.
    pub encrypted_envelope: Vec<u8>,
    /// Optional `<= 2 KiB` ciphertext encrypted to the recipient's `X-Wing` Push-Decrypt Subkey.
    pub push_teaser: Option<Vec<u8>>,
    /// Closed notification wake policy for stateless `selo-push`.
    pub wake_class: WakeClass,
}

/// Typed wake event emitted over the internal mesh from Relay to stateless `selo-push` (HLD §5.3).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RelayWakeSignal {
    /// Recipient AID whose mailbox received a new envelope.
    #[serde(with = "serde_node_aid")]
    pub recipient_aid: NodeAid,
    /// Monotonic relay sequence identifier for ordered drain.
    pub seq_id: u64,
    /// Closed wake urgency class.
    pub wake_class: WakeClass,
    /// Optional `<= 2 KiB` encrypted teaser forwarded inline to APNs/FCM.
    pub push_teaser: Option<Vec<u8>>,
}

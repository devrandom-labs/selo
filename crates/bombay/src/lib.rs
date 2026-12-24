//! Bombay `MeshIdentity` / `IdentityPort` integration and the typed Selo mesh contracts.
//!
//! [`SeloMeshIdentity`] authenticates every mesh message with KERI key state and decides who
//! may subscribe to which [`SeloTopic`]. The call, reply, and refusal types of the witness,
//! registrar, device-mailbox, and watcher protocols travel on Bombay's binary wire, where a
//! [`selo_core::CesrFrame`] or a sealed envelope is one CBOR byte string and never re-encoded.

mod delegation;
mod delegation_authority;
mod handle;
mod identity;
mod identity_error;
mod key_directory;
mod mesh_aid;
mod mesh_authority;
mod proof_checks;
mod proof_codec;
mod proof_wire;
mod protocols;
mod topics;
mod wire;

pub use bombay::remote::HIGH_ASSURANCE_MESH_WIRE_LIMITS;
pub use delegation::{DelegationSource, StaticDelegationSource};
pub use delegation_authority::DelegationAuthority;
pub use handle::{
    HandleError, HandleKind, MAX_DOMAIN_LABEL_BYTES, MAX_HANDLE_BYTES, MAX_HANDLE_LOCAL_BYTES,
    NormalizedHandle,
};
pub use identity::{
    SeloIdentityProvider, SeloMeshConfig, SeloMeshIdentity, bootstrap_infra_node_aid,
    verify_deployment_roots,
};
pub use identity_error::{SeloIdentityError, WireLimit};
pub use key_directory::{
    InfraTrustStatus, KeyDirectory, KeyLookupError, ResolvedKeyAuthority, TopicAuthorityStatus,
    TopicPublicationGrant, VerifiedKelDirectory,
};
pub use mesh_aid::{
    MeshAidError, PrincipalRole, caller_device_node, controller_mesh_principal, device_mesh_node,
    device_node_aid, device_principal, infra_mesh_node, infra_node_aid, principal_device_node,
    principal_role,
};
pub use mesh_authority::MeshAuthority;
pub use proof_wire::{
    DELEGATION_GRANT_DOMAIN, MAX_ADV_ENDPOINTS, MAX_ADV_PROTOCOLS, MAX_DELEGATION_DEPTH,
    MAX_ENDPOINT_STR_BYTES, MAX_IDENTITY_STR_BYTES, MAX_PROOF_ENVELOPE_BYTES, MAX_PROTECTED_BYTES,
    MAX_SCOPES_PER_GRANT, PROOF_DOMAIN, PROOF_WIRE_VERSION, ProofEnvelope, ProofEnvelopeBody,
    ProofSignature, SignedDelegationGrant, decode_proof_envelope,
    delegation_grant_signing_transcript, encode_proof_envelope, proof_signing_transcript,
};
pub use protocols::{
    BadaRevisionReceipt, DEVICE_DIRECTORY_ROLE, DEVICE_MAILBOX_PROTOCOL,
    DeviceDirectoryPublication, DeviceStanding, DeviceStandingQuery, DuplicityEvidence,
    DuplicityStanding, EnqueueDisposition, EscrowCause, HandleClaim, HandleClaimReceipt,
    HandleResolution, KelRange, KelRangeError, KelRangeQuery, MailboxBatch, MailboxBatchError,
    MailboxEnqueue, MailboxFetch, REGISTRAR_PROTOCOL, RangeCompleteness, RegistrarRefusal,
    RelayAckReceipt, RelayEnqueueReceipt, RelayQueuedItem, RelayRefusal,
    TRUSTED_MAILBOX_SENDER_ROLE, VerifiedHandleRecord, WATCHER_PROTOCOL, WITNESS_PROTOCOL,
    WatcherRefusal, WitnessAck, WitnessRefusal,
};
pub use topics::{
    RELAY_WAKE_SIGNAL_TOPIC, RelayWakeSignal, SeloTopic, TopicSubscriberStatus,
    VerifiedWitnessReceipted, WITNESS_RECEIPTED_TOPIC, WitnessNoticeRefusal, WitnessReceipted,
};
pub use wire::{
    FrameBatch, KelRangeLimit, MAX_FRAME_BATCH_BYTES, MAX_FRAME_BATCH_ITEMS, MAX_KEL_RANGE_EVENTS,
    MAX_MAILBOX_FETCH_ITEMS, MailboxCursor, MailboxFetchLimit, MailboxSeq, WireBoundError,
};

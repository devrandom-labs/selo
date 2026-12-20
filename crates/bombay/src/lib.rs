//! Bombay `MeshIdentity` / `IdentityPort` integration and typed mTLS mesh RPC contracts.
//!
//! All KERI/CESR payloads inside Bombay RPC messages travel as opaque validated
//! [`selo_core::CesrFrame`], [`ReceiptFrame`], and [`ReplyFrame`] bytes (HLD §3.2) so outer
//! JSON framing never breaks SAIDs or cryptographic signatures.

mod identity;
mod proof_wire;
mod rpc_actors;
mod rpc_wire;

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
pub use rpc_actors::{
    RegistrarClient, RegistrarFanOutClient, RegistrarPort, RegistrarRemoteClient, RegistrarRpc,
    RelayClient, RelayClientError, RelayFanOutClient, RelayPort, RelayRemoteClient, RelayRpc,
    RpcCallerContext, RpcFuture, SeloMeshExt, WitnessClient, WitnessFanOutClient, WitnessPort,
    WitnessRemoteClient, WitnessRpc,
};
pub use rpc_wire::{
    BoundRelayEnvelope, DEFAULT_KEL_PAGE_MAX_EVENTS, DEFAULT_KEL_PAGE_MAX_RAW_BYTES,
    DEFAULT_RELAY_FETCH_MAX_ITEMS, DEFAULT_RELAY_FETCH_MAX_RAW_BYTES, EventSaid,
    HANDLE_CLAIM_ROUTE, HandleClaimOutcome, HandleClaimRequest, HandleKind, HandleRecord,
    HandleResolveOutcome, HandleResolveRequest, KelCoordinate, KelPageCursor,
    MAX_DOMAIN_LABEL_BYTES, MAX_HANDLE_BYTES, MAX_HANDLE_CLAIM_REPLY_RPC_BYTES,
    MAX_HANDLE_LOCAL_BYTES, MAX_KEL_PAGE_EVENTS, MAX_KEL_PAGE_RAW_BYTES, MAX_KSN_REPLY_RPC_BYTES,
    MAX_RECEIPT_RPC_BYTES, MAX_RECEIPTS_PER_KEL_RECORD, MAX_RELAY_ENVELOPE_RPC_BYTES,
    MAX_RELAY_FETCH_ITEMS, MAX_RELAY_FETCH_RAW_BYTES, MAX_RPC_RAW_PAYLOAD_BYTES,
    MAX_WITNESS_EVENT_RPC_BYTES, MAX_WITNESS_KEL_RECORD_RPC_BYTES, MIN_KEL_PAGE_MAX_RAW_BYTES,
    MIN_RELAY_FETCH_MAX_RAW_BYTES, NormalizedHandle, QueuedRelayMessage, REGISTRAR_RPC_PROTOCOL,
    RELAY_RPC_PROTOCOL, ReceiptFrame, RegistrarRejection, RelayAckOutcome, RelayAckReceipt,
    RelayAckRequest, RelayEnqueueDisposition, RelayEnqueueOutcome, RelayEnqueueReceipt,
    RelayEnqueueRequest, RelayFetchCursor, RelayFetchOutcome, RelayFetchPage, RelayFetchRequest,
    RelayRejection, RelayWakeSignal, ReplyFrame, RpcWireError, SELO_RPC_INPUT_BYTES,
    SELO_RPC_PROOF_BYTES, SELO_RPC_WIRE_LIMITS, WITNESS_RPC_PROTOCOL, WitnessEscrowReason,
    WitnessKelPage, WitnessKelPageOutcome, WitnessKelPageRequest, WitnessKelRecord,
    WitnessKeyState, WitnessKeyStateOutcome, WitnessKeyStateRequest, WitnessReceiptResponse,
    WitnessRejection, WitnessSubmitOutcome, WitnessSubmitRequest,
};

//! Pure Bombay actors, durable KEL aggregates and backend-neutral storage contracts for the
//! Selo network roles.
//!
//! A role names the storage it needs as operations: each store is a set of
//! [`Service`](bombay::actors::external::Service) contracts over owned operation values, so
//! an actor names what it asks for and the node binds the backend that answers. This crate
//! holds the contracts and the in-memory backends; the durable backends live in the node.

// The shared key event fixtures name this crate as its integration tests do.
#[cfg(test)]
extern crate self as selo_actors;

mod backend_call;
mod bada_directory;
mod cbor;
mod device_mailbox;
mod duplicity_entity;
mod escrow_store;
mod external_mailbox;
mod handle_entity;
mod in_memory_table;
mod kel_commit_gate;
mod kel_entity;
mod mailbox_delivery;
mod mesh_directory_store;
mod oauth_grant_store;
mod oauth_grants;
mod receipt_store;
mod registrar;
mod registrar_cut;
mod registrar_revocation;
mod relay_queue;
mod store_fault;
mod store_instant;
mod tel_entities;
mod tel_registry;
mod topic_outbox;
mod watcher;
mod witness_actor;
mod witness_escrow;
mod witness_ingress;
mod witness_query;
pub mod witness_quorum;
mod witness_receipting;
mod witness_signer;

pub use bada_directory::{
    BadaDirectoryEntity, BadaDirectoryEvent, BadaDirectoryId, BadaDirectoryState, BadaRejection,
    DirectoryEntryLimit, DirectoryGrant, DirectoryRecord, DirectoryStanding, DirectoryVersion,
    PublishDirectoryGrant, TrustedMailboxSenders,
};
pub use cbor::{Cbor, CborFault, KelCborCodec};
pub use device_mailbox::{
    DeliverExternalEnvelope, DeviceMailboxActor, FailSafeOwnershipResolver, MailboxAckAnswer,
    MailboxBackend, MailboxCommand, MailboxEnqueueAnswer, MailboxFetchAnswer, MailboxOperation,
    MailboxOperationKind, MailboxOutcome, MailboxSettlement, MailboxTicket, MailboxWorker,
    ReadTrustedSenders, ResolveDeviceController, TopicWakeAnnouncer,
};
pub use duplicity_entity::{
    DuplicityAggregateId, DuplicityEntity, DuplicityEvent, DuplicityLogState, DuplicityRejection,
    RecordConsistentObservation, RecordVerifiedDuplicity, derive_duplicity_evidence_said,
};
pub use escrow_store::{
    EscrowEviction, EscrowLimits, EscrowParkRefusal, EscrowParking, EscrowRelease, EscrowSlot,
    EscrowStore, EscrowTableCall, EvictExpired, InMemoryEscrowStore, InMemoryEscrowTable,
    ParkEvent, ParkedEvent, ParkedEvents, ReadParked, ReleaseParked,
};
pub use external_mailbox::{
    AdmitExternalSender, AdmittedExternalSender, ExnExternalSenderVerifier, ExternalMailboxBackend,
    ExternalSenderCheck, ResolveSenderVerifiedKel, ResolvedSenderKel,
};
pub use handle_entity::{
    ClaimHandleCommand, HANDLE_CLAIM_ROUTE, HandleAggregateId, HandleClaimRecord, HandleEntity,
    HandleEvent, HandleRejection, HandleStanding, canonical_handle_claim_payload,
};
pub use kel_commit_gate::{
    CommitKelEvent, CommittedKelProof, HostedKelLogReads, HostedKelLogs, KelCommitGate,
    KelCommitRefusal, KelCommitUncertainty, KelDecision, KelDecisionFault, KelProofRefusal,
    KelReadFault, KelReadHandle, ProveCommittedEvent, ReadKelLog, WitnessCommitTerms,
};
pub use kel_entity::{
    CommittedKelRecord, DelegationAnchor, KelAggregateId, KelAggregateState, KelEntity,
    KelEventLimit, KelLedgerEvent, KelLogHealth, KelRejection, KelSnapshotFault, SubmitKelEvent,
    SupersededKelTransition, WitnessAdmissionPolicy,
};
pub use mailbox_delivery::{
    AnnounceWake, DeliverEnvelope, Delivered, DeliveryRefusal, MailboxDelivery,
    MailboxOwnerRefusal, MailboxOwnership, ResolveMailboxOwner, WakeAnnouncement,
};
pub use mesh_directory_store::{
    InMemoryMeshDirectoryStore, InMemoryMeshDirectoryTable, KelPersistOutcome, LoadDirectoryState,
    LoadedDirectoryState, MeshDirectoryStore, MeshDirectoryTableCall, NonControllerKelSubject,
    PendingDeviceTombstone, PersistedVerifiedKel, PersistedWeight, PutPendingTombstone,
    PutTerminalRevocation, PutVerifiedKel, TerminalDeviceRevocation, principal_of_controller,
};
pub use oauth_grant_store::{
    ApproveDeviceFlow, BurnChallengeOnce, BurnDpopJtiOnce, ConsumeParOnce, DenyDeviceFlow,
    EvictExpiredOAuthGrants, InMemoryOAuthGrantStore, InMemoryOAuthGrantTable, IssueAuthCodeOnce,
    ListActiveVleiPresentations, OAuthGrantLimits, OAuthGrantStore, OAuthGrantStoreRefusal,
    OAuthGrantTableAsk, OAuthGrantTableCall, PollDeviceFlow, PutVleiPresentation,
    ReadVleiPresentationBySaid, RedeemAuthCodeOnce, StageDeviceFlow, StageParOnce,
};
pub use oauth_grants::{
    AuthCodeRedemptionAnswer, DeviceFlowPollAnswer, OAuthGrantBackend, OAuthGrantCommand,
    OAuthGrantIngress, OAuthGrantOperation, OAuthGrantOperationKind, OAuthGrantOutcome,
    OAuthGrantRecordAnswer, OAuthGrantSettlement, OAuthGrantSweepActor, OAuthGrantSweepCounters,
    OAuthGrantTicket, OAuthGrantWorker, OAuthGrantWrite, ParConsumptionAnswer,
    VleiPresentationAnswer, VleiPresentationListAnswer,
};
pub use receipt_store::{
    InMemoryReceiptStore, InMemoryReceiptTable, PlaceReceipt, ReadReceipt, ReadReceiptRange,
    ReceiptCoordinate, ReceiptLookup, ReceiptPlacement, ReceiptPlacementRefusal, ReceiptRange,
    ReceiptStore, ReceiptSupersession, ReceiptSupersessionRefusal, ReceiptTableCall,
    RecordedReceipt, SupersedeReceipt,
};
pub use registrar::{
    DeviceStandingAnswer, DirectoryPublishAnswer, HandleClaimAnswer, HandleResolutionAnswer,
    HostedDirectoryAllowlists, RegistrarBackend, RegistrarCommand, RegistrarIngress,
    RegistrarOperation, RegistrarOperationKind, RegistrarOutcome, RegistrarSettlement,
    RegistrarTicket, RegistrarWorker, ResolveControllerKeyState, ResolvedControllerState,
    TrustedSendersAnswer,
};
pub use registrar_cut::{
    AnnounceRegistrarCut, NoOpCutAnnouncer, RegistrarCutAnnouncer, TopicRegistrarCutAnnouncer,
};
pub use registrar_revocation::{NoOpRevocationSink, RecordDeviceWithdrawal, WithdrawalEnforcement};
pub use relay_queue::{
    AckEnvelopes, EnqueueEnvelope, EnqueueExternalEnvelope, EvictExpiredExternalReplays,
    ExternalSenderClass, FetchEnvelopes, InMemoryRelayQueue, InMemoryRelayTable,
    MailboxQuotaPolicy, MailboxQuotaRefusal, MailboxSenderClass, MailboxUsageUndercounted,
    RelayEnqueueRefusal, RelayQueue, RelayTableCall, SliceUsage,
};
pub use store_fault::StoreFault;
pub use store_instant::{ClockFault, StoreInstant, system_clock};
pub use tel_entities::{
    AdvanceBlindableRegistry, BlindableRecoveryBase, ChargeRegistryCreation, CommitCredentialFrame,
    CredentialStatusEntity, CredentialStatusEvent, CredentialStatusState, HostedRegistryState,
    HostedTelRegistry, InceptTelRegistry, IndexCredentialFrame, IssuerTelQuotaEntity,
    IssuerTelQuotaEvent, IssuerTelQuotaId, IssuerTelQuotaState, TEL_CREDENTIAL_STREAM_FAMILY,
    TEL_QUOTA_STREAM_FAMILY, TEL_REGISTRY_STREAM_FAMILY, TelCredentialAggregateId,
    TelRegistryAggregateId, TelRegistryEntity, TelRegistryEvent, TelRegistryState,
};
pub use tel_registry::{
    ResolveIssuerVerifiedKel, ResolvedIssuerKel, TelRangeAnswer, TelRegistryBackend,
    TelRegistryCommand, TelRegistryIngress, TelRegistryOperation, TelRegistryOperationKind,
    TelRegistryOutcome, TelRegistrySettlement, TelRegistryTicket, TelRegistryWorker,
    TelStatusLookupAnswer, TelSubmissionAnswer,
};
pub use topic_outbox::{SeloTopicOutboxTransport, TEL_REVOKED_OUTBOX_ROUTE};
pub use watcher::{
    CompareServedFrames, DuplicityStandingAnswer, EvictController, EvictionOutcome,
    FrameComparisonVerdict, MeshPrincipalEvictor, QueryDuplicityStanding, VerifiedDeviceEvictor,
    WatcherBackend, WatcherIngress, WatcherQueryCommand, WatcherSettlement, WatcherTicket,
    WatcherWorker, WitnessFault, WitnessSyncCoordinator,
};
pub use witness_actor::{WitnessActor, WitnessAnswer, WitnessSubmission};
pub use witness_escrow::{
    AnnounceWitnessReceipt, EscrowDrainer, EscrowWakeReport, GapFreeTopicCatchUp,
    PublishingWitnessReceipting, SequencedTopicEvent, SweepExpiredEscrow, TopicCatchUpPhase,
    TopicReceiptAnnouncer, WakeEscrowedForAid,
};
pub use witness_ingress::{WitnessClock, WitnessIngress};
pub use witness_query::{
    KelEventsScope, KelRangeAnswer, KelRangeSettlement, KelReadKeyStates, QueryKelRange,
    QueryTicket, WitnessKelQuery, WitnessQueryWorker, WitnessQuorumKeyStates, WitnessQuorumMember,
    WitnessRangeRequest, WitnessReceiptQuery, WitnessReceiptsScope, paginate_committed_log,
    paginate_receipt_range,
};
pub use witness_quorum::{
    DEFAULT_MAX_CONCURRENT_VERIFICATIONS, DEFAULT_QUORUM_GRACE, DEFAULT_WITNESS_FETCH_TIMEOUT,
    HostedWitnessKels, KelHistoryDecision, KelResolutionError, PersistedKelHistory,
    ResolvedWitnessKel, WitnessPoolClient, WitnessTailStatus, default_witness_quorum,
    reconcile_kel_history,
};
pub use witness_receipting::{
    WitnessKelEvent, WitnessReceipting, WitnessTicket, WitnessedKelEvent, WitnessingRefusal,
    WitnessingUncertainty,
};
pub use witness_signer::{
    CustodyWitnessSigner, DEFAULT_CLASSIC_MAX_SIGNABLE_BODY_BYTES,
    GCP_KMS_ML_DSA_65_MAX_SIGNABLE_BODY_BYTES, GCP_KMS_RAW_DATA_MAX_SIGNABLE_BODY_BYTES,
    ReceiptFramingFault, RemoteCustodyWitnessSigner, SignEventBody, SignWitnessReceipt,
    SignedWitnessReceipt, SigningFault, SoftwareWitnessSigner, WitnessSigner,
    WitnessSigningRefusal,
};

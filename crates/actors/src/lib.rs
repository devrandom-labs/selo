//! Pure Bombay actors, durable KEL aggregates and backend-neutral storage contracts for the
//! Selo network roles.
//!
//! A role names the storage it needs as operations: each store is a set of
//! [`Service`](bombay::actors::external::Service) contracts over owned operation values, so
//! an actor names what it asks for and the node binds the backend that answers. This crate
//! holds the contracts and the in-memory backends; the durable backends live in the node.

mod cbor;
mod escrow_store;
mod in_memory_table;
mod kel_entity;
mod receipt_store;
mod relay_queue;
mod store_fault;
mod store_instant;

pub use cbor::{Cbor, CborFault, KelCborCodec};
pub use escrow_store::{
    EscrowEviction, EscrowLimits, EscrowParkRefusal, EscrowParking, EscrowRelease, EscrowSlot,
    EscrowStore, EscrowTableCall, EvictExpired, InMemoryEscrowStore, InMemoryEscrowTable,
    ParkEvent, ParkedEvent, ParkedEvents, ReadParked, ReleaseParked,
};
pub use kel_entity::{
    CommittedKelRecord, DelegationAnchor, KelAggregateId, KelAggregateState, KelEntity,
    KelEventLimit, KelLedgerEvent, KelLogHealth, KelRejection, KelSnapshotFault, SubmitKelEvent,
    SupersededKelTransition, WitnessAdmissionPolicy,
};
pub use receipt_store::{
    InMemoryReceiptStore, InMemoryReceiptTable, PlaceReceipt, ReadReceipt, ReadReceiptRange,
    ReceiptCoordinate, ReceiptLookup, ReceiptPlacement, ReceiptPlacementRefusal, ReceiptRange,
    ReceiptStore, ReceiptSupersession, ReceiptSupersessionRefusal, ReceiptTableCall,
    RecordedReceipt, SupersedeReceipt,
};
pub use relay_queue::{
    AckEnvelopes, EnqueueEnvelope, FetchEnvelopes, InMemoryRelayQueue, InMemoryRelayTable,
    MailboxBudgets, MailboxSlice, RelayEnqueueRefusal, RelayQueue, RelayTableCall,
};
pub use store_fault::StoreFault;
pub use store_instant::StoreInstant;
